// 웹: 브라우저에서 파일 탐색기(사용자) · 서버 관리(관리자). 자체 HTTP/1.1 (keep-alive · Range) · 선택적 HTTPS.
// 로그인은 HttpOnly · SameSite=Strict 쿠키, /api 는 X-SN 헤더가 있어야 받음 (다른 사이트에서 보낸 요청 막기).
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NowKit;

namespace NowNet
{
    public sealed class WebServer : IListener
    {
        TcpListener _l;
        volatile bool _run;
        public string Name => "Web";
        public int Port { get; private set; }
        public string Error { get; private set; }
        public bool Running => _run;
        public bool Tls { get; private set; }
        readonly List<Socket> _socks = new List<Socket>();

        public bool Start(int port)
        {
            Port = port; Error = null; Tls = Hub.Config.WebTls;
            try
            {
                if (Tls) Cert.Get();
                _l = Net.Listen(port); _run = true;
                new Thread(Loop) { IsBackground = true, Name = "web-accept" }.Start();
                return true;
            }
            catch (Exception ex) { Error = Net.Friendly(ex, port); return false; }
        }
        public void Stop()
        {
            _run = false; try { _l?.Stop(); } catch { }
            Socket[] a; lock (_socks) a = _socks.ToArray();
            foreach (var s in a) try { s.Close(); } catch { }
        }
        void Loop()
        {
            while (_run)
            {
                Socket s;
                try { s = _l.AcceptSocket(); } catch { break; }
                var ip = Net.Clean((s.RemoteEndPoint as IPEndPoint)?.Address);
                if (!Hub.Accept(ip, out _)) { try { s.Close(); } catch { } continue; }
                lock (_socks) _socks.Add(s);
                new Thread(() =>
                {
                    try { new WebConn(s, Tls).Run(); }
                    catch { }
                    finally { lock (_socks) _socks.Remove(s); try { s.Close(); } catch { } }
                }) { IsBackground = true, Name = "web-conn" }.Start();
            }
        }
    }

    sealed class WebSession
    {
        public string Token, User; public bool Admin; public IPAddress Ip;
        public DateTime Until; public Hub.Session Hs; public Vfs Fs;
    }

    sealed class WebConn
    {
        static readonly ConcurrentDictionary<string, WebSession> Tokens = new ConcurrentDictionary<string, WebSession>();
        static readonly TimeSpan Idle = TimeSpan.FromHours(12);

        readonly Socket _sock; readonly bool _tls; readonly IPEndPoint _ep;
        Stream _s, _in;   // _s = 쓰기 버퍼, _in = 읽기 버퍼 (BufferedStream 하나로 섞어 쓰면 읽다 남은 본문이 있을 때 쓰기가 실패)
        IPAddress Ip => Net.Clean(_ep?.Address);
        long _bodyLeft;
        bool _close;

        public WebConn(Socket s, bool tls) { _sock = s; _tls = tls; _ep = s.RemoteEndPoint as IPEndPoint; s.NoDelay = true; }

        public void Run()
        {
            _s = new NetworkStream(_sock, true);
            if (_tls)
            {
                var ssl = new SslStream(_s, false);
                ssl.AuthenticateAsServer(Cert.Get(), false, SslProtocols.None, false);
                _s = ssl;
            }
            var raw = _s;
            _in = new BufferedStream(raw, 64 * 1024);
            _s = new BufferedStream(raw, 64 * 1024);
            _sock.ReceiveTimeout = 120000;
            try
            {
                while (true)
                {
                    var r = ReadHead();
                    if (r == null) break;
                    bool keep = !string.Equals(r["Connection"], "close", StringComparison.OrdinalIgnoreCase) && r.Version != "HTTP/1.0";
                    _close = false;
                    try { Handle(r); }
                    catch (VfsException ex) { Err(ex.Code == VErr.NoSuchFile ? 404 : ex.Code == VErr.Denied ? 403 : ex.Code == VErr.Exists || ex.Code == VErr.NotEmpty ? 409 : 500, ex.Message); }
                    catch (IOException) { throw; }
                    catch (Exception ex) { Err(500, ex.Message); }
                    if (_close) break;
                    if (_bodyLeft > 0) { if (_bodyLeft > (8 << 20)) break; var b = new byte[16384]; while (ReadBody(b, 0, b.Length) > 0) { } }
                    _s.Flush();
                    if (!keep) break;
                }
            }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
            try { _s.Flush(); } catch { }
        }

        // ───── HTTP ─────
        string ReadLine()
        {
            var sb = new StringBuilder();
            while (true)
            {
                int c = _in.ReadByte();
                if (c < 0) return sb.Length == 0 ? null : sb.ToString();
                if (c == '\n') return sb.ToString().TrimEnd('\r');
                if (sb.Length > 16384) throw new IOException("header too long");
                sb.Append((char)c);
            }
        }
        HttpReq ReadHead()
        {
            string first;
            do { first = ReadLine(); if (first == null) return null; } while (first.Length == 0);
            var p = first.Split(' ');
            if (p.Length < 3) throw new IOException("bad request");
            var r = new HttpReq { Method = p[0].ToUpperInvariant(), Version = p[2] };
            var target = p[1];
            int q = target.IndexOf('?'); if (q >= 0) { r.Query = target.Substring(q + 1); target = target.Substring(0, q); }
            r.Path = target;
            for (int i = 0; i < 200; i++)
            {
                var l = ReadLine();
                if (string.IsNullOrEmpty(l)) break;
                int c = l.IndexOf(':'); if (c <= 0) continue;
                r.H[l.Substring(0, c).Trim()] = Encoding.UTF8.GetString(Encoding.GetEncoding(28591).GetBytes(l.Substring(c + 1).Trim()));
            }
            if (long.TryParse(r["Content-Length"], out var cl)) r.ContentLength = cl;
            r.Chunked = (r["Transfer-Encoding"] ?? "").IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0;
            if (r.Chunked) { _bodyLeft = 0; _close = true; }
            else _bodyLeft = Math.Max(0, r.ContentLength);
            if (string.Equals(r["Expect"], "100-continue", StringComparison.OrdinalIgnoreCase)) { var b = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n"); _s.Write(b, 0, b.Length); _s.Flush(); }
            return r;
        }
        int ReadBody(byte[] b, int off, int n)
        {
            if (_bodyLeft <= 0) return 0;
            int k = _in.Read(b, off, (int)Math.Min(n, _bodyLeft));
            if (k <= 0) throw new IOException("eof");
            _bodyLeft -= k; return k;
        }
        object ReadJson()
        {
            if (_bodyLeft > (1 << 20)) throw new Exception("body too large");
            var ms = new MemoryStream(); var b = new byte[8192]; int n;
            while ((n = ReadBody(b, 0, b.Length)) > 0) ms.Write(b, 0, n);
            return ms.Length == 0 ? new Dictionary<string, object>() : MiniJson.Parse(Encoding.UTF8.GetString(ms.ToArray()));
        }

        static string Reason(int c) => c == 200 ? "OK" : c == 204 ? "No Content" : c == 206 ? "Partial Content" : c == 302 ? "Found" : c == 304 ? "Not Modified" : c == 400 ? "Bad Request" : c == 401 ? "Unauthorized"
            : c == 403 ? "Forbidden" : c == 404 ? "Not Found" : c == 409 ? "Conflict" : c == 411 ? "Length Required" : c == 416 ? "Range Not Satisfiable" : c == 429 ? "Too Many Requests" : c == 503 ? "Service Unavailable" : "Error";

        void Head(int code, IDictionary<string, string> h, long len)
        {
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(code).Append(' ').Append(Reason(code)).Append("\r\n");
            sb.Append("Server: ServerNow\r\nDate: ").Append(DateTime.UtcNow.ToString("r")).Append("\r\n");
            sb.Append("X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n");
            if (len >= 0) sb.Append("Content-Length: ").Append(len).Append("\r\n");
            if (h != null) foreach (var kv in h) sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
            sb.Append("\r\n");
            var b = Encoding.UTF8.GetBytes(sb.ToString());
            _s.Write(b, 0, b.Length);
        }
        void Send(int code, string type, byte[] body, Dictionary<string, string> h = null)
        {
            h = h ?? new Dictionary<string, string>();
            h["Content-Type"] = type; h["Cache-Control"] = "no-store";
            Head(code, h, body.Length); _s.Write(body, 0, body.Length);
        }
        void Json(object o, int code = 200, Dictionary<string, string> h = null) => Send(code, "application/json; charset=utf-8", Encoding.UTF8.GetBytes(MiniJson.Write(o)), h);
        void Ok() => Json(MiniJson.O("ok", true));
        void Err(int code, string msg) => Json(MiniJson.O("ok", false, "err", msg ?? ""), code);

        static Dictionary<string, string> ParseQuery(string q)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in (q ?? "").Split('&'))
            {
                if (kv.Length == 0) continue;
                int i = kv.IndexOf('=');
                string k = Dec(i < 0 ? kv : kv.Substring(0, i)), v = i < 0 ? "" : Dec(kv.Substring(i + 1));
                d[k] = d.ContainsKey(k) ? d[k] + "\n" + v : v;
            }
            return d;
        }
        static string Dec(string s) { try { return Uri.UnescapeDataString(s.Replace('+', ' ')); } catch { return s; } }

        WebSession Session(HttpReq r)
        {
            var now = DateTime.UtcNow;
            foreach (var kv in Tokens) if (kv.Value.Until < now) End(kv.Value);
            string ck = r["Cookie"] ?? "", tok = null;
            foreach (var part in ck.Split(';')) { var t = part.Trim(); if (t.StartsWith("sn=")) tok = t.Substring(3); }
            if (tok == null || !Tokens.TryGetValue(tok, out var s) || !s.Ip.Equals(Ip)) return null;
            if (!s.Admin && (Hub.Config.Find(s.User) is User u ? !u.Enabled : true)) { End(s); return null; }
            s.Until = now + Idle;
            return s;
        }
        static void End(WebSession s)
        {
            if (s == null || !Tokens.TryRemove(s.Token, out _)) return;
            if (s.Hs != null) Hub.Close(s.Hs);
        }
        /// <summary>사용자를 내보냄 (관리자가 지우거나 바꿈)</summary>
        public static void KickUser(string name)
        {
            foreach (var s in Hub.Sessions.Values.Where(x => string.Equals(x.User, name, StringComparison.OrdinalIgnoreCase)).ToList()) try { s.Kick?.Invoke(); } catch { }
        }
        string Cookie(string tok, bool clear = false) => "sn=" + (clear ? "" : tok) + "; Path=/; HttpOnly; SameSite=Strict" + (_tls ? "; Secure" : "") + (clear ? "; Max-Age=0" : "");

        // ───── 요청 ─────
        void Handle(HttpReq r)
        {
            string path = r.Path;
            if (r.Method == "GET" && (path == "/" || path == "/index.html" || path == "/admin"))
            {
                Send(200, "text/html; charset=utf-8", Page(), new Dictionary<string, string>
                {
                    ["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
                    ["X-Frame-Options"] = "DENY"
                });
                return;
            }
            var q = ParseQuery(r.Query);
            if (r.Method == "GET" && (path == "/dl" || path == "/zip"))
            {
                var s = Session(r);
                if (s == null || s.Admin) { Err(401, "login"); return; }
                if (path == "/dl") Download(r, s, q.TryGetValue("p", out var p) ? p : "/", q.ContainsKey("inline"));
                else Zip(s, (q.TryGetValue("p", out var ps) ? ps : "").Split('\n').Where(x => x.Length > 0).ToList());
                return;
            }
            if (!path.StartsWith("/api/")) { Err(404, "not found"); return; }
            if (r["X-SN"] != "1") { Err(403, "bad request"); return; }
            string api = path.Substring(5);
            if (api == "login" && r.Method == "POST") { Login(ReadJson()); return; }
            var ss = Session(r);
            if (api == "logout") { End(ss); Json(MiniJson.O("ok", true), 200, new Dictionary<string, string> { ["Set-Cookie"] = Cookie(null, true) }); return; }
            if (api == "me")
            {
                if (ss == null) { Json(MiniJson.O("ok", false, "server", Hub.Config.ServerName, "admin", Hub.Config.Admin.Hash.Length > 0)); return; }
                Json(MiniJson.O("ok", true, "user", ss.User, "role", ss.Admin ? "admin" : "user", "server", Hub.Config.ServerName, "version", Kit.Version));
                return;
            }
            if (ss == null) { Err(401, "login"); return; }
            if (api.StartsWith("a/"))
            {
                if (!ss.Admin) { Err(403, "admin only"); return; }
                Admin(r, api.Substring(2), q);
                return;
            }
            if (ss.Admin) { Err(403, "user only"); return; }
            UserApi(r, ss, api, q);
        }

        void Login(object b)
        {
            string user = MiniJson.Str(b, "user") ?? "", pass = MiniJson.Str(b, "pass") ?? "";
            bool admin = MiniJson.Bool(b, false, "admin");
            if (Hub.IsBanned(Ip)) { Err(429, "banned"); return; }
            var s = new WebSession { Token = NewToken(), Ip = Ip, Until = DateTime.UtcNow + Idle };
            if (admin)
            {
                var a = Hub.Config.Admin;
                if (a.Hash.Length == 0) { Err(403, "no admin password"); return; }
                if (!a.Check(pass)) { Thread.Sleep(700); Hub.Fail(Ip); Hub.Event("Web", "admin", Ip, "관리자 로그인 실패"); Err(401, "wrong password"); return; }
                s.Admin = true; s.User = "admin";
                Hub.Event("Web", "admin", Ip, "관리자 로그인");
            }
            else
            {
                var u = Hub.Login(user, pass, Ip, "Web");
                if (u == null) { Thread.Sleep(500); Err(401, "wrong password"); return; }
                string deny = Throttle.Deny(u.Name);
                if (deny != null) { Hub.Event("Web", u.Name, Ip, "접속 거부: " + deny); Err(503, deny); return; }
                s.User = u.Name; s.Fs = u.Fs();
                s.Hs = Hub.Open("Web", _ep, () => End(s)); s.Hs.User = u.Name;
                Hub.Event("Web", u.Name, Ip, "로그인");
            }
            Tokens[s.Token] = s;
            Json(MiniJson.O("ok", true, "role", s.Admin ? "admin" : "user", "user", s.User), 200, new Dictionary<string, string> { ["Set-Cookie"] = Cookie(s.Token) });
        }
        static string NewToken()
        {
            var b = new byte[32];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        // ───── 사용자: 파일 탐색기 ─────
        static double Ms(DateTime utc) => (utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;

        void UserApi(HttpReq r, WebSession s, string api, Dictionary<string, string> q)
        {
            var fs = s.Fs;
            switch (api)
            {
                case "ls":
                {
                    var vp = fs.Resolve(q.TryGetValue("p", out var p) ? p : "/");
                    var list = fs.List(vp).OrderBy(e => !e.IsDir).ThenBy(e => e.Name, StringComparer.CurrentCultureIgnoreCase)
                        .Select(e => (object)MiniJson.O("n", e.Name, "d", e.IsDir, "s", (double)e.Size, "m", Ms(e.MTime), "ro", e.ReadOnly)).ToList();
                    object space = null;
                    if (vp.Mount != null) { try { var sp = fs.Space(vp); space = MiniJson.O("total", (double)sp.total, "free", (double)sp.free); } catch { } }
                    s.Hs.Doing = vp.Virtual;
                    Json(MiniJson.O("ok", true, "path", vp.Virtual, "write", vp.CanWrite, "items", list, "space", space));
                    return;
                }
                case "up":
                {
                    if (r.Method != "PUT" && r.Method != "POST") { Err(400, "PUT"); return; }
                    if (r.Chunked || r.ContentLength < 0) { Err(411, "length required"); return; }
                    var vp = fs.Resolve(q.TryGetValue("p", out var p) ? p : "");
                    if (!q.ContainsKey("ow") && fs.Stat(vp) != null) { Err(409, "exists"); return; }
                    long total = 0;
                    s.Hs.Doing = "↑ " + vp.Virtual;
                    using (var f = fs.OpenWrite(vp, FileMode.Create))
                    {
                        var b = new byte[256 * 1024]; int n;
                        while ((n = ReadBody(b, 0, b.Length)) > 0) { f.Write(b, 0, n); total += n; s.Hs.Up += n; }
                    }
                    if (q.TryGetValue("mt", out var mt) && double.TryParse(mt, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var ms))
                        try { fs.SetTimes(vp, new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(ms), null); } catch { }
                    Hub.Event("Web", s.User, Ip, "올림 " + vp.Virtual + " (" + Kit.Size(total) + ")");
                    Ok(); return;
                }
                case "mkdir":
                {
                    var b = ReadJson(); var vp = fs.Resolve(MiniJson.Str(b, "p") ?? "");
                    fs.Mkdir(vp); Hub.Event("Web", s.User, Ip, "새 폴더 " + vp.Virtual); Ok(); return;
                }
                case "mv":
                {
                    var b = ReadJson(); var from = fs.Resolve(MiniJson.Str(b, "from") ?? ""); var to = fs.Resolve(MiniJson.Str(b, "to") ?? "");
                    fs.Rename(from, to, false); Hub.Event("Web", s.User, Ip, "이름 바꿈 " + from.Virtual + " → " + to.Virtual); Ok(); return;
                }
                case "rm":
                {
                    var b = ReadJson(); int n = 0;
                    foreach (var o in MiniJson.Arr(MiniJson.Get(b, "ps")) ?? new List<object>())
                    {
                        if (!(o is string p)) continue;
                        var vp = fs.Resolve(p); var e = fs.Stat(vp);
                        if (e == null) continue;
                        if (e.IsDir) fs.Rmdir(vp, true); else fs.Delete(vp);
                        n++;
                    }
                    Hub.Event("Web", s.User, Ip, "지움 " + n + "개"); Ok(); return;
                }
                default: Err(404, "not found"); return;
            }
        }

        void Download(HttpReq r, WebSession s, string p, bool inline)
        {
            var fs = s.Fs; var vp = fs.Resolve(p); var e = fs.Stat(vp);
            if (e == null || e.IsDir) { Err(404, "not found"); return; }
            using (var f = fs.OpenRead(vp))
            {
                long len = f.Length, start = 0, end = len - 1; int code = 200;
                var rg = r["Range"];
                if (rg != null && rg.StartsWith("bytes=") && rg.IndexOf(',') < 0)
                {
                    var a = rg.Substring(6).Split('-');
                    if (a[0].Length == 0 && long.TryParse(a[1], out var suf)) { start = Math.Max(0, len - suf); }
                    else if (long.TryParse(a[0], out var st)) { start = st; if (a.Length > 1 && long.TryParse(a[1], out var en)) end = Math.Min(en, len - 1); }
                    if (start > end || start >= len) { Head(416, new Dictionary<string, string> { ["Content-Range"] = "bytes */" + len }, 0); return; }
                    code = 206;
                }
                var h = new Dictionary<string, string>
                {
                    ["Content-Type"] = inline ? DavConn.Mime(e.Name) : "application/octet-stream",
                    ["Accept-Ranges"] = "bytes", ["Cache-Control"] = "private, no-cache",
                    ["Content-Disposition"] = (inline ? "inline" : "attachment") + "; filename*=UTF-8''" + Uri.EscapeDataString(e.Name),
                    ["Last-Modified"] = e.MTime.ToString("r")
                };
                if (inline && DavConn.Mime(e.Name).StartsWith("text/html")) h["Content-Type"] = "text/plain; charset=utf-8";   // 받은 HTML 을 이 사이트에서 실행하지 않게
                if (code == 206) h["Content-Range"] = "bytes " + start + "-" + end + "/" + len;
                Head(code, h, end - start + 1);
                if (start == 0 && code == 200) Hub.Event("Web", s.User, Ip, "받음 " + vp.Virtual);
                s.Hs.Doing = "↓ " + vp.Virtual;
                f.Position = start;
                var b = new byte[256 * 1024]; long left = end - start + 1;
                while (left > 0) { int n = f.Read(b, 0, (int)Math.Min(b.Length, left)); if (n <= 0) break; _s.Write(b, 0, n); left -= n; s.Hs.Down += n; }
            }
        }

        /// <summary>여러 파일 · 폴더를 ZIP 하나로 (크기를 미리 몰라 연결을 닫으며 끝냄)</summary>
        void Zip(WebSession s, List<string> paths)
        {
            var fs = s.Fs;
            var items = paths.Select(p => fs.Resolve(p)).Where(v => fs.Stat(v) != null).ToList();
            if (items.Count == 0) { Err(404, "not found"); return; }
            string name = (items.Count == 1 ? items[0].Name : s.Hs.User + "-files") + ".zip";
            Head(200, new Dictionary<string, string> { ["Content-Type"] = "application/zip", ["Connection"] = "close", ["Content-Disposition"] = "attachment; filename*=UTF-8''" + Uri.EscapeDataString(name) }, -1);
            _close = true;
            Hub.Event("Web", s.User, Ip, "ZIP 받음 " + string.Join(", ", items.Select(v => v.Virtual).Take(5)) + (items.Count > 5 ? " …" : ""));
            using (var cs = new CountStream(_s, n => s.Hs.Down += n))
            using (var z = new ZipArchive(cs, ZipArchiveMode.Create, true, Encoding.UTF8))
            {
                void Add(VPath v, string rel)
                {
                    var e = fs.Stat(v); if (e == null) return;
                    if (e.IsDir) { z.CreateEntry(rel + "/"); foreach (var c in fs.List(v).ToList()) Add(fs.Resolve(Vfs.Join(v.Virtual, c.Name)), rel + "/" + c.Name); return; }
                    var ze = z.CreateEntry(rel, NoCompress(e.Name) ? CompressionLevel.NoCompression : CompressionLevel.Fastest);
                    ze.LastWriteTime = e.MTime.ToLocalTime();
                    using (var src = fs.OpenRead(v)) using (var dst = ze.Open()) src.CopyTo(dst, 256 * 1024);
                }
                foreach (var v in items) Add(v, v.Name == "/" ? "files" : v.Name);
            }
        }
        static bool NoCompress(string n) => new[] { ".jpg", ".jpeg", ".png", ".gif", ".webp", ".mp4", ".mkv", ".mov", ".webm", ".mp3", ".m4a", ".flac", ".zip", ".7z", ".rar", ".gz" }.Contains(Path.GetExtension(n).ToLowerInvariant());

        /// <summary>쓰기만 되는 스트림 래퍼 (보낸 양을 세고, ZipArchive 가 Position 을 묻지 않게)</summary>
        sealed class CountStream : Stream
        {
            readonly Stream _b; readonly Action<int> _on; long _n;
            public CountStream(Stream b, Action<int> on) { _b = b; _on = on; }
            public override bool CanRead => false; public override bool CanSeek => false; public override bool CanWrite => true;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => _n; set => throw new NotSupportedException(); }
            public override void Flush() => _b.Flush();
            public override int Read(byte[] b, int o, int c) => throw new NotSupportedException();
            public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
            public override void SetLength(long v) => throw new NotSupportedException();
            public override void Write(byte[] b, int o, int c) { _b.Write(b, o, c); _n += c; _on(c); }
        }

        // ───── 관리자 ─────
        void Admin(HttpReq r, string api, Dictionary<string, string> q)
        {
            var c = Hub.Config;
            switch (api)
            {
                case "state": Json(State()); return;
                case "config":
                {
                    var b = ReadJson();
                    bool B(string k, bool d) => MiniJson.Get(b, k) is bool x ? x : d;
                    int P(string k, int d) { var v = MiniJson.Get(b, k); if (v == null) return d; int n = (int)MiniJson.Num(b, d, k); if (n < 1 || n > 65535) throw new Exception("port 1-65535: " + k); return n; }
                    c.Sftp = B("sftp", c.Sftp); c.Ftp = B("ftp", c.Ftp); c.Dav = B("dav", c.Dav); c.Now = B("now", c.Now); c.Web = B("web", c.Web);
                    c.LanOnly = B("lanOnly", c.LanOnly); c.FtpTlsRequired = B("ftpTlsRequired", c.FtpTlsRequired); c.DavTls = B("davTls", c.DavTls); c.WebTls = B("webTls", c.WebTls); c.Discovery = B("discovery", c.Discovery);
                    c.SftpPort = P("sftpPort", c.SftpPort); c.FtpPort = P("ftpPort", c.FtpPort); c.DavPort = P("davPort", c.DavPort); c.NowPort = P("nowPort", c.NowPort); c.WebPort = P("webPort", c.WebPort);
                    c.PasvMin = P("pasvMin", c.PasvMin); c.PasvMax = P("pasvMax", c.PasvMax);
                    var nm = MiniJson.Str(b, "serverName"); if (!string.IsNullOrWhiteSpace(nm)) c.ServerName = nm.Trim();
                    if (MiniJson.Get(b, "limits") is object lo) c.Limits = Limits.FromJson(lo);
                    c.Save();
                    Hub.Event("Web", "admin", Ip, "웹 관리: 설정 바꿈");
                    Ok();
                    // 응답을 보낸 뒤 적용 (웹 서버 자신의 포트 · HTTPS 가 바뀔 수 있음)
                    ThreadPool.QueueUserWorkItem(_ => { Thread.Sleep(300); try { Servers.Apply(); } catch { } });
                    return;
                }
                case "user":
                {
                    var b = ReadJson();
                    string name = (MiniJson.Str(b, "name") ?? "").Trim(); bool isNew = MiniJson.Bool(b, false, "isNew");
                    string pass = MiniJson.Str(b, "pass") ?? "";
                    var u = c.Find(name);
                    if (isNew)
                    {
                        if (!ServerNow.Program.ValidName(name)) { Err(400, "이름은 영문 · 숫자 · . _ - 로 1~32자입니다."); return; }
                        if (u != null) { Err(409, "이미 있는 사용자: " + name); return; }
                        if (pass.Length < 4) { Err(400, "비밀번호는 4자 이상이어야 합니다."); return; }
                    }
                    else if (u == null) { Err(404, "없는 사용자: " + name); return; }
                    if (pass.Length > 0 && pass.Length < 4) { Err(400, "비밀번호는 4자 이상이어야 합니다."); return; }
                    var mounts = new List<Mount>();
                    foreach (var mo in MiniJson.Arr(MiniJson.Get(b, "mounts")) ?? new List<object>())
                    {
                        var m = new Mount { Name = (MiniJson.Str(mo, "name") ?? "").Trim(), Path = (MiniJson.Str(mo, "path") ?? "").Trim(), Write = MiniJson.Bool(mo, false, "write") };
                        if (m.Path.Length == 0) continue;
                        if (!Directory.Exists(m.Path)) { Err(400, "없는 폴더: " + m.Path); return; }
                        if (m.Name.Length == 0) m.Name = ServerNow.Program.MountName(m.Path);
                        if (m.Name.IndexOfAny(new[] { '/', '\\', ':', '*', '?', '"', '<', '>', '|' }) >= 0 || mounts.Any(x => x.Name.Equals(m.Name, StringComparison.OrdinalIgnoreCase))) { Err(400, "쓸 수 없는 폴더 이름: " + m.Name); return; }
                        mounts.Add(m);
                    }
                    if (mounts.Count == 0) { Err(400, "보이는 폴더를 하나 이상 추가하세요."); return; }
                    if (isNew) { u = new User { Name = name }; c.Users.Add(u); }
                    if (pass.Length > 0) u.SetPassword(pass);
                    u.Enabled = MiniJson.Bool(b, true, "enabled");
                    u.Mounts = mounts;
                    u.MaxKBs = (int)MiniJson.Num(b, -1, "maxKBs"); u.MaxConn = (int)MiniJson.Num(b, -1, "maxConn");
                    c.Save();
                    if (!isNew) KickUser(u.Name);
                    Hub.Event("Web", "admin", Ip, "웹 관리: 사용자 " + (isNew ? "추가 " : "바꿈 ") + u.Name);
                    Ok(); return;
                }
                case "userdel":
                {
                    var b = ReadJson(); var u = c.Find(MiniJson.Str(b, "name") ?? "");
                    if (u == null) { Err(404, "not found"); return; }
                    c.Users.Remove(u); c.Save(); KickUser(u.Name);
                    Hub.Event("Web", "admin", Ip, "웹 관리: 사용자 지움 " + u.Name);
                    Ok(); return;
                }
                case "kick":
                {
                    var b = ReadJson(); int id = (int)MiniJson.Num(b, 0, "id");
                    if (Hub.Sessions.TryGetValue(id, out var se)) { try { se.Kick?.Invoke(); } catch { } Hub.Close(se); Hub.Event("Web", "admin", Ip, "웹 관리: 연결 끊음 " + se.User + " (" + se.Proto + ")"); }
                    Ok(); return;
                }
                case "adminpw":
                {
                    var b = ReadJson(); string old = MiniJson.Str(b, "old") ?? "", nw = MiniJson.Str(b, "new") ?? "";
                    if (!c.Admin.Check(old)) { Thread.Sleep(700); Hub.Fail(Ip); Err(401, "지금 비밀번호가 맞지 않습니다."); return; }
                    if (nw.Length < 8) { Err(400, "관리자 비밀번호는 8자 이상이어야 합니다."); return; }
                    var a = new User { Name = "admin" }; a.SetPassword(nw); c.Admin = a; c.Save();
                    Hub.Event("Web", "admin", Ip, "웹 관리: 관리자 비밀번호 바꿈");
                    Ok(); return;
                }
                case "dirs":
                {
                    string p = q.TryGetValue("p", out var pp) ? pp : "";
                    if (p.Length == 0)
                    {
                        var drives = DriveInfo.GetDrives().Where(d => { try { return d.IsReady; } catch { return false; } })
                            .Select(d => (object)MiniJson.O("n", d.Name.TrimEnd('\\'), "p", d.Name, "label", SafeLabel(d))).ToList();
                        Json(MiniJson.O("ok", true, "path", "", "parent", null, "dirs", drives)); return;
                    }
                    var di = new DirectoryInfo(p);
                    if (!di.Exists) { Err(404, "없는 폴더"); return; }
                    var dirs = new List<object>();
                    try
                    {
                        foreach (var d in di.EnumerateDirectories().OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase))
                        {
                            if ((d.Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0) continue;
                            dirs.Add(MiniJson.O("n", d.Name, "p", d.FullName));
                        }
                    }
                    catch (UnauthorizedAccessException) { }
                    Json(MiniJson.O("ok", true, "path", di.FullName, "parent", di.Parent?.FullName ?? "", "dirs", dirs)); return;
                }
                default: Err(404, "not found"); return;
            }
        }
        static string SafeLabel(DriveInfo d) { try { return d.VolumeLabel; } catch { return ""; } }

        object State()
        {
            var c = Hub.Config;
            var servers = Servers.All.Select(l => (object)MiniJson.O("name", l.Name, "port", (double)l.Port, "running", l.Running, "error", l.Error)).ToList();
            var users = c.Users.Select(u => (object)MiniJson.O("name", u.Name, "enabled", u.Enabled, "lastLogin", u.LastLogin, "keys", (double)u.Keys.Count,
                "maxKBs", (double)u.MaxKBs, "maxConn", (double)u.MaxConn, "linked", u.LinkHash.Length > 0,
                "mounts", u.Mounts.Select(m => (object)MiniJson.O("name", m.Name, "path", m.Path, "write", m.Write)).ToList())).ToList();
            var sess = Hub.Sessions.Values.OrderBy(x => x.Id).Select(x => (object)MiniJson.O("id", (double)x.Id, "proto", x.Proto, "user", x.User, "remote", x.Remote,
                "since", Ms(x.Since.ToUniversalTime()), "up", (double)x.Up, "down", (double)x.Down, "doing", x.Doing)).ToList();
            List<object> ev;
            lock (Hub.Events) ev = Hub.Events.AsEnumerable().Reverse().Take(300).Select(e => (object)MiniJson.O("at", Ms(e.At.ToUniversalTime()), "proto", e.Proto, "user", e.User, "remote", e.Remote, "text", e.Text)).ToList();
            string tlsFp = null; try { tlsFp = Cert.Fingerprint(); } catch { }
            return MiniJson.O("ok", true,
                "server", MiniJson.O("name", c.ServerName, "pc", Environment.MachineName, "version", Kit.Version, "ips", Net.LocalIPs().Select(x => (object)x).ToList(), "tls", tlsFp),
                "servers", servers,
                "config", MiniJson.O("sftp", c.Sftp, "ftp", c.Ftp, "dav", c.Dav, "now", c.Now, "web", c.Web,
                    "sftpPort", (double)c.SftpPort, "ftpPort", (double)c.FtpPort, "davPort", (double)c.DavPort, "nowPort", (double)c.NowPort, "webPort", (double)c.WebPort,
                    "pasvMin", (double)c.PasvMin, "pasvMax", (double)c.PasvMax, "lanOnly", c.LanOnly, "ftpTlsRequired", c.FtpTlsRequired, "davTls", c.DavTls, "webTls", c.WebTls,
                    "discovery", c.Discovery, "serverName", c.ServerName),
                "limits", c.Limits.ToJson(),
                "users", users, "sessions", sess, "events", ev);
        }

        static byte[] _page;
        static byte[] Page()
        {
            if (_page != null) return _page;
            using (var s = typeof(WebConn).Assembly.GetManifestResourceStream("web.index.html"))
            using (var ms = new MemoryStream()) { s.CopyTo(ms); return _page = ms.ToArray(); }
        }
    }
}
