// WebDAV 서버 (RFC 4918 class 1, 2) + 브라우저용 폴더 목록 — 자체 HTTP/1.1 (keep-alive · chunked · Range) · 선택적 HTTPS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Xml;
using NowKit;

namespace NowNet
{
    public sealed class DavServer : IListener
    {
        TcpListener _l;
        volatile bool _run;
        public string Name => "WebDAV";
        public int Port { get; private set; }
        public string Error { get; private set; }
        public bool Running => _run;
        public bool Tls { get; private set; }
        readonly List<Socket> _socks = new List<Socket>();

        public bool Start(int port)
        {
            Port = port; Error = null; Tls = Hub.Config.DavTls;
            try
            {
                if (Tls) Cert.Get();
                _l = Net.Listen(port); _run = true;
                new Thread(Loop) { IsBackground = true, Name = "dav-accept" }.Start();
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
                if (!Hub.Accept(ip, out var why)) { try { s.Close(); } catch { } continue; }
                lock (_socks) _socks.Add(s);
                new Thread(() =>
                {
                    try { new DavConn(s, Tls).Run(); }
                    catch { }
                    finally { lock (_socks) _socks.Remove(s); try { s.Close(); } catch { } }
                }) { IsBackground = true, Name = "dav-conn" }.Start();
            }
        }
    }

    sealed class HttpReq
    {
        public string Method, Path, Query = "", Version;
        public Dictionary<string, string> H = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public string this[string k] => H.TryGetValue(k, out var v) ? v : null;
        public long ContentLength = -1; public bool Chunked;
    }

    sealed class DavConn
    {
        readonly Socket _sock; readonly bool _tls;
        Stream _s; readonly IPEndPoint _ep;
        IPAddress Ip => Net.Clean(_ep?.Address);
        Hub.Session _sess; string _who;

        public DavConn(Socket s, bool tls) { _sock = s; _tls = tls; _ep = s.RemoteEndPoint as IPEndPoint; s.NoDelay = true; }

        public void Run()
        {
            _s = new NetworkStream(_sock, true);
            if (_tls)
            {
                var ssl = new SslStream(_s, false);
                ssl.AuthenticateAsServer(Cert.Get(), false, SslProtocols.None, false);
                _s = ssl;
            }
            _s = new BufferedStream(_s, 64 * 1024);
            _sock.ReceiveTimeout = 120000;
            try
            {
                while (true)
                {
                    var req = ReadHead();
                    if (req == null) break;
                    bool keep = !string.Equals(req["Connection"], "close", StringComparison.OrdinalIgnoreCase) && req.Version != "HTTP/1.0";
                    try { if (!Handle(req)) keep = false; }
                    catch (VfsException ex) { Simple(ex.Code == VErr.NoSuchFile ? 404 : ex.Code == VErr.Denied ? 403 : ex.Code == VErr.Exists ? 405 : ex.Code == VErr.NotEmpty ? 409 : 500, ex.Message); }
                    if (!DrainBody(req)) keep = false;
                    _s.Flush();
                    if (!keep) break;
                }
            }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
            finally { if (_sess != null) Hub.Close(_sess); }
        }

        // ───── HTTP ─────
        string ReadLine()
        {
            var sb = new StringBuilder();
            while (true)
            {
                int c = _s.ReadByte();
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
            first = Encoding.UTF8.GetString(Encoding.GetEncoding(28591).GetBytes(first));
            var p = first.Split(' ');
            if (p.Length < 3) throw new IOException("bad request");
            var r = new HttpReq { Method = p[0].ToUpperInvariant(), Version = p[2] };
            var target = p[1];
            int q = target.IndexOf('?'); if (q >= 0) { r.Query = target.Substring(q + 1); target = target.Substring(0, q); }
            if (target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || target.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                target = new Uri(target).AbsolutePath;
            r.Path = Decode(target);
            for (int i = 0; i < 200; i++)
            {
                var l = ReadLine();
                if (string.IsNullOrEmpty(l)) break;
                int c = l.IndexOf(':'); if (c <= 0) continue;
                // latin-1 로 읽은 헤더를 UTF-8 로 (Destination 등)
                r.H[l.Substring(0, c).Trim()] = Encoding.UTF8.GetString(Encoding.GetEncoding(28591).GetBytes(l.Substring(c + 1).Trim()));
            }
            if (long.TryParse(r["Content-Length"], out var cl)) r.ContentLength = cl;
            r.Chunked = (r["Transfer-Encoding"] ?? "").IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0;
            if (string.Equals(r["Expect"], "100-continue", StringComparison.OrdinalIgnoreCase)) _expect = true; else _expect = false;
            _bodyLeft = r.Chunked ? -2 : Math.Max(0, r.ContentLength);
            return r;
        }
        bool _expect; long _bodyLeft; // -2 = chunked, -3 = chunked 끝
        static string Decode(string s) { try { return Uri.UnescapeDataString(s.Replace("+", "%2B")); } catch { return s; } }
        static string Encode(string path) => string.Join("/", path.Split('/').Select(Uri.EscapeDataString));

        void Continue() { if (_expect) { _expect = false; var b = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n"); _s.Write(b, 0, b.Length); _s.Flush(); } }

        /// <summary>요청 본문 읽기 (chunked 포함) → 0 이면 끝</summary>
        int ReadBody(byte[] b, int off, int n)
        {
            Continue();
            if (_bodyLeft == -3) return 0;
            if (_bodyLeft == -2 || _bodyLeft == -4)
            {
                if (_chunkLeft == 0)
                {
                    if (_bodyLeft == -4) ReadLine(); // 앞 청크 뒤 CRLF
                    var line = ReadLine(); if (line == null) throw new IOException("eof");
                    int sc = line.IndexOf(';'); if (sc >= 0) line = line.Substring(0, sc);
                    _chunkLeft = long.Parse(line.Trim(), NumberStyles.HexNumber);
                    _bodyLeft = -4;
                    if (_chunkLeft == 0) { while (!string.IsNullOrEmpty(ReadLine())) { } _bodyLeft = -3; return 0; }
                }
                int k = _s.Read(b, off, (int)Math.Min(n, _chunkLeft));
                if (k <= 0) throw new IOException("eof");
                _chunkLeft -= k; return k;
            }
            if (_bodyLeft <= 0) return 0;
            int r = _s.Read(b, off, (int)Math.Min(n, _bodyLeft));
            if (r <= 0) throw new IOException("eof");
            _bodyLeft -= r; return r;
        }
        long _chunkLeft;
        /// <summary>남은 본문을 버림. 100-continue 를 안 보낸 채 본문이 남았으면 연결을 끊어야 함 → false</summary>
        bool DrainBody(HttpReq r)
        {
            if (_expect) { _bodyLeft = 0; return r.ContentLength <= 0 && !r.Chunked; }
            var b = new byte[16384];
            while (ReadBody(b, 0, b.Length) > 0) { }
            return true;
        }
        byte[] ReadAllBody(int max = 1 << 20)
        {
            var ms = new MemoryStream(); var b = new byte[8192]; int n;
            while ((n = ReadBody(b, 0, b.Length)) > 0) { ms.Write(b, 0, n); if (ms.Length > max) throw new IOException("body too large"); }
            return ms.ToArray();
        }

        void Head(int code, string reason, IDictionary<string, string> h, long len)
        {
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(code).Append(' ').Append(reason).Append("\r\n");
            sb.Append("Server: ServerNow\r\nDate: ").Append(DateTime.UtcNow.ToString("r")).Append("\r\n");
            if (len >= 0) sb.Append("Content-Length: ").Append(len).Append("\r\n");
            if (h != null) foreach (var kv in h) sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
            sb.Append("\r\n");
            var b = Encoding.UTF8.GetBytes(sb.ToString());
            _s.Write(b, 0, b.Length);
        }
        static string Reason(int c) => c == 200 ? "OK" : c == 201 ? "Created" : c == 204 ? "No Content" : c == 206 ? "Partial Content" : c == 207 ? "Multi-Status" : c == 301 ? "Moved Permanently" : c == 304 ? "Not Modified"
            : c == 400 ? "Bad Request" : c == 401 ? "Unauthorized" : c == 403 ? "Forbidden" : c == 404 ? "Not Found" : c == 405 ? "Method Not Allowed" : c == 409 ? "Conflict" : c == 412 ? "Precondition Failed"
            : c == 415 ? "Unsupported Media Type" : c == 416 ? "Range Not Satisfiable" : c == 423 ? "Locked" : c == 501 ? "Not Implemented" : c == 507 ? "Insufficient Storage" : "Error";
        void Simple(int code, string text = null, Dictionary<string, string> h = null)
        {
            var b = Encoding.UTF8.GetBytes(text ?? Reason(code));
            h = h ?? new Dictionary<string, string>();
            h["Content-Type"] = "text/plain; charset=utf-8";
            Head(code, Reason(code), h, b.Length); _s.Write(b, 0, b.Length);
        }
        void Send(int code, string type, byte[] body, Dictionary<string, string> h = null, bool head = false)
        {
            h = h ?? new Dictionary<string, string>(); h["Content-Type"] = type;
            Head(code, Reason(code), h, body.Length);
            if (!head) _s.Write(body, 0, body.Length);
        }

        // ───── 인증 ─────
        bool _limited;
        User Auth(HttpReq r)
        {
            var a = r["Authorization"];
            if (a != null && a.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    var s = Encoding.UTF8.GetString(Convert.FromBase64String(a.Substring(6).Trim()));
                    int c = s.IndexOf(':');
                    if (c > 0)
                    {
                        var u = Hub.Login(s.Substring(0, c), s.Substring(c + 1), Ip, "WebDAV");
                        if (u != null)
                        {
                            if (_sess == null || _who != u.Name)
                            {
                                string deny = Throttle.Deny(u.Name);
                                if (deny != null) { Hub.Event("WebDAV", u.Name, Ip, "접속 거부: " + deny); _limited = true; return null; }
                                if (_sess != null) Hub.Close(_sess);
                                _sess = Hub.Open("WebDAV", _ep, () => { try { _sock.Close(); } catch { } });
                                _sess.User = _who = u.Name;
                            }
                            return u;
                        }
                    }
                }
                catch (FormatException) { }
            }
            return null;
        }

        // ───── 처리 ─────
        bool Handle(HttpReq r)
        {
            if (r.Method == "OPTIONS" && (r["Authorization"] == null))
            {
                Head(200, "OK", DavHeaders(), 0); return true;
            }
            _limited = false;
            var u = Auth(r);
            if (u == null && _limited) { Simple(503, "Too many connections"); return true; }
            if (u == null)
            {
                Thread.Sleep(r["Authorization"] != null ? 500 : 0);
                Simple(401, "Authentication required", new Dictionary<string, string> { ["WWW-Authenticate"] = "Basic realm=\"ServerNow\", charset=\"UTF-8\"" });
                return !Hub.IsBanned(Ip);
            }
            var fs = u.Fs();
            var vp = fs.Resolve(r.Path);
            _sess.Doing = r.Method + " " + vp.Virtual;
            switch (r.Method)
            {
                case "OPTIONS": Head(200, "OK", DavHeaders(), 0); return true;
                case "PROPFIND": PropFind(r, fs, vp); return true;
                case "PROPPATCH": PropPatch(r, fs, vp); return true;
                case "GET": case "HEAD": Get(r, fs, vp, u); return true;
                case "PUT": Put(r, fs, vp, u); return true;
                case "DELETE":
                    {
                        var e = fs.Stat(vp);
                        if (e == null) { Simple(404); return true; }
                        if (e.IsDir) fs.Rmdir(vp, true); else fs.Delete(vp);
                        Hub.Event("WebDAV", u.Name, Ip, "삭제 " + vp.Virtual);
                        Head(204, "No Content", null, 0); return true;
                    }
                case "MKCOL":
                    {
                        if (ReadAllBody().Length > 0) { Simple(415); return true; }
                        if (fs.Stat(vp) != null) { Simple(405, "Already exists"); return true; }
                        var parent = fs.Stat(fs.Resolve(Vfs.Parent(vp.Virtual)));
                        if (parent == null) { Simple(409, "Parent missing"); return true; }
                        fs.Mkdir(vp); Head(201, "Created", null, 0); return true;
                    }
                case "COPY": case "MOVE": CopyMove(r, fs, vp, u); return true;
                case "LOCK": Lock(r, vp); return true;
                case "UNLOCK": Head(204, "No Content", null, 0); return true;
                default: Simple(501); return true;
            }
        }

        static Dictionary<string, string> DavHeaders() => new Dictionary<string, string>
        {
            ["DAV"] = "1, 2", ["MS-Author-Via"] = "DAV",
            ["Allow"] = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK"
        };

        static string Etag(VEntry e) => "\"" + e.MTime.Ticks.ToString("x") + "-" + e.Size.ToString("x") + "\"";
        static string Mime(string name)
        {
            switch (Path.GetExtension(name).ToLowerInvariant())
            {
                case ".txt": case ".log": case ".md": case ".csv": return "text/plain; charset=utf-8";
                case ".html": case ".htm": return "text/html; charset=utf-8";
                case ".json": return "application/json"; case ".xml": return "application/xml";
                case ".jpg": case ".jpeg": return "image/jpeg"; case ".png": return "image/png"; case ".gif": return "image/gif"; case ".webp": return "image/webp"; case ".svg": return "image/svg+xml";
                case ".mp4": case ".m4v": return "video/mp4"; case ".webm": return "video/webm"; case ".mkv": return "video/x-matroska"; case ".mov": return "video/quicktime";
                case ".mp3": return "audio/mpeg"; case ".m4a": return "audio/mp4"; case ".flac": return "audio/flac"; case ".wav": return "audio/wav"; case ".ogg": return "audio/ogg";
                case ".pdf": return "application/pdf"; case ".zip": return "application/zip";
                default: return "application/octet-stream";
            }
        }

        string Href(VPath vp, VEntry e, string child = null)
        {
            var v = child == null ? vp.Virtual : Vfs.Join(vp.Virtual, child);
            var h = Encode(v);
            if (e.IsDir && !h.EndsWith("/")) h += "/";
            return h;
        }

        void PropFind(HttpReq r, Vfs fs, VPath vp)
        {
            ReadAllBody();  // 요청한 속성과 상관없이 전부 돌려줌 (allprop)
            var e = fs.Stat(vp);
            if (e == null) { Simple(404); return; }
            string depth = r["Depth"] ?? "infinity";
            var ms = new MemoryStream();
            using (var w = XmlWriter.Create(ms, new XmlWriterSettings { Encoding = new UTF8Encoding(false) }))
            {
                w.WriteStartDocument();
                w.WriteStartElement("D", "multistatus", "DAV:");
                Resp(w, Href(vp, e), e, vp.IsRoot || vp.IsMountRoot ? fs.Space(vp) : ((long, long)?)null);
                if (e.IsDir && depth != "0")
                    foreach (var c in fs.List(vp)) Resp(w, Href(vp, c, c.Name), c, null);
                w.WriteEndElement();
                w.WriteEndDocument();
            }
            Send(207, "application/xml; charset=utf-8", ms.ToArray());
        }

        static void Resp(XmlWriter w, string href, VEntry e, (long total, long free)? space)
        {
            w.WriteStartElement("D", "response", "DAV:");
            w.WriteElementString("D", "href", "DAV:", href);
            w.WriteStartElement("D", "propstat", "DAV:");
            w.WriteStartElement("D", "prop", "DAV:");
            w.WriteElementString("D", "displayname", "DAV:", e.Name);
            w.WriteStartElement("D", "resourcetype", "DAV:"); if (e.IsDir) w.WriteElementString("D", "collection", "DAV:", ""); w.WriteEndElement();
            if (!e.IsDir)
            {
                w.WriteElementString("D", "getcontentlength", "DAV:", e.Size.ToString(CultureInfo.InvariantCulture));
                w.WriteElementString("D", "getcontenttype", "DAV:", Mime(e.Name));
            }
            w.WriteElementString("D", "getlastmodified", "DAV:", e.MTime.ToString("r", CultureInfo.InvariantCulture));
            w.WriteElementString("D", "creationdate", "DAV:", e.CTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture));
            w.WriteElementString("D", "getetag", "DAV:", Etag(e));
            if (space.HasValue && space.Value.total > 0)
            {
                w.WriteElementString("D", "quota-available-bytes", "DAV:", space.Value.free.ToString(CultureInfo.InvariantCulture));
                w.WriteElementString("D", "quota-used-bytes", "DAV:", (space.Value.total - space.Value.free).ToString(CultureInfo.InvariantCulture));
            }
            w.WriteStartElement("D", "supportedlock", "DAV:");
            w.WriteStartElement("D", "lockentry", "DAV:");
            w.WriteStartElement("D", "lockscope", "DAV:"); w.WriteElementString("D", "exclusive", "DAV:", ""); w.WriteEndElement();
            w.WriteStartElement("D", "locktype", "DAV:"); w.WriteElementString("D", "write", "DAV:", ""); w.WriteEndElement();
            w.WriteEndElement(); w.WriteEndElement();
            w.WriteEndElement(); // prop
            w.WriteElementString("D", "status", "DAV:", "HTTP/1.1 200 OK");
            w.WriteEndElement(); // propstat
            w.WriteEndElement(); // response
        }

        /// <summary>Windows 가 보내는 Win32LastModifiedTime 은 반영, 나머지는 받은 척</summary>
        void PropPatch(HttpReq r, Vfs fs, VPath vp)
        {
            var body = ReadAllBody();
            var e = fs.Stat(vp);
            if (e == null) { Simple(404); return; }
            var names = new List<(string ns, string name)>();
            try
            {
                var doc = new XmlDocument(); doc.LoadXml(Encoding.UTF8.GetString(body));
                var nsm = new XmlNamespaceManager(doc.NameTable); nsm.AddNamespace("D", "DAV:");
                foreach (XmlNode prop in doc.SelectNodes("//D:set/D:prop/* | //D:remove/D:prop/*", nsm))
                {
                    names.Add((prop.NamespaceURI, prop.LocalName));
                    if (prop.LocalName == "Win32LastModifiedTime" && DateTime.TryParse(prop.InnerText, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var t) && vp.CanWrite)
                        try { fs.SetTimes(vp, t, null); } catch { }
                    if ((prop.LocalName == "getlastmodified" || prop.LocalName == "lastmodified") && DateTime.TryParse(prop.InnerText, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var t2) && vp.CanWrite)
                        try { fs.SetTimes(vp, t2, null); } catch { }
                }
            }
            catch (XmlException) { Simple(400); return; }
            var ms = new MemoryStream();
            using (var w = XmlWriter.Create(ms, new XmlWriterSettings { Encoding = new UTF8Encoding(false) }))
            {
                w.WriteStartElement("D", "multistatus", "DAV:");
                w.WriteStartElement("D", "response", "DAV:");
                w.WriteElementString("D", "href", "DAV:", Href(vp, e));
                w.WriteStartElement("D", "propstat", "DAV:");
                w.WriteStartElement("D", "prop", "DAV:");
                foreach (var (ns, name) in names) { w.WriteStartElement(name, string.IsNullOrEmpty(ns) ? "" : ns); w.WriteEndElement(); }
                w.WriteEndElement();
                w.WriteElementString("D", "status", "DAV:", "HTTP/1.1 200 OK");
                w.WriteEndElement(); w.WriteEndElement(); w.WriteEndElement();
            }
            Send(207, "application/xml; charset=utf-8", ms.ToArray());
        }

        void Get(HttpReq r, Vfs fs, VPath vp, User u)
        {
            bool head = r.Method == "HEAD";
            var e = fs.Stat(vp);
            if (e == null) { Simple(404); return; }
            if (e.IsDir)
            {
                if (!r.Path.EndsWith("/")) { Head(301, "Moved Permanently", new Dictionary<string, string> { ["Location"] = Encode(vp.Virtual) + "/" }, 0); return; }
                Send(200, "text/html; charset=utf-8", Encoding.UTF8.GetBytes(Listing(fs, vp, u)), null, head);
                return;
            }
            var etag = Etag(e);
            var h = new Dictionary<string, string> { ["ETag"] = etag, ["Last-Modified"] = e.MTime.ToString("r", CultureInfo.InvariantCulture), ["Accept-Ranges"] = "bytes" };
            if (r["If-None-Match"] == etag) { Head(304, "Not Modified", h, 0); return; }
            long from = 0, to = e.Size - 1; int code = 200;
            var range = r["Range"];
            if (range != null && range.StartsWith("bytes=") && !range.Contains(",") && (r["If-Range"] == null || r["If-Range"] == etag))
            {
                var rr = range.Substring(6).Split('-');
                if (rr[0] == "" && long.TryParse(rr[1], out var suffix)) { from = Math.Max(0, e.Size - suffix); }
                else if (long.TryParse(rr[0], out var a)) { from = a; if (rr.Length > 1 && long.TryParse(rr[1], out var b)) to = Math.Min(b, e.Size - 1); }
                if (from > to || from >= e.Size)
                {
                    if (e.Size != 0) { h["Content-Range"] = "bytes */" + e.Size; Head(416, Reason(416), h, 0); return; }
                }
                else { code = 206; h["Content-Range"] = $"bytes {from}-{to}/{e.Size}"; }
            }
            h["Content-Type"] = Mime(e.Name);
            long len = Math.Max(0, to - from + 1);
            using (var f = fs.OpenRead(vp))
            {
                Head(code, Reason(code), h, len);
                if (head) return;
                f.Position = from;
                var buf = new byte[256 * 1024]; long left = len;
                while (left > 0)
                {
                    int n = f.Read(buf, 0, (int)Math.Min(buf.Length, left));
                    if (n <= 0) break;
                    _s.Write(buf, 0, n); left -= n; _sess.Down += n;
                }
            }
            if (from == 0 && len == e.Size && len > 0) Hub.Event("WebDAV", u.Name, Ip, "다운로드 " + vp.Virtual + " (" + SftpServer.Fmt(len) + ")");
        }

        void Put(HttpReq r, Vfs fs, VPath vp, User u)
        {
            var existed = fs.Stat(vp);
            if (existed != null && existed.IsDir) { Simple(405, "Is a collection"); return; }
            if (fs.Stat(fs.Resolve(Vfs.Parent(vp.Virtual))) == null) { Simple(409, "Parent missing"); return; }
            long n = 0;
            // Content-Range 로 이어 올리기 (일부 클라이언트)
            long start = 0; var cr = r["Content-Range"];
            if (cr != null && cr.StartsWith("bytes ") && long.TryParse(cr.Substring(6).Split('-')[0], out var s0)) start = s0;
            using (var f = fs.OpenWrite(vp, start > 0 ? FileMode.OpenOrCreate : FileMode.Create))
            {
                if (start > 0) f.Position = start;
                var buf = new byte[256 * 1024]; int k;
                while ((k = ReadBody(buf, 0, buf.Length)) > 0) { f.Write(buf, 0, k); n += k; _sess.Up += k; }
            }
            if (n > 0 || existed == null) Hub.Event("WebDAV", u.Name, Ip, "업로드 " + vp.Virtual + " (" + SftpServer.Fmt(n) + ")");
            var e = fs.Stat(vp);
            Head(existed == null ? 201 : 204, existed == null ? "Created" : "No Content", new Dictionary<string, string> { ["ETag"] = Etag(e) }, 0);
        }

        void CopyMove(HttpReq r, Vfs fs, VPath vp, User u)
        {
            var dest = r["Destination"];
            if (dest == null) { Simple(400, "Destination required"); return; }
            string dpath;
            try { dpath = Uri.IsWellFormedUriString(dest, UriKind.Absolute) ? Decode(new Uri(dest).AbsolutePath) : Decode(dest); } catch { Simple(400); return; }
            var to = fs.Resolve(dpath);
            bool overwrite = !string.Equals(r["Overwrite"], "F", StringComparison.OrdinalIgnoreCase);
            var e = fs.Stat(vp);
            if (e == null) { Simple(404); return; }
            var te = fs.Stat(to);
            if (te != null && !overwrite) { Simple(412); return; }
            if (fs.Stat(fs.Resolve(Vfs.Parent(to.Virtual))) == null) { Simple(409); return; }
            if (te != null) { if (te.IsDir) fs.Rmdir(to, true); else fs.Delete(to); }
            if (r.Method == "MOVE") { fs.Rename(vp, to, true); Hub.Event("WebDAV", u.Name, Ip, "이동 " + vp.Virtual + " → " + to.Virtual); }
            else { CopyTree(fs, vp, to, e); Hub.Event("WebDAV", u.Name, Ip, "복사 " + vp.Virtual + " → " + to.Virtual); }
            Head(te != null ? 204 : 201, te != null ? "No Content" : "Created", null, 0);
        }
        static void CopyTree(Vfs fs, VPath from, VPath to, VEntry e)
        {
            if (!e.IsDir)
            {
                using (var a = fs.OpenRead(from)) using (var b = fs.OpenWrite(to, FileMode.Create)) a.CopyTo(b, 256 * 1024);
                return;
            }
            fs.Mkdir(to);
            foreach (var c in fs.List(from).ToList())
                CopyTree(fs, fs.Resolve(Vfs.Join(from.Virtual, c.Name)), fs.Resolve(Vfs.Join(to.Virtual, c.Name)), c);
        }

        /// <summary>잠금은 흉내만 (Windows · macOS 는 잠금이 돼야 쓰기를 함)</summary>
        void Lock(HttpReq r, VPath vp)
        {
            var body = ReadAllBody();
            string token = "opaquelocktoken:" + Guid.NewGuid();
            string owner = "";
            try
            {
                if (body.Length > 0)
                {
                    var doc = new XmlDocument(); doc.LoadXml(Encoding.UTF8.GetString(body));
                    var nsm = new XmlNamespaceManager(doc.NameTable); nsm.AddNamespace("D", "DAV:");
                    owner = doc.SelectSingleNode("//D:owner", nsm)?.InnerXml ?? "";
                }
            }
            catch { }
            var xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>" +
                "<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>" + (r["Depth"] ?? "infinity") + "</D:depth>" +
                "<D:owner>" + owner + "</D:owner><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>" + token + "</D:href></D:locktoken>" +
                "<D:lockroot><D:href>" + SecurityElementEscape(Encode(vp.Virtual)) + "</D:href></D:lockroot></D:activelock></D:lockdiscovery></D:prop>";
            Send(200, "application/xml; charset=utf-8", Encoding.UTF8.GetBytes(xml), new Dictionary<string, string> { ["Lock-Token"] = "<" + token + ">" });
        }
        static string SecurityElementEscape(string s) => System.Security.SecurityElement.Escape(s);

        // ───── 브라우저용 목록 ─────
        string Listing(Vfs fs, VPath vp, User u)
        {
            string H(string s) => WebUtility.HtmlEncode(s);
            var items = fs.List(vp).OrderBy(x => !x.IsDir).ThenBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
            var sb = new StringBuilder();
            sb.Append("<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>").Append(H(vp.Virtual)).Append(" - ServerNow</title><style>")
              .Append(":root{color-scheme:light dark;--bg:#fff;--fg:#1d1d1f;--mu:#6e6e73;--ln:#e5e5ea;--ac:#2F7DF6}@media(prefers-color-scheme:dark){:root{--bg:#161618;--fg:#f2f2f7;--mu:#98989f;--ln:#2c2c2e}}")
              .Append("body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 'Segoe UI',system-ui,sans-serif}main{max-width:900px;margin:0 auto;padding:24px 16px}")
              .Append("h1{font-size:18px;font-weight:600;margin:0 0 4px;word-break:break-all}p{color:var(--mu);margin:0 0 16px}table{width:100%;border-collapse:collapse}td{padding:8px 6px;border-bottom:1px solid var(--ln)}")
              .Append("a{color:var(--fg);text-decoration:none}a:hover{color:var(--ac)}td.s,td.t{color:var(--mu);white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}.d{font-weight:600}</style></head><body><main>")
              .Append("<h1>").Append(H(vp.Virtual)).Append("</h1><p>ServerNow · ").Append(H(u.Name)).Append(" · ").Append(items.Count).Append("</p><table>");
            if (!vp.IsRoot && !(vp.IsMountRoot && fs.Mounts.Count == 1)) sb.Append("<tr><td colspan=3><a class=d href='../'>..</a></td></tr>");
            foreach (var i in items)
            {
                var href = Uri.EscapeDataString(i.Name) + (i.IsDir ? "/" : "");
                sb.Append("<tr><td><a").Append(i.IsDir ? " class=d" : "").Append(" href='").Append(href).Append("'>").Append(H(i.Name)).Append(i.IsDir ? "/" : "").Append("</a></td><td class=s>")
                  .Append(i.IsDir ? "" : SftpServer.Fmt(i.Size)).Append("</td><td class=t>").Append(i.MTime.ToLocalTime().ToString("yyyy-MM-dd HH:mm")).Append("</td></tr>");
            }
            sb.Append("</table></main></body></html>");
            return sb.ToString();
        }
    }
}
