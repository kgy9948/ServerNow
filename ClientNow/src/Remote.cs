// 원격 파일 시스템 공통 틀 + 사이트(접속 정보) + 신뢰한 서버 키
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NowKit;

namespace ClientNow
{
    public sealed class RItem
    {
        public string Name;
        public bool IsDir, ReadOnly;
        public long Size;
        public DateTime MTime;   // UTC (모르면 MinValue)
    }

    public sealed class RemoteException : Exception { public RemoteException(string m, Exception inner = null) : base(m, inner) { } }

    /// <summary>원격 파일 시스템 (한 연결). 스레드 안전하지 않음 → 동시 전송은 Clone() 으로 연결을 더 염</summary>
    public interface IRemote : IDisposable
    {
        string Proto { get; }
        string Home { get; }
        List<RItem> List(string path);
        RItem Stat(string path);         // 없으면 null
        /// <summary>offset 부터 끝까지 dst 로 (progress = 이번에 더 받은 바이트)</summary>
        void Download(string path, Stream dst, long offset, Action<long> progress, CancellationToken ct);
        /// <summary>src 를 path 의 offset 부터 (offset > 0 이면 이어 올리기)</summary>
        void Upload(Stream src, string path, long offset, long total, DateTime? mtimeUtc, Action<long> progress, CancellationToken ct);
        void Mkdir(string path);
        void Delete(string path, bool isDir);
        void Rename(string from, string to);
        IRemote Clone();
        bool Alive { get; }
    }

    public static class RPath
    {
        public static string Join(string dir, string name) => dir.EndsWith("/") ? dir + name : dir + "/" + name;
        public static string Parent(string p) { p = p.TrimEnd('/'); int i = p.LastIndexOf('/'); return i <= 0 ? "/" : p.Substring(0, i); }
        public static string Name(string p) { p = p.TrimEnd('/'); int i = p.LastIndexOf('/'); return i < 0 ? p : p.Substring(i + 1); }
        public static string Norm(string p)
        {
            var st = new List<string>();
            foreach (var s in (p ?? "/").Replace('\\', '/').Split('/'))
            {
                if (s == "" || s == ".") continue;
                if (s == "..") { if (st.Count > 0) st.RemoveAt(st.Count - 1); continue; }
                st.Add(s);
            }
            return "/" + string.Join("/", st);
        }
    }

    // ═══════════ 사이트 ═══════════
    public sealed class Site
    {
        public string Name = "", Proto = "sftp", Host = "", User = "", Path = "", LocalPath = "";
        public int Port;
        public string PassEnc = "";   // DPAPI (현재 사용자) 로 암호화한 비밀번호, base64
        public bool SavePass = true;
        public int Parallel = 4;      // 동시 전송 수 (파일 여러 개 · ClientNow 는 큰 파일 조각)
        public string KeyFile = "";   // SFTP 키 파일 ("" = ssh-agent · ~/.ssh 기본 키 자동)
        public bool Link;             // NowLink: 비밀번호 대신 ServerNow 가 준 토큰 (이 PC 에서만)
        public bool IsLocal => Host == "127.0.0.1" || Host == "::1" || string.Equals(Host, "localhost", StringComparison.OrdinalIgnoreCase);

        public static int DefaultPort(string proto)
        {
            switch (proto) { case "sftp": return 22; case "ftp": case "ftpes": return 21; case "ftps": return 990; case "dav": return 80; case "davs": return 443; case "now": return 7980; default: return 0; }
        }
        public int RealPort => Port > 0 ? Port : DefaultPort(Proto);

        public string Password
        {
            get
            {
                if (string.IsNullOrEmpty(PassEnc)) return null;
                try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(PassEnc), Entropy, DataProtectionScope.CurrentUser)); }
                catch { return null; }
            }
            set => PassEnc = string.IsNullOrEmpty(value) ? "" : Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), Entropy, DataProtectionScope.CurrentUser));
        }
        static readonly byte[] Entropy = Encoding.ASCII.GetBytes("ClientNow.site.v1");

        public static string ProtoLabel(string p) => p == "sftp" ? "SFTP" : p == "ftp" ? "FTP" : p == "ftpes" ? "FTPS (명시적)" : p == "ftps" ? "FTPS (암묵적)" : p == "dav" ? "WebDAV" : p == "davs" ? "WebDAV (HTTPS)" : p == "now" ? "ClientNow" : p == "smb" ? "SMB (Windows 공유)" : p;
        public static readonly string[] Protos = { "now", "sftp", "ftp", "ftpes", "ftps", "dav", "davs", "smb" };

        public string Url => (Proto == "smb" ? "\\\\" + Host + (Path.Length > 0 ? "\\" + Path.Trim('\\', '/').Replace('/', '\\') : "") :
            Proto + "://" + (User.Length > 0 ? Uri.EscapeDataString(User) + "@" : "") + Host + (Port > 0 && Port != DefaultPort(Proto) ? ":" + Port : "") + (Path.Length > 0 ? "/" + Path.TrimStart('/') : ""));

        public Site Clone() => (Site)MemberwiseClone();

        /// <summary>"sftp://user@host:22/path", "\\host\share", "host" (ClientNow) …</summary>
        public static Site Parse(string url)
        {
            url = (url ?? "").Trim();
            if (url.StartsWith("\\\\"))
            {
                var parts = url.TrimStart('\\').Split(new[] { '\\' }, 2);
                return new Site { Proto = "smb", Host = parts[0], Path = parts.Length > 1 ? parts[1] : "", Name = url };
            }
            string proto = "now";
            int i = url.IndexOf("://");
            if (i > 0) { proto = url.Substring(0, i).ToLowerInvariant(); url = url.Substring(i + 3); }
            if (proto == "http") proto = "dav"; if (proto == "https" || proto == "webdavs") proto = "davs"; if (proto == "webdav") proto = "dav";
            if (proto == "scp") proto = "sftp";
            if (!Protos.Contains(proto)) throw new RemoteException(I18n.F("지원하지 않는 주소 형식: {0}", proto));
            string path = "";
            int sl = url.IndexOf('/'); if (sl >= 0) { path = Uri.UnescapeDataString(url.Substring(sl)); url = url.Substring(0, sl); }
            string user = "", pass = null;
            int at = url.LastIndexOf('@');
            if (at >= 0)
            {
                var ui = url.Substring(0, at); url = url.Substring(at + 1);
                int c = ui.IndexOf(':');
                if (c >= 0) { pass = Uri.UnescapeDataString(ui.Substring(c + 1)); ui = ui.Substring(0, c); }
                user = Uri.UnescapeDataString(ui);
            }
            int port = 0;
            if (url.StartsWith("["))
            {
                int e = url.IndexOf(']');
                var rest = url.Substring(e + 1); url = url.Substring(1, e - 1);
                if (rest.StartsWith(":")) int.TryParse(rest.Substring(1), out port);
            }
            else
            {
                int c = url.LastIndexOf(':');
                if (c >= 0 && url.IndexOf(':') == c) { int.TryParse(url.Substring(c + 1), out port); url = url.Substring(0, c); }
            }
            var s = new Site { Proto = proto, Host = url, User = user, Port = port, Path = path, Name = url };
            if (pass != null) s.Password = pass;
            return s;
        }
    }

    public static class Sites
    {
        static string FilePath => System.IO.Path.Combine(Kit.DataDir, "sites.json");
        public static List<Site> All = new List<Site>();

        /// <summary>NowLink 넣기 (ServerNow 'nowlink pair --json' 결과). 이 PC 의 옛 NowLink 사이트는 바꿈</summary>
        public static Site ImportLink(string json)
        {
            var o = MiniJson.Parse(json);
            var tok = MiniJson.Str(o, "token"); var host = MiniJson.Str(o, "host") ?? "127.0.0.1";
            if (string.IsNullOrEmpty(tok)) throw new InvalidOperationException("NowLink 토큰이 없습니다 — ServerNow 에서 다시 연결하세요.");
            var s = new Site { Name = MiniJson.Str(o, "name") ?? "NowLink", Proto = "now", Host = host, Port = (int)MiniJson.Num(o, 7980, "port"), User = MiniJson.Str(o, "user") ?? "", Link = true, SavePass = true };
            s.Password = tok;
            var fp = MiniJson.Str(o, "fp");
            if (!string.IsNullOrEmpty(fp)) Trust.Set(Trust.Key("now", s.Host, s.RealPort), fp);
            All.RemoveAll(x => (x.Link && x.IsLocal) || string.Equals(x.Name, s.Name, StringComparison.OrdinalIgnoreCase));
            All.Insert(0, s); Save();
            return s;
        }
        public static bool HasLocalLink => All.Any(x => x.Link && x.IsLocal && x.PassEnc.Length > 0);

        static DateTime _loaded;
        /// <summary>다른 프로그램(ServerNow · LauncherNow · CLI)이 sites.json 을 바꿨으면 다시 읽음</summary>
        public static bool ReloadIfChanged()
        {
            try { if (File.Exists(FilePath) && File.GetLastWriteTimeUtc(FilePath) > _loaded) { Load(); return true; } } catch { }
            return false;
        }

        public static void Load()
        {
            All = new List<Site>();
            try { _loaded = File.Exists(FilePath) ? File.GetLastWriteTimeUtc(FilePath) : DateTime.MinValue; } catch { }
            try
            {
                if (!File.Exists(FilePath)) return;
                foreach (var o in MiniJson.Arr(MiniJson.Parse(File.ReadAllText(FilePath, Encoding.UTF8))) ?? new List<object>())
                    All.Add(new Site
                    {
                        Name = MiniJson.Str(o, "name") ?? "", Proto = MiniJson.Str(o, "proto") ?? "sftp", Host = MiniJson.Str(o, "host") ?? "", User = MiniJson.Str(o, "user") ?? "",
                        Path = MiniJson.Str(o, "path") ?? "", LocalPath = MiniJson.Str(o, "local") ?? "", Port = (int)MiniJson.Num(o, 0, "port"),
                        PassEnc = MiniJson.Str(o, "pass") ?? "", SavePass = MiniJson.Bool(o, true, "savePass"), Parallel = (int)MiniJson.Num(o, 4, "parallel"), Link = MiniJson.Bool(o, false, "link"), KeyFile = MiniJson.Str(o, "key") ?? ""
                    });
            }
            catch (Exception ex) { Kit.Log("sites.json 읽기 실패: " + ex.Message); }
        }
        public static void Save()
        {
            var a = All.Select(s => (object)MiniJson.O("name", s.Name, "proto", s.Proto, "host", s.Host, "user", s.User, "path", s.Path, "local", s.LocalPath, "port", (double)s.Port,
                "pass", s.SavePass ? s.PassEnc : "", "savePass", s.SavePass, "parallel", (double)s.Parallel, "link", s.Link, "key", s.KeyFile)).ToList();
            Directory.CreateDirectory(Kit.DataDir);
            File.WriteAllText(FilePath, MiniJson.Write(a), new UTF8Encoding(false));
            try { _loaded = File.GetLastWriteTimeUtc(FilePath); } catch { }
        }
        public static Site Find(string name) => All.FirstOrDefault(s => string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>처음 본 서버 키 · 인증서를 기억 (바뀌면 경고) — known_hosts 와 같은 생각</summary>
    public static class Trust
    {
        static string FilePath => Path.Combine(Kit.DataDir, "trusted.json");
        static Dictionary<string, object> _m;
        static Dictionary<string, object> M { get { if (_m == null) { try { _m = File.Exists(FilePath) ? MiniJson.Obj(MiniJson.Parse(File.ReadAllText(FilePath))) : null; } catch { } _m = _m ?? new Dictionary<string, object>(); } return _m; } }
        /// <summary>인증서 지문 — ServerNow 설정 화면에 보이는 것과 같은 형식 (SHA-256, AA:BB:…)</summary>
        public static string TlsFp(System.Security.Cryptography.X509Certificates.X509Certificate c)
        {
            using (var h = SHA256.Create()) return "SHA256 " + BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-", ":");
        }
        public static string Key(string proto, string host, int port) => proto + "://" + host.ToLowerInvariant() + ":" + port;
        public static string Get(string key) { lock (M) return M.TryGetValue(key, out var v) ? v as string : null; }
        public static void Set(string key, string fp)
        {
            lock (M) { M[key] = fp; Directory.CreateDirectory(Kit.DataDir); File.WriteAllText(FilePath, MiniJson.Write(M), new UTF8Encoding(false)); }
        }

        /// <summary>화면 예시용 (파일에 쓰지 않음)</summary>
        internal static void Fake(Dictionary<string, object> m) => _m = m;
        public static List<KeyValuePair<string, string>> All() { lock (M) return M.Select(kv => new KeyValuePair<string, string>(kv.Key, kv.Value as string ?? "")).OrderBy(kv => kv.Key).ToList(); }
        public static bool Remove(string key)
        {
            lock (M) { if (!M.Remove(key)) return false; Directory.CreateDirectory(Kit.DataDir); File.WriteAllText(FilePath, MiniJson.Write(M), new UTF8Encoding(false)); return true; }
        }

        /// <summary>UI · CLI 가 정함: (서버, 지문, 바뀌었는지) → 받아들일지</summary>
        public static Func<string, string, bool, bool> Ask = (host, fp, changed) => false;

        public static bool Check(string proto, string host, int port, string fp)
        {
            var key = Key(proto, host, port);
            var old = Get(key);
            if (old == fp) return true;
            if (!Ask(host + (port > 0 ? ":" + port : ""), fp, old != null)) return false;
            Set(key, fp);
            return true;
        }
    }

    public static class Remotes
    {
        public static int ConnectTimeout = 15000;

        /// <summary>연결 + 로그인 (비밀번호가 없으면 password 인자)</summary>
        public static IRemote Connect(Site s, string password = null)
        {
            var pw = password ?? s.Password ?? "";
            switch (s.Proto)
            {
                case "sftp": return SftpRemote.Connect(s.Host, s.RealPort, s.User, pw, s.KeyFile);
                case "ftp": case "ftpes": case "ftps": return FtpRemote.Connect(s.Host, s.RealPort, s.User, pw, s.Proto == "ftp" ? 0 : s.Proto == "ftpes" ? 1 : 2);
                case "dav": case "davs": return DavRemote.Connect(s.Host, s.RealPort, s.User, pw, s.Proto == "davs", s.Path);
                case "now": return s.Link ? NowRemote.ConnectToken(s.Host, s.RealPort, pw) : NowRemote.Connect(s.Host, s.RealPort, s.User, pw);
                case "smb": return SmbRemote.Connect(s.Host, s.Path, s.User, pw);
                default: throw new RemoteException("unknown protocol " + s.Proto);
            }
        }

        public static string Friendly(Exception ex)
        {
            ex = ex is AggregateException ae ? ae.GetBaseException() : ex;
            if (ex is System.Net.Sockets.SocketException se)
            {
                switch (se.SocketErrorCode)
                {
                    case System.Net.Sockets.SocketError.ConnectionRefused: return I18n.T("서버가 연결을 거부했습니다 (서버가 꺼져 있거나 포트가 다름).");
                    case System.Net.Sockets.SocketError.TimedOut: return I18n.T("응답이 없습니다 (주소 · 방화벽을 확인하세요).");
                    case System.Net.Sockets.SocketError.HostNotFound: case System.Net.Sockets.SocketError.NoData: return I18n.T("서버 이름을 찾을 수 없습니다.");
                    case System.Net.Sockets.SocketError.NetworkUnreachable: case System.Net.Sockets.SocketError.HostUnreachable: return I18n.T("네트워크에 닿을 수 없습니다.");
                }
            }
            if (ex is IOException io && io.InnerException is System.Net.Sockets.SocketException) return Friendly(io.InnerException);
            return I18n.T(ex.Message);
        }

        /// <summary>제한 시간 안에 TCP 연결</summary>
        public static System.Net.Sockets.Socket Dial(string host, int port)
        {
            var c = new System.Net.Sockets.TcpClient(System.Net.Sockets.AddressFamily.InterNetworkV6) { NoDelay = true };
            c.Client.DualMode = true;
            var t = c.ConnectAsync(host, port);
            try
            {
                if (!t.Wait(ConnectTimeout)) { c.Close(); throw new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.TimedOut); }
            }
            catch (AggregateException ae) { c.Close(); throw ae.GetBaseException(); }
            var s = c.Client;
            s.SendBufferSize = s.ReceiveBufferSize = 4 << 20;
            return s;
        }
    }
}
