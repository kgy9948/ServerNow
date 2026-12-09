// 서버 공통: 설정(server.json) · 사용자/비밀번호(PBKDF2) · 무차별 대입 차단 · 접속 세션 · 활동 기록
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NowKit;

namespace NowNet
{
    public sealed class User
    {
        public string Name = "", Salt = "", Hash = "";
        public int Iter = 60000;
        public bool Enabled = true;
        public List<Mount> Mounts = new List<Mount>();
        public string LastLogin = "";
        /// <summary>NowLink: 이 PC 의 ClientNow 가 비밀번호 없이 들어오는 토큰의 SHA-256 (이 PC 에서만 통함)</summary>
        public string LinkHash = "";
        /// <summary>SFTP 공개 키 로그인: OpenSSH authorized_keys 한 줄씩 ("ssh-ed25519 AAAA… 이름")</summary>
        public List<string> Keys = new List<string>();
        public static byte[] KeyBlob(string line)
        {
            var p = (line ?? "").Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < p.Length; i++)
                if (p[i].StartsWith("ssh-") || p[i].StartsWith("ecdsa-"))
                    try { return i + 1 < p.Length ? Convert.FromBase64String(p[i + 1]) : null; } catch { return null; }
            return null;
        }
        public bool HasKey(byte[] blob) => blob != null && Keys.Any(k => { var b = KeyBlob(k); return b != null && b.SequenceEqual(blob); });
        public static string HashToken(string t) { using (var h = SHA256.Create()) return Convert.ToBase64String(h.ComputeHash(Encoding.UTF8.GetBytes(t ?? ""))); }

        public void SetPassword(string pw)
        {
            var s = new byte[16]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(s);
            Salt = Convert.ToBase64String(s); Iter = 60000;
            Hash = Convert.ToBase64String(Derive(pw, s, Iter));
        }
        static byte[] Derive(string pw, byte[] salt, int iter)
        {
            using (var k = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(pw ?? ""), salt, iter, HashAlgorithmName.SHA256)) return k.GetBytes(32);
        }
        public bool Check(string pw)
        {
            if (string.IsNullOrEmpty(Hash)) return false;
            try
            {
                var a = Derive(pw, Convert.FromBase64String(Salt), Iter); var b = Convert.FromBase64String(Hash);
                int d = a.Length ^ b.Length; for (int i = 0; i < Math.Min(a.Length, b.Length); i++) d |= a[i] ^ b[i];
                return d == 0;
            }
            catch { return false; }
        }
        /// <summary>이 사용자만의 속도(KB/s) · 연결 수 — −1 = 공통 설정을 따름, 0 = 제한 없음</summary>
        public int MaxKBs = -1, MaxConn = -1;
        public Vfs Fs() => new Vfs(Mounts) { UserName = Name };
    }

    public sealed class ServerConfig
    {
        public bool Sftp = true, Ftp = true, Dav = false, Now = true, Discovery = true, LanOnly = true, FtpTlsRequired = false, DavTls = false;
        public int SftpPort = 22, FtpPort = 21, DavPort = 8080, NowPort = 7980, PasvMin = 50000, PasvMax = 50100;
        public string ServerName = Environment.MachineName;
        /// <summary>웹 (브라우저): 사용자는 파일 탐색기, 관리자는 서버 관리</summary>
        public bool Web = false, WebTls = false;
        public int WebPort = 8090;
        /// <summary>웹 관리자 비밀번호 (Hash 가 비어 있으면 웹 관리 꺼짐)</summary>
        public User Admin = new User { Name = "admin" };
        public Limits Limits = new Limits();
        public List<User> Users = new List<User>();

        public static string FilePath => Path.Combine(Kit.DataDir, "server.json");
        static readonly object L = new object();

        /// <summary>마지막으로 읽은 때 (감시를 켜기 전에 바뀐 것도 놓치지 않으려고)</summary>
        public static DateTime LoadedUtc;
        public static ServerConfig Load()
        {
            var c = new ServerConfig();
            LoadedUtc = DateTime.UtcNow;
            try
            {
                if (!File.Exists(FilePath)) return c;
                var o = MiniJson.Parse(File.ReadAllText(FilePath, Encoding.UTF8));
                bool B(string k, bool d) => MiniJson.Bool(o, d, k);
                int N(string k, int d) => (int)MiniJson.Num(o, d, k);
                c.Sftp = B("sftp", c.Sftp); c.Ftp = B("ftp", c.Ftp); c.Dav = B("dav", c.Dav); c.Now = B("now", c.Now);
                c.Discovery = B("discovery", c.Discovery); c.LanOnly = B("lanOnly", c.LanOnly); c.FtpTlsRequired = B("ftpTlsRequired", false); c.DavTls = B("davTls", false);
                c.SftpPort = N("sftpPort", c.SftpPort); c.FtpPort = N("ftpPort", c.FtpPort); c.DavPort = N("davPort", c.DavPort); c.NowPort = N("nowPort", c.NowPort);
                c.PasvMin = N("pasvMin", c.PasvMin); c.PasvMax = N("pasvMax", c.PasvMax);
                c.ServerName = MiniJson.Str(o, "serverName") ?? c.ServerName;
                c.Limits = Limits.FromJson(MiniJson.Get(o, "limits"));
                c.Web = B("web", false); c.WebTls = B("webTls", false); c.WebPort = N("webPort", c.WebPort);
                var ao = MiniJson.Get(o, "admin");
                if (ao != null) c.Admin = new User { Name = "admin", Salt = MiniJson.Str(ao, "salt") ?? "", Hash = MiniJson.Str(ao, "hash") ?? "", Iter = (int)MiniJson.Num(ao, 60000, "iter") };
                foreach (var uo in MiniJson.Arr(MiniJson.Get(o, "users")) ?? new List<object>())
                {
                    var u = new User
                    {
                        Name = MiniJson.Str(uo, "name") ?? "", Salt = MiniJson.Str(uo, "salt") ?? "", Hash = MiniJson.Str(uo, "hash") ?? "",
                        Iter = (int)MiniJson.Num(uo, 60000, "iter"), Enabled = MiniJson.Bool(uo, true, "enabled"), LastLogin = MiniJson.Str(uo, "lastLogin") ?? "", LinkHash = MiniJson.Str(uo, "link") ?? "",
                        MaxKBs = (int)MiniJson.Num(uo, -1, "maxKBs"), MaxConn = (int)MiniJson.Num(uo, -1, "maxConn")
                    };
                    foreach (var ko in MiniJson.Arr(MiniJson.Get(uo, "keys")) ?? new List<object>()) if (ko is string ks && User.KeyBlob(ks) != null) u.Keys.Add(ks.Trim());
                    foreach (var mo in MiniJson.Arr(MiniJson.Get(uo, "mounts")) ?? new List<object>())
                        u.Mounts.Add(new Mount { Name = MiniJson.Str(mo, "name") ?? "", Path = MiniJson.Str(mo, "path") ?? "", Write = MiniJson.Bool(mo, false, "write") });
                    if (u.Name != "") c.Users.Add(u);
                }
            }
            catch (Exception ex) { Kit.Log("server.json 읽기 실패: " + ex.Message); }
            return c;
        }

        public void Save()
        {
            var o = MiniJson.O("sftp", Sftp, "ftp", Ftp, "dav", Dav, "now", Now, "discovery", Discovery, "lanOnly", LanOnly, "ftpTlsRequired", FtpTlsRequired, "davTls", DavTls,
                "sftpPort", (double)SftpPort, "ftpPort", (double)FtpPort, "davPort", (double)DavPort, "nowPort", (double)NowPort, "pasvMin", (double)PasvMin, "pasvMax", (double)PasvMax,
                "serverName", ServerName, "limits", Limits.ToJson(),
                "web", Web, "webTls", WebTls, "webPort", (double)WebPort, "admin", MiniJson.O("salt", Admin.Salt, "hash", Admin.Hash, "iter", (double)Admin.Iter),
                "users", Users.Select(u => (object)MiniJson.O("name", u.Name, "salt", u.Salt, "hash", u.Hash, "iter", (double)u.Iter, "enabled", u.Enabled, "lastLogin", u.LastLogin, "link", u.LinkHash, "maxKBs", (double)u.MaxKBs, "maxConn", (double)u.MaxConn, "keys", u.Keys.Select(k => (object)k).ToList(),
                    "mounts", u.Mounts.Select(m => (object)MiniJson.O("name", m.Name, "path", m.Path, "write", m.Write)).ToList())).ToList());
            lock (L)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
                var tmp = FilePath + ".tmp";
                File.WriteAllText(tmp, MiniJson.Write(o), new UTF8Encoding(false));
                if (File.Exists(FilePath)) File.Replace(tmp, FilePath, null); else File.Move(tmp, FilePath);
            }
        }

        public User Find(string name) => Users.FirstOrDefault(u => string.Equals(u.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>프로토콜과 무관한 로그인 · 차단 · 세션 · 활동 기록</summary>
    public static class Hub
    {
        /// <summary>NowLink 만들기: 이 PC 의 ClientNow 가 비밀번호 없이 들어오는 토큰 (사용자마다 하나, 다시 만들면 옛것은 무효)</summary>
        public static object NowLinkPair(User u)
        {
            var c = Config;
            var b = new byte[32]; using (var g = RandomNumberGenerator.Create()) g.GetBytes(b);
            string tok = "nl1." + Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            u.LinkHash = User.HashToken(tok); c.Save();
            string fp = ""; try { fp = Cert.Fingerprint(); } catch { }
            return MiniJson.O("name", "NowLink (" + I18n.T("이 PC") + ")", "proto", "now", "host", "127.0.0.1", "port", (double)c.NowPort, "user", u.Name,
                "token", tok, "fp", fp.Length > 0 ? "SHA256 " + fp : "", "server", c.ServerName, "enabled", c.Now);
        }
        public static User NowLinkUser => Config.Users.FirstOrDefault(x => x.LinkHash.Length > 0);
        public static void NowLinkUnpair() { foreach (var u in Config.Users) u.LinkHash = ""; Config.Save(); }

        public static ServerConfig Config = new ServerConfig();

        // ── 로그인 (성공한 비밀번호는 5분 동안 캐시: WebDAV 는 요청마다 인증) ──
        static readonly ConcurrentDictionary<string, DateTime> OkCache = new ConcurrentDictionary<string, DateTime>();
        static string CacheKey(User u, string pw)
        {
            using (var h = SHA256.Create()) return u.Name.ToLowerInvariant() + "\n" + u.Hash + "\n" + Convert.ToBase64String(h.ComputeHash(Encoding.UTF8.GetBytes(pw ?? "")));
        }

        /// <summary>성공하면 User, 실패하면 null (실패는 IP 별로 셈)</summary>
        public static User Login(string name, string pw, IPAddress ip, string proto)
        {
            if (IsBanned(ip)) return null;
            var u = Config.Find(name ?? "");
            bool ok = false;
            if (u != null && u.Enabled)
            {
                var key = CacheKey(u, pw);
                if (OkCache.TryGetValue(key, out var t) && DateTime.UtcNow - t < TimeSpan.FromMinutes(5)) ok = true;
                else if (u.Check(pw)) { ok = true; OkCache[key] = DateTime.UtcNow; }
            }
            else new User().SetPassword(pw ?? ""); // 없는 사용자도 같은 시간이 걸리게 (사용자 이름 추측 방지)
            if (!ok)
            {
                Fail(ip);
                Event(proto, name, ip, "로그인 실패");
                return null;
            }
            lock (Fails) Fails.Remove(ip?.ToString() ?? "");
            if (!(proto == "WebDAV" && u.LastLogin.Length > 0 && (DateTime.Now - Parse(u.LastLogin)).TotalMinutes < 5))
            {
                u.LastLogin = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                ThreadPool.QueueUserWorkItem(_ => { try { Config.Save(); } catch { } });
            }
            return u;
        }
        /// <summary>공개 키 로그인. probe = 서명 없이 "이 키 받나요?" 물어보기 (실패로 세지 않음)</summary>
        public static User LoginKey(string name, byte[] blob, bool probe, bool sigOk, IPAddress ip, string proto)
        {
            if (IsBanned(ip)) return null;
            var u = Config.Find(name ?? "");
            bool ok = u != null && u.Enabled && u.HasKey(blob);
            if (probe) return ok ? u : null;
            if (!ok || !sigOk) { Fail(ip); Event(proto, name, ip, "로그인 실패 (공개 키)"); return null; }
            lock (Fails) Fails.Remove(ip?.ToString() ?? "");
            u.LastLogin = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            ThreadPool.QueueUserWorkItem(_ => { try { Config.Save(); } catch { } });
            return u;
        }
        static DateTime Parse(string s) => DateTime.TryParse(s, out var d) ? d : DateTime.MinValue;

        // ── 무차별 대입 차단: 10분 안에 8번 틀리면 15분 차단 ──
        static readonly Dictionary<string, List<DateTime>> Fails = new Dictionary<string, List<DateTime>>();
        static readonly Dictionary<string, DateTime> Bans = new Dictionary<string, DateTime>();
        public static void Fail(IPAddress ip)
        {
            if (ip == null) return;
            var k = ip.ToString();
            lock (Fails)
            {
                if (!Fails.TryGetValue(k, out var l)) Fails[k] = l = new List<DateTime>();
                l.Add(DateTime.UtcNow); l.RemoveAll(t => DateTime.UtcNow - t > TimeSpan.FromMinutes(10));
                if (l.Count >= 8) { Bans[k] = DateTime.UtcNow.AddMinutes(15); l.Clear(); Event("", "", ip, "15분 차단 (로그인 8번 실패)"); }
            }
        }
        public static bool IsBanned(IPAddress ip)
        {
            if (ip == null) return false;
            lock (Fails) return Bans.TryGetValue(ip.ToString(), out var until) && until > DateTime.UtcNow;
        }

        /// <summary>새 연결을 받을지 (차단 · 로컬 네트워크 한정)</summary>
        public static bool Accept(IPAddress ip, out string why)
        {
            why = null;
            if (IsBanned(ip)) { why = "차단된 주소"; return false; }
            if (Config.LanOnly && !IsLan(ip)) { why = "로컬 네트워크 밖"; return false; }
            return true;
        }

        public static bool IsLan(IPAddress ip)
        {
            if (ip == null) return false;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (IPAddress.IsLoopback(ip)) return true;
            if (ip.AddressFamily == AddressFamily.InterNetworkV6) return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (ip.GetAddressBytes()[0] & 0xFE) == 0xFC;
            var b = ip.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
        }

        // ── 세션 ──
        public sealed class Session
        {
            public int Id; public string Proto, User = "", Remote; public DateTime Since = DateTime.Now;
            public long Up, Down; public string Doing = "";
            /// <summary>ClientNow 의 큰 파일용 보조 연결 (연결 수 제한에 세지 않음)</summary>
            public bool Aux;
            public Action Kick;
        }
        static int _sid;
        public static readonly ConcurrentDictionary<int, Session> Sessions = new ConcurrentDictionary<int, Session>();
        public static Session Open(string proto, EndPoint ep, Action kick)
        {
            var s = new Session { Id = Interlocked.Increment(ref _sid), Proto = proto, Remote = ep is IPEndPoint ie ? Net.Clean(ie.Address) + ":" + ie.Port : ep?.ToString() ?? "", Kick = kick };
            Sessions[s.Id] = s; Changed?.Invoke();
            return s;
        }
        public static void Close(Session s) { if (s != null && Sessions.TryRemove(s.Id, out _)) Changed?.Invoke(); }
        public static event Action Changed;

        // ── 활동 기록 (최근 500개 + 파일) ──
        public sealed class Ev { public DateTime At; public string Proto, User, Remote, Text; }
        public static readonly List<Ev> Events = new List<Ev>();
        public static event Action<Ev> Logged;
        public static void Event(string proto, string user, object remote, string text)
        {
            var e = new Ev { At = DateTime.Now, Proto = proto ?? "", User = user ?? "", Remote = remote is IPEndPoint ie ? Net.Clean(ie.Address).ToString() : remote is IPAddress ia ? Net.Clean(ia).ToString() : remote?.ToString() ?? "", Text = text };
            lock (Events) { Events.Add(e); if (Events.Count > 500) Events.RemoveRange(0, Events.Count - 500); }
            try
            {
                lock (Events) File.AppendAllText(Path.Combine(Kit.DataDir, "activity.log"), $"{e.At:yyyy-MM-dd HH:mm:ss}\t{e.Proto}\t{e.User}\t{e.Remote}\t{e.Text}\r\n", Encoding.UTF8);
            }
            catch { }
            Logged?.Invoke(e);
        }
    }
}
