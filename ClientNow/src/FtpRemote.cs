// FTP · FTPS 클라이언트 (명시적 AUTH TLS / 암묵적 990) — EPSV/PASV, MLSD (없으면 LIST 해석), REST 이어받기
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using NowKit;

namespace ClientNow
{
    sealed class FtpRemote : IRemote
    {
        string _host, _user, _pw; int _port, _tls;   // 0 = 없음, 1 = 명시적, 2 = 암묵적
        Socket _sock; Stream _ctl; bool _mlsd, _utf8, _epsv = true;
        Encoding _enc = new UTF8Encoding(false);
        TlsSession _tlsInfo;
        public string Proto => _tls == 0 ? "FTP" : "FTPS";
        public string Home { get; private set; } = "/";
        public bool Alive => _sock != null && _sock.Connected;

        public static FtpRemote Connect(string host, int port, string user, string pw, int tls)
        {
            var f = new FtpRemote { _host = host, _port = port, _user = string.IsNullOrEmpty(user) ? "anonymous" : user, _pw = pw ?? "", _tls = tls };
            f.Open();
            return f;
        }
        public IRemote Clone() => Connect(_host, _port, _user, _pw, _tls);

        sealed class TlsSession { public string Fp; }

        Stream Tls(Stream s)
        {
            var ssl = new SslStream(s, false, (o, cert, chain, err) =>
            {
                if (cert == null) return false;
                var fp = Trust.TlsFp(cert);
                if (err == SslPolicyErrors.None) return true;   // 정상 인증서
                if (_tlsInfo?.Fp == fp) return true;            // 같은 연결의 데이터 채널
                if (!Trust.Check("ftps", _host, _port, fp)) return false;
                _tlsInfo = new TlsSession { Fp = fp };
                return true;
            });
            ssl.AuthenticateAsClient(_host, null, SslProtocols.None, false);
            return ssl;
        }

        void Open()
        {
            _sock = Remotes.Dial(_host, _port);
            _sock.ReceiveTimeout = 30000;
            _ctl = new NetworkStream(_sock, true);
            if (_tls == 2) _ctl = Tls(_ctl);
            Expect(Read(), 220);
            if (_tls == 1)
            {
                var (c, m) = Cmd("AUTH TLS");
                if (c != 234) throw new RemoteException(I18n.T("서버가 FTPS(TLS)를 지원하지 않습니다."));
                _ctl = Tls(_ctl);
            }
            var (uc, um) = Cmd("USER " + _user);
            if (uc == 331) { var (pc, pm) = Cmd("PASS " + _pw); uc = pc; um = pm; }
            if (uc != 230 && uc != 202) throw new RemoteException(I18n.T("로그인 실패: 사용자 이름 또는 비밀번호가 틀렸습니다.") + " (" + um.Trim() + ")");
            if (_tls > 0) { Cmd("PBSZ 0"); var (pc, _) = Cmd("PROT P"); if (pc != 200) throw new RemoteException("PROT P: " + pc); }
            var (fc, feat) = Cmd("FEAT");
            if (fc == 211)
            {
                var f = feat.ToUpperInvariant();
                _mlsd = f.Contains("MLST") || f.Contains("MLSD");
                _utf8 = f.Contains("UTF8");
            }
            if (_utf8) Cmd("OPTS UTF8 ON"); else _enc = Encoding.Default;
            Cmd("TYPE I");
            var (wc, pwd) = Cmd("PWD");
            if (wc == 257) { var mm = Regex.Match(pwd, "\"((?:[^\"]|\"\")*)\""); if (mm.Success) Home = mm.Groups[1].Value.Replace("\"\"", "\""); }
        }

        // ───── 제어 연결 ─────
        string ReadLine()
        {
            var ms = new MemoryStream();
            while (true)
            {
                int b = _ctl.ReadByte();
                if (b < 0) throw new RemoteException(I18n.T("서버가 연결을 끊었습니다."));
                if (b == '\n') break;
                if (b != '\r') ms.WriteByte((byte)b);
            }
            return _enc.GetString(ms.ToArray());
        }
        (int code, string text) Read()
        {
            var first = ReadLine();
            if (first.Length < 3 || !int.TryParse(first.Substring(0, 3), out int code)) throw new RemoteException("FTP: " + first);
            var sb = new StringBuilder(first.Length > 4 ? first.Substring(4) : "");
            if (first.Length > 3 && first[3] == '-')
            {
                while (true)
                {
                    var l = ReadLine();
                    if (l.Length >= 4 && l.StartsWith(first.Substring(0, 3)) && l[3] == ' ') { sb.Append('\n').Append(l.Substring(4)); break; }
                    sb.Append('\n').Append(l);
                }
            }
            return (code, sb.ToString());
        }
        (int, string) Cmd(string c)
        {
            var b = _enc.GetBytes(c + "\r\n");
            _ctl.Write(b, 0, b.Length); _ctl.Flush();
            return Read();
        }
        static void Expect((int code, string text) r, params int[] ok) { if (!ok.Contains(r.code)) throw new RemoteException(Clean(r)); }
        static string Clean((int code, string text) r) => r.code == 550 ? I18n.T("파일이나 폴더가 없거나 권한이 없습니다.") + " (" + r.text.Trim() + ")" : r.code + " " + r.text.Trim();

        Socket DataSocket()
        {
            if (_epsv)
            {
                var (c, m) = Cmd("EPSV");
                if (c == 229)
                {
                    var mm = Regex.Match(m, @"\(\|\|\|(\d+)\|\)");
                    if (mm.Success) return Remotes.Dial(((IPEndPoint)_sock.RemoteEndPoint).Address.ToString(), int.Parse(mm.Groups[1].Value));
                }
                _epsv = false;
            }
            var (pc, pm) = Cmd("PASV");
            if (pc != 227) throw new RemoteException(Clean((pc, pm)));
            var n = Regex.Match(pm, @"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)");
            if (!n.Success) throw new RemoteException("PASV: " + pm);
            int port = int.Parse(n.Groups[5].Value) * 256 + int.Parse(n.Groups[6].Value);
            // NAT 뒤 서버가 사설 IP 를 알려 주는 경우가 많아 제어 연결의 주소를 씀
            return Remotes.Dial(((IPEndPoint)_sock.RemoteEndPoint).Address.ToString(), port);
        }

        /// <summary>데이터 명령: 데이터 연결을 열고 1xx 를 받은 뒤 work, 끝나면 226</summary>
        void Data(string cmd, Action<Stream> work)
        {
            var ds = DataSocket();
            Stream d = new NetworkStream(ds, true);
            try
            {
                var r = Cmd(cmd);
                if (r.Item1 != 125 && r.Item1 != 150) { d.Dispose(); throw new RemoteException(Clean(r)); }
                if (_tls > 0) d = Tls(d);
                work(d);
                if (d is SslStream ssl) { try { ssl.ShutdownAsync().Wait(2000); } catch { } }
                // 바로 닫으면 읽지 않은 TLS 메시지 때문에 RST 가 나가 서버가 받은 끝부분을 버릴 수 있음 → 보낼 쪽만 닫고 서버가 닫을 때까지 비움
                try
                {
                    ds.Shutdown(SocketShutdown.Send); ds.ReceiveTimeout = 10000;
                    var junk = new byte[16384]; while (ds.Receive(junk) > 0) { }
                }
                catch { }
            }
            finally { d.Dispose(); }
            Expect(Read(), 226, 250);
        }

        // ───── IRemote ─────
        public List<RItem> List(string path)
        {
            var res = new List<RItem>();
            var lines = new List<string>();
            Data((_mlsd ? "MLSD " : "LIST -a ") + path, d =>
            {
                var rd = new StreamReader(d, _enc);
                string l; while ((l = rd.ReadLine()) != null) if (l.Length > 0) lines.Add(l);
            });
            foreach (var l in lines)
            {
                var it = _mlsd ? ParseMlsd(l) : ParseList(l);
                if (it != null && it.Name != "." && it.Name != "..") res.Add(it);
            }
            return res;
        }

        static RItem ParseMlsd(string l)
        {
            int sp = l.IndexOf(' '); if (sp < 0) return null;
            var it = new RItem { Name = l.Substring(sp + 1), MTime = DateTime.MinValue };
            foreach (var f in l.Substring(0, sp).Split(';'))
            {
                int eq = f.IndexOf('='); if (eq < 0) continue;
                var k = f.Substring(0, eq).ToLowerInvariant(); var v = f.Substring(eq + 1);
                if (k == "type") { var t = v.ToLowerInvariant(); if (t == "cdir" || t == "pdir") return null; it.IsDir = t == "dir" || t.StartsWith("os.unix=slink") && false; }
                else if (k == "size") long.TryParse(v, out it.Size);
                else if (k == "modify" && v.Length >= 14 && DateTime.TryParseExact(v.Substring(0, 14), "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d)) it.MTime = d;
                else if (k == "perm") it.ReadOnly = !(v.Contains("w") || v.Contains("c") || v.Contains("a"));
            }
            return it;
        }

        static readonly Regex UnixRe = new Regex(@"^([\-dlbcps])[rwxsStT\-]{9}\S*\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\w{3}\s+\d{1,2}\s+(?:\d{1,2}:\d{2}|\d{4}))\s+(.+)$");
        static readonly Regex DosRe = new Regex(@"^(\d{2}-\d{2}-\d{2,4})\s+(\d{1,2}:\d{2}(?:AM|PM)?)\s+(<DIR>|\d+)\s+(.+)$", RegexOptions.IgnoreCase);
        static RItem ParseList(string l)
        {
            var m = UnixRe.Match(l);
            if (m.Success)
            {
                var it = new RItem { IsDir = m.Groups[1].Value == "d" || m.Groups[1].Value == "l", Size = long.Parse(m.Groups[2].Value), Name = m.Groups[4].Value, MTime = DateTime.MinValue };
                if (m.Groups[1].Value == "l") { int a = it.Name.IndexOf(" -> "); if (a > 0) it.Name = it.Name.Substring(0, a); }
                var ds = Regex.Replace(m.Groups[3].Value, @"\s+", " ");
                if (DateTime.TryParseExact(ds, new[] { "MMM d HH:mm", "MMM d yyyy", "MMM d H:mm" }, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var d))
                {
                    if (!ds.Contains(":") ) it.MTime = d.ToUniversalTime();
                    else { if (d > DateTime.Now.AddDays(2)) d = d.AddYears(-1); it.MTime = d.ToUniversalTime(); }
                }
                return it;
            }
            m = DosRe.Match(l);
            if (m.Success)
            {
                var it = new RItem { IsDir = m.Groups[3].Value.ToUpperInvariant() == "<DIR>", Name = m.Groups[4].Value, MTime = DateTime.MinValue };
                if (!it.IsDir) it.Size = long.Parse(m.Groups[3].Value);
                if (DateTime.TryParse(m.Groups[1].Value + " " + m.Groups[2].Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var d)) it.MTime = d.ToUniversalTime();
                return it;
            }
            return null;
        }

        public RItem Stat(string path)
        {
            if (path == "/" || path == "") return new RItem { Name = "/", IsDir = true };
            var parent = RPath.Parent(path); var name = RPath.Name(path);
            try { return List(parent).FirstOrDefault(i => i.Name == name); }
            catch (RemoteException) { return null; }
        }

        public void Download(string path, Stream dst, long offset, Action<long> progress, CancellationToken ct)
        {
            if (offset > 0) Expect(Cmd("REST " + offset), 350);
            Data("RETR " + path, d =>
            {
                var buf = new byte[256 * 1024]; int n;
                while ((n = d.Read(buf, 0, buf.Length)) > 0) { ct.ThrowIfCancellationRequested(); dst.Write(buf, 0, n); progress?.Invoke(n); }
            });
        }

        public void Upload(Stream src, string path, long offset, long total, DateTime? mtimeUtc, Action<long> progress, CancellationToken ct)
        {
            if (offset > 0) Expect(Cmd("REST " + offset), 350);
            Data("STOR " + path, d =>
            {
                var buf = new byte[256 * 1024]; int n;
                while ((n = src.Read(buf, 0, buf.Length)) > 0) { ct.ThrowIfCancellationRequested(); d.Write(buf, 0, n); progress?.Invoke(n); }
                d.Flush();
            });
            if (mtimeUtc.HasValue) try { Cmd("MFMT " + mtimeUtc.Value.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) + " " + path); } catch { }
        }

        public void Mkdir(string path) => Expect(Cmd("MKD " + path), 257, 250);
        public void Delete(string path, bool isDir) => Expect(Cmd((isDir ? "RMD " : "DELE ") + path), 250, 200);
        public void Rename(string from, string to) { Expect(Cmd("RNFR " + from), 350); Expect(Cmd("RNTO " + to), 250); }

        public void Dispose()
        {
            try { if (_sock != null && _sock.Connected) { var b = Encoding.ASCII.GetBytes("QUIT\r\n"); _ctl.Write(b, 0, b.Length); } } catch { }
            try { _ctl?.Dispose(); } catch { }
            try { _sock?.Close(); } catch { }
        }
    }
}
