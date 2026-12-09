// FTP / FTPS(명시적 AUTH TLS) 서버 — RFC 959 · 2228 · 2389 · 2428 · 3659 · 4217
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
using NowKit;

namespace NowNet
{
    public sealed class FtpServer : IListener
    {
        TcpListener _l;
        volatile bool _run;
        public string Name => "FTP";
        public int Port { get; private set; }
        public string Error { get; private set; }
        public bool Running => _run;
        readonly List<FtpConn> _conns = new List<FtpConn>();

        public bool Start(int port)
        {
            Port = port; Error = null;
            try
            {
                try { Cert.Get(); } catch (Exception ex) { Kit.Log("FTPS 인증서 실패: " + ex.Message); }
                _l = Net.Listen(port); _run = true;
                new Thread(Loop) { IsBackground = true, Name = "ftp-accept" }.Start();
                return true;
            }
            catch (Exception ex) { Error = Net.Friendly(ex, port); return false; }
        }
        public void Stop()
        {
            _run = false; try { _l?.Stop(); } catch { }
            FtpConn[] a; lock (_conns) a = _conns.ToArray();
            foreach (var c in a) c.Kill();
        }
        void Loop()
        {
            while (_run)
            {
                Socket s;
                try { s = _l.AcceptSocket(); } catch { break; }
                var ip = Net.Clean((s.RemoteEndPoint as IPEndPoint)?.Address);
                if (!Hub.Accept(ip, out var why))
                {
                    Hub.Event(Name, "", ip, "접속 거부: " + why);
                    try { var b = Encoding.ASCII.GetBytes("421 Connection refused.\r\n"); s.Send(b); s.Close(); } catch { }
                    continue;
                }
                var c = new FtpConn(s);
                lock (_conns) _conns.Add(c);
                new Thread(() => { try { c.Run(); } finally { lock (_conns) _conns.Remove(c); } }) { IsBackground = true, Name = "ftp-conn" }.Start();
            }
        }
    }

    sealed class FtpConn
    {
        readonly Socket _sock;
        readonly IPEndPoint _ep;
        Stream _ctl; StreamReader _rd;
        bool _tls, _protP;
        string _userName; User _user; Vfs _fs; Hub.Session _sess;
        string _cwd = "/";
        long _rest;
        string _rnfr;
        TcpListener _pasv; IPEndPoint _port;
        int _fails;
        volatile bool _dead;

        public FtpConn(Socket s) { _sock = s; _ep = s.RemoteEndPoint as IPEndPoint; s.NoDelay = true; }
        IPAddress PeerIp => Net.Clean(_ep?.Address);

        public void Kill() { _dead = true; try { _sock.Close(); } catch { } try { _pasv?.Stop(); } catch { } }

        void Reply(int code, string text)
        {
            var lines = text.Split('\n');
            var sb = new StringBuilder();
            if (lines.Length == 1) sb.Append(code).Append(' ').Append(text).Append("\r\n");
            else
            {
                for (int i = 0; i < lines.Length; i++)
                    sb.Append(i == 0 ? code + "-" : i == lines.Length - 1 ? code + " " : " ").Append(lines[i].TrimEnd('\r')).Append("\r\n");
            }
            var b = Encoding.UTF8.GetBytes(sb.ToString());
            _ctl.Write(b, 0, b.Length); _ctl.Flush();
        }

        public void Run()
        {
            _ctl = new NetworkStream(_sock, true);
            _sock.ReceiveTimeout = 600000; // 10분 동안 아무 명령 없으면 끊음
            try
            {
                Reply(220, "ServerNow " + Kit.Version + " FTP ready.");
                _rd = new StreamReader(_ctl, new UTF8Encoding(false), false, 4096);
                while (!_dead)
                {
                    string line = ReadCmd();
                    if (line == null) break;
                    int sp = line.IndexOf(' ');
                    string cmd = (sp < 0 ? line : line.Substring(0, sp)).ToUpperInvariant();
                    string arg = sp < 0 ? "" : line.Substring(sp + 1);
                    try { if (!Do(cmd, arg)) break; }
                    catch (VfsException ex) { Reply(ex.Code == VErr.NoSuchFile ? 550 : ex.Code == VErr.Denied ? 550 : 451, ex.Message); }
                    catch (IOException) when (_dead || !_sock.Connected) { break; }
                }
            }
            catch (Exception ex) when (ex is IOException || ex is SocketException || ex is ObjectDisposedException || ex is AuthenticationException) { }
            catch (Exception ex) { Kit.Log("ftp: " + ex); }
            finally
            {
                try { _pasv?.Stop(); } catch { }
                try { _ctl?.Dispose(); } catch { }
                try { _sock.Close(); } catch { }
                if (_sess != null) { Hub.Event("FTP", _userName, PeerIp, "연결 끊김"); Hub.Close(_sess); }
            }
        }

        string ReadCmd()
        {
            // 줄 단위 (TLS 전환 시에는 StreamReader 버퍼를 버리고 새로 만듦)
            var l = _rd.ReadLine();
            return l?.TrimEnd('\r');
        }

        bool Authed => _user != null;

        bool Do(string cmd, string arg)
        {
            switch (cmd)
            {
                case "AUTH":
                    if (arg.ToUpperInvariant() != "TLS" && arg.ToUpperInvariant() != "TLS-C" && arg.ToUpperInvariant() != "SSL") { Reply(504, "Unsupported AUTH type."); return true; }
                    if (_tls) { Reply(503, "Already using TLS."); return true; }
                    Reply(234, "AUTH TLS successful.");
                    var ssl = new SslStream(_ctl, false);
                    ssl.AuthenticateAsServer(Cert.Get(), false, SslProtocols.None, false);
                    _ctl = ssl; _tls = true;
                    _rd = new StreamReader(_ctl, new UTF8Encoding(false), false, 4096);
                    return true;
                case "PBSZ": Reply(200, "PBSZ=0"); return true;
                case "PROT":
                    if (!_tls) { Reply(503, "PROT requires AUTH TLS."); return true; }
                    var p = arg.ToUpperInvariant();
                    if (p == "P") { _protP = true; Reply(200, "Protection level set to Private."); }
                    else if (p == "C") { if (Hub.Config.FtpTlsRequired) { Reply(534, "Data connection must be protected."); return true; } _protP = false; Reply(200, "Protection level set to Clear."); }
                    else Reply(504, "Unsupported protection level.");
                    return true;
                case "USER":
                    if (Hub.Config.FtpTlsRequired && !_tls) { Reply(530, "TLS required (use explicit FTPS)."); return true; }
                    if (Authed) { Reply(530, "Already logged in."); return true; }
                    _userName = arg; Reply(331, "Password required for " + arg + "."); return true;
                case "PASS":
                    {
                        if (_userName == null) { Reply(503, "Login with USER first."); return true; }
                        if (Authed) { Reply(230, "Already logged in."); return true; }
                        var u = Hub.Login(_userName, arg, PeerIp, "FTP");
                        if (u == null)
                        {
                            Thread.Sleep(800);
                            Reply(530, "Login incorrect.");
                            if (++_fails >= 5 || Hub.IsBanned(PeerIp)) return false;
                            return true;
                        }
                        string deny = Throttle.Deny(u.Name);
                        if (deny != null) { Hub.Event("FTP", u.Name, PeerIp, "접속 거부: " + deny); Reply(421, "Too many connections."); return false; }
                        _user = u; _userName = u.Name; _fs = u.Fs();
                        _sess = Hub.Open("FTP", _ep, Kill); _sess.User = u.Name;
                        Hub.Event("FTP", u.Name, PeerIp, "로그인" + (_tls ? " (TLS)" : ""));
                        Reply(230, "Login successful.");
                        return true;
                    }
                case "QUIT": Reply(221, "Goodbye."); return false;
                case "NOOP": Reply(200, "OK"); return true;
                case "SYST": Reply(215, "UNIX Type: L8"); return true;
                case "FEAT":
                    Reply(211, "Features:\nUTF8\nAUTH TLS\nPBSZ\nPROT\nEPSV\nEPRT\nPASV\nREST STREAM\nSIZE\nMDTM\nMFMT\nMLST type*;size*;modify*;perm*;\nTVFS\nEnd");
                    return true;
                case "OPTS":
                    if (arg.ToUpperInvariant().StartsWith("UTF8")) Reply(200, "UTF8 mode enabled.");
                    else if (arg.ToUpperInvariant().StartsWith("MLST")) Reply(200, "MLST OPTS type;size;modify;perm;");
                    else Reply(501, "Unknown option.");
                    return true;
                case "CLNT": Reply(200, "OK"); return true;
                case "HELP": Reply(214, "ServerNow FTP"); return true;
            }
            if (!Authed) { Reply(530, "Please login with USER and PASS."); return true; }
            switch (cmd)
            {
                case "PWD": case "XPWD": Reply(257, "\"" + _cwd.Replace("\"", "\"\"") + "\" is the current directory."); return true;
                case "CWD": case "XCWD":
                    {
                        var vp = _fs.Resolve(arg, _cwd);
                        var e = _fs.Stat(vp);
                        if (e == null || !e.IsDir) { Reply(550, "No such directory."); return true; }
                        _cwd = vp.Virtual; Reply(250, "Directory changed to " + _cwd); return true;
                    }
                case "CDUP": case "XCUP": _cwd = Vfs.Parent(_cwd); Reply(250, "Directory changed to " + _cwd); return true;
                case "TYPE": Reply(200, "Type set to " + arg); return true;
                case "MODE": Reply(arg.ToUpperInvariant() == "S" ? 200 : 504, arg.ToUpperInvariant() == "S" ? "OK" : "Only stream mode."); return true;
                case "STRU": Reply(arg.ToUpperInvariant() == "F" ? 200 : 504, arg.ToUpperInvariant() == "F" ? "OK" : "Only file structure."); return true;
                case "ALLO": Reply(202, "No storage allocation necessary."); return true;
                case "PASV": case "EPSV": Pasv(cmd == "EPSV"); return true;
                case "PORT": case "EPRT": Port(cmd == "EPRT", arg); return true;
                case "REST":
                    if (!long.TryParse(arg, NumberStyles.None, CultureInfo.InvariantCulture, out _rest) || _rest < 0) { _rest = 0; Reply(501, "Bad offset."); }
                    else Reply(350, "Restarting at " + _rest + ".");
                    return true;
                case "LIST": case "NLST": case "MLSD": List(cmd, arg); return true;
                case "MLST":
                    {
                        var vp = _fs.Resolve(arg == "" ? _cwd : arg, _cwd);
                        var e = _fs.Stat(vp);
                        if (e == null) { Reply(550, "No such file."); return true; }
                        Reply(250, "Listing " + vp.Virtual + "\n " + Facts(e, vp) + " " + vp.Virtual + "\nEnd");
                        return true;
                    }
                case "SIZE":
                    {
                        var e = _fs.Stat(_fs.Resolve(arg, _cwd));
                        if (e == null || e.IsDir) Reply(550, "No such file."); else Reply(213, e.Size.ToString(CultureInfo.InvariantCulture));
                        return true;
                    }
                case "MDTM":
                    {
                        var e = _fs.Stat(_fs.Resolve(arg, _cwd));
                        if (e == null) Reply(550, "No such file."); else Reply(213, e.MTime.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture));
                        return true;
                    }
                case "MFMT":
                    {
                        int sp = arg.IndexOf(' ');
                        if (sp < 0 || !DateTime.TryParseExact(arg.Substring(0, sp), "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t)) { Reply(501, "Bad arguments."); return true; }
                        var vp = _fs.Resolve(arg.Substring(sp + 1), _cwd);
                        _fs.SetTimes(vp, t, null);
                        Reply(213, "Modify=" + arg.Substring(0, sp) + "; " + vp.Virtual);
                        return true;
                    }
                case "RETR": Retr(arg); return true;
                case "STOR": case "APPE": Stor(arg, cmd == "APPE"); return true;
                case "DELE": { var vp = _fs.Resolve(arg, _cwd); _fs.Delete(vp); Hub.Event("FTP", _userName, PeerIp, "삭제 " + vp.Virtual); Reply(250, "File deleted."); return true; }
                case "MKD": case "XMKD": { var vp = _fs.Resolve(arg, _cwd); _fs.Mkdir(vp); Reply(257, "\"" + vp.Virtual.Replace("\"", "\"\"") + "\" created."); return true; }
                case "RMD": case "XRMD": { var vp = _fs.Resolve(arg, _cwd); _fs.Rmdir(vp); Hub.Event("FTP", _userName, PeerIp, "폴더 삭제 " + vp.Virtual); Reply(250, "Directory removed."); return true; }
                case "RNFR":
                    {
                        var vp = _fs.Resolve(arg, _cwd);
                        if (_fs.Stat(vp) == null) { Reply(550, "No such file."); return true; }
                        _rnfr = vp.Virtual; Reply(350, "Ready for RNTO."); return true;
                    }
                case "RNTO":
                    {
                        if (_rnfr == null) { Reply(503, "RNFR required first."); return true; }
                        var a = _fs.Resolve(_rnfr); var b = _fs.Resolve(arg, _cwd); _rnfr = null;
                        _fs.Rename(a, b, false); Hub.Event("FTP", _userName, PeerIp, "이름 변경 " + a.Virtual + " → " + b.Virtual);
                        Reply(250, "Rename successful."); return true;
                    }
                case "ABOR": Reply(226, "No transfer to abort."); return true;
                case "STAT":
                    if (arg == "") { Reply(211, "ServerNow FTP status: logged in as " + _userName + "\nEnd"); return true; }
                    goto default;
                case "SITE": Reply(504, "SITE not supported."); return true;
                default: Reply(502, "Command not implemented."); return true;
            }
        }

        // ───── 데이터 연결 ─────
        void Pasv(bool ext)
        {
            try { _pasv?.Stop(); } catch { }
            _pasv = null; _port = null;
            var local = Net.Clean((_sock.LocalEndPoint as IPEndPoint).Address);
            int min = Hub.Config.PasvMin, max = Math.Max(Hub.Config.PasvMin, Hub.Config.PasvMax);
            var rnd = new Random();
            for (int i = 0; i < 50 && _pasv == null; i++)
            {
                int port = rnd.Next(min, max + 1);
                try
                {
                    var l = new TcpListener(IPAddress.IPv6Any, port); l.Server.DualMode = true;
                    l.Start(1); _pasv = l;
                }
                catch { }
            }
            if (_pasv == null) { Reply(425, "No free passive port."); return; }
            int pp = ((IPEndPoint)_pasv.LocalEndpoint).Port;
            if (ext) Reply(229, "Entering Extended Passive Mode (|||" + pp + "|)");
            else
            {
                if (local.AddressFamily != AddressFamily.InterNetwork) { Reply(425, "Use EPSV for IPv6."); return; }
                var b = local.GetAddressBytes();
                Reply(227, $"Entering Passive Mode ({b[0]},{b[1]},{b[2]},{b[3]},{pp >> 8},{pp & 255}).");
            }
        }

        void Port(bool ext, string arg)
        {
            try { _pasv?.Stop(); } catch { }
            _pasv = null; _port = null;
            try
            {
                IPAddress ip; int port;
                if (ext)
                {
                    var d = arg[0]; var f = arg.Split(d);
                    ip = IPAddress.Parse(f[2]); port = int.Parse(f[3], CultureInfo.InvariantCulture);
                }
                else
                {
                    var f = arg.Split(',').Select(x => int.Parse(x.Trim(), CultureInfo.InvariantCulture)).ToArray();
                    ip = new IPAddress(new[] { (byte)f[0], (byte)f[1], (byte)f[2], (byte)f[3] }); port = f[4] * 256 + f[5];
                }
                // 보안: 제어 연결과 같은 주소로만 (FTP 바운스 공격 차단)
                if (!Net.Clean(ip).Equals(PeerIp) || port < 1024) { Reply(504, "Active mode only to your own address."); return; }
                _port = new IPEndPoint(ip, port);
                Reply(200, "PORT command successful.");
            }
            catch { Reply(501, "Bad PORT arguments."); }
        }

        Stream OpenData()
        {
            Socket ds;
            if (_pasv != null)
            {
                var l = _pasv; _pasv = null;
                try
                {
                    var t = l.AcceptSocketAsync();
                    if (!t.Wait(20000)) throw new IOException("timeout");
                    ds = t.Result;
                }
                finally { try { l.Stop(); } catch { } }
                if (!Net.Clean((ds.RemoteEndPoint as IPEndPoint).Address).Equals(PeerIp)) { ds.Close(); throw new IOException("data connection from a different address"); }
            }
            else if (_port != null)
            {
                ds = new Socket(_port.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                var ar = ds.BeginConnect(_port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(15000)) { ds.Close(); throw new IOException("connect timeout"); }
                ds.EndConnect(ar);
                _port = null;
            }
            else throw new InvalidOperationException("no data connection");
            ds.NoDelay = false;
            ds.SendBufferSize = ds.ReceiveBufferSize = 1 << 20;
            Stream s = new NetworkStream(ds, true);
            if (_protP)
            {
                var ssl = new SslStream(s, false);
                ssl.AuthenticateAsServer(Cert.Get(), false, SslProtocols.None, false);
                s = ssl;
            }
            return s;
        }

        bool DataGuard()
        {
            if (_pasv == null && _port == null) { Reply(425, "Use PASV or PORT first."); return false; }
            if (Hub.Config.FtpTlsRequired && !_protP) { Reply(521, "Data connection must be protected (PROT P)."); return false; }
            return true;
        }

        void List(string cmd, string arg)
        {
            // "LIST -la path" 같은 옵션은 무시
            var a = arg.Trim();
            while (a.StartsWith("-")) { int sp = a.IndexOf(' '); a = sp < 0 ? "" : a.Substring(sp + 1).TrimStart(); }
            var vp = _fs.Resolve(a == "" ? _cwd : a, _cwd);
            var e = _fs.Stat(vp);
            if (e == null) { Reply(550, "No such file or directory."); return; }
            if (!DataGuard()) return;
            IEnumerable<VEntry> items = e.IsDir ? _fs.List(vp) : new[] { e };
            Reply(150, "Opening data connection for directory list.");
            try
            {
                using (var d = OpenData())
                using (var w = new StreamWriter(new BufferedStream(d, 64 * 1024), new UTF8Encoding(false)) { NewLine = "\r\n" })
                {
                    if (cmd == "MLSD") w.WriteLine(Facts(e, vp, "cdir") + " .");
                    foreach (var i in items)
                    {
                        if (cmd == "NLST") w.WriteLine(i.Name);
                        else if (cmd == "MLSD") w.WriteLine(Facts(i, vp) + " " + i.Name);
                        else w.WriteLine(Unix(i));
                    }
                }
                Reply(226, "Transfer complete.");
            }
            catch (Exception ex) when (!(ex is VfsException)) { Reply(425, "Data connection failed: " + ex.Message); }
        }

        static string Facts(VEntry e, VPath p, string type = null)
        {
            string perm = e.IsDir ? (e.ReadOnly ? "el" : "elcmfpd") : (e.ReadOnly ? "r" : "rwadf");
            return "type=" + (type ?? (e.IsDir ? "dir" : "file")) + ";" + (e.IsDir ? "" : "size=" + e.Size + ";") + "modify=" + e.MTime.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) + ";perm=" + perm + ";";
        }

        static string Unix(VEntry e)
        {
            var t = e.MTime.ToLocalTime();
            string date = (DateTime.Now - t).TotalDays > 180 ? t.ToString("MMM dd  yyyy", CultureInfo.InvariantCulture) : t.ToString("MMM dd HH:mm", CultureInfo.InvariantCulture);
            string mode = e.IsDir ? (e.ReadOnly ? "dr-xr-xr-x" : "drwxr-xr-x") : (e.ReadOnly ? "-r--r--r--" : "-rw-r--r--");
            return $"{mode} 1 owner group {(e.IsDir ? 0 : e.Size),13} {date} {e.Name}";
        }

        void Retr(string arg)
        {
            var vp = _fs.Resolve(arg, _cwd);
            long rest = _rest; _rest = 0;
            FileStream f;
            try { f = _fs.OpenRead(vp); } catch (Exception ex) { Reply(550, VfsException.From(ex).Message); return; }
            using (f)
            {
                if (!DataGuard()) return;
                if (rest > 0) { if (rest > f.Length) { Reply(554, "Restart offset beyond end of file."); return; } f.Position = rest; }
                Reply(150, "Opening data connection for " + vp.Name + " (" + f.Length + " bytes).");
                long n = 0;
                try
                {
                    using (var d = OpenData()) { n = Copy(f, d, false); CloseData(d); }
                    Reply(226, "Transfer complete.");
                    Hub.Event("FTP", _userName, PeerIp, "다운로드 " + vp.Virtual + " (" + SftpServer.Fmt(n) + ")");
                }
                catch (Exception ex) { Reply(426, "Transfer aborted: " + ex.Message); }
            }
        }

        void Stor(string arg, bool append)
        {
            var vp = _fs.Resolve(arg, _cwd);
            long rest = _rest; _rest = 0;
            FileStream f;
            try { f = _fs.OpenWrite(vp, append ? FileMode.Append : rest > 0 ? FileMode.OpenOrCreate : FileMode.Create); }
            catch (Exception ex) { Reply(550, VfsException.From(ex).Message); return; }
            using (f)
            {
                if (!DataGuard()) return;
                if (rest > 0 && !append) { f.SetLength(Math.Min(rest, f.Length)); f.Position = f.Length; }
                Reply(150, "Ok to send data.");
                long n = 0;
                try
                {
                    using (var d = OpenData()) { n = Copy(d, f, true); CloseData(d); }
                    f.Flush();
                    Reply(226, "Transfer complete.");
                    Hub.Event("FTP", _userName, PeerIp, (append || rest > 0 ? "이어 올리기 " : "업로드 ") + vp.Virtual + " (" + SftpServer.Fmt(n) + ")");
                }
                catch (Exception ex) { Reply(426, "Transfer aborted: " + ex.Message); }
            }
        }

        long Copy(Stream from, Stream to, bool up)
        {
            var buf = new byte[256 * 1024]; long n = 0;
            int r;
            while ((r = from.Read(buf, 0, buf.Length)) > 0)
            {
                if (_dead) throw new IOException("stopped");
                to.Write(buf, 0, r); n += r;
                if (_sess != null) { if (up) _sess.Up += r; else _sess.Down += r; }
            }
            return n;
        }

        /// <summary>TLS 데이터 연결은 close_notify 를 주고받고 닫아야 함 (안 그러면 클라이언트가 잘린 전송으로 봄)</summary>
        static void CloseData(Stream d)
        {
            if (!(d is SslStream s)) return;
            try
            {
                s.ShutdownAsync().Wait(3000);
                s.ReadTimeout = 3000;
                var b = new byte[256];
                while (s.Read(b, 0, b.Length) > 0) { }
            }
            catch { }
        }
    }
}
