// SSH 서버: 비밀번호 인증 → session 채널 → subsystem sftp / exec scp (셸 · 포워딩은 지원 안 함)
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using NowKit;
using NowNet.Ssh;

namespace NowNet
{
    public sealed class SshServer : IListener
    {
        TcpListener _l;
        HostKey _key;
        volatile bool _run;
        public string Name => "SFTP";
        public int Port { get; private set; }
        public string Error { get; private set; }
        public bool Running => _run;
        readonly List<Transport> _conns = new List<Transport>();

        public static HostKey LoadKey() => HostKey.LoadOrCreate(Path.Combine(Kit.DataDir, "ssh_host_rsa_key"));

        public bool Start(int port)
        {
            Port = port; Error = null;
            try
            {
                _key = _key ?? LoadKey();
                _l = Net.Listen(port);
                _run = true;
                new Thread(Loop) { IsBackground = true, Name = "sftp-accept" }.Start();
                return true;
            }
            catch (Exception ex) { Error = Net.Friendly(ex, port); _run = false; return false; }
        }

        public void Stop()
        {
            _run = false;
            try { _l?.Stop(); } catch { }
            Transport[] a; lock (_conns) a = _conns.ToArray();
            foreach (var t in a) t.Disconnect(11, "server stopped");
        }

        void Loop()
        {
            while (_run)
            {
                Socket s;
                try { s = _l.AcceptSocket(); } catch { break; }
                var ip = (s.RemoteEndPoint as IPEndPoint)?.Address;
                if (!Hub.Accept(ip, out var why)) { Hub.Event(Name, "", ip, "접속 거부: " + why); try { s.Close(); } catch { } continue; }
                new Thread(() => Serve(s)) { IsBackground = true, Name = "sftp-conn" }.Start();
            }
        }

        void Serve(Socket s)
        {
            Transport t = null;
            try
            {
                t = new Transport(s, true) { Key = _key, MyVersion = "SSH-2.0-ServerNow_" + Kit.Version };
                lock (_conns) _conns.Add(t);
                var c = new SshConn(t, s.RemoteEndPoint as IPEndPoint);
                s.ReceiveTimeout = 30000;       // 버전 교환 시간 제한
                t.Start();
                s.ReceiveTimeout = 0;
                c.Begin();
            }
            catch (Exception ex)
            {
                Transport.Log("ssh 시작 실패: " + ex.Message);
                try { t?.Dispose(); s.Close(); } catch { }
                if (t != null) lock (_conns) _conns.Remove(t);
                return;
            }
            t.Closed += () => { lock (_conns) _conns.Remove(t); };
        }
    }

    sealed class SshConn
    {
        readonly Transport T;
        readonly IPEndPoint Ep;
        readonly ChannelTable Ch;
        User _user; Vfs _fs;
        Hub.Session _sess;
        int _fails;
        Timer _authTimer;

        public SshConn(Transport t, IPEndPoint ep)
        {
            T = t; Ep = ep; Ch = new ChannelTable(t);
            t.OnMessage = OnMessage;
            t.Closed += () =>
            {
                _authTimer?.Dispose();
                Ch.CloseAll();
                if (_sess != null) { Hub.Event("SFTP", _user?.Name, Ep, "연결 끊김"); Hub.Close(_sess); }
            };
        }

        public void Begin()
        {
            // 2분 안에 로그인 못 하면 끊음
            _authTimer = new Timer(_ => { if (_user == null) T.Disconnect(2, "login timeout"); }, null, 120000, Timeout.Infinite);
        }

        void OnMessage(byte[] p)
        {
            byte m = p[0];
            var r = new SshReader(p, 1);
            switch (m)
            {
                case Msg.ServiceRequest:
                    {
                        string svc = r.Ascii();
                        if (svc == "ssh-userauth") T.Send(new SshWriter(Msg.ServiceAccept).Str(svc));
                        else T.Disconnect(7, "service not available");
                        return;
                    }
                case Msg.UserauthRequest: Auth(r); return;
                case Msg.ExtInfo: return;
            }
            if (_user == null) { T.Disconnect(2, "not authenticated"); return; }
            if (Ch.Dispatch(p)) return;
            switch (m)
            {
                case Msg.GlobalRequest:
                    { r.Ascii(); if (r.Bool()) T.Send(new SshWriter(Msg.RequestFailure)); return; }
                case Msg.ChannelOpen: OpenChannel(r); return;
                case Msg.ChannelSuccess: case Msg.ChannelFailure: case Msg.RequestSuccess: case Msg.RequestFailure: return;
                default:
                    T.Send(new SshWriter(Msg.Unimplemented).U32(0)); return;
            }
        }

        void Auth(SshReader r)
        {
            string name = r.Text(), svc = r.Ascii(), method = r.Ascii();
            if (_user != null) return; // 이미 인증됨 → 무시
            if (svc != "ssh-connection") { T.Disconnect(7, "service not available"); return; }
            User u = null; string how = "";
            if (method == "password")
            {
                bool change = r.Bool(); string pw = r.Text();
                u = change ? null : Hub.Login(name, pw, Ep?.Address, "SFTP");
            }
            else if (method == "publickey")
            {
                // RFC 4252 7: 서명 없으면 "이 키 받나요?" → PK_OK, 있으면 세션 ID 위에 서명 확인
                bool signed = r.Bool(); string alg = r.Ascii(); var blob = r.Str();
                if (!signed)
                {
                    if (Hub.LoginKey(name, blob, true, false, Ep?.Address, "SFTP") != null) { T.Send(new SshWriter(Msg.UserauthPkOk).Str(alg).Str(blob)); return; }
                }
                else
                {
                    var sig = r.Str();
                    var data = new SshWriter().Str(T.SessionId).Byte(Msg.UserauthRequest).Str(name).Str(svc).Str("publickey").Bool(true).Str(alg).Str(blob).ToArray();
                    bool ok; try { ok = AlgFits(alg, blob) && new SshReader(sig).Ascii() == alg && HostKey.Verify(blob, sig, data); } catch { ok = false; }
                    u = Hub.LoginKey(name, blob, false, ok, Ep?.Address, "SFTP");
                    how = ", 공개 키 " + HostKey.KeyType(blob);
                }
            }
            else if (method != "none") { T.Send(new SshWriter(Msg.UserauthFailure).Str(Methods).Bool(false)); return; }
            string deny = u != null ? Throttle.Deny(u.Name) : null;
            if (deny != null) { Hub.Event("SFTP", u.Name, Ep, "접속 거부: " + deny); T.Disconnect(12, "too many connections"); return; }
            if (u != null)
            {
                _user = u; _fs = u.Fs();
                _authTimer?.Dispose();
                _sess = Hub.Open("SFTP", Ep, () => T.Disconnect(11, "disconnected by administrator"));
                _sess.User = u.Name;
                Hub.Event("SFTP", u.Name, Ep, "로그인 (" + ShortVer(T.PeerVersion) + how + ")");
                T.Send(new SshWriter(Msg.UserauthSuccess));
                return;
            }
            if (method != "none")
            {
                if (++_fails >= 6 || Hub.IsBanned(Ep?.Address)) { T.Disconnect(14, "too many authentication failures"); return; }
                Thread.Sleep(600);
            }
            T.Send(new SshWriter(Msg.UserauthFailure).Str(Methods).Bool(false));
        }
        const string Methods = "publickey,password";
        /// <summary>서명 알고리즘이 키 종류와 맞는지 (ssh-rsa 는 SHA-1 이라 받지 않음)</summary>
        static bool AlgFits(string alg, byte[] blob)
        {
            var t = new SshReader(blob).Ascii();
            return t == "ssh-rsa" ? alg == "rsa-sha2-256" || alg == "rsa-sha2-512" : alg == t && (t == "ssh-ed25519" || t.StartsWith("ecdsa-sha2-nistp"));
        }
        static string ShortVer(string v) => v == null ? "" : v.StartsWith("SSH-2.0-") ? v.Substring(8) : v;

        void OpenChannel(SshReader r)
        {
            string type = r.Ascii(); uint sender = r.U32(), win = r.U32(), max = r.U32();
            if (type != "session" || Ch.Count >= 10)
            {
                T.Send(new SshWriter(Msg.ChannelOpenFailure).U32(sender).U32(type != "session" ? 1u : 4u).Str(type != "session" ? "only session channels are supported" : "too many channels").Str(""));
                return;
            }
            var c = Ch.New();
            c.Open(sender, win, max);
            c.OnRequest = (t, want, rr) => ChannelRequest(c, t, want, rr);
            T.Send(new SshWriter(Msg.ChannelOpenConfirm).U32(sender).U32(c.Local).U32(Channel.MyWindow).U32(Channel.MyMaxPacket));
        }

        void ChannelRequest(Channel c, string type, bool want, SshReader r)
        {
            void Reply(bool ok) { if (want) T.Send(new SshWriter(ok ? Msg.ChannelSuccess : Msg.ChannelFailure).U32(c.Remote)); }
            bool busy = c.Type != "session";
            switch (type)
            {
                case "subsystem":
                    {
                        string sub = r.Ascii();
                        if (sub != "sftp" || busy) { Reply(false); return; }
                        c.Type = "sftp"; Reply(true);
                        Run(c, () => new SftpServer(c, _fs, _sess, _user.Name, Ep).Run());
                        return;
                    }
                case "exec":
                    {
                        string cmd = r.Text();
                        if (busy) { Reply(false); return; }
                        var scp = Scp.Parse(cmd);
                        if (scp == null)
                        {
                            Reply(true); c.Type = "exec";
                            c.WriteStderr("ServerNow: '" + cmd + "' — only SFTP and SCP are available on this server.\r\n");
                            c.SendExit(127); c.SendEof(); c.Close();
                            return;
                        }
                        c.Type = "scp"; Reply(true);
                        Run(c, () => scp.Run(c, _fs, _sess, _user.Name, Ep));
                        return;
                    }
                case "shell":
                    Reply(true); c.Type = "shell";
                    var msg = Encoding.UTF8.GetBytes("ServerNow " + Kit.Version + " — this server provides file transfer only (SFTP / SCP).\r\nConnect with: sftp " + (Servers.Ssh.Port != 22 ? "-P " + Servers.Ssh.Port + " " : "") + _user.Name + "@" + Net.LocalName() + "\r\n");
                    try { c.Write(msg, 0, msg.Length); } catch { }
                    c.SendExit(1); c.SendEof(); c.Close();
                    return;
                case "env": case "pty-req": case "window-change": case "signal":
                    Reply(type == "env" || type == "window-change"); return;
                default: Reply(false); return;
            }
        }

        void Run(Channel c, Action body)
        {
            new Thread(() =>
            {
                int code = 0;
                try { body(); }
                catch (Exception ex) when (ex is IOException || ex is EndOfStreamException || ex is ObjectDisposedException) { code = 1; }
                catch (Exception ex) { code = 1; Transport.Log(c.Type + " 오류: " + ex); }
                if (!c.Closed && !T.IsClosed) { c.SendExit(code); c.SendEof(); c.Close(); }
            }) { IsBackground = true, Name = c.Type }.Start();
        }
    }
}
