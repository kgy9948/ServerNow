// SFTP 클라이언트: 자체 SSH (NowNet.Ssh.Transport 클라이언트 역할) + SFTP v3, 요청을 여러 개 미리 보내 빠르게
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NowKit;
using NowNet.Ssh;

namespace ClientNow
{
    sealed class SshClient : IDisposable
    {
        public Transport T;
        public ChannelTable Ch;
        readonly BlockingCollection<byte[]> _q = new BlockingCollection<byte[]>();
        readonly ManualResetEventSlim _kex = new ManualResetEventSlim();
        public string Host; public int Port;
        public string Banner;

        public string AuthInfo = "";
        public static SshClient Connect(string host, int port, string user, string password, string keyFile = null)
        {
            var c = new SshClient { Host = host, Port = port };
            var sock = Remotes.Dial(host, port);
            var t = new Transport(sock, false) { MyVersion = "SSH-2.0-ClientNow_" + Kit.Version };
            c.T = t; c.Ch = new ChannelTable(t);
            t.VerifyHost = blob => Trust.Check("ssh", host, port, HostKey.KeyType(blob) + " " + HostKey.Fingerprint(blob));
            t.OnKexDone = () => c._kex.Set();
            t.OnMessage = c.OnMessage;
            t.Closed += () => { c._kex.Set(); c._q.Add(null); };
            try
            {
                sock.ReceiveTimeout = Remotes.ConnectTimeout;
                t.Start();
                sock.ReceiveTimeout = 0;
                if (!c._kex.Wait(Remotes.ConnectTimeout) || t.IsClosed) throw new RemoteException(I18n.T("SSH 키 교환 실패 (서버 키를 받아들이지 않았거나 지원하지 않는 서버)"));
                t.Send(new SshWriter(Msg.ServiceRequest).Str("ssh-userauth"));
                c.Wait(m => m == Msg.ServiceAccept);
                c.Auth(user, password, keyFile);
                return c;
            }
            catch { c.Dispose(); throw; }
        }

        void OnMessage(byte[] p)
        {
            if (Ch.Dispatch(p)) return;
            byte m = p[0];
            if (m == Msg.GlobalRequest) { var r = new SshReader(p, 1); r.Ascii(); if (r.Bool()) T.Send(new SshWriter(Msg.RequestFailure)); return; }
            if (m == Msg.ExtInfo || m == Msg.Ignore || m == Msg.Debug) return;
            if (m == Msg.UserauthBanner) { var r = new SshReader(p, 1); Banner = r.Text(); return; }
            _q.Add(p);
        }

        /// <summary>조건에 맞는 메시지를 기다림 (그 밖의 것은 버림)</summary>
        public byte[] Wait(Func<byte, bool> want, int timeout = -1)
        {
            var until = DateTime.UtcNow.AddMilliseconds(timeout < 0 ? Remotes.ConnectTimeout * 2 : timeout);
            while (true)
            {
                var left = (int)(until - DateTime.UtcNow).TotalMilliseconds;
                if (left <= 0 || !_q.TryTake(out var p, left)) throw new RemoteException(I18n.T("서버 응답 시간 초과"));
                if (p == null) { _q.Add(null); throw new RemoteException(I18n.T("서버가 연결을 끊었습니다.")); }
                if (want(p[0])) return p;
            }
        }

        void Auth(string user, string password, string keyFile)
        {
            // 0) 공개 키 (지정한 키 파일, 없으면 ssh-agent · ~/.ssh 기본 키)  1) password  2) keyboard-interactive (PAM 쓰는 리눅스 서버)
            List<SshKey> keys;
            try { keys = SshKeys.For(keyFile); } catch (RemoteException) when (!string.IsNullOrEmpty(password)) { keys = new List<SshKey>(); }
            int tries = 0;
            foreach (var k in keys)
            {
                if (++tries > 8) break;   // 서버 MaxAuthTries(보통 6) 안에서 비밀번호 한 번은 남김
                var alg = k.Alg;
                // 먼저 서명 없이 "이 키 받나요?" (틀린 키가 실패 횟수로 세지지 않고, ssh-agent 도 받는 키에만 서명)
                T.Send(new SshWriter(Msg.UserauthRequest).Str(user).Str("ssh-connection").Str("publickey").Bool(false).Str(alg).Str(k.Blob));
                var pr = Wait(m => m == Msg.UserauthPkOk || m == Msg.UserauthFailure);
                if (pr[0] != Msg.UserauthPkOk) { if (!new SshReader(pr, 1).Ascii().Split(',').Contains("publickey")) break; continue; }
                byte[] sig;
                var data = new SshWriter().Str(T.SessionId).Byte(Msg.UserauthRequest).Str(user).Str("ssh-connection").Str("publickey").Bool(true).Str(alg).Str(k.Blob).ToArray();
                try { sig = k.Sign(alg, data); } catch { continue; }
                T.Send(new SshWriter(Msg.UserauthRequest).Str(user).Str("ssh-connection").Str("publickey").Bool(true).Str(alg).Str(k.Blob).Str(sig));
                var kp = Wait(m => m == Msg.UserauthSuccess || m == Msg.UserauthFailure);
                if (kp[0] == Msg.UserauthSuccess) { AuthInfo = HostKey.KeyType(k.Blob) + " " + k.Source; return; }
                var meths = new SshReader(kp, 1).Ascii().Split(',');
                if (!meths.Contains("publickey")) break;
            }
            if (string.IsNullOrEmpty(password) && keys.Count > 0)
                throw new RemoteException(I18n.T("로그인 실패: 서버가 공개 키를 받지 않았습니다.") + " (" + string.Join(", ", keys.Take(5).Select(k => HostKey.KeyType(k.Blob) + " " + k.Source)) + ")");
            T.Send(new SshWriter(Msg.UserauthRequest).Str(user).Str("ssh-connection").Str("password").Bool(false).Str(password));
            var p = Wait(m => m == Msg.UserauthSuccess || m == Msg.UserauthFailure || m == 60);
            if (p[0] == Msg.UserauthSuccess) return;
            var methods = p[0] == Msg.UserauthFailure ? new SshReader(p, 1).Ascii().Split(',') : new string[0];
            if (methods.Contains("keyboard-interactive"))
            {
                T.Send(new SshWriter(Msg.UserauthRequest).Str(user).Str("ssh-connection").Str("keyboard-interactive").Str("").Str(""));
                for (int round = 0; round < 5; round++)
                {
                    p = Wait(m => m == Msg.UserauthSuccess || m == Msg.UserauthFailure || m == 60);
                    if (p[0] == Msg.UserauthSuccess) return;
                    if (p[0] == Msg.UserauthFailure) break;
                    var r = new SshReader(p, 1); r.Text(); r.Text(); r.Ascii();
                    uint n = r.U32();
                    var w = new SshWriter(61).U32(n);
                    for (int i = 0; i < n; i++) { r.Text(); r.Bool(); w.Str(password); }
                    T.Send(w);
                }
            }
            throw new RemoteException(I18n.T("로그인 실패: 사용자 이름 또는 비밀번호가 틀렸습니다.") + (methods.Length > 0 && !methods.Contains("password") && !methods.Contains("keyboard-interactive") ? " (" + I18n.F("서버가 허용하는 방식: {0}", string.Join(", ", methods)) + ")" : ""));
        }

        public Channel OpenSession()
        {
            var c = Ch.New();
            T.Send(new SshWriter(Msg.ChannelOpen).Str("session").U32(c.Local).U32(Channel.MyWindow).U32(Channel.MyMaxPacket));
            var p = Wait(m => m == Msg.ChannelOpenConfirm || m == Msg.ChannelOpenFailure);
            var r = new SshReader(p, 1);
            if (p[0] == Msg.ChannelOpenFailure) throw new RemoteException(I18n.T("서버가 채널을 열어 주지 않았습니다."));
            r.U32(); uint sender = r.U32(), win = r.U32(), max = r.U32();
            c.Open(sender, win, max);
            return c;
        }

        public bool Request(Channel c, string type, Action<SshWriter> args)
        {
            c.SendRequest(type, true, args);
            var p = Wait(m => m == Msg.ChannelSuccess || m == Msg.ChannelFailure);
            return p[0] == Msg.ChannelSuccess;
        }

        public void Dispose() { try { T?.Disconnect(11, "bye"); } catch { } }
    }

    sealed class SftpRemote : IRemote
    {
        const byte INIT = 1, VERSION = 2, OPEN = 3, CLOSE = 4, READ = 5, WRITE = 6, LSTAT = 7, FSTAT = 8, SETSTAT = 9, OPENDIR = 11, READDIR = 12,
            REMOVE = 13, MKDIR = 14, RMDIR = 15, REALPATH = 16, STAT = 17, RENAME = 18, STATUS = 101, HANDLE = 102, DATA = 103, NAME = 104, ATTRS = 105, EXTENDED = 200, EXTENDED_REPLY = 201;

        SshClient _ssh; Channel _c; uint _id;
        string _host, _user, _pw, _key; int _port;
        int _chunk = 32 * 1024;
        readonly HashSet<string> _ext = new HashSet<string>();
        public string Proto => "SFTP";
        public string Home { get; private set; } = "/";
        public bool Alive => _ssh != null && !_ssh.T.IsClosed && !_c.Closed;

        public static SftpRemote Connect(string host, int port, string user, string pw, string keyFile = null)
        {
            var r = new SftpRemote { _host = host, _port = port, _user = user, _pw = pw, _key = keyFile };
            r.Open();
            return r;
        }
        public IRemote Clone() => Connect(_host, _port, _user, _pw, _key);

        void Open()
        {
            _ssh = SshClient.Connect(_host, _port, _user, _pw, _key);
            _c = _ssh.OpenSession();
            if (!_ssh.Request(_c, "subsystem", w => w.Str("sftp"))) throw new RemoteException(I18n.T("서버에서 SFTP 를 쓸 수 없습니다."));
            Send(new SshWriter(INIT).U32(3));
            var (t, r) = RecvRaw();
            if (t != VERSION) throw new RemoteException("SFTP: bad version reply");
            r.U32();
            while (r.Left > 0) { _ext.Add(r.Ascii()); r.Str(); }
            if (_ext.Contains("limits@openssh.com"))
            {
                try
                {
                    var id = SendId(EXTENDED, w => w.Str("limits@openssh.com"));
                    var (tt, rr) = Recv(id);
                    if (tt == EXTENDED_REPLY) { rr.U64(); var maxRead = rr.U64(); var maxWrite = rr.U64(); var m = Math.Min(maxRead, maxWrite); if (m >= 4096) _chunk = (int)Math.Min(m, 255 * 1024); }
                }
                catch { }
            }
            else _chunk = 32 * 1024;
            try { Home = RealPath("."); } catch { Home = "/"; }
        }

        // ───── 패킷 ─────
        void Send(SshWriter w)
        {
            var b = w.ToArray();
            var p = new byte[4 + b.Length];
            p[0] = (byte)(b.Length >> 24); p[1] = (byte)(b.Length >> 16); p[2] = (byte)(b.Length >> 8); p[3] = (byte)b.Length;
            Buffer.BlockCopy(b, 0, p, 4, b.Length);
            _c.Write(p, 0, p.Length);
        }
        uint SendId(byte type, Action<SshWriter> body) { var id = ++_id; var w = new SshWriter(type).U32(id); body(w); Send(w); return id; }
        (byte, SshReader) RecvRaw()
        {
            var h = new byte[4]; _c.ReadExactly(h, 0, 4);
            int len = h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3];
            if (len < 1 || len > 1 << 24) throw new RemoteException("SFTP: bad packet");
            var b = new byte[len]; _c.ReadExactly(b, 0, len);
            var r = new SshReader(b);
            return (r.Byte(), r);
        }
        readonly Dictionary<uint, (byte, SshReader)> _early = new Dictionary<uint, (byte, SshReader)>();
        (byte, SshReader) Recv(uint id)
        {
            if (_early.TryGetValue(id, out var e)) { _early.Remove(id); return e; }
            while (true)
            {
                var (t, r) = RecvRaw();
                uint rid = r.U32();
                if (rid == id) return (t, r);
                _early[rid] = (t, r);
            }
        }
        static RemoteException StatusError(SshReader r)
        {
            uint code = r.U32(); string msg = ""; try { msg = r.Text(); } catch { }
            return new RemoteException(code == 2 ? I18n.T("파일이나 폴더가 없습니다.") : code == 3 ? I18n.T("권한이 없습니다.") + (msg.Length > 0 && msg != "Permission denied" ? " (" + msg + ")" : "") : msg.Length > 0 ? msg : "SFTP error " + code);
        }
        void Ok(uint id)
        {
            var (t, r) = Recv(id);
            if (t != STATUS) throw new RemoteException("SFTP: unexpected reply");
            var save = r.Pos; uint code = r.U32();
            if (code != 0) { throw StatusError(new SshReader(r.Raw, save)); }
        }

        string RealPath(string p)
        {
            var id = SendId(REALPATH, w => w.Str(p));
            var (t, r) = Recv(id);
            if (t == STATUS) throw StatusError(r);
            r.U32(); return r.Text();
        }

        static RItem ReadAttrs(SshReader r, string name)
        {
            var it = new RItem { Name = name, MTime = DateTime.MinValue };
            uint f = r.U32();
            if ((f & 1) != 0) it.Size = (long)r.U64();
            if ((f & 2) != 0) { r.U32(); r.U32(); }
            if ((f & 4) != 0) { uint perm = r.U32(); it.IsDir = (perm & 0xF000) == 0x4000; it.ReadOnly = (perm & 0x80) == 0; }
            if ((f & 8) != 0) { r.U32(); it.MTime = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(r.U32()); }
            if ((f & 0x80000000) != 0) { uint n = r.U32(); for (int i = 0; i < n; i++) { r.Str(); r.Str(); } }
            return it;
        }

        // ───── IRemote ─────
        public List<RItem> List(string path)
        {
            var id = SendId(OPENDIR, w => w.Str(path));
            var (t, r) = Recv(id);
            if (t == STATUS) throw StatusError(r);
            var h = r.Str();
            var res = new List<RItem>();
            var links = new List<RItem>();
            try
            {
                while (true)
                {
                    id = SendId(READDIR, w => w.Str(h));
                    (t, r) = Recv(id);
                    if (t == STATUS) { var save = r.Pos; if (r.U32() == 1) break; throw StatusError(new SshReader(r.Raw, save)); }
                    uint n = r.U32();
                    for (int i = 0; i < n; i++)
                    {
                        var name = r.Text(); var longname = r.Text();
                        var it = ReadAttrs(r, name);
                        if (name == "." || name == "..") continue;
                        res.Add(it);
                        if (longname.StartsWith("l")) links.Add(it);
                    }
                }
            }
            finally { try { Ok(SendId(CLOSE, w => w.Str(h))); } catch { } }
            // 심볼릭 링크는 따라가서 폴더인지 확인
            foreach (var l in links) { try { var s = Stat(RPath.Join(path, l.Name)); if (s != null) { l.IsDir = s.IsDir; l.Size = s.Size; } } catch { } }
            return res;
        }

        public RItem Stat(string path)
        {
            var id = SendId(STAT, w => w.Str(path));
            var (t, r) = Recv(id);
            if (t == STATUS) { var save = r.Pos; if (r.U32() == 2) return null; throw StatusError(new SshReader(r.Raw, save)); }
            return ReadAttrs(r, RPath.Name(path));
        }

        byte[] OpenFile(string path, uint flags)
        {
            var id = SendId(OPEN, w => w.Str(path).U32(flags).U32(0));
            var (t, r) = Recv(id);
            if (t == STATUS) throw StatusError(r);
            return r.Str();
        }

        public void Download(string path, Stream dst, long offset, Action<long> progress, CancellationToken ct)
        {
            var h = OpenFile(path, 1);
            try
            {
                const int Window = 48;
                var pending = new Queue<(uint id, long off)>();
                long next = offset; bool eof = false;
                while (!eof || pending.Count > 0)
                {
                    while (!eof && pending.Count < Window)
                    {
                        long o = next;
                        pending.Enqueue((SendId(READ, w => w.Str(h).U64((ulong)o).U32((uint)_chunk)), o));
                        next += _chunk;
                    }
                    ct.ThrowIfCancellationRequested();
                    var (id, off) = pending.Dequeue();
                    var (t, r) = Recv(id);
                    if (t == STATUS)
                    {
                        var save = r.Pos;
                        if (r.U32() == 1) { eof = true; continue; }
                        throw StatusError(new SshReader(r.Raw, save));
                    }
                    var (doff, dlen) = r.StrRef();
                    dst.Write(r.Raw, doff, dlen);
                    progress?.Invoke(dlen);
                    if (dlen < _chunk)
                    {
                        // 짧게 왔음: 나머지를 이어서 요청 (끝이 아니면) — 미리 보낸 요청은 무효라 버리고 다시
                        long got = off + dlen;
                        while (pending.Count > 0) { var (pid, _) = pending.Dequeue(); Recv(pid); }
                        next = got;
                        var st = Stat(path);
                        if (st == null || got >= st.Size) eof = true;
                    }
                }
            }
            finally { try { Ok(SendId(CLOSE, w => w.Str(h))); } catch { } }
        }

        public void Upload(Stream src, string path, long offset, long total, DateTime? mtimeUtc, Action<long> progress, CancellationToken ct)
        {
            var h = OpenFile(path, offset > 0 ? 2u | 8u : 2u | 8u | 0x10u);
            try
            {
                const int Window = 48;
                var pending = new Queue<uint>();
                var buf = new byte[_chunk];
                long off = offset;
                while (true)
                {
                    ct.ThrowIfCancellationRequested();
                    int n = 0;
                    while (n < buf.Length) { int k = src.Read(buf, n, buf.Length - n); if (k <= 0) break; n += k; }
                    if (n == 0) break;
                    long o = off; int len = n;
                    pending.Enqueue(SendId(WRITE, w => w.Str(h).U64((ulong)o).Str(buf, 0, len)));
                    off += n;
                    progress?.Invoke(n);
                    if (pending.Count >= Window) Ok(pending.Dequeue());
                }
                while (pending.Count > 0) Ok(pending.Dequeue());
            }
            finally { try { Ok(SendId(CLOSE, w => w.Str(h))); } catch { } }
            if (mtimeUtc.HasValue)
            {
                uint t = (uint)Math.Max(0, (mtimeUtc.Value - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds);
                try { Ok(SendId(SETSTAT, w => w.Str(path).U32(8).U32(t).U32(t))); } catch { }
            }
        }

        public void Mkdir(string path) => Ok(SendId(MKDIR, w => w.Str(path).U32(0)));
        public void Delete(string path, bool isDir) => Ok(SendId(isDir ? RMDIR : REMOVE, w => w.Str(path)));
        public void Rename(string from, string to)
        {
            if (_ext.Contains("posix-rename@openssh.com")) Ok(SendId(EXTENDED, w => w.Str("posix-rename@openssh.com").Str(from).Str(to)));
            else Ok(SendId(RENAME, w => w.Str(from).Str(to)));
        }

        public void Dispose() { try { _c?.Close(); } catch { } _ssh?.Dispose(); }
    }
}
