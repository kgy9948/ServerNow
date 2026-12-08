// SSH 채널 (RFC 4254 5절): 창(window) 흐름 제어 · 받은 데이터 파이프 · Stream 래퍼
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace NowNet.Ssh
{
    public sealed class Channel
    {
        public const uint MyWindow = 4u << 20, MyMaxPacket = 128 * 1024;
        public readonly Transport T;
        public readonly uint Local;
        public uint Remote;
        public string Type = "session";
        long _rwin; uint _rmax = 32768;
        readonly object _wl = new object(), _rl = new object();
        readonly Queue<(byte[] b, int off, int len)> _q = new Queue<(byte[], int, int)>();
        int _qoff;
        long _consumed;
        bool _eof, _closedIn, _closeSent, _eofSent;
        public bool Closed => _closedIn;
        public event Action OnClosed;
        public int? ExitStatus;
        public Action<string, bool, SshReader> OnRequest;   // (type, wantReply, 나머지) → 서버/클라이언트가 처리

        public Channel(Transport t, uint local) { T = t; Local = local; }

        public void Open(uint remote, uint window, uint maxPacket)
        {
            Remote = remote; _rwin = window; _rmax = Math.Max(1024, Math.Min(maxPacket, 256 * 1024));
        }

        // ───── 읽기 스레드가 부름 ─────
        public void OnData(byte[] p, int off, int len)
        {
            lock (_rl)
            {
                if (_eof || _closedIn) return;
                if (len > 0) _q.Enqueue((p, off, len));
                Monitor.PulseAll(_rl);
            }
        }
        public void OnAdjust(uint n) { lock (_wl) { _rwin += n; Monitor.PulseAll(_wl); } }
        public void OnEof() { lock (_rl) { _eof = true; Monitor.PulseAll(_rl); } }
        public void OnClose()
        {
            lock (_rl) { _eof = true; _closedIn = true; Monitor.PulseAll(_rl); }
            lock (_wl) Monitor.PulseAll(_wl);
            Close();
            try { OnClosed?.Invoke(); } catch { }
        }

        // ───── 읽기 (블록) ─────
        /// <summary>0 이면 EOF</summary>
        public int Read(byte[] b, int off, int n)
        {
            int got = 0;
            lock (_rl)
            {
                while (_q.Count == 0 && !_eof && !T.IsClosed) Monitor.Wait(_rl, 1000);
                while (got < n && _q.Count > 0)
                {
                    var s = _q.Peek();
                    int k = Math.Min(n - got, s.len - _qoff);
                    Buffer.BlockCopy(s.b, s.off + _qoff, b, off + got, k);
                    got += k; _qoff += k;
                    if (_qoff == s.len) { _q.Dequeue(); _qoff = 0; }
                }
                _consumed += got;
            }
            if (got > 0 && _consumed >= MyWindow / 2 && !_closedIn)
            {
                uint add;
                lock (_rl) { add = (uint)_consumed; _consumed = 0; }
                try { T.Send(new SshWriter(Msg.ChannelWindowAdjust).U32(Remote).U32(add)); } catch { }
            }
            return got;
        }

        public void ReadExactly(byte[] b, int off, int n)
        {
            while (n > 0) { int r = Read(b, off, n); if (r == 0) throw new EndOfStreamException(); off += r; n -= r; }
        }

        // ───── 쓰기 (상대 창이 열릴 때까지 기다림) ─────
        public void Write(byte[] b, int off, int n)
        {
            while (n > 0)
            {
                int k;
                lock (_wl)
                {
                    while (_rwin <= 0 && !_closedIn && !T.IsClosed) Monitor.Wait(_wl, 1000);
                    if (_closedIn || T.IsClosed) throw new IOException("채널이 닫힘");
                    k = (int)Math.Min(Math.Min(n, _rmax), _rwin);
                    _rwin -= k;
                }
                var p = new byte[9 + k];
                p[0] = Msg.ChannelData;
                p[1] = (byte)(Remote >> 24); p[2] = (byte)(Remote >> 16); p[3] = (byte)(Remote >> 8); p[4] = (byte)Remote;
                p[5] = (byte)(k >> 24); p[6] = (byte)(k >> 16); p[7] = (byte)(k >> 8); p[8] = (byte)k;
                Buffer.BlockCopy(b, off, p, 9, k);
                T.Send(p);
                off += k; n -= k;
            }
        }
        public void WriteStderr(string s)
        {
            var d = System.Text.Encoding.UTF8.GetBytes(s);
            try { T.Send(new SshWriter(Msg.ChannelExtendedData).U32(Remote).U32(1).Str(d)); } catch { }
        }

        public void SendRequest(string type, bool wantReply, Action<SshWriter> args = null)
        {
            var w = new SshWriter(Msg.ChannelRequest).U32(Remote).Str(type).Bool(wantReply);
            args?.Invoke(w);
            T.Send(w);
        }
        public void SendExit(int code)
        {
            try { SendRequest("exit-status", false, w => w.U32((uint)code)); } catch { }
        }
        public void SendEof()
        {
            if (_eofSent || _closeSent) return; _eofSent = true;
            try { T.Send(new SshWriter(Msg.ChannelEof).U32(Remote)); } catch { }
        }
        public void Close()
        {
            lock (_wl) { if (_closeSent) return; _closeSent = true; }
            try { if (!T.IsClosed) T.Send(new SshWriter(Msg.ChannelClose).U32(Remote)); } catch { }
        }

        public Stream AsStream() => new ChannelStream(this);

        sealed class ChannelStream : Stream
        {
            readonly Channel _c;
            public ChannelStream(Channel c) { _c = c; }
            public override bool CanRead => true; public override bool CanWrite => true; public override bool CanSeek => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override int Read(byte[] b, int o, int n) => _c.Read(b, o, n);
            public override void Write(byte[] b, int o, int n) => _c.Write(b, o, n);
            public override void Flush() { }
            public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
            public override void SetLength(long v) => throw new NotSupportedException();
        }
    }

    /// <summary>한 연결의 채널 번호 관리 + 채널 메시지 분배 (서버 · 클라이언트 공통)</summary>
    public sealed class ChannelTable
    {
        readonly Transport _t;
        readonly Dictionary<uint, Channel> _m = new Dictionary<uint, Channel>();
        uint _next;
        public ChannelTable(Transport t) { _t = t; }
        public Channel New()
        {
            lock (_m) { var c = new Channel(_t, _next++); _m[c.Local] = c; c.OnClosed += () => { lock (_m) _m.Remove(c.Local); }; return c; }
        }
        public Channel Get(uint id) { lock (_m) return _m.TryGetValue(id, out var c) ? c : null; }
        public int Count { get { lock (_m) return _m.Count; } }
        public void CloseAll() { Channel[] a; lock (_m) a = new List<Channel>(_m.Values).ToArray(); foreach (var c in a) c.OnClose(); }

        /// <summary>채널 메시지면 처리하고 true</summary>
        public bool Dispatch(byte[] p)
        {
            byte m = p[0];
            if (m < Msg.ChannelWindowAdjust || m > Msg.ChannelFailure) return false;
            var r = new SshReader(p, 1);
            var c = Get(r.U32());
            if (c == null) return true;
            switch (m)
            {
                case Msg.ChannelWindowAdjust: c.OnAdjust(r.U32()); break;
                case Msg.ChannelData: { var (o, l) = r.StrRef(); c.OnData(p, o, l); break; }
                case Msg.ChannelExtendedData: r.U32(); break;   // stderr 은 버림
                case Msg.ChannelEof: c.OnEof(); break;
                case Msg.ChannelClose: c.OnClose(); break;
                case Msg.ChannelRequest:
                    {
                        string type = r.Ascii(); bool want = r.Bool();
                        if (type == "exit-status") { c.ExitStatus = (int)r.U32(); break; }
                        if (c.OnRequest != null) c.OnRequest(type, want, r);
                        else if (want) _t.Send(new SshWriter(Msg.ChannelFailure).U32(c.Remote));
                        break;
                    }
                default: return false; // 91 · 92 · 99 · 100 은 호출자가 처리
            }
            return true;
        }
    }
}
