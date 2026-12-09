// SSH 전송 계층 (RFC 4253): 버전 교환 · KEXINIT 협상 · DH 키 교환 · NEWKEYS · 암호화 패킷 + MAC · 재키 · strict-kex
// 서버와 클라이언트 양쪽에서 씀 (ServerNow 의 SFTP/SCP 서버, ClientNow 의 SFTP 클라이언트)
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace NowNet.Ssh
{
    public sealed class Transport : IDisposable
    {
        public readonly bool IsServer;
        public string MyVersion = "SSH-2.0-NowNet_1.0", PeerVersion;
        public byte[] SessionId;
        public HostKey Key;                         // 서버: 호스트 키
        public Func<byte[], bool> VerifyHost;       // 클라이언트: 서버 키 blob → 받아들일지
        public byte[] PeerHostKey;
        public Action<byte[]> OnMessage;           // 키 교환 이외 메시지
        public Action OnKexDone;                   // 첫 키 교환 끝
        public bool PeerExtInfo;                    // 클라이언트가 ext-info-c 를 보냄
        public string Remote = "";

        readonly Socket _sock;
        readonly Stream _in, _out;
        readonly object _w = new object();
        Thread _reader;
        volatile bool _closed;

        // 현재 키
        AesCtr _encOut, _encIn; Mac _macOut, _macIn; int _blkIn = 8, _blkOut = 8, _macLenIn, _macLenOut;
        uint _seqOut, _seqIn;
        byte[] _wbuf = new byte[40 * 1024], _rbuf = new byte[40 * 1024];
        long _bytesOut, _bytesIn;
        readonly byte[] _macBuf = new byte[64];

        // 키 교환 상태
        bool _kexing, _kexSentInit, _strict, _firstKexDone, _ignoreNextKex;
        byte[] _myKexInit, _peerKexInit;
        string _kexAlg, _hostAlg, _encCS, _encSC, _macCS, _macSC;
        BigInteger _x, _e, _p;
        byte[] _xPriv, _xPub, _mlDk, _cInit;   // 클라이언트: X25519 · ML-KEM 임시 키
        Action _applyOut, _applyIn;
        readonly List<byte[]> _queued = new List<byte[]>();
        const long RekeyBytes = 8L << 30;   // 8 GB 마다 다시 키 교환

        public Transport(Socket s, bool server)
        {
            _sock = s; IsServer = server;
            s.NoDelay = true;
            s.ReceiveBufferSize = s.SendBufferSize = 1 << 20;
            var ns = new NetworkStream(s, true);
            _in = new BufferedStream(ns, 64 * 1024); _out = ns;
            try { Remote = s.RemoteEndPoint.ToString(); } catch { }
        }

        // ───────── 시작 ─────────
        /// <summary>버전 교환 후 KEXINIT 를 보내고 읽기 스레드를 시작</summary>
        public void Start()
        {
            var v = Encoding.ASCII.GetBytes(MyVersion + "\r\n");
            _out.Write(v, 0, v.Length);
            for (int lines = 0; ; lines++)
            {
                var line = ReadLine();
                if (line.StartsWith("SSH-")) { PeerVersion = line; break; }
                if (IsServer || lines > 50) throw new SshException("SSH 클라이언트가 아닙니다");
            }
            if (!PeerVersion.StartsWith("SSH-2.0-") && !PeerVersion.StartsWith("SSH-1.99-")) throw new SshException("지원하지 않는 SSH 버전: " + PeerVersion);
            lock (_w) SendKexInit();
            _reader = new Thread(ReadLoop) { IsBackground = true, Name = "ssh-read " + Remote };
            _reader.Start();
        }

        string ReadLine()
        {
            var sb = new StringBuilder();
            for (int i = 0; i < 1024; i++)
            {
                int c = _in.ReadByte();
                if (c < 0) throw new SshException("연결이 끊어짐");
                if (c == '\n') return sb.ToString().TrimEnd('\r');
                sb.Append((char)c);
            }
            throw new SshException("버전 줄이 너무 김");
        }

        // ───────── 보내기 ─────────
        static bool IsKexMsg(byte m) => m == Msg.KexInit || m == Msg.NewKeys || m == Msg.KexDhInit || m == Msg.KexDhReply || m == Msg.Disconnect;

        public void Send(byte[] payload)
        {
            lock (_w)
            {
                if (_closed) throw new IOException("연결이 닫힘");
                if (!_kexing && _firstKexDone && _bytesOut + _bytesIn > RekeyBytes) SendKexInit();
                if (_kexing && !IsKexMsg(payload[0]))
                {
                    if (Thread.CurrentThread == _reader) { _queued.Add(payload); return; }
                    while (_kexing && !_closed) Monitor.Wait(_w, 1000);
                    if (_closed) throw new IOException("연결이 닫힘");
                }
                WritePacket(payload);
            }
        }
        public void Send(SshWriter w) => Send(w.ToArray());

        void WritePacket(byte[] payload)
        {
            int blk = Math.Max(_blkOut, 8);
            int pad = blk - (5 + payload.Length) % blk; if (pad < 4) pad += blk;
            int len = 5 + payload.Length + pad;           // 길이 필드 포함 패킷 전체
            int need = 4 + len + 64;
            if (_wbuf.Length < need) _wbuf = new byte[need + 4096];
            var b = _wbuf;
            // [seq 4][len 4][padlen 1][payload][pad][mac]
            b[0] = (byte)(_seqOut >> 24); b[1] = (byte)(_seqOut >> 16); b[2] = (byte)(_seqOut >> 8); b[3] = (byte)_seqOut;
            uint pl = (uint)(len - 4);
            b[4] = (byte)(pl >> 24); b[5] = (byte)(pl >> 16); b[6] = (byte)(pl >> 8); b[7] = (byte)pl;
            b[8] = (byte)pad;
            Buffer.BlockCopy(payload, 0, b, 9, payload.Length);
            if (_encOut != null) { var r = new byte[pad]; Algo.Rand(r); Buffer.BlockCopy(r, 0, b, 9 + payload.Length, pad); }
            else Array.Clear(b, 9 + payload.Length, pad);
            int total = len;
            if (_macOut != null)
            {
                var mac = _macOut.Compute(b, 0, 4 + len);
                Buffer.BlockCopy(mac, 0, b, 4 + len, _macLenOut);
                total += _macLenOut;
            }
            _encOut?.Transform(b, 4, len);
            try { _out.Write(b, 4, total); }
            catch (Exception ex) { Kill(); throw new IOException("보내기 실패", ex); }
            _seqOut++;
            _bytesOut += len;
        }

        // ───────── 받기 ─────────
        void ReadFull(byte[] b, int off, int n)
        {
            while (n > 0)
            {
                int r = _in.Read(b, off, n);
                if (r <= 0) throw new EndOfStreamException();
                off += r; n -= r;
            }
        }

        byte[] ReadPacket()
        {
            int blk = Math.Max(_blkIn, 8);
            var b = _rbuf;
            ReadFull(b, 4, blk);
            _encIn?.Transform(b, 4, blk);
            uint pl = (uint)(b[4] << 24 | b[5] << 16 | b[6] << 8 | b[7]);
            if (pl < 5 || pl > 512 * 1024 || (pl + 4) % blk != 0) throw new SshException("잘못된 패킷 길이", 2);
            int len = (int)pl + 4;
            if (b.Length < 4 + len + 64) { var nb = new byte[4 + len + 64 + 4096]; Buffer.BlockCopy(b, 4, nb, 4, blk); _rbuf = b = nb; }
            ReadFull(b, 4 + blk, len - blk);
            _encIn?.Transform(b, 4 + blk, len - blk);
            if (_macIn != null)
            {
                b[0] = (byte)(_seqIn >> 24); b[1] = (byte)(_seqIn >> 16); b[2] = (byte)(_seqIn >> 8); b[3] = (byte)_seqIn;
                var mac = _macBuf;
                ReadFull(mac, 0, _macLenIn);
                var calc = _macIn.Compute(b, 0, 4 + len);
                int diff = 0; for (int i = 0; i < _macLenIn; i++) diff |= mac[i] ^ calc[i];
                if (diff != 0) throw new SshException("MAC 불일치 (데이터 변조 또는 손상)", 2);
            }
            _seqIn++;
            _bytesIn += len;
            int padLen = b[8];
            int n = len - 5 - padLen;
            if (n < 1) throw new SshException("잘못된 패딩");
            var payload = new byte[n];
            Buffer.BlockCopy(b, 9, payload, 0, n);
            return payload;
        }

        void ReadLoop()
        {
            try
            {
                while (!_closed)
                {
                    var p = ReadPacket();
                    byte m = p[0];
                    if (_ignoreNextKex && (m == Msg.KexDhInit || m == Msg.KexDhReply)) { _ignoreNextKex = false; continue; }
                    switch (m)
                    {
                        case Msg.KexInit: OnKexInit(p); break;
                        case Msg.KexDhInit: if (!IsServer) throw new SshException("예상치 못한 KEXDH_INIT"); OnDhInit(p); break;
                        case Msg.KexDhReply: if (IsServer) throw new SshException("예상치 못한 KEXDH_REPLY"); OnDhReply(p); break;
                        case Msg.NewKeys: OnNewKeys(); break;
                        case Msg.Disconnect:
                            { var r = new SshReader(p, 1); r.U32(); Kill(); return; }
                        case Msg.Ignore: case Msg.Debug: case Msg.Unimplemented:
                            if (_strict && !_firstKexDone) throw new SshException("strict-kex 위반");
                            break;
                        default:
                            if (!_firstKexDone || _peerKexInit != null) throw new SshException("키 교환 중 예상치 못한 메시지 " + m);
                            if (m >= 20 && m <= 49) throw new SshException("예상치 못한 전송 계층 메시지 " + m);
                            OnMessage?.Invoke(p);
                            break;
                    }
                }
            }
            catch (Exception ex) when (ex is SshException se) { TryDisconnect(se.Reason, se.Message); Log("ssh " + Remote + ": " + se.Message); }
            catch (Exception ex) { if (!_closed) Log("ssh " + Remote + ": " + ex.GetType().Name + " " + ex.Message); }
            finally { Kill(); }
        }

        public static Action<string> Log = s => { };

        // ───────── 키 교환 ─────────
        void SendKexInit()
        {
            var cookie = new byte[16]; Algo.Rand(cookie);
            string kex = string.Join(",", Algo.Kex) + (IsServer ? ",kex-strict-s-v00@openssh.com" : ",ext-info-c,kex-strict-c-v00@openssh.com");
            var w = new SshWriter(Msg.KexInit).Bytes(cookie)
                .Str(kex).Str(string.Join(",", IsServer ? Algo.HostKey : Algo.HostKeyClient))
                .Str(string.Join(",", Algo.Cipher)).Str(string.Join(",", Algo.Cipher))
                .Str(string.Join(",", Algo.Mac)).Str(string.Join(",", Algo.Mac))
                .Str("none").Str("none").Str("").Str("").Bool(false).U32(0);
            _myKexInit = w.ToArray();
            _kexing = true; _kexSentInit = true;
            WritePacket(_myKexInit);
        }

        void OnKexInit(byte[] p)
        {
            if (_peerKexInit != null) throw new SshException("중복 KEXINIT");
            _peerKexInit = p;
            if (!_firstKexDone && _seqIn != 1 && IsStrictPeer(p)) throw new SshException("strict-kex: 첫 패킷이 KEXINIT 가 아님");
            lock (_w) if (!_kexing || !_kexSentInit) SendKexInit();
            var r = new SshReader(p, 17);
            string kex = r.Ascii(), host = r.Ascii(), encCS = r.Ascii(), encSC = r.Ascii(), macCS = r.Ascii(), macSC = r.Ascii(), compCS = r.Ascii(), compSC = r.Ascii();
            r.Ascii(); r.Ascii(); bool follows = r.Bool();
            if (!_firstKexDone)
            {
                _strict = IsStrictPeer(p);
                if (IsServer) PeerExtInfo = kex.Split(',').Contains("ext-info-c");
            }
            string myKex = string.Join(",", Algo.Kex), myHost = string.Join(",", IsServer ? Algo.HostKey : Algo.HostKeyClient), myEnc = string.Join(",", Algo.Cipher), myMac = string.Join(",", Algo.Mac);
            // 협상은 늘 "클라이언트 목록 순서"
            string C(string peer, string mine) => IsServer ? Algo.Pick(peer, mine) : Algo.Pick(mine, peer);
            _kexAlg = C(kex, myKex); _hostAlg = C(host, myHost);
            _encCS = C(encCS, myEnc); _encSC = C(encSC, myEnc); _macCS = C(macCS, myMac); _macSC = C(macSC, myMac);
            string comp1 = C(compCS, "none"), comp2 = C(compSC, "none");
            if (_kexAlg == null) throw new SshException("공통 키 교환 알고리즘 없음 (상대: " + kex + ")", 3);
            if (_hostAlg == null) throw new SshException("공통 호스트 키 알고리즘 없음 (상대: " + host + ")", 3);
            if (_encCS == null || _encSC == null) throw new SshException("공통 암호 알고리즘 없음", 3);
            if (_macCS == null || _macSC == null) throw new SshException("공통 MAC 알고리즘 없음", 3);
            if (comp1 == null || comp2 == null) throw new SshException("압축 협상 실패", 3);
            if (follows)
            {
                // 상대가 추측한 첫 알고리즘이 틀렸으면 다음 키 교환 패킷은 버림
                string guessK = kex.Split(',')[0], guessH = host.Split(',')[0];
                if (guessK != _kexAlg || guessH != _hostAlg) _ignoreNextKex = true;
            }
            if (Algo.IsDh(_kexAlg)) _p = Algo.Prime(_kexAlg);
            if (!IsServer)
            {
                byte[] init;
                if (Algo.IsDh(_kexAlg))
                {
                    _x = Algo.RandomExponent(512) + 2;
                    _e = BigInteger.ModPow(2, _x, _p);
                    init = new SshWriter(Msg.KexDhInit).Mpint(_e).ToArray();
                }
                else
                {
                    (_xPriv, _xPub) = X25519.KeyPair();
                    if (Algo.IsMlKem(_kexAlg)) { var (ek, dk) = MlKem768.KeyGen(); _mlDk = dk; _cInit = Cat(ek, _xPub); }
                    else _cInit = _xPub;
                    init = new SshWriter(Msg.KexDhInit).Str(_cInit).ToArray();
                }
                lock (_w) WritePacket(init);
            }
        }
        bool IsStrictPeer(byte[] kexinit)
        {
            var r = new SshReader(kexinit, 17);
            var l = r.Ascii().Split(',');
            return l.Contains(IsServer ? "kex-strict-c-v00@openssh.com" : "kex-strict-s-v00@openssh.com");
        }

        static byte[] Cat(byte[] a, byte[] b) { var r = new byte[a.Length + b.Length]; Buffer.BlockCopy(a, 0, r, 0, a.Length); Buffer.BlockCopy(b, 0, r, a.Length, b.Length); return r; }

        /// <summary>H = HASH(V_C ‖ V_S ‖ I_C ‖ I_S ‖ K_S ‖ (e ‖ f | Q_C ‖ Q_S) ‖ K) — kEnc 는 이미 부호화된 K (mpint 또는 string)</summary>
        byte[] ExchangeHash(byte[] ks, Action<SshWriter> pubs, byte[] kEnc)
        {
            string vc = IsServer ? PeerVersion : MyVersion, vs = IsServer ? MyVersion : PeerVersion;
            byte[] ic = IsServer ? _peerKexInit : _myKexInit, iS = IsServer ? _myKexInit : _peerKexInit;
            var w = new SshWriter().Str(vc).Str(vs).Str(ic).Str(iS).Str(ks);
            pubs(w);
            var data = w.Bytes(kEnc).ToArray();
            using (var h = Algo.KexHash(_kexAlg)) return h.ComputeHash(data);
        }

        /// <summary>서버: 클라이언트 공개 값 → (서버 공개 값, 부호화된 K)</summary>
        (byte[] sPub, byte[] kEnc) ServerKem(byte[] cInit)
        {
            var (sp, spub) = X25519.KeyPair();
            if (Algo.IsMlKem(_kexAlg))
            {
                if (cInit.Length != MlKem768.EkSize + 32) throw new SshException("잘못된 ML-KEM 공개 값");
                var ek = new byte[MlKem768.EkSize]; Buffer.BlockCopy(cInit, 0, ek, 0, ek.Length);
                var cx = new byte[32]; Buffer.BlockCopy(cInit, ek.Length, cx, 0, 32);
                var (kpq, ct) = MlKem768.Encaps(ek);
                var kcl = X25519.Shared(sp, cx);
                byte[] k; using (var h = SHA256.Create()) k = h.ComputeHash(Cat(kpq, kcl));
                return (Cat(ct, spub), new SshWriter().Str(k).ToArray());
            }
            var shared = X25519.Shared(sp, cInit);
            return (spub, new SshWriter().Mpint(shared).ToArray());
        }

        /// <summary>클라이언트: 서버 응답 값 → 부호화된 K</summary>
        byte[] ClientKem(byte[] sReply)
        {
            if (Algo.IsMlKem(_kexAlg))
            {
                if (sReply.Length != MlKem768.CtSize + 32) throw new SshException("잘못된 ML-KEM 응답");
                var ct = new byte[MlKem768.CtSize]; Buffer.BlockCopy(sReply, 0, ct, 0, ct.Length);
                var sx = new byte[32]; Buffer.BlockCopy(sReply, ct.Length, sx, 0, 32);
                var kpq = MlKem768.Decaps(_mlDk, ct);
                var kcl = X25519.Shared(_xPriv, sx);
                byte[] k; using (var h = SHA256.Create()) k = h.ComputeHash(Cat(kpq, kcl));
                return new SshWriter().Str(k).ToArray();
            }
            return new SshWriter().Mpint(X25519.Shared(_xPriv, sReply)).ToArray();
        }

        void OnDhInit(byte[] p)
        {
            if (_kexAlg == null) throw new SshException("KEXINIT 전 KEXDH_INIT");
            byte[] h, kEnc; SshWriter reply;
            if (Algo.IsDh(_kexAlg))
            {
                var e = new SshReader(p, 1).Mpint();
                if (e <= 1 || e >= _p - 1) throw new SshException("잘못된 DH 값");
                var y = Algo.RandomExponent(512) + 2;
                var f = BigInteger.ModPow(2, y, _p);
                var k = BigInteger.ModPow(e, y, _p);
                if (k <= 1 || k >= _p - 1) throw new SshException("잘못된 공유 비밀");
                kEnc = new SshWriter().Mpint(k).ToArray();
                h = ExchangeHash(Key.Blob, w => w.Mpint(e).Mpint(f), kEnc);
                reply = new SshWriter(Msg.KexDhReply).Str(Key.Blob).Mpint(f);
            }
            else
            {
                var cInit = new SshReader(p, 1).Str();
                var (sPub, ke) = ServerKem(cInit);
                kEnc = ke;
                h = ExchangeHash(Key.Blob, w => w.Str(cInit).Str(sPub), kEnc);
                reply = new SshWriter(Msg.KexDhReply).Str(Key.Blob).Str(sPub);
            }
            if (SessionId == null) SessionId = h;
            var sig = Key.Sign(_hostAlg, h);
            lock (_w)
            {
                WritePacket(reply.Str(sig).ToArray());
                Derive(kEnc, h);
                SendNewKeys();
            }
        }

        void OnDhReply(byte[] p)
        {
            if (_kexAlg == null) throw new SshException("KEXINIT 전 KEXDH_REPLY");
            var r = new SshReader(p, 1);
            var ks = r.Str();
            byte[] h, kEnc;
            if (Algo.IsDh(_kexAlg))
            {
                var f = r.Mpint();
                if (f <= 1 || f >= _p - 1) throw new SshException("잘못된 DH 값");
                var k = BigInteger.ModPow(f, _x, _p);
                kEnc = new SshWriter().Mpint(k).ToArray();
                h = ExchangeHash(ks, w => w.Mpint(_e).Mpint(f), kEnc);
            }
            else
            {
                var sReply = r.Str();
                kEnc = ClientKem(sReply);
                h = ExchangeHash(ks, w => w.Str(_cInit).Str(sReply), kEnc);
            }
            var sig = r.Str();
            if (!HostKey.Verify(ks, sig, h)) throw new SshException("서버 서명이 올바르지 않음", 3);
            if (PeerHostKey != null && !ks.SequenceEqual(PeerHostKey)) throw new SshException("재키 중 서버 키가 바뀜", 3);
            if (PeerHostKey == null)
            {
                PeerHostKey = ks;
                if (VerifyHost != null && !VerifyHost(ks)) throw new SshException("서버 키를 신뢰하지 않음", 3);
            }
            if (SessionId == null) SessionId = h;
            lock (_w) { Derive(kEnc, h); SendNewKeys(); }
        }

        void Derive(byte[] kb, byte[] h)
        {
            byte[] D(char x, int need)
            {
                using (var hs = Algo.KexHash(_kexAlg))
                {
                    var outp = hs.ComputeHash(new SshWriter().Bytes(kb).Bytes(h).Byte((byte)x).Bytes(SessionId).ToArray()).ToList();
                    while (outp.Count < need) outp.AddRange(hs.ComputeHash(new SshWriter().Bytes(kb).Bytes(h).Bytes(outp.ToArray()).ToArray()));
                    return outp.Take(need).ToArray();
                }
            }
            string encOut = IsServer ? _encSC : _encCS, encIn = IsServer ? _encCS : _encSC;
            string macOut = IsServer ? _macSC : _macCS, macIn = IsServer ? _macCS : _macSC;
            var ivCS = D('A', 16); var ivSC = D('B', 16);
            var kCS = D('C', Algo.KeyLen(_encCS)); var kSC = D('D', Algo.KeyLen(_encSC));
            var mCS = D('E', Algo.MacKeyLen(_macCS)); var mSC = D('F', Algo.MacKeyLen(_macSC));
            byte[] ivO = IsServer ? ivSC : ivCS, ivI = IsServer ? ivCS : ivSC, kO = IsServer ? kSC : kCS, kI = IsServer ? kCS : kSC, mO = IsServer ? mSC : mCS, mI = IsServer ? mCS : mSC;
            _applyOut = () =>
            {
                _encOut?.Dispose(); _macOut?.Dispose();
                _encOut = new AesCtr(kO, ivO); _macOut = Algo.MakeMac(macOut, mO); _macLenOut = _macOut.Size; _blkOut = 16;
            };
            _applyIn = () =>
            {
                _encIn?.Dispose(); _macIn?.Dispose();
                _encIn = new AesCtr(kI, ivI); _macIn = Algo.MakeMac(macIn, mI); _macLenIn = _macIn.Size; _blkIn = 16;
            };
        }

        void SendNewKeys()   // _w 잠금 안에서
        {
            WritePacket(new byte[] { Msg.NewKeys });
            _applyOut(); _applyOut = null;
            if (_strict) _seqOut = 0;
            _kexing = false; _kexSentInit = false;
            _bytesOut = 0;
            if (IsServer && !_firstKexSentExt && PeerExtInfo)
            {
                _firstKexSentExt = true;
                WritePacket(new SshWriter(Msg.ExtInfo).U32(1).Str("server-sig-algs").Str("ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256").ToArray());
            }
            foreach (var q in _queued) WritePacket(q);
            _queued.Clear();
            Monitor.PulseAll(_w);
        }
        bool _firstKexSentExt;

        void OnNewKeys()
        {
            if (_applyIn == null) throw new SshException("예상치 못한 NEWKEYS");
            _applyIn(); _applyIn = null;
            if (_strict) _seqIn = 0;
            _bytesIn = 0;
            _peerKexInit = null;
            bool first = !_firstKexDone;
            _firstKexDone = true;
            if (first) OnKexDone?.Invoke();
        }

        // ───────── 끊기 ─────────
        public void Disconnect(uint reason, string msg) { TryDisconnect(reason, msg); Kill(); }
        void TryDisconnect(uint reason, string msg)
        {
            if (_closed) return;
            try { lock (_w) WritePacket(new SshWriter(Msg.Disconnect).U32(reason).Str(msg ?? "").Str("").ToArray()); } catch { }
        }
        public event Action Closed;
        public bool IsClosed => _closed;
        void Kill()
        {
            if (_closed) return;
            _closed = true;
            try { _sock.Shutdown(SocketShutdown.Both); } catch { }
            try { _sock.Close(); } catch { }
            lock (_w) Monitor.PulseAll(_w);
            try { Closed?.Invoke(); } catch { }
        }
        public void Dispose() => Kill();
    }
}
