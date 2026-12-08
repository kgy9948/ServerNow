// 최신 키 교환에 필요한 것: Keccak(SHA3 · SHAKE) · X25519 (RFC 7748) · ML-KEM-768 (FIPS 203)
//   curve25519-sha256 (RFC 8731) · mlkem768x25519-sha256 (OpenSSH 10 기본, 양자 내성 하이브리드)
using System;
using System.Numerics;
using System.Security.Cryptography;

namespace NowNet.Ssh
{
    // ═══════════ Keccak ═══════════
    public sealed class Keccak
    {
        static readonly ulong[] RC = {
            0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
            0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
            0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
            0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008 };
        static readonly int[] Rot = { 0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14 };

        readonly ulong[] _s = new ulong[25];
        readonly int _rate; readonly byte _pad;
        int _pos; bool _squeezing;
        Keccak(int rate, byte pad) { _rate = rate; _pad = pad; }
        public static Keccak Shake128() => new Keccak(168, 0x1F);
        public static Keccak Shake256() => new Keccak(136, 0x1F);
        public static byte[] Sha3_256(params byte[][] parts) { var k = new Keccak(136, 0x06); foreach (var p in parts) k.Absorb(p); return k.Squeeze(32); }
        public static byte[] Sha3_512(params byte[][] parts) { var k = new Keccak(72, 0x06); foreach (var p in parts) k.Absorb(p); return k.Squeeze(64); }
        public static byte[] Shake256(int n, params byte[][] parts) { var k = Shake256(); foreach (var p in parts) k.Absorb(p); return k.Squeeze(n); }

        static ulong RotL(ulong x, int n) => n == 0 ? x : (x << n) | (x >> (64 - n));
        void Permute()
        {
            var a = _s; var c = new ulong[5]; var b = new ulong[25];
            for (int round = 0; round < 24; round++)
            {
                for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
                for (int x = 0; x < 5; x++) { ulong d = c[(x + 4) % 5] ^ RotL(c[(x + 1) % 5], 1); for (int y = 0; y < 25; y += 5) a[y + x] ^= d; }
                for (int x = 0; x < 5; x++) for (int y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = RotL(a[x + 5 * y], Rot[x + 5 * y]);
                for (int y = 0; y < 25; y += 5) for (int x = 0; x < 5; x++) a[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
                a[0] ^= RC[round];
            }
        }
        void XorByte(int i, byte v) => _s[i >> 3] ^= (ulong)v << (8 * (i & 7));
        byte GetByte(int i) => (byte)(_s[i >> 3] >> (8 * (i & 7)));

        public void Absorb(byte[] d) => Absorb(d, 0, d.Length);
        public void Absorb(byte[] d, int off, int len)
        {
            if (_squeezing) throw new InvalidOperationException();
            for (int i = 0; i < len; i++) { XorByte(_pos++, d[off + i]); if (_pos == _rate) { Permute(); _pos = 0; } }
        }
        public byte[] Squeeze(int n)
        {
            if (!_squeezing) { XorByte(_pos, _pad); XorByte(_rate - 1, 0x80); Permute(); _pos = 0; _squeezing = true; }
            var r = new byte[n];
            for (int i = 0; i < n; i++) { if (_pos == _rate) { Permute(); _pos = 0; } r[i] = GetByte(_pos++); }
            return r;
        }
    }

    // ═══════════ X25519 ═══════════
    public static class X25519
    {
        static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        static BigInteger M(BigInteger x) { x %= P; return x.Sign < 0 ? x + P : x; }
        static BigInteger LeToInt(byte[] b) { var t = new byte[33]; Array.Copy(b, t, 32); return new BigInteger(t); }
        static byte[] IntToLe(BigInteger v) { var r = new byte[32]; var b = v.ToByteArray(); Array.Copy(b, r, Math.Min(32, b.Length)); return r; }

        public static byte[] ScalarMult(byte[] scalar, byte[] u)
        {
            var k = (byte[])scalar.Clone(); k[0] &= 248; k[31] &= 127; k[31] |= 64;
            var uu = (byte[])u.Clone(); uu[31] &= 127;
            BigInteger kk = LeToInt(k), x1 = M(LeToInt(uu)), x2 = 1, z2 = 0, x3 = x1, z3 = 1;
            int swap = 0;
            for (int t = 254; t >= 0; t--)
            {
                int kt = (int)((kk >> t) & 1);
                swap ^= kt;
                if (swap == 1) { var a = x2; x2 = x3; x3 = a; a = z2; z2 = z3; z3 = a; }
                swap = kt;
                var A = M(x2 + z2); var AA = M(A * A); var B = M(x2 - z2); var BB = M(B * B); var E = M(AA - BB);
                var C = M(x3 + z3); var D = M(x3 - z3); var DA = M(D * A); var CB = M(C * B);
                x3 = M((DA + CB) * (DA + CB)); z3 = M(x1 * M((DA - CB) * (DA - CB)));
                x2 = M(AA * BB); z2 = M(E * M(AA + 121665 * E));
            }
            if (swap == 1) { x2 = x3; z2 = z3; }
            return IntToLe(M(x2 * BigInteger.ModPow(z2, P - 2, P)));
        }
        static readonly byte[] Base = { 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        public static (byte[] priv, byte[] pub) KeyPair() { var p = new byte[32]; Algo.Rand(p); return (p, ScalarMult(p, Base)); }
        /// <summary>공유 비밀 (모두 0 이면 잘못된 공개 키)</summary>
        public static byte[] Shared(byte[] priv, byte[] peerPub)
        {
            if (peerPub.Length != 32) throw new SshException("잘못된 X25519 공개 키");
            var s = ScalarMult(priv, peerPub);
            int any = 0; foreach (var b in s) any |= b;
            if (any == 0) throw new SshException("잘못된 X25519 공개 키");
            return s;
        }
    }

    // ═══════════ ML-KEM-768 (FIPS 203) ═══════════
    public static class MlKem768
    {
        const int N = 256, Q = 3329, K = 3, Eta1 = 2, Eta2 = 2, Du = 10, Dv = 4;
        public const int EkSize = 384 * K + 32, CtSize = 32 * (Du * K + Dv), DkSize = 768 * K + 96;
        static readonly int[] Zetas = new int[128], Gammas = new int[128];
        static MlKem768()
        {
            int Br7(int i) { int r = 0; for (int b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b); return r; }
            int Pow(int b, int e) { long r = 1, x = b; while (e > 0) { if ((e & 1) != 0) r = r * x % Q; x = x * x % Q; e >>= 1; } return (int)r; }
            for (int i = 0; i < 128; i++) { Zetas[i] = Pow(17, Br7(i)); Gammas[i] = Pow(17, 2 * Br7(i) + 1); }
        }
        static int Md(long x) { x %= Q; return (int)(x < 0 ? x + Q : x); }

        static void Ntt(int[] f)
        {
            int i = 1;
            for (int len = 128; len >= 2; len >>= 1)
                for (int start = 0; start < N; start += 2 * len)
                {
                    int z = Zetas[i++];
                    for (int j = start; j < start + len; j++) { int t = Md((long)z * f[j + len]); f[j + len] = Md(f[j] - t); f[j] = Md(f[j] + t); }
                }
        }
        static void InvNtt(int[] f)
        {
            int i = 127;
            for (int len = 2; len <= 128; len <<= 1)
                for (int start = 0; start < N; start += 2 * len)
                {
                    int z = Zetas[i--];
                    for (int j = start; j < start + len; j++) { int t = f[j]; f[j] = Md(t + f[j + len]); f[j + len] = Md((long)z * (f[j + len] - t)); }
                }
            for (int j = 0; j < N; j++) f[j] = Md((long)f[j] * 3303);
        }
        static int[] MulNtt(int[] f, int[] g)
        {
            var h = new int[N];
            for (int i = 0; i < 128; i++)
            {
                long a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
                h[2 * i] = Md(a0 * b0 + Md(a1 * b1) * (long)Gammas[i]);
                h[2 * i + 1] = Md(a0 * b1 + a1 * b0);
            }
            return h;
        }
        static void AddTo(int[] a, int[] b) { for (int i = 0; i < N; i++) a[i] = Md(a[i] + b[i]); }

        static int[] SampleNtt(byte[] rho, byte j, byte i)
        {
            var x = Keccak.Shake128(); x.Absorb(rho); x.Absorb(new[] { j, i });
            var a = new int[N]; int n = 0;
            while (n < N)
            {
                var c = x.Squeeze(3);
                int d1 = c[0] + 256 * (c[1] & 15), d2 = (c[1] >> 4) + 16 * c[2];
                if (d1 < Q) a[n++] = d1;
                if (d2 < Q && n < N) a[n++] = d2;
            }
            return a;
        }
        static int[] Cbd(byte[] b, int eta)
        {
            var f = new int[N];
            for (int i = 0; i < N; i++)
            {
                int x = 0, y = 0;
                for (int j = 0; j < eta; j++) { x += Bit(b, 2 * i * eta + j); y += Bit(b, 2 * i * eta + eta + j); }
                f[i] = Md(x - y);
            }
            return f;
        }
        static int Bit(byte[] b, int i) => (b[i >> 3] >> (i & 7)) & 1;
        static byte[] Prf(byte[] s, byte n, int eta) => Keccak.Shake256(64 * eta, s, new[] { n });

        static void Encode(int[] f, int d, byte[] o, int off)
        {
            int bit = 0;
            for (int i = 0; i < N; i++)
            {
                int a = f[i];
                for (int j = 0; j < d; j++, bit++) if (((a >> j) & 1) != 0) o[off + (bit >> 3)] |= (byte)(1 << (bit & 7));
            }
        }
        static int[] Decode(byte[] b, int off, int d)
        {
            var f = new int[N]; int bit = 0;
            for (int i = 0; i < N; i++)
            {
                int a = 0;
                for (int j = 0; j < d; j++, bit++) a |= ((b[off + (bit >> 3)] >> (bit & 7)) & 1) << j;
                f[i] = d == 12 ? a % Q : a;
            }
            return f;
        }
        static int Compress(int x, int d) => (int)((((long)x << (d + 1)) + Q) / (2 * Q)) & ((1 << d) - 1);
        static int Decompress(int y, int d) => (int)(((long)y * Q + (1 << (d - 1))) >> d);

        static int[][][] Matrix(byte[] rho)
        {
            var a = new int[K][][];
            for (int i = 0; i < K; i++) { a[i] = new int[K][]; for (int j = 0; j < K; j++) a[i][j] = SampleNtt(rho, (byte)j, (byte)i); }
            return a;
        }

        static byte[] PkeEncrypt(byte[] ek, byte[] m, byte[] r)
        {
            var t = new int[K][];
            for (int i = 0; i < K; i++) t[i] = Decode(ek, 384 * i, 12);
            var rho = new byte[32]; Array.Copy(ek, 384 * K, rho, 0, 32);
            var A = Matrix(rho);
            byte n = 0;
            var y = new int[K][]; var e1 = new int[K][];
            for (int i = 0; i < K; i++) y[i] = Cbd(Prf(r, n++, Eta1), Eta1);
            for (int i = 0; i < K; i++) e1[i] = Cbd(Prf(r, n++, Eta2), Eta2);
            var e2 = Cbd(Prf(r, n++, Eta2), Eta2);
            for (int i = 0; i < K; i++) Ntt(y[i]);
            var c = new byte[CtSize];
            for (int i = 0; i < K; i++)
            {
                var u = new int[N];
                for (int j = 0; j < K; j++) AddTo(u, MulNtt(A[j][i], y[j]));   // Aᵀ
                InvNtt(u); AddTo(u, e1[i]);
                for (int k = 0; k < N; k++) u[k] = Compress(u[k], Du);
                Encode(u, Du, c, 32 * Du * i);
            }
            var v = new int[N];
            for (int i = 0; i < K; i++) AddTo(v, MulNtt(t[i], y[i]));
            InvNtt(v); AddTo(v, e2);
            for (int k = 0; k < N; k++) v[k] = Compress(Md(v[k] + Decompress(Bit(m, k), 1)), Dv);
            Encode(v, Dv, c, 32 * Du * K);
            return c;
        }

        static byte[] PkeDecrypt(byte[] dk, byte[] c)
        {
            var w = new int[N];
            var v = Decode(c, 32 * Du * K, Dv);
            for (int k = 0; k < N; k++) v[k] = Decompress(v[k], Dv);
            var acc = new int[N];
            for (int i = 0; i < K; i++)
            {
                var u = Decode(c, 32 * Du * i, Du);
                for (int k = 0; k < N; k++) u[k] = Decompress(u[k], Du);
                Ntt(u);
                AddTo(acc, MulNtt(Decode(dk, 384 * i, 12), u));
            }
            InvNtt(acc);
            for (int k = 0; k < N; k++) w[k] = Compress(Md(v[k] - acc[k]), 1);
            var m = new byte[32]; Encode(w, 1, m, 0);
            return m;
        }

        /// <summary>(ek 1184 바이트, dk 2400 바이트)</summary>
        public static (byte[] ek, byte[] dk) KeyGen()
        {
            var d = new byte[32]; var z = new byte[32]; Algo.Rand(d); Algo.Rand(z);
            var g = Keccak.Sha3_512(d, new byte[] { K });
            var rho = new byte[32]; var sigma = new byte[32]; Array.Copy(g, rho, 32); Array.Copy(g, 32, sigma, 0, 32);
            var A = Matrix(rho);
            byte n = 0;
            var s = new int[K][]; var e = new int[K][];
            for (int i = 0; i < K; i++) s[i] = Cbd(Prf(sigma, n++, Eta1), Eta1);
            for (int i = 0; i < K; i++) e[i] = Cbd(Prf(sigma, n++, Eta1), Eta1);
            for (int i = 0; i < K; i++) { Ntt(s[i]); Ntt(e[i]); }
            var ek = new byte[EkSize]; var dkp = new byte[384 * K];
            for (int i = 0; i < K; i++)
            {
                var t = (int[])e[i].Clone();
                for (int j = 0; j < K; j++) AddTo(t, MulNtt(A[i][j], s[j]));
                Encode(t, 12, ek, 384 * i);
                Encode(s[i], 12, dkp, 384 * i);
            }
            Array.Copy(rho, 0, ek, 384 * K, 32);
            var dk = new byte[DkSize];
            Array.Copy(dkp, dk, dkp.Length); Array.Copy(ek, 0, dk, 384 * K, EkSize);
            Array.Copy(Keccak.Sha3_256(ek), 0, dk, 384 * K + EkSize, 32); Array.Copy(z, 0, dk, 384 * K + EkSize + 32, 32);
            return (ek, dk);
        }

        /// <summary>(공유 비밀 32 바이트, 암호문 1088 바이트)</summary>
        public static (byte[] key, byte[] ct) Encaps(byte[] ek)
        {
            if (ek.Length != EkSize) throw new SshException("잘못된 ML-KEM 공개 키 길이");
            for (int i = 0; i < K; i++)   // 모듈러스 검사: 계수가 모두 q 보다 작아야 함
            {
                var f = Decode(ek, 384 * i, 12); var re = new byte[384]; Encode(f, 12, re, 0);
                for (int j = 0; j < 384; j++) if (re[j] != ek[384 * i + j]) throw new SshException("잘못된 ML-KEM 공개 키");
            }
            var m = new byte[32]; Algo.Rand(m);
            var g = Keccak.Sha3_512(m, Keccak.Sha3_256(ek));
            var key = new byte[32]; var r = new byte[32]; Array.Copy(g, key, 32); Array.Copy(g, 32, r, 0, 32);
            return (key, PkeEncrypt(ek, m, r));
        }

        public static byte[] Decaps(byte[] dk, byte[] c)
        {
            if (c.Length != CtSize || dk.Length != DkSize) throw new SshException("잘못된 ML-KEM 암호문");
            var dkp = new byte[384 * K]; Array.Copy(dk, dkp, dkp.Length);
            var ek = new byte[EkSize]; Array.Copy(dk, 384 * K, ek, 0, EkSize);
            var h = new byte[32]; Array.Copy(dk, 384 * K + EkSize, h, 0, 32);
            var z = new byte[32]; Array.Copy(dk, 384 * K + EkSize + 32, z, 0, 32);
            var m = PkeDecrypt(dkp, c);
            var g = Keccak.Sha3_512(m, h);
            var key = new byte[32]; var r = new byte[32]; Array.Copy(g, key, 32); Array.Copy(g, 32, r, 0, 32);
            var kbar = Keccak.Shake256(32, z, c);
            var c2 = PkeEncrypt(ek, m, r);
            int diff = 0; for (int i = 0; i < c.Length; i++) diff |= c[i] ^ c2[i];
            return diff == 0 ? key : kbar;
        }
    }
}
