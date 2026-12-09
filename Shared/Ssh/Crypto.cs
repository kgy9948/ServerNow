// SSH 암호: AES-CTR · HMAC-SHA2 · Diffie-Hellman(group14 · group16) · RSA 호스트 키(rsa-sha2-256/512)
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace NowNet.Ssh
{
    /// <summary>AES-CTR (카운터 블록을 한꺼번에 ECB 로 암호화해서 키 스트림을 만듦 → AES-NI 덕분에 빠름)</summary>
    public sealed class AesCtr : IDisposable
    {
        readonly ICryptoTransform _ecb;
        readonly byte[] _ctr = new byte[16];
        readonly byte[] _ctrBuf = new byte[16 * 1024], _ks = new byte[16 * 1024];
        int _ksPos = 16 * 1024;
        public AesCtr(byte[] key, byte[] iv)
        {
            var aes = Aes.Create(); aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.None; aes.Key = key;
            _ecb = aes.CreateEncryptor();
            Array.Copy(iv, _ctr, 16);
        }
        void Refill()
        {
            for (int i = 0; i < _ctrBuf.Length; i += 16)
            {
                Buffer.BlockCopy(_ctr, 0, _ctrBuf, i, 16);
                for (int j = 15; j >= 0; j--) if (++_ctr[j] != 0) break;
            }
            _ecb.TransformBlock(_ctrBuf, 0, _ctrBuf.Length, _ks, 0);
            _ksPos = 0;
        }
        public unsafe void Transform(byte[] b, int off, int len)
        {
            while (len > 0)
            {
                if (_ksPos == _ks.Length) Refill();
                int n = Math.Min(len, _ks.Length - _ksPos);
                fixed (byte* pb = &b[off], pk = &_ks[_ksPos])
                {
                    int i = 0;
                    for (; i + 8 <= n; i += 8) *(ulong*)(pb + i) ^= *(ulong*)(pk + i);
                    for (; i < n; i++) pb[i] ^= pk[i];
                }
                _ksPos += n; off += n; len -= n;
            }
        }
        public void Dispose() => _ecb.Dispose();
    }

    public static class Algo
    {
        public static readonly string[] Kex = { "mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256" };
        public static bool IsDh(string kex) => kex.StartsWith("diffie-hellman");
        public static bool IsMlKem(string kex) => kex.StartsWith("mlkem768x25519");
        public static readonly string[] HostKey = { "rsa-sha2-512", "rsa-sha2-256" };
        /// <summary>클라이언트로 접속할 때 받아들이는 서버 키 (OpenSSH 서버가 흔히 주는 것 전부)</summary>
        public static readonly string[] HostKeyClient = { "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256" };
        public static readonly string[] Cipher = { "aes256-ctr", "aes192-ctr", "aes128-ctr" };
        public static readonly string[] Mac = { "hmac-sha2-256", "hmac-sha2-512" };
        public static readonly string[] Comp = { "none" };
        public static int KeyLen(string cipher) => cipher.StartsWith("aes256") ? 32 : cipher.StartsWith("aes192") ? 24 : 16;
        public static Mac MakeMac(string mac, byte[] key) => new Mac(mac == "hmac-sha2-512" ? "SHA512" : "SHA256", key);
        public static int MacKeyLen(string mac) => mac == "hmac-sha2-512" ? 64 : 32;
        public static HashAlgorithm KexHash(string kex) => kex.EndsWith("sha512") ? (HashAlgorithm)SHA512.Create() : SHA256.Create();
        public static BigInteger Prime(string kex) => BigInteger.Parse("0" + (kex.Contains("group16") ? DhGroups.P16 : DhGroups.P14), NumberStyles.HexNumber);

        /// <summary>양쪽 목록에서 클라이언트가 먼저 적은 것 중 서버도 지원하는 첫 알고리즘</summary>
        public static string Pick(string client, string server)
        {
            var s = server.Split(',');
            foreach (var c in client.Split(',')) if (s.Contains(c)) return c;
            return null;
        }

        public static BigInteger RandomExponent(int bits)
        {
            var b = new byte[bits / 8 + 1];
            using (var r = RandomNumberGenerator.Create()) r.GetBytes(b);
            b[b.Length - 1] = 0; // 양수
            return new BigInteger(b);
        }

        public static void Rand(byte[] b) { using (var r = RandomNumberGenerator.Create()) r.GetBytes(b); }
    }

    /// <summary>HMAC-SHA2 (Windows CNG: SHA 명령어가 있는 CPU 에서 하드웨어 가속, .NET Framework 의 관리 코드 SHA 보다 몇 배 빠름)</summary>
    public sealed class Mac : IDisposable
    {
        [System.Runtime.InteropServices.DllImport("bcrypt.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] static extern int BCryptOpenAlgorithmProvider(out IntPtr h, string alg, string impl, int flags);
        [System.Runtime.InteropServices.DllImport("bcrypt.dll")] static extern int BCryptCreateHash(IntPtr alg, out IntPtr hash, IntPtr obj, int objLen, byte[] secret, int secretLen, int flags);
        [System.Runtime.InteropServices.DllImport("bcrypt.dll")] static extern unsafe int BCryptHashData(IntPtr hash, byte* input, int len, int flags);
        [System.Runtime.InteropServices.DllImport("bcrypt.dll")] static extern int BCryptFinishHash(IntPtr hash, byte[] output, int len, int flags);
        [System.Runtime.InteropServices.DllImport("bcrypt.dll")] static extern int BCryptDestroyHash(IntPtr hash);
        static readonly System.Collections.Generic.Dictionary<string, IntPtr> Algs = new System.Collections.Generic.Dictionary<string, IntPtr>();
        IntPtr _h; readonly HMAC _fallback; readonly byte[] _out;
        public readonly int Size;
        public Mac(string alg, byte[] key)
        {
            Size = alg == "SHA512" ? 64 : 32; _out = new byte[Size];
            try
            {
                IntPtr a;
                lock (Algs) if (!Algs.TryGetValue(alg, out a)) { if (BCryptOpenAlgorithmProvider(out a, alg, null, 0x8) != 0) throw new Exception(); Algs[alg] = a; }
                if (BCryptCreateHash(a, out _h, IntPtr.Zero, 0, key, key.Length, 0x20 /* REUSABLE */) != 0) throw new Exception();
            }
            catch { _h = IntPtr.Zero; _fallback = Size == 64 ? (HMAC)new HMACSHA512(key) : new HMACSHA256(key); }
        }
        /// <summary>결과는 내부 버퍼 (다음 호출 때 바뀜)</summary>
        public unsafe byte[] Compute(byte[] b, int off, int len)
        {
            if (_h == IntPtr.Zero) return _fallback.ComputeHash(b, off, len);
            fixed (byte* p = &b[off]) if (BCryptHashData(_h, p, len, 0) != 0) throw new CryptographicException("BCryptHashData");
            if (BCryptFinishHash(_h, _out, Size, 0) != 0) throw new CryptographicException("BCryptFinishHash");
            return _out;
        }
        public void Dispose() { if (_h != IntPtr.Zero) { BCryptDestroyHash(_h); _h = IntPtr.Zero; } _fallback?.Dispose(); }
    }

    /// <summary>RSA 호스트 키 (파일에 XML 로 보관, 처음에 3072비트로 만듦)</summary>
    public sealed class HostKey
    {
        public RSA Rsa;
        public byte[] Blob;     // "ssh-rsa" e n
        public static HostKey LoadOrCreate(string path)
        {
            var rsa = new RSACryptoServiceProvider(3072, new CspParameters { Flags = CspProviderFlags.CreateEphemeralKey }) { PersistKeyInCsp = false };
            if (File.Exists(path)) rsa.FromXmlString(Encoding.UTF8.GetString(Unprotect(File.ReadAllBytes(path))));
            else { Directory.CreateDirectory(Path.GetDirectoryName(path)); File.WriteAllBytes(path, Protect(Encoding.UTF8.GetBytes(rsa.ToXmlString(true)))); }
            return From(rsa);
        }
        static byte[] Protect(byte[] b) { try { return ProtectedData.Protect(b, null, DataProtectionScope.LocalMachine); } catch { return b; } }
        static byte[] Unprotect(byte[] b) { try { return ProtectedData.Unprotect(b, null, DataProtectionScope.LocalMachine); } catch { return b; } }
        public static HostKey From(RSA rsa)
        {
            var p = rsa.ExportParameters(false);
            return new HostKey { Rsa = rsa, Blob = new SshWriter().Str("ssh-rsa").Mpint(p.Exponent).Mpint(p.Modulus).ToArray() };
        }
        public byte[] Sign(string alg, byte[] data)
        {
            var sig = Rsa.SignData(data, alg == "rsa-sha2-512" ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return new SshWriter().Str(alg).Str(sig).ToArray();
        }
        public static string Fingerprint(byte[] blob) { using (var s = SHA256.Create()) return "SHA256:" + Convert.ToBase64String(s.ComputeHash(blob)).TrimEnd('='); }
        public string Fingerprint() => Fingerprint(Blob);

        /// <summary>서버 서명 확인 (클라이언트): ssh-ed25519 · ecdsa-sha2-nistp256/384/521 · ssh-rsa(rsa-sha2-256/512)</summary>
        public static bool Verify(byte[] keyBlob, byte[] sigBlob, byte[] data)
        {
            var k = new SshReader(keyBlob);
            string type = k.Ascii();
            var s = new SshReader(sigBlob);
            string alg = s.Ascii(); var sig = s.Str();
            if (type == "ssh-ed25519")
                return alg == "ssh-ed25519" && Ed25519.Verify(k.Str(), sig, data);
            if (type.StartsWith("ecdsa-sha2-"))
            {
                if (alg != type) return false;
                string curve = k.Ascii(); var q = k.Str();
                int n = curve == "nistp256" ? 32 : curve == "nistp384" ? 48 : curve == "nistp521" ? 66 : 0;
                if (n == 0 || q.Length != 1 + 2 * n || q[0] != 4) return false;
                var ss = new SshReader(sig); var r = Fixed(ss.Str(), n); var sv = Fixed(ss.Str(), n);
                if (r == null || sv == null) return false;
                var prm = new ECParameters
                {
                    Curve = n == 32 ? ECCurve.NamedCurves.nistP256 : n == 48 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521,
                    Q = new ECPoint { X = q.Skip(1).Take(n).ToArray(), Y = q.Skip(1 + n).ToArray() }
                };
                using (var ec = ECDsa.Create(prm))
                using (var h = n == 32 ? (HashAlgorithm)SHA256.Create() : n == 48 ? (HashAlgorithm)SHA384.Create() : SHA512.Create())
                    return ec.VerifyHash(h.ComputeHash(data), r.Concat(sv).ToArray());
            }
            if (type != "ssh-rsa") return false;
            var e = k.Str(); var nn = k.Str();
            using (var rsa = RSA.Create())
            {
                rsa.ImportParameters(new RSAParameters { Exponent = Trim(e), Modulus = Trim(nn) });
                var h = alg == "rsa-sha2-512" ? HashAlgorithmName.SHA512 : alg == "rsa-sha2-256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA1;
                int len = Trim(nn).Length;
                if (sig.Length < len) { var p = new byte[len]; Array.Copy(sig, 0, p, len - sig.Length, sig.Length); sig = p; }
                return rsa.VerifyData(data, sig, h, RSASignaturePadding.Pkcs1);
            }
        }
        /// <summary>mpint → 고정 길이 빅 엔디언</summary>
        static byte[] Fixed(byte[] mp, int n)
        {
            var t = Trim(mp);
            if (t.Length > n) return null;
            var r = new byte[n]; Array.Copy(t, 0, r, n - t.Length, t.Length); return r;
        }
        /// <summary>키 종류 이름 (지문 표시용)</summary>
        public static string KeyType(byte[] blob) { try { var t = new SshReader(blob).Ascii(); return t == "ssh-rsa" ? "RSA" : t == "ssh-ed25519" ? "ED25519" : t.StartsWith("ecdsa") ? "ECDSA" : t; } catch { return "?"; } }
        static byte[] Trim(byte[] b) { int i = 0; while (i < b.Length - 1 && b[i] == 0) i++; return b.Skip(i).ToArray(); }
    }

    /// <summary>Ed25519 서명 확인 (RFC 8032) — 확장 좌표, BigInteger</summary>
    public static class Ed25519
    {
        static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        static readonly BigInteger D = M(-121665 * Inv(121666));
        static readonly BigInteger I = BigInteger.ModPow(2, (P - 1) / 4, P);
        static readonly (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) B;
        static Ed25519()
        {
            var by = M(4 * Inv(5));
            var bx = RecoverX(by, 0);
            B = (bx, by, 1, M(bx * by));
        }
        static BigInteger M(BigInteger x) { x %= P; return x.Sign < 0 ? x + P : x; }
        static BigInteger Inv(BigInteger x) => BigInteger.ModPow(M(x), P - 2, P);
        static BigInteger RecoverX(BigInteger y, int sign)
        {
            if (y >= P) return -1;
            var x2 = M((y * y - 1) * Inv(D * y * y + 1));
            if (x2.IsZero) return sign == 0 ? BigInteger.Zero : -1;
            var x = BigInteger.ModPow(x2, (P + 3) / 8, P);
            if (M(x * x - x2) != 0) x = M(x * I);
            if (M(x * x - x2) != 0) return -1;
            if ((int)(x & 1) != sign) x = P - x;
            return x;
        }
        static (BigInteger, BigInteger, BigInteger, BigInteger) Add((BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p, (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) q)
        {
            var a = M((p.Y - p.X) * (q.Y - q.X)); var b = M((p.Y + p.X) * (q.Y + q.X));
            var c = M(2 * p.T * q.T * D); var d = M(2 * p.Z * q.Z);
            var e = b - a; var f = d - c; var g = d + c; var h = b + a;
            return (M(e * f), M(g * h), M(f * g), M(e * h));
        }
        static (BigInteger, BigInteger, BigInteger, BigInteger) Mul(BigInteger s, (BigInteger, BigInteger, BigInteger, BigInteger) p)
        {
            (BigInteger, BigInteger, BigInteger, BigInteger) q = (0, 1, 1, 0);
            while (s > 0) { if (!s.IsEven) q = Add(q, p); p = Add(p, p); s >>= 1; }
            return q;
        }
        static bool Equal((BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p, (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) q)
            => M(p.X * q.Z - q.X * p.Z) == 0 && M(p.Y * q.Z - q.Y * p.Z) == 0;
        static BigInteger Le(byte[] b, int off, int n) { var t = new byte[n + 1]; Array.Copy(b, off, t, 0, n); return new BigInteger(t); }
        static (BigInteger, BigInteger, BigInteger, BigInteger)? Decode(byte[] b, int off)
        {
            var c = new byte[32]; Array.Copy(b, off, c, 0, 32);
            int sign = c[31] >> 7; c[31] &= 0x7F;
            var y = Le(c, 0, 32);
            var x = RecoverX(y, sign);
            if (x < 0) return null;
            return (x, y, 1, M(x * y));
        }

        static byte[] Encode((BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p)
        {
            var zi = Inv(p.Z); var x = M(p.X * zi); var y = M(p.Y * zi);
            var b = y.ToByteArray(); var r = new byte[32]; Array.Copy(b, r, Math.Min(32, b.Length));
            if (!x.IsEven) r[31] |= 0x80;
            return r;
        }
        static byte[] Sha512(params byte[][] parts) { using (var s = SHA512.Create()) return s.ComputeHash(parts.SelectMany(x => x).ToArray()); }

        /// <summary>32바이트 시드 → 공개 키</summary>
        public static byte[] PublicKey(byte[] seed)
        {
            var h = Sha512(seed); h[0] &= 248; h[31] &= 127; h[31] |= 64;
            return Encode(Mul(Le(h, 0, 32), B));
        }
        /// <summary>서명 (RFC 8032) — 클라이언트 공개 키 로그인용</summary>
        public static byte[] Sign(byte[] seed, byte[] msg)
        {
            var h = Sha512(seed); h[0] &= 248; h[31] &= 127; h[31] |= 64;
            var a = Le(h, 0, 32); var pub = Encode(Mul(a, B));
            var r = Le(Sha512(h.Skip(32).Take(32).ToArray(), msg), 0, 64) % L;
            var R = Encode(Mul(r, B));
            var k = Le(Sha512(R, pub, msg), 0, 64) % L;
            var s = (r + k * a) % L;
            var sb = s.ToByteArray(); var S = new byte[32]; Array.Copy(sb, S, Math.Min(32, sb.Length));
            return R.Concat(S).ToArray();
        }

        public static bool Verify(byte[] pub, byte[] sig, byte[] msg)
        {
            if (pub.Length != 32 || sig.Length != 64) return false;
            var A = Decode(pub, 0); var R = Decode(sig, 0);
            if (A == null || R == null) return false;
            var S = Le(sig, 32, 32);
            if (S >= L) return false;
            byte[] h;
            using (var sha = SHA512.Create()) h = sha.ComputeHash(sig.Take(32).Concat(pub).Concat(msg).ToArray());
            var k = Le(h, 0, 64) % L;
            var sB = Mul(S, B);
            var rhs = Add(R.Value, Mul(k, A.Value));
            return Equal(sB, rhs);
        }
    }
}
