// SFTP 공개 키 로그인: ssh-agent(Windows OpenSSH · Pageant 호환 파이프) + OpenSSH 키 파일(암호 없는 것)
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using NowKit;
using NowNet.Ssh;

namespace ClientNow
{
    /// <summary>로그인에 쓸 수 있는 키 하나. Sign(alg, data) → SSH 서명 blob</summary>
    public sealed class SshKey
    {
        public byte[] Blob; public string Comment = "", Source = "";
        public Func<string, byte[], byte[]> Sign;
        public string Type => new SshReader(Blob).Ascii();
        /// <summary>이 키로 보낼 서명 알고리즘 (RSA 는 SHA-2 만)</summary>
        public string Alg => Type == "ssh-rsa" ? "rsa-sha2-256" : Type;
        public override string ToString() => HostKey.KeyType(Blob) + " " + HostKey.Fingerprint(Blob) + (Comment.Length > 0 ? " " + Comment : "") + " (" + Source + ")";
    }

    public static class SshKeys
    {
        public static string SshDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");
        static readonly string[] Defaults = { "id_ed25519", "id_ecdsa", "id_rsa" };

        /// <summary>쓸 키 목록: 지정한 파일이 있으면 그것만, 없으면 ssh-agent → ~/.ssh 기본 키</summary>
        public static List<SshKey> For(string keyFile)
        {
            var r = new List<SshKey>();
            if (!string.IsNullOrWhiteSpace(keyFile))
            {
                var k = LoadFile(keyFile.Trim(), out var err);
                if (k == null) throw new RemoteException(err);
                r.Add(k); return r;
            }
            try { r.AddRange(Agent.List()); } catch { }
            foreach (var n in Defaults)
            {
                var p = Path.Combine(SshDir, n);
                if (!File.Exists(p)) continue;
                var k = LoadFile(p, out _);
                if (k != null && !r.Any(x => x.Blob.SequenceEqual(k.Blob))) r.Add(k);
            }
            return r;
        }
        /// <summary>비밀번호 없이 시도해 볼 만한지 (키 파일 지정 · ssh-agent · 기본 키 파일)</summary>
        public static bool Likely(string keyFile)
        {
            if (!string.IsNullOrWhiteSpace(keyFile)) return true;
            if (Agent.Present) return true;
            return Defaults.Any(n => File.Exists(Path.Combine(SshDir, n)));
        }

        // ───────── OpenSSH 키 파일 ─────────
        public static SshKey LoadFile(string path, out string error)
        {
            error = null;
            try
            {
                var text = File.ReadAllText(path);
                if (text.Contains("BEGIN OPENSSH PRIVATE KEY")) return OpenSsh(text, path, out error);
                if (text.Contains("BEGIN RSA PRIVATE KEY") || text.Contains("BEGIN EC PRIVATE KEY") || text.Contains("BEGIN PRIVATE KEY"))
                {
                    if (text.Contains("ENCRYPTED")) { error = I18n.F("암호가 걸린 키입니다: {0}. ssh-agent 에 넣어 두면 쓸 수 있습니다 (ssh-add).", Path.GetFileName(path)); return null; }
                    return Pem(text, path, out error);
                }
                if (text.Contains("PuTTY-User-Key-File")) { error = I18n.T("PuTTY 키(.ppk)는 PuTTYgen 에서 OpenSSH 형식으로 내보내 주세요."); return null; }
                error = I18n.F("키 파일 형식을 알 수 없습니다: {0}", Path.GetFileName(path)); return null;
            }
            catch (Exception ex) { error = I18n.F("키 파일을 읽지 못했습니다: {0}", ex.Message); return null; }
        }

        static byte[] Armor(string text, string label)
        {
            var b = text.IndexOf("-----BEGIN " + label + "-----", StringComparison.Ordinal);
            var e = text.IndexOf("-----END " + label + "-----", StringComparison.Ordinal);
            if (b < 0 || e < 0) return null;
            b = text.IndexOf('\n', b) + 1;
            var body = string.Concat(text.Substring(b, e - b).Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.Contains(':')));
            return Convert.FromBase64String(body);
        }

        static SshKey OpenSsh(string text, string path, out string error)
        {
            error = null;
            var raw = Armor(text, "OPENSSH PRIVATE KEY");
            var magic = Encoding.ASCII.GetBytes("openssh-key-v1\0");
            if (raw == null || raw.Length < magic.Length || !raw.Take(magic.Length).SequenceEqual(magic)) { error = I18n.T("OpenSSH 키 파일이 손상되었습니다."); return null; }
            var r = new SshReader(raw, magic.Length);
            string cipher = r.Ascii(); r.Ascii(); r.Str();
            if (cipher != "none") { error = I18n.F("암호가 걸린 키입니다: {0}. ssh-agent 에 넣어 두면 쓸 수 있습니다 (ssh-add).", Path.GetFileName(path)); return null; }
            if (r.U32() != 1) { error = I18n.T("키가 여러 개 든 파일은 지원하지 않습니다."); return null; }
            var pub = r.Str();
            var priv = new SshReader(r.Str());
            if (priv.U32() != priv.U32()) { error = I18n.T("OpenSSH 키 파일이 손상되었습니다."); return null; }
            string type = priv.Ascii();
            var key = new SshKey { Blob = pub, Source = Path.GetFileName(path) };
            if (type == "ssh-ed25519")
            {
                priv.Str(); var sk = priv.Str(); var seed = sk.Take(32).ToArray();
                key.Sign = (alg, data) => new SshWriter().Str("ssh-ed25519").Str(Ed25519.Sign(seed, data)).ToArray();
            }
            else if (type == "ssh-rsa")
            {
                var n = priv.Mpint(); var e = priv.Mpint(); var d = priv.Mpint(); var iqmp = priv.Mpint(); var p = priv.Mpint(); var q = priv.Mpint();
                var prm = RsaParams(n, e, d, p, q, iqmp);
                key.Sign = (alg, data) => RsaSign(prm, alg, data);
            }
            else if (type.StartsWith("ecdsa-sha2-"))
            {
                string curve = priv.Ascii(); var qpt = priv.Str(); var d = priv.Mpint();
                key.Sign = EcSigner(type, curve, qpt, d);
            }
            else { error = I18n.F("지원하지 않는 키 종류: {0}", type); return null; }
            key.Comment = priv.Left >= 4 ? priv.Text() : "";
            return key;
        }

        // PEM (PKCS#1 RSA · SEC1 EC · PKCS#8) — 아주 작은 DER 읽기
        static SshKey Pem(string text, string path, out string error)
        {
            error = null;
            byte[] der; string kind; string p8Curve = null;
            if ((der = Armor(text, "RSA PRIVATE KEY")) != null) kind = "rsa";
            else if ((der = Armor(text, "EC PRIVATE KEY")) != null) kind = "ec";
            else { der = Armor(text, "PRIVATE KEY"); kind = "p8"; }
            var top = Der.Seq(der, 0);
            if (kind == "p8")
            {
                // PrivateKeyInfo: version, AlgorithmIdentifier(oid, params), OCTET STRING(key)
                var alg = Der.Seq(der, top[1].off);
                var oid = Der.Oid(der, alg[0]);
                var inner = der.Skip(top[2].off + top[2].hdr).Take(top[2].len).ToArray();
                if (oid == "1.2.840.113549.1.1.1") { der = inner; kind = "rsa"; top = Der.Seq(der, 0); }
                else if (oid == "1.2.840.10045.2.1") { p8Curve = alg.Count > 1 ? Der.Oid(der, alg[1]) : null; der = inner; kind = "ec"; top = Der.Seq(der, 0); }
                else if (oid == "1.3.101.112")
                {
                    var s = inner.Skip(2).Take(32).ToArray(); // OCTET STRING(32) 안의 시드
                    var pk = Ed25519.PublicKey(s);
                    return new SshKey { Blob = new SshWriter().Str("ssh-ed25519").Str(pk).ToArray(), Source = Path.GetFileName(path), Sign = (a, d) => new SshWriter().Str("ssh-ed25519").Str(Ed25519.Sign(s, d)).ToArray() };
                }
                else { error = I18n.F("지원하지 않는 키 종류: {0}", oid); return null; }
            }
            if (kind == "rsa")
            {
                BigInteger I(int i) => Der.Int(der, top[i]);
                var prm = RsaParams(I(1), I(2), I(3), I(4), I(5), I(8));
                var blob = new SshWriter().Str("ssh-rsa").Mpint(I(2)).Mpint(I(1)).ToArray();
                return new SshKey { Blob = blob, Source = Path.GetFileName(path), Sign = (a, d) => RsaSign(prm, a, d) };
            }
            // EC: version, OCTET STRING d, [0] oid, [1] BIT STRING Q
            var dd = der.Skip(top[1].off + top[1].hdr).Take(top[1].len).ToArray();
            string CurveName(string o) => o == "1.2.840.10045.3.1.7" ? "nistp256" : o == "1.3.132.0.34" ? "nistp384" : o == "1.3.132.0.35" ? "nistp521" : null;
            string curve = p8Curve == null ? null : CurveName(p8Curve); byte[] q = null;
            foreach (var x in top.Skip(2))
            {
                var tag = der[x.off];
                var inner = Der.Seq(der, x.off, true);
                if (tag == 0xA0) curve = CurveName(Der.Oid(der, inner[0]));
                if (tag == 0xA1) q = der.Skip(inner[0].off + inner[0].hdr + 1).Take(inner[0].len - 1).ToArray();
            }
            if (curve == null || q == null) { error = I18n.T("EC 키의 곡선을 알 수 없습니다."); return null; }
            var t = "ecdsa-sha2-" + curve;
            var be = new byte[dd.Length + 1]; for (int i = 0; i < dd.Length; i++) be[i] = dd[dd.Length - 1 - i];
            return new SshKey { Blob = new SshWriter().Str(t).Str(curve).Str(q).ToArray(), Source = Path.GetFileName(path), Sign = EcSigner(t, curve, q, new BigInteger(be)) };
        }

        static class Der
        {
            public struct Node { public int off, hdr, len; }
            static Node Read(byte[] b, int off)
            {
                int l = b[off + 1], h = 2;
                if ((l & 0x80) != 0) { int n = l & 0x7F; l = 0; for (int i = 0; i < n; i++) l = l << 8 | b[off + 2 + i]; h += n; }
                return new Node { off = off, hdr = h, len = l };
            }
            /// <summary>off 의 구조(SEQUENCE · 문맥 태그 · OCTET STRING) 안의 자식들</summary>
            public static List<Node> Seq(byte[] b, int off, bool any = false)
            {
                var me = Read(b, off); var r = new List<Node>();
                int p = off + me.hdr, end = p + me.len;
                while (p < end) { var c = Read(b, p); r.Add(c); p += c.hdr + c.len; }
                return r;
            }
            public static BigInteger Int(byte[] b, Node n)
            {
                var le = new byte[n.len + 1];
                for (int i = 0; i < n.len; i++) le[i] = b[n.off + n.hdr + n.len - 1 - i];
                return new BigInteger(le);
            }
            public static string Oid(byte[] b, Node n)
            {
                var v = b.Skip(n.off + n.hdr).Take(n.len).ToArray();
                var parts = new List<long> { v[0] / 40, v[0] % 40 }; long acc = 0;
                for (int i = 1; i < v.Length; i++) { acc = acc << 7 | (long)(v[i] & 0x7F); if ((v[i] & 0x80) == 0) { parts.Add(acc); acc = 0; } }
                return string.Join(".", parts);
            }
        }

        static byte[] Be(BigInteger v, int len)
        {
            var le = v.ToByteArray(); var r = new byte[len];
            for (int i = 0; i < len && i < le.Length; i++) r[len - 1 - i] = le[i];
            return r;
        }
        static RSAParameters RsaParams(BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q, BigInteger iqmp)
        {
            var nb = SshWriter.MpBytes(n); int nl = nb.Length - (nb[0] == 0 ? 1 : 0);
            int hl = (nl + 1) / 2;
            return new RSAParameters
            {
                Modulus = Be(n, nl), Exponent = SshWriter.MpBytes(e), D = Be(d, nl), P = Be(p, hl), Q = Be(q, hl),
                DP = Be(d % (p - 1), hl), DQ = Be(d % (q - 1), hl), InverseQ = Be(iqmp, hl)
            };
        }
        static byte[] RsaSign(RSAParameters prm, string alg, byte[] data)
        {
            using (var rsa = new RSACng())
            {
                rsa.ImportParameters(prm);
                var s = rsa.SignData(data, alg == "rsa-sha2-512" ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                return new SshWriter().Str(alg).Str(s).ToArray();
            }
        }
        static Func<string, byte[], byte[]> EcSigner(string type, string curve, byte[] q, BigInteger d)
        {
            int n = curve == "nistp256" ? 32 : curve == "nistp384" ? 48 : 66;
            var prm = new ECParameters
            {
                Curve = n == 32 ? ECCurve.NamedCurves.nistP256 : n == 48 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521,
                Q = new ECPoint { X = q.Skip(1).Take(n).ToArray(), Y = q.Skip(1 + n).Take(n).ToArray() },
                D = Be(d, n)
            };
            return (alg, data) =>
            {
                using (var ec = ECDsa.Create(prm))
                using (var h = n == 32 ? (HashAlgorithm)SHA256.Create() : n == 48 ? (HashAlgorithm)SHA384.Create() : SHA512.Create())
                {
                    var rs = ec.SignHash(h.ComputeHash(data));
                    var r = rs.Take(n).ToArray(); var s = rs.Skip(n).ToArray();
                    var inner = new SshWriter().Mpint(r).Mpint(s).ToArray();
                    return new SshWriter().Str(type).Str(inner).ToArray();
                }
            };
        }

        /// <summary>Windows OpenSSH ssh-agent (\\.\pipe\openssh-ssh-agent)</summary>
        public static class Agent
        {
            const string Pipe = "openssh-ssh-agent";
            public static bool Present { get { try { return File.Exists(@"\\.\pipe\" + Pipe); } catch { return false; } } }
            static byte[] Call(byte[] req)
            {
                using (var p = new NamedPipeClientStream(".", Pipe, PipeDirection.InOut))
                {
                    p.Connect(1500);
                    var len = new SshWriter().U32((uint)req.Length).Bytes(req).ToArray();
                    p.Write(len, 0, len.Length); p.Flush();
                    var h = ReadN(p, 4); int n = h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3];
                    if (n <= 0 || n > 1 << 20) throw new IOException("agent");
                    return ReadN(p, n);
                }
            }
            static byte[] ReadN(Stream s, int n) { var b = new byte[n]; int o = 0; while (o < n) { int k = s.Read(b, o, n - o); if (k <= 0) throw new IOException("agent closed"); o += k; } return b; }
            public static List<SshKey> List()
            {
                var r = new List<SshKey>();
                if (!Present) return r;
                var a = Call(new byte[] { 11 });
                if (a[0] != 12) return r;
                var rd = new SshReader(a, 1); uint n = rd.U32();
                for (int i = 0; i < n && i < 32; i++)
                {
                    var blob = rd.Str(); var cm = rd.Text();
                    r.Add(new SshKey { Blob = blob, Comment = cm, Source = "ssh-agent", Sign = (alg, data) => SignWith(blob, alg, data) });
                }
                return r;
            }
            static byte[] SignWith(byte[] blob, string alg, byte[] data)
            {
                uint flags = alg == "rsa-sha2-256" ? 2u : alg == "rsa-sha2-512" ? 4u : 0u;
                var a = Call(new SshWriter().Byte(13).Str(blob).Str(data).U32(flags).ToArray());
                if (a[0] != 14) throw new RemoteException(I18n.T("ssh-agent 가 서명을 거절했습니다."));
                return new SshReader(a, 1).Str();
            }
        }
    }
}
