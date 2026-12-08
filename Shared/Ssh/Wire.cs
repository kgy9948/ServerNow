// SSH 데이터 형식 (RFC 4251 5절): byte · boolean · uint32 · uint64 · string · mpint · name-list
using System;
using System.IO;
using System.Numerics;
using System.Text;

namespace NowNet.Ssh
{
    public sealed class SshWriter
    {
        readonly MemoryStream _m = new MemoryStream();
        public SshWriter() { }
        public SshWriter(byte msg) { Byte(msg); }
        public SshWriter Byte(byte b) { _m.WriteByte(b); return this; }
        public SshWriter Bool(bool b) { _m.WriteByte(b ? (byte)1 : (byte)0); return this; }
        public SshWriter U32(uint v) { _m.WriteByte((byte)(v >> 24)); _m.WriteByte((byte)(v >> 16)); _m.WriteByte((byte)(v >> 8)); _m.WriteByte((byte)v); return this; }
        public SshWriter U64(ulong v) { U32((uint)(v >> 32)); return U32((uint)v); }
        public SshWriter Bytes(byte[] b) { _m.Write(b, 0, b.Length); return this; }
        public SshWriter Bytes(byte[] b, int off, int len) { _m.Write(b, off, len); return this; }
        public SshWriter Str(byte[] b) { U32((uint)b.Length); return Bytes(b); }
        public SshWriter Str(byte[] b, int off, int len) { U32((uint)len); return Bytes(b, off, len); }
        public SshWriter Str(string s) => Str(Encoding.UTF8.GetBytes(s ?? ""));
        public SshWriter Mpint(BigInteger v) => Str(MpBytes(v));
        public SshWriter Mpint(byte[] unsignedBigEndian)
        {
            int i = 0; while (i < unsignedBigEndian.Length && unsignedBigEndian[i] == 0) i++;
            int n = unsignedBigEndian.Length - i;
            if (n == 0) return U32(0);
            bool pad = (unsignedBigEndian[i] & 0x80) != 0;
            U32((uint)(n + (pad ? 1 : 0))); if (pad) _m.WriteByte(0);
            return Bytes(unsignedBigEndian, i, n);
        }
        public byte[] ToArray() => _m.ToArray();
        public int Length => (int)_m.Length;

        /// <summary>양수 BigInteger → SSH mpint 본문 (빅 엔디언, 필요하면 앞에 0)</summary>
        public static byte[] MpBytes(BigInteger v)
        {
            if (v.IsZero) return new byte[0];
            var le = v.ToByteArray();  // 리틀 엔디언 2의 보수 (양수면 최상위 비트가 0 이 되도록 이미 0 이 붙어 있음)
            Array.Reverse(le);
            int i = 0; while (i < le.Length - 1 && le[i] == 0 && (le[i + 1] & 0x80) == 0) i++;
            var r = new byte[le.Length - i]; Array.Copy(le, i, r, 0, r.Length); return r;
        }
    }

    public sealed class SshReader
    {
        readonly byte[] _b; int _p; readonly int _end;
        public SshReader(byte[] b, int off = 0, int len = -1) { _b = b; _p = off; _end = len < 0 ? b.Length : off + len; }
        public int Pos => _p;
        public int Left => _end - _p;
        void Need(int n) { if (_p + n > _end) throw new SshException("잘못된 패킷 (길이)"); }
        public byte Byte() { Need(1); return _b[_p++]; }
        public bool Bool() => Byte() != 0;
        public uint U32() { Need(4); uint v = (uint)(_b[_p] << 24 | _b[_p + 1] << 16 | _b[_p + 2] << 8 | _b[_p + 3]); _p += 4; return v; }
        public ulong U64() => (ulong)U32() << 32 | U32();
        public byte[] Str() { uint n = U32(); if (n > int.MaxValue) throw new SshException("잘못된 문자열 길이"); Need((int)n); var r = new byte[n]; Array.Copy(_b, _p, r, 0, (int)n); _p += (int)n; return r; }
        public (int off, int len) StrRef() { uint n = U32(); Need((int)n); int o = _p; _p += (int)n; return (o, (int)n); }
        public string Text() => Encoding.UTF8.GetString(Str());
        public string Ascii() => Encoding.ASCII.GetString(Str());
        public BigInteger Mpint() { var b = Str(); if (b.Length == 0) return BigInteger.Zero; var le = new byte[b.Length + 1]; for (int i = 0; i < b.Length; i++) le[i] = b[b.Length - 1 - i]; return new BigInteger(le); }
        public byte[] Rest() { var r = new byte[Left]; Array.Copy(_b, _p, r, 0, r.Length); _p = _end; return r; }
        public byte[] Raw => _b;
    }

    public sealed class SshException : Exception
    {
        public uint Reason;
        public SshException(string m, uint reason = 2) : base(m) { Reason = reason; }
    }

    public static class Msg
    {
        public const byte Disconnect = 1, Ignore = 2, Unimplemented = 3, Debug = 4, ServiceRequest = 5, ServiceAccept = 6, ExtInfo = 7;
        public const byte KexInit = 20, NewKeys = 21, KexDhInit = 30, KexDhReply = 31;
        public const byte UserauthRequest = 50, UserauthFailure = 51, UserauthSuccess = 52, UserauthBanner = 53, UserauthPkOk = 60;
        public const byte GlobalRequest = 80, RequestSuccess = 81, RequestFailure = 82;
        public const byte ChannelOpen = 90, ChannelOpenConfirm = 91, ChannelOpenFailure = 92, ChannelWindowAdjust = 93, ChannelData = 94, ChannelExtendedData = 95,
            ChannelEof = 96, ChannelClose = 97, ChannelRequest = 98, ChannelSuccess = 99, ChannelFailure = 100;
    }
}
