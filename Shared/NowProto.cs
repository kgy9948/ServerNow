// ClientNow ↔ ServerNow 전용 프로토콜 "NOW1" (TLS 위, 연결 여러 개를 동시에 써서 큰 파일도 나눠 받음)
//   요청 · 응답 = [u32 JSON 길이][JSON][본문 "len" 바이트]
//   찾기 = UDP 7981 브로드캐스트 "NOWDISCOVER1" → 서버가 JSON 으로 응답
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using NowKit;

namespace NowNet
{
    public static class NowProto
    {
        public const int DefaultPort = 7980, DiscoveryPort = 7981;
        public const string Magic = "NOW1", DiscoverMagic = "NOWDISCOVER1";

        public static void Write(Stream s, Dictionary<string, object> head, byte[] body = null, int bodyLen = -1)
        {
            if (body != null) head["len"] = (double)(bodyLen < 0 ? body.Length : bodyLen);
            var j = Encoding.UTF8.GetBytes(MiniJson.Write(head));
            var b = new byte[4 + j.Length];
            b[0] = (byte)(j.Length >> 24); b[1] = (byte)(j.Length >> 16); b[2] = (byte)(j.Length >> 8); b[3] = (byte)j.Length;
            Buffer.BlockCopy(j, 0, b, 4, j.Length);
            s.Write(b, 0, b.Length);
            if (body != null) s.Write(body, 0, bodyLen < 0 ? body.Length : bodyLen);
        }

        /// <summary>머리만 읽음 (본문은 호출자가 "len" 만큼 읽음). 연결이 끝났으면 null</summary>
        public static Dictionary<string, object> Read(Stream s)
        {
            var h = new byte[4];
            int got = 0;
            while (got < 4) { int r = s.Read(h, got, 4 - got); if (r <= 0) { if (got == 0) return null; throw new EndOfStreamException(); } got += r; }
            int n = h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3];
            if (n <= 0 || n > 16 << 20) throw new IOException("bad frame");
            var j = new byte[n]; ReadExactly(s, j, 0, n);
            return MiniJson.Obj(MiniJson.Parse(Encoding.UTF8.GetString(j))) ?? throw new IOException("bad frame");
        }

        public static void ReadExactly(Stream s, byte[] b, int off, int n)
        {
            while (n > 0) { int r = s.Read(b, off, n); if (r <= 0) throw new EndOfStreamException(); off += r; n -= r; }
        }

        public static string S(Dictionary<string, object> o, string k) => o != null && o.TryGetValue(k, out var v) ? v as string : null;
        public static long L(Dictionary<string, object> o, string k, long def = 0) => o != null && o.TryGetValue(k, out var v) && v is double d ? (long)d : def;
        public static bool B(Dictionary<string, object> o, string k, bool def = false) => o != null && o.TryGetValue(k, out var v) && v is bool b ? b : def;

        public static DateTime FromMs(long ms) => new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(ms);
        public static long ToMs(DateTime utc) => (long)(utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
    }
}
