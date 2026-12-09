using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using NowKit;

namespace NowNet
{
    /// <summary>
    /// 트래픽 · 리소스 제한. 값은 KB/s (0 = 제한 없음).
    /// Up = 클라이언트가 올리는 쪽(서버가 받음), Down = 클라이언트가 받는 쪽(서버가 보냄).
    /// SFTP · SCP · FTP · WebDAV · ClientNow 모두 Vfs 의 파일 스트림을 지나므로 거기서 한 번에 막는다 (Windows 공유(SMB)는 Windows 가 직접 처리해 해당 없음).
    /// </summary>
    public sealed class Limits
    {
        public const int None = 0, Balanced = 1, Saver = 2, Custom = 3;
        public int Preset = None;
        // 직접 설정 값
        public int UpKBs, DownKBs, ConnKBs, UserKBs, MaxConn, MaxPerUser;
        public int Priority = 2;      // 0 낮음 · 1 낮은 편 · 2 보통 · 3 높은 편
        public bool Eco;              // Windows 효율 모드

        public static readonly string[] PresetNames = { "제한 없음 (최고 속도)", "균형 (다른 작업 먼저)", "절약 (백그라운드)", "직접 설정" };

        /// <summary>지금 적용되는 값 (프리셋이면 프리셋 값)</summary>
        public Limits Effective()
        {
            switch (Preset)
            {
                case Balanced: return new Limits { Preset = Balanced, Priority = 1 };
                case Saver: return new Limits { Preset = Saver, UpKBs = 10 * 1024, DownKBs = 10 * 1024, MaxConn = 10, Priority = 1, Eco = true };
                case Custom: return this;
                default: return new Limits();
            }
        }

        public object ToJson() => MiniJson.O("preset", (double)Preset, "up", (double)UpKBs, "down", (double)DownKBs, "conn", (double)ConnKBs, "user", (double)UserKBs,
            "maxConn", (double)MaxConn, "maxPerUser", (double)MaxPerUser, "priority", (double)Priority, "eco", Eco);

        public static Limits FromJson(object o)
        {
            var l = new Limits();
            if (o == null) return l;
            int N(string k, int d) => Math.Max(0, (int)MiniJson.Num(o, d, k));
            l.Preset = Math.Min(Custom, N("preset", 0)); l.UpKBs = N("up", 0); l.DownKBs = N("down", 0); l.ConnKBs = N("conn", 0); l.UserKBs = N("user", 0);
            l.MaxConn = N("maxConn", 0); l.MaxPerUser = N("maxPerUser", 0); l.Priority = Math.Min(3, N("priority", 2)); l.Eco = MiniJson.Bool(o, false, "eco");
            return l;
        }
    }

    /// <summary>토큰 버킷 (초당 rate 바이트, 0.25초 분량까지 몰아 쓰기)</summary>
    public sealed class Bucket
    {
        double _tokens; long _last = Stopwatch.GetTimestamp();
        readonly object _l = new object();

        /// <summary>n 바이트를 쓰고, 그만큼 기다려야 할 시간(ms)을 돌려준다 (rate 0 = 제한 없음)</summary>
        public int Take(int n, long ratePerSec)
        {
            if (ratePerSec <= 0 || n <= 0) return 0;
            lock (_l)
            {
                long now = Stopwatch.GetTimestamp();
                double cap = Math.Max(64 * 1024, ratePerSec / 4.0);
                _tokens = Math.Min(cap, _tokens + (now - _last) / (double)Stopwatch.Frequency * ratePerSec);
                _last = now;
                _tokens -= n;
                return _tokens >= 0 ? 0 : (int)Math.Ceiling(-_tokens * 1000.0 / ratePerSec);
            }
        }
    }

    public static class Throttle
    {
        static readonly Bucket GUp = new Bucket(), GDown = new Bucket();
        static readonly ConcurrentDictionary<string, Bucket> UUp = new ConcurrentDictionary<string, Bucket>(StringComparer.OrdinalIgnoreCase),
                                                             UDown = new ConcurrentDictionary<string, Bucket>(StringComparer.OrdinalIgnoreCase);

        /// <summary>파일에서 n 바이트를 읽음(down = 클라이언트로 보냄) / 씀(up). 넘치면 그만큼 기다리게 할 시간(ms)</summary>
        public static int Delay(Vfs fs, int n, bool down)
        {
            var c = Hub.Config?.Limits?.Effective();
            if (c == null || c.Preset == Limits.None) return 0;
            long K(int kb) => kb * 1024L;
            int d = (down ? GDown : GUp).Take(n, K(down ? c.DownKBs : c.UpKBs));
            if (fs != null)
            {
                d = Math.Max(d, (down ? fs.DownBucket : fs.UpBucket).Take(n, K(c.ConnKBs)));
                if (!string.IsNullOrEmpty(fs.UserName))
                {
                    var u = Hub.Config.Find(fs.UserName);
                    int ukb = u != null && u.MaxKBs >= 0 ? u.MaxKBs : c.UserKBs;
                    var map = down ? UDown : UUp;
                    d = Math.Max(d, map.GetOrAdd(fs.UserName, _ => new Bucket()).Take(n, K(ukb)));
                }
            }
            return Math.Min(d, 5000);
        }

        /// <summary>새 연결을 받아도 되나. 안 되면 이유 (사용자의 연결 수 · 전체 연결 수)</summary>
        public static string Deny(string user)
        {
            var c = Hub.Config?.Limits?.Effective();
            if (c == null) return null;
            var live = Hub.Sessions.Values.Where(x => !x.Aux).ToList();
            if (c.MaxConn > 0 && live.Count >= c.MaxConn) return "전체 연결 수 제한 (" + c.MaxConn + ")";
            var u = Hub.Config.Find(user);
            int per = u != null && u.MaxConn >= 0 ? u.MaxConn : c.MaxPerUser;
            if (per > 0 && live.Count(x => string.Equals(x.User, user, StringComparison.OrdinalIgnoreCase)) >= per) return "사용자 연결 수 제한 (" + per + ")";
            return null;
        }

        // ── 프로세스: 우선순위 · 효율 모드 ──
        [StructLayout(LayoutKind.Sequential)] struct PowerThrottling { public uint Version, ControlMask, StateMask; }
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetProcessInformation(IntPtr h, int cls, ref PowerThrottling info, int size);

        public static void ApplyProcess()
        {
            var c = Hub.Config?.Limits?.Effective() ?? new Limits();
            try
            {
                var me = Process.GetCurrentProcess();
                me.PriorityClass = c.Priority <= 0 ? ProcessPriorityClass.Idle : c.Priority == 1 ? ProcessPriorityClass.BelowNormal : c.Priority >= 3 ? ProcessPriorityClass.AboveNormal : ProcessPriorityClass.Normal;
                // ProcessPowerThrottling(4): EXECUTION_SPEED(1) — 켜면 효율 모드, 끄면 Windows 가 알아서
                var p = new PowerThrottling { Version = 1, ControlMask = 1, StateMask = c.Eco ? 1u : 0u };
                if (!c.Eco) p.ControlMask = 0;
                SetProcessInformation(me.Handle, 4, ref p, Marshal.SizeOf(typeof(PowerThrottling)));
            }
            catch (Exception ex) { Kit.Log("우선순위 적용 실패: " + ex.Message); }
        }
    }

    /// <summary>읽고 쓸 때 속도 제한을 거는 파일 스트림 (FileStream 그대로 쓰는 곳이 많아 상속)</summary>
    public sealed class LimitedFileStream : FileStream
    {
        readonly Vfs _fs;
        public LimitedFileStream(Vfs fs, string path, FileMode mode, FileAccess access, FileShare share, int buffer, FileOptions opt = FileOptions.None)
            : base(path, mode, access, share, buffer, opt) { _fs = fs; }

        public override int Read(byte[] array, int offset, int count)
        {
            int n = base.Read(array, offset, count);
            int d = n > 0 ? Throttle.Delay(_fs, n, true) : 0;
            if (d > 0) Thread.Sleep(d);
            return n;
        }

        public override void Write(byte[] array, int offset, int count)
        {
            int d = Throttle.Delay(_fs, count, false);
            if (d > 0) Thread.Sleep(d);
            base.Write(array, offset, count);
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        {
            int n = await base.ReadAsync(buffer, offset, count, ct).ConfigureAwait(false);
            int d = n > 0 ? Throttle.Delay(_fs, n, true) : 0;
            if (d > 0) await Task.Delay(d, ct).ConfigureAwait(false);
            return n;
        }

        public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        {
            int d = Throttle.Delay(_fs, count, false);
            if (d > 0) await Task.Delay(d, ct).ConfigureAwait(false);
            await base.WriteAsync(buffer, offset, count, ct).ConfigureAwait(false);
        }
    }
}
