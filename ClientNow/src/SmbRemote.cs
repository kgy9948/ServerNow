// SMB (Windows 공유 폴더) — \\서버\공유 를 Windows 가 직접 처리, 다른 계정이면 WNetAddConnection2 로 로그인
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using NowKit;

namespace ClientNow
{
    sealed class SmbRemote : IRemote
    {
        string _host, _home;
        public string Proto => "SMB";
        public string Home => _home;
        public bool Alive => true;

        public static SmbRemote Connect(string host, string path, string user, string pw)
        {
            host = host.Trim('\\', '/');
            var r = new SmbRemote { _host = host, _home = RPath.Norm(path) };
            var share = r._home.Trim('/').Split('/')[0];
            if (!string.IsNullOrEmpty(user))
            {
                var unc = @"\\" + host + "\\" + (share.Length > 0 ? share : "IPC$");
                var nr = new NETRESOURCE { dwType = 0, lpRemoteName = unc };
                int e = WNetAddConnection2(ref nr, pw ?? "", user, 0);
                if (e == 1219) { WNetCancelConnection2(unc, 0, true); e = WNetAddConnection2(ref nr, pw ?? "", user, 0); }   // 다른 계정으로 이미 연결됨
                if (e != 0 && e != 1219) throw new RemoteException(e == 1326 || e == 86 ? I18n.T("로그인 실패: 사용자 이름 또는 비밀번호가 틀렸습니다.")
                    : e == 53 || e == 67 ? I18n.T("공유 폴더를 찾을 수 없습니다 (서버 이름 · 공유 이름을 확인하세요).") : new System.ComponentModel.Win32Exception(e).Message);
            }
            if (share.Length > 0 && !Directory.Exists(r.Local("/" + share)))
                throw new RemoteException(I18n.T("공유 폴더를 찾을 수 없습니다 (서버 이름 · 공유 이름을 확인하세요)."));
            if (share.Length == 0) r.Shares();   // 서버에 닿는지 확인
            return r;
        }
        public IRemote Clone() => new SmbRemote { _host = _host, _home = _home };

        string Local(string path)
        {
            var p = RPath.Norm(path);
            if (p == "/") return @"\\" + _host;
            return @"\\" + _host + p.Replace('/', '\\');
        }
        static bool IsRoot(string path) => RPath.Norm(path) == "/";

        List<RItem> Shares()
        {
            var res = new List<RItem>();
            int er = 0, tot = 0, resume = 0;
            int rc = NetShareEnum(_host, 1, out var buf, -1, ref er, ref tot, ref resume);
            if (rc != 0) throw new RemoteException(rc == 53 ? I18n.T("서버 이름을 찾을 수 없습니다.") : rc == 5 ? I18n.T("권한이 없습니다.") : new System.ComponentModel.Win32Exception(rc).Message);
            try
            {
                int sz = Marshal.SizeOf(typeof(SHARE_INFO_1));
                for (int i = 0; i < er; i++)
                {
                    var si = (SHARE_INFO_1)Marshal.PtrToStructure(buf + i * sz, typeof(SHARE_INFO_1));
                    if ((si.shi1_type & 0xFF) != 0 || (si.shi1_type & 0x80000000) != 0) continue;   // 디스크 공유만, 숨김 관리 공유 제외
                    res.Add(new RItem { Name = si.shi1_netname, IsDir = true, MTime = DateTime.MinValue });
                }
            }
            finally { NetApiBufferFree(buf); }
            return res.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        static T Io<T>(Func<T> f)
        {
            try { return f(); }
            catch (UnauthorizedAccessException) { throw new RemoteException(I18n.T("권한이 없습니다.")); }
            catch (FileNotFoundException) { throw new RemoteException(I18n.T("파일이나 폴더가 없습니다.")); }
            catch (DirectoryNotFoundException) { throw new RemoteException(I18n.T("파일이나 폴더가 없습니다.")); }
            catch (IOException ex) when (ex.HResult == unchecked((int)0x80070070) || ex.HResult == unchecked((int)0x80070027)) { throw new RemoteException(I18n.T("서버 저장 공간이 부족합니다.")); }
            catch (IOException ex) { throw new RemoteException(ex.Message, ex); }
        }
        static void Io(Action a) => Io(() => { a(); return 0; });

        static RItem From(FileSystemInfo i) => new RItem
        {
            Name = i.Name, IsDir = i is DirectoryInfo, Size = i is FileInfo f ? f.Length : 0, MTime = i.LastWriteTimeUtc,
            ReadOnly = (i.Attributes & FileAttributes.ReadOnly) != 0 && i is FileInfo
        };

        public List<RItem> List(string path)
        {
            if (IsRoot(path)) return Shares();
            return Io(() => new DirectoryInfo(Local(path)).EnumerateFileSystemInfos()
                .Where(i => (i.Attributes & FileAttributes.System) == 0 || (i.Attributes & FileAttributes.Hidden) == 0).Select(From).ToList());
        }

        public RItem Stat(string path)
        {
            if (IsRoot(path)) return new RItem { Name = "/", IsDir = true };
            var l = Local(path);
            try
            {
                if (RPath.Norm(path).Count(c => c == '/') == 1) return Directory.Exists(l) ? new RItem { Name = RPath.Name(path), IsDir = true } : null;
                if (File.Exists(l)) return From(new FileInfo(l));
                if (Directory.Exists(l)) return From(new DirectoryInfo(l));
            }
            catch { }
            return null;
        }

        public void Download(string path, Stream dst, long offset, Action<long> progress, CancellationToken ct) => Io(() =>
        {
            using (var f = new FileStream(Local(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
            {
                f.Position = offset;
                var buf = new byte[1 << 20]; int n;
                while ((n = f.Read(buf, 0, buf.Length)) > 0) { ct.ThrowIfCancellationRequested(); dst.Write(buf, 0, n); progress?.Invoke(n); }
            }
        });

        public void Upload(Stream src, string path, long offset, long total, DateTime? mtimeUtc, Action<long> progress, CancellationToken ct) => Io(() =>
        {
            var l = Local(path);
            using (var f = new FileStream(l, offset > 0 ? FileMode.OpenOrCreate : FileMode.Create, FileAccess.Write, FileShare.Read, 1 << 16))
            {
                if (offset == 0 && total > 0) try { f.SetLength(total); } catch { }
                f.Position = offset;
                var buf = new byte[1 << 20]; int n;
                while ((n = src.Read(buf, 0, buf.Length)) > 0) { ct.ThrowIfCancellationRequested(); f.Write(buf, 0, n); progress?.Invoke(n); }
                f.SetLength(f.Position);
            }
            if (mtimeUtc.HasValue) try { File.SetLastWriteTimeUtc(l, mtimeUtc.Value); } catch { }
        });

        public void Mkdir(string path) => Io(() => { if (Directory.Exists(Local(path)) || File.Exists(Local(path))) throw new RemoteException(I18n.T("같은 이름이 이미 있습니다.")); Directory.CreateDirectory(Local(path)); });
        public void Delete(string path, bool isDir) => Io(() =>
        {
            var l = Local(path);
            if (isDir) Directory.Delete(l, false);
            else { var a = File.GetAttributes(l); if ((a & FileAttributes.ReadOnly) != 0) File.SetAttributes(l, a & ~FileAttributes.ReadOnly); File.Delete(l); }
        });
        public void Rename(string from, string to) => Io(() =>
        {
            var a = Local(from); var b = Local(to);
            if (File.Exists(b) || Directory.Exists(b)) throw new RemoteException(I18n.T("같은 이름이 이미 있습니다."));
            if (Directory.Exists(a)) Directory.Move(a, b); else File.Move(a, b);
        });
        public void Dispose() { }

        // ── Win32 ──
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct NETRESOURCE { public int dwScope, dwType, dwDisplayType, dwUsage; public string lpLocalName, lpRemoteName, lpComment, lpProvider; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct SHARE_INFO_1 { public string shi1_netname; public uint shi1_type; public string shi1_remark; }
        [DllImport("mpr.dll", CharSet = CharSet.Unicode)] static extern int WNetAddConnection2(ref NETRESOURCE nr, string pw, string user, int flags);
        [DllImport("mpr.dll", CharSet = CharSet.Unicode)] static extern int WNetCancelConnection2(string name, int flags, bool force);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetShareEnum(string server, int level, out IntPtr buf, int prefmaxlen, ref int entriesread, ref int totalentries, ref int resume);
        [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr buf);
    }
}
