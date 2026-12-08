// 전송 대기열 — 동시 전송(연결 여러 개) · 폴더 통째로 · 이어받기 · 겹칠 때 묻기 · 끊기면 다시 연결
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using NowKit;

namespace ClientNow
{
    public enum TState { Queued, Running, Done, Failed, Canceled, Skipped }
    public enum Conflict { Ask, Overwrite, Resume, Skip, NewerOnly, Rename }

    public sealed class TJob
    {
        public int Id;
        public bool Up;            // true = 올리기
        public string Local, Remote;
        public bool IsDir;
        public long Size, Done;
        public DateTime MTime;     // 원본 수정 시각 (UTC)
        public TState State;
        public string Error;
        public DateTime Started, Ended;
        public string Name => Up ? Path.GetFileName(Local.TrimEnd('\\')) : RPath.Name(Remote);
        internal CancellationTokenSource Cts = new CancellationTokenSource();
        internal int Tries;
        internal bool Decided;   // 겹침 처리를 이미 정함 (다시 시도할 때 또 묻지 않음)
        public double Speed;       // B/s (진행 중일 때)
    }

    /// <summary>한 사이트에 대한 연결 묶음: 둘러보기용 1개 + 전송용 여러 개</summary>
    public sealed class Session : IDisposable
    {
        public readonly Site Site;
        readonly string _pw;
        public IRemote Main { get; private set; }
        public readonly object Lock = new object();
        public string Title => (Site.Name.Length > 0 ? Site.Name : Site.Host);

        Session(Site s, string pw, IRemote main) { Site = s; _pw = pw; Main = main; }

        internal static Session Demo(Site s, IRemote r) => new Session(s, "", r);

        public static Session Open(Site s, string password = null)
        {
            var pw = password ?? s.Password ?? "";
            return new Session(s, pw, Remotes.Connect(s, pw));
        }

        /// <summary>둘러보기 연결이 끊겼으면 다시 연결해서 f 를 한 번 더</summary>
        public T Use<T>(Func<IRemote, T> f)
        {
            lock (Lock)
            {
                if (!Main.Alive) Reconnect();
                try { return f(Main); }
                catch (RemoteException) when (!Main.Alive) { Reconnect(); return f(Main); }
            }
        }
        public void Use(Action<IRemote> a) => Use(r => { a(r); return 0; });

        void Reconnect() { try { Main.Dispose(); } catch { } Main = Remotes.Connect(Site, _pw); }

        public IRemote NewConnection()
        {
            lock (Lock) { if (Main.Alive) try { return Main.Clone(); } catch (RemoteException) { } }
            return Remotes.Connect(Site, _pw);
        }

        public void Dispose() { try { Main?.Dispose(); } catch { } }
    }

    public sealed class Transfers
    {
        public readonly Session S;
        readonly List<TJob> _jobs = new List<TJob>();
        readonly List<Thread> _workers = new List<Thread>();
        int _ids, _running;
        volatile bool _stop;
        public Conflict Policy = Conflict.Ask;
        /// <summary>UI · CLI 가 정함: (작업, 원본 크기·시각, 대상 크기·시각) → 선택 + "모두 적용"</summary>
        public Func<TJob, RItem, Tuple<Conflict, bool>> AskConflict = (j, t) => Tuple.Create(Conflict.Overwrite, false);
        public event Action<TJob> Finished;
        public event Action<string> DirChanged;   // 원격 폴더 내용이 바뀜 (UI 새로 고침)
        public event Action<string> LocalChanged;

        public Transfers(Session s) { S = s; }

        public int Parallel => Math.Max(1, Math.Min(16, S.Site.Parallel));

        public List<TJob> Snapshot() { lock (_jobs) return _jobs.ToList(); }
        public bool Busy { get { lock (_jobs) return _jobs.Any(j => j.State == TState.Queued || j.State == TState.Running); } }

        public TJob Upload(string local, string remoteDir)
        {
            bool dir = Directory.Exists(local);
            var j = new TJob { Up = true, Local = local, IsDir = dir, Remote = RPath.Join(remoteDir, Path.GetFileName(local.TrimEnd('\\'))) };
            if (!dir) { var fi = new FileInfo(local); j.Size = fi.Length; j.MTime = fi.LastWriteTimeUtc; }
            Add(j); return j;
        }
        public TJob Download(RItem it, string remoteDir, string localDir)
        {
            var j = new TJob { Up = false, Remote = RPath.Join(remoteDir, it.Name), Local = Path.Combine(localDir, SafeName(it.Name)), IsDir = it.IsDir, Size = it.Size, MTime = it.MTime };
            Add(j); return j;
        }

        /// <summary>Windows 에서 못 쓰는 글자는 바꿈</summary>
        public static string SafeName(string n)
        {
            foreach (var c in Path.GetInvalidFileNameChars()) n = n.Replace(c, '_');
            n = n.TrimEnd(' ', '.');
            var stem = n.Split('.')[0].ToUpperInvariant();
            if (new[] { "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "LPT1", "LPT2", "LPT3" }.Contains(stem)) n = "_" + n;
            return n.Length == 0 ? "_" : n;
        }

        void Add(TJob j, bool front = false)
        {
            lock (_jobs)
            {
                j.Id = ++_ids;
                if (front) { int i = _jobs.FindIndex(x => x.State == TState.Queued); _jobs.Insert(i < 0 ? _jobs.Count : i, j); } else _jobs.Add(j);
                Pump();
            }
        }

        void Pump()
        {
            _stop = false;
            _workers.RemoveAll(t => !t.IsAlive);
            int want = Math.Min(Parallel, _jobs.Count(x => x.State == TState.Queued) + _running);
            while (_workers.Count < want)
            {
                var t = new Thread(Worker) { IsBackground = true, Name = "xfer" };
                _workers.Add(t); t.Start();
            }
        }

        /// <summary>화면 예시용: 실행하지 않고 목록에만</summary>
        internal void AddFake(TJob j) { lock (_jobs) { j.Id = ++_ids; _jobs.Add(j); } }

        public void Cancel(TJob j)
        {
            lock (_jobs) { if (j.State == TState.Queued) { j.State = TState.Canceled; return; } }
            j.Cts.Cancel();
        }
        public void CancelAll() { foreach (var j in Snapshot()) if (j.State == TState.Queued || j.State == TState.Running) Cancel(j); }
        public void Retry(TJob j) { lock (_jobs) { if (j.State != TState.Failed && j.State != TState.Canceled) return; j.State = TState.Queued; j.Error = null; j.Tries = 0; j.Done = 0; j.Decided = false; j.Cts = new CancellationTokenSource(); Pump(); } }
        public void ClearFinished() { lock (_jobs) _jobs.RemoveAll(j => j.State == TState.Done || j.State == TState.Skipped || j.State == TState.Canceled); }
        public void Shutdown() { _stop = true; CancelAll(); }

        void Worker()
        {
            IRemote rem = null;
            try
            {
                while (!_stop)
                {
                    TJob j;
                    lock (_jobs)
                    {
                        j = _jobs.FirstOrDefault(x => x.State == TState.Queued);
                        if (j == null) break;
                        j.State = TState.Running; j.Started = DateTime.Now; _running++;
                    }
                    try
                    {
                        if (rem == null || !rem.Alive) { try { rem?.Dispose(); } catch { } rem = S.NewConnection(); }
                        Run(j, rem);
                        j.State = j.State == TState.Skipped ? TState.Skipped : TState.Done;
                    }
                    catch (OperationCanceledException) { j.State = TState.Canceled; }
                    catch (Exception ex)
                    {
                        if (j.Cts.IsCancellationRequested) j.State = TState.Canceled;
                        else if (rem != null && !rem.Alive && ++j.Tries <= 3)
                        {
                            // 연결이 끊김 → 잠시 뒤 이어서 다시 (이어받기 정책으로)
                            lock (_jobs) { j.State = TState.Queued; j.Error = null; }
                            Thread.Sleep(800 * j.Tries);
                            lock (_jobs) _running--;
                            continue;
                        }
                        else { j.State = TState.Failed; j.Error = ex is RemoteException ? ex.Message : Remotes.Friendly(ex); Kit.Log("transfer " + j.Remote + ": " + ex); }
                    }
                    j.Ended = DateTime.Now; j.Speed = 0;
                    lock (_jobs) _running--;
                    try { Finished?.Invoke(j); } catch { }
                }
            }
            finally { try { rem?.Dispose(); } catch { } }
        }

        void Run(TJob j, IRemote rem)
        {
            var ct = j.Cts.Token;
            if (j.IsDir) { Dir(j, rem); return; }
            if (j.Up) Up(j, rem, ct); else Down(j, rem, ct);
        }

        // ── 폴더: 대상 폴더를 만들고 안의 항목을 대기열에 추가 ──
        void Dir(TJob j, IRemote rem)
        {
            if (j.Up)
            {
                var st = rem.Stat(j.Remote);
                if (st == null) { if (rem is NowRemote nr) nr.MkdirP(j.Remote); else rem.Mkdir(j.Remote); }
                else if (!st.IsDir) throw new RemoteException(I18n.T("같은 이름의 파일이 있어 폴더를 만들 수 없습니다."));
                var di = new DirectoryInfo(j.Local);
                var kids = new List<TJob>();
                foreach (var i in di.EnumerateFileSystemInfos())
                {
                    if ((i.Attributes & FileAttributes.ReparsePoint) != 0 && i is DirectoryInfo) continue;   // 정션 무한 반복 방지
                    var k = new TJob { Up = true, Local = i.FullName, Remote = RPath.Join(j.Remote, i.Name), IsDir = i is DirectoryInfo };
                    if (i is FileInfo fi) { k.Size = fi.Length; k.MTime = fi.LastWriteTimeUtc; }
                    kids.Add(k);
                }
                lock (_jobs) foreach (var k in kids.OrderBy(k => k.IsDir)) { k.Id = ++_ids; _jobs.Add(k); }
                DirChanged?.Invoke(RPath.Parent(j.Remote));
            }
            else
            {
                if (File.Exists(j.Local)) throw new RemoteException(I18n.T("같은 이름의 파일이 있어 폴더를 만들 수 없습니다."));
                Directory.CreateDirectory(j.Local);
                var kids = rem.List(j.Remote).Select(i => new TJob { Up = false, Remote = RPath.Join(j.Remote, i.Name), Local = Path.Combine(j.Local, SafeName(i.Name)), IsDir = i.IsDir, Size = i.Size, MTime = i.MTime }).ToList();
                lock (_jobs) foreach (var k in kids.OrderBy(k => k.IsDir)) { k.Id = ++_ids; _jobs.Add(k); }
                LocalChanged?.Invoke(Path.GetDirectoryName(j.Local));
            }
            lock (_jobs) Pump();
        }

        Conflict Decide(TJob j, RItem target)
        {
            var p = Policy;
            if (p == Conflict.Ask)
            {
                var a = AskConflict(j, target);
                if (a.Item2) Policy = a.Item1;
                p = a.Item1;
            }
            if (p == Conflict.NewerOnly) p = j.MTime > target.MTime.AddSeconds(2) ? Conflict.Overwrite : Conflict.Skip;
            if (p == Conflict.Resume && (target.Size >= j.Size || target.Size == 0)) p = target.Size == j.Size ? Conflict.Skip : Conflict.Overwrite;
            return p;
        }

        void Down(TJob j, IRemote rem, CancellationToken ct)
        {
            long off = 0;
            if (File.Exists(j.Local) && !j.Decided)
            {
                var fi = new FileInfo(j.Local);
                var c = Decide(j, new RItem { Name = fi.Name, Size = fi.Length, MTime = fi.LastWriteTimeUtc });
                if (c == Conflict.Skip) { j.State = TState.Skipped; return; }
                if (c == Conflict.Rename) j.Local = Unique(j.Local);
                if (c == Conflict.Resume) off = fi.Length;
            }
            else if (j.Done > 0 && File.Exists(j.Local)) off = Math.Min(new FileInfo(j.Local).Length, j.Done);   // 끊긴 뒤 다시
            j.Decided = true; j.Done = off;
            var sw = Stopwatch.StartNew(); long last = off; var lastT = 0.0;
            Action<long> prog = n =>
            {
                Interlocked.Add(ref j.Done, n);
                var t = sw.Elapsed.TotalSeconds; if (t - lastT >= 0.5) { j.Speed = (j.Done - last) / (t - lastT); last = j.Done; lastT = t; }
            };
            if (rem is NowRemote nr && off == 0 && j.Size >= NowRemote.SplitAbove && Parallel > 1)
                try { NowRemote.ParallelDownload(nr, j.Remote, j.Size, j.Local, Math.Max(4, Parallel), prog, ct); }
                catch { j.Done = 0; throw; }   // 조각이 군데군데 받아졌으니 다시 하면 처음부터
            else
                using (var f = new FileStream(j.Local, off > 0 ? FileMode.OpenOrCreate : FileMode.Create, FileAccess.Write, FileShare.Read, 1 << 16))
                {
                    f.SetLength(off); f.Position = off;
                    rem.Download(j.Remote, f, off, prog, ct);
                }
            if (j.MTime > DateTime.MinValue) try { File.SetLastWriteTimeUtc(j.Local, j.MTime); } catch { }
            LocalChanged?.Invoke(Path.GetDirectoryName(j.Local));
        }

        void Up(TJob j, IRemote rem, CancellationToken ct)
        {
            long off = 0;
            var st = rem.Stat(j.Remote);
            if (st != null && st.IsDir) throw new RemoteException(I18n.T("같은 이름의 폴더가 있습니다."));
            if (st != null && !j.Decided)
            {
                var c = Decide(j, st);
                if (c == Conflict.Skip) { j.State = TState.Skipped; return; }
                if (c == Conflict.Rename) j.Remote = UniqueRemote(rem, j.Remote);
                if (c == Conflict.Resume) off = st.Size;
            }
            else if (j.Done > 0 && st != null) off = Math.Min(st.Size, j.Done);
            if (off > 0 && rem is DavRemote) off = 0;   // WebDAV 는 이어 올리기 불가 → 처음부터
            j.Decided = true; j.Done = off;
            var sw = Stopwatch.StartNew(); long last = off; var lastT = 0.0;
            Action<long> prog = n =>
            {
                Interlocked.Add(ref j.Done, n);
                var t = sw.Elapsed.TotalSeconds; if (t - lastT >= 0.5) { j.Speed = (j.Done - last) / (t - lastT); last = j.Done; lastT = t; }
            };
            if (rem is NowRemote nr && off == 0 && j.Size >= NowRemote.SplitAbove && Parallel > 1)
                try { NowRemote.ParallelUpload(nr, j.Local, j.Remote, j.Size, j.MTime, Math.Max(4, Parallel), prog, ct); }
                catch { j.Done = 0; throw; }
            else
                using (var f = new FileStream(j.Local, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
                {
                    f.Position = off;
                    rem.Upload(f, j.Remote, off, f.Length, j.MTime, prog, ct);
                }
            DirChanged?.Invoke(RPath.Parent(j.Remote));
        }

        static string Unique(string local)
        {
            var dir = Path.GetDirectoryName(local); var stem = Path.GetFileNameWithoutExtension(local); var ext = Path.GetExtension(local);
            for (int i = 2; ; i++) { var p = Path.Combine(dir, stem + " (" + i + ")" + ext); if (!File.Exists(p) && !Directory.Exists(p)) return p; }
        }
        static string UniqueRemote(IRemote rem, string path)
        {
            var dir = RPath.Parent(path); var n = RPath.Name(path); int d = n.LastIndexOf('.');
            var stem = d > 0 ? n.Substring(0, d) : n; var ext = d > 0 ? n.Substring(d) : "";
            for (int i = 2; ; i++) { var p = RPath.Join(dir, stem + " (" + i + ")" + ext); if (rem.Stat(p) == null) return p; }
        }

        /// <summary>원격 삭제 (폴더면 안의 것부터) — NOW 는 서버가 한 번에</summary>
        public static void DeleteTree(IRemote rem, string path, bool isDir, CancellationToken ct = default(CancellationToken))
        {
            if (!isDir || rem is NowRemote) { rem.Delete(path, isDir); return; }
            foreach (var i in rem.List(path)) { ct.ThrowIfCancellationRequested(); DeleteTree(rem, RPath.Join(path, i.Name), i.IsDir, ct); }
            rem.Delete(path, true);
        }
    }
}
