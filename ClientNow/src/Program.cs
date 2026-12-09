using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using NowKit;
using NowNet.Ssh;

namespace ClientNow
{
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            Kit.Meta = new AppMeta
            {
                Name = "ClientNow", Repo = "kgy9948/ServerNow", AssetPrefix = "ClientNow", Brand = Color.FromArgb(0x38, 0xBB, 0xFF),
                DescKo = "파일 전송 (SFTP · FTP · WebDAV · SMB · ServerNow 고속 연결)", DescEn = "File transfer (SFTP, FTP, WebDAV, SMB, fast ServerNow link)",
                NeedsAdmin = false, ExtraThemes = true, Cli = true,
            };
            Transport.Log = Kit.Log;
            if (Updater.HandleApplyUpdate(args)) return 0;
            if (args.Length >= 2 && args[0] == "--shot") { DevShot.Run(args, () => { MainForm.Demo(); return new MainForm(); }); return 0; }
            if (args.Length > 0 && (args[0] == "--help" || args[0] == "-h" || args[0] == "/?")) return CliMain(new[] { "help" });
            if (args.Length > 0 && !args[0].StartsWith("--")) return CliMain(args);
            Sites.Load();
            Kit.RunGui(() => new MainForm(args));
            return 0;
        }

        // ═══════════ CLI ═══════════
        static int CliMain(string[] argv)
        {
            Cli.Begin();
            var a = Cli.Parse(argv);
            string cmd = a[0].ToLowerInvariant(); a.RemoveAt(0);
            Sites.Load();
            Trust.Ask = CliTrust;
            try
            {
                switch (cmd)
                {
                    case "ls": case "dir": case "list": return Ls(a);
                    case "get": case "download": return Get(a);
                    case "put": case "upload": return Put(a);
                    case "rm": case "del": case "delete": return Rm(a);
                    case "mkdir": return Mk(a);
                    case "mv": case "rename": return Mv(a);
                    case "sites": case "site": return SiteCmd(a);
                    case "discover": case "find": return DiscoverCmd();
                    case "trust": return TrustCmd(a);
                    case "version": Cli.Out("ClientNow " + Kit.Version); return 0;
                    case "help": Help(); return 0;
                    default: Cli.Err(I18n.F("알 수 없는 명령: {0}", cmd)); Help(); return 2;
                }
            }
            catch (Exception ex) { Cli.ProgressEnd(); Cli.Err(ex is RemoteException ? ex.Message : Remotes.Friendly(ex)); return 1; }
        }

        static void Help()
        {
            Cli.Out("ClientNow " + Kit.Version + " — " + I18n.T("파일 전송 (SFTP · FTP · WebDAV · SMB · ServerNow 고속 연결)"));
            Cli.Out("");
            Cli.Out(I18n.T("사용법") + ": ClientNow <" + I18n.T("명령") + "> <" + I18n.T("주소 또는 사이트 이름") + "> …");
            Cli.Out("");
            Cli.Out("  ls <target> [path]                       " + I18n.T("원격 폴더 목록"));
            Cli.Out("  get <target> <remote-path>… [--to DIR]   " + I18n.T("받기 (폴더는 통째로)"));
            Cli.Out("  put <target> <local-path>… [--to PATH]   " + I18n.T("올리기 (폴더는 통째로)"));
            Cli.Out("  rm <target> <path>… | mkdir <target> <path> | mv <target> <from> <to>");
            Cli.Out("  sites [list] | sites add <name> <url> [--save-password] | sites del <name>");
            Cli.Out("  sites import <nowlink.json> | sites has-local   " + I18n.T("NowLink (ServerNow nowlink pair --json)"));
            Cli.Out("  discover                                 " + I18n.T("같은 네트워크의 ServerNow 찾기"));
            Cli.Out("  trust list | trust del <key>             " + I18n.T("기억한 서버 키 · 인증서"));
            Cli.Out("  version | help");
            Cli.Out("");
            Cli.Out("  target = sftp://user@host[:port][/path] | ftp:// | ftpes:// | ftps:// | dav:// | davs:// | now://host | \\\\host\\share | " + I18n.T("사이트 이름"));
            Cli.Out("");
            Cli.Out(I18n.T("옵션") + ": --password P (" + I18n.T("또는 환경 변수") + " CLIENTNOW_PASSWORD)  --key FILE (SFTP)  --parallel N  --overwrite | --resume | --skip | --newer");
            Cli.Out(I18n.T("공통 옵션") + ": --json  -q  -y (" + I18n.T("처음 보는 서버 키를 묻지 않고 받아들임") + ")");
        }

        static bool CliTrust(string host, string fp, bool changed)
        {
            if (changed)
            {
                Cli.Err(I18n.F("경고: {0} 의 서버 키가 바뀌었습니다! 중간에서 누군가 가로채고 있을 수도 있습니다.", host));
                Cli.Err("  " + fp);
                if (Console.IsInputRedirected) { Cli.Err(I18n.T("확인할 수 없어 연결을 멈춥니다. 맞다면 'ClientNow trust del' 로 지운 뒤 다시 하세요.")); return false; }
                Console.Error.Write(I18n.T("그래도 계속하려면 'yes' 를 입력하세요") + ": ");
                return (Console.ReadLine() ?? "").Trim().Equals("yes", StringComparison.OrdinalIgnoreCase);
            }
            Cli.Err(I18n.F("처음 연결하는 서버입니다: {0}", host));
            Cli.Err("  " + fp);
            if (Cli.Yes) return true;
            if (Console.IsInputRedirected) { Cli.Err(I18n.T("확인하려면 -y 를 붙여 다시 실행하세요.")); return false; }
            return Cli.Confirm(I18n.T("이 서버를 믿고 기억할까요?"));
        }

        static string ReadSecret(string prompt)
        {
            Console.Error.Write(I18n.T(prompt) + ": ");
            if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
            var sb = new System.Text.StringBuilder();
            while (true)
            {
                var k = Console.ReadKey(true);
                if (k.Key == ConsoleKey.Enter) break;
                if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
                if (!char.IsControl(k.KeyChar)) sb.Append(k.KeyChar);
            }
            Console.Error.WriteLine();
            return sb.ToString();
        }

        /// <summary>사이트 이름이나 주소 → 연결 (비밀번호: 주소 · 저장 · --password · 환경 변수 · 물어봄)</summary>
        static Session Open(List<string> a, out string startPath)
        {
            if (a.Count == 0) throw new RemoteException(I18n.T("주소나 사이트 이름을 주세요."));
            var pwOpt = Cli.Opt(a, "--password");
            var par = Cli.Opt(a, "--parallel");
            var keyOpt = Cli.Opt(a, "--key");
            var t = a[0]; a.RemoveAt(0);
            var s = Sites.Find(t)?.Clone() ?? Site.Parse(t);
            if (par != null && int.TryParse(par, out var pn)) s.Parallel = Math.Max(1, Math.Min(16, pn));
            var pw = pwOpt ?? s.Password ?? Environment.GetEnvironmentVariable("CLIENTNOW_PASSWORD");
            if (keyOpt != null) s.KeyFile = keyOpt;
            startPath = s.Path;
            if (pw == null && s.Proto == "sftp" && s.User.Length > 0 && SshKeys.Likely(s.KeyFile))
            {
                try { return Session.Open(s, ""); }   // 공개 키로 먼저
                catch (RemoteException ex) when (ex.Message.StartsWith(I18n.T("로그인 실패")) && keyOpt == null) { }
            }
            if (pw == null && s.User.Length > 0) pw = ReadSecret(I18n.F("{0} 의 비밀번호", s.User + "@" + s.Host));
            return Session.Open(s, pw ?? "");
        }

        static string Abs(Session s, string start, string p)
        {
            var home = string.IsNullOrEmpty(start) ? s.Main.Home : start;
            if (string.IsNullOrEmpty(p)) return RPath.Norm(home);
            return p.StartsWith("/") ? RPath.Norm(p) : RPath.Norm(RPath.Join(home, p));
        }

        static string Size(long b) => b < 1024 ? b + " B" : b < 1 << 20 ? (b / 1024.0).ToString("0.#") + " KB" : b < 1L << 30 ? (b / 1048576.0).ToString("0.#") + " MB" : (b / 1073741824.0).ToString("0.##") + " GB";

        static int Ls(List<string> a)
        {
            using (var s = Open(a, out var start))
            {
                var path = Abs(s, start, a.FirstOrDefault());
                var items = s.Main.List(path).OrderByDescending(i => i.IsDir).ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ToList();
                if (Cli.Json)
                {
                    Cli.JsonOut(MiniJson.O("path", path, "items", items.Select(i => (object)MiniJson.O("name", i.Name, "dir", i.IsDir, "size", (double)i.Size,
                        "mtime", i.MTime > DateTime.MinValue ? i.MTime.ToString("o") : null)).ToList()));
                    return 0;
                }
                Cli.Out(path);
                Cli.Table(new[] { I18n.T("이름"), I18n.T("크기"), I18n.T("수정한 날짜") }, items.Select(i => (IList<string>)new[]
                    { i.Name + (i.IsDir ? "/" : ""), i.IsDir ? "" : Size(i.Size), i.MTime > DateTime.MinValue ? i.MTime.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "" }));
                return 0;
            }
        }

        static Conflict PolicyFrom(List<string> a)
        {
            if (Cli.Flag(a, "--overwrite")) return Conflict.Overwrite;
            if (Cli.Flag(a, "--resume")) return Conflict.Resume;
            if (Cli.Flag(a, "--skip")) return Conflict.Skip;
            if (Cli.Flag(a, "--newer")) return Conflict.NewerOnly;
            return Conflict.Ask;
        }

        static Tuple<Conflict, bool> CliConflict(TJob j, RItem t)
        {
            lock (typeof(Program))
            {
                Cli.ProgressEnd();
                if (Console.IsInputRedirected || Cli.Yes) return Tuple.Create(Conflict.Overwrite, false);
                Console.Error.Write(I18n.F("이미 있음: {0} — [o]덮어쓰기 [r]이어서 [s]건너뛰기 [n]새 이름 (대문자 = 모두): ", j.Up ? j.Remote : j.Local));
                var k = (Console.ReadLine() ?? "o").Trim();
                bool all = k.Length > 0 && char.IsUpper(k[0]);
                switch (k.ToLowerInvariant()) { case "r": return Tuple.Create(Conflict.Resume, all); case "s": return Tuple.Create(Conflict.Skip, all); case "n": return Tuple.Create(Conflict.Rename, all); default: return Tuple.Create(Conflict.Overwrite, all); }
            }
        }

        /// <summary>대기열이 빌 때까지 진행 상황 표시. 실패한 것이 있으면 1</summary>
        static int Wait(Transfers t)
        {
            var t0 = DateTime.Now;
            Console.CancelKeyPress += (o, e) => { e.Cancel = true; t.CancelAll(); };
            while (t.Busy)
            {
                Thread.Sleep(250);
                var all = t.Snapshot();
                var run = all.Where(j => j.State == TState.Running && !j.IsDir).ToList();
                long done = all.Where(j => !j.IsDir).Sum(j => j.Done), total = all.Where(j => !j.IsDir).Sum(j => j.Size);
                var sp = run.Sum(j => j.Speed);
                Cli.Progress(string.Format("{0}/{1}  {2} / {3}  {4}/s  {5}", all.Count(j => j.State == TState.Done && !j.IsDir), all.Count(j => !j.IsDir), Size(done), Size(total), Size((long)sp),
                    run.Count > 0 ? run[0].Name : ""));
            }
            Cli.ProgressEnd();
            var fin = t.Snapshot();
            var files = fin.Where(j => !j.IsDir).ToList();
            var secs = Math.Max(0.001, (DateTime.Now - t0).TotalSeconds);
            long bytes = files.Where(j => j.State == TState.Done).Sum(j => j.Size);
            if (Cli.Json)
            {
                Cli.JsonOut(MiniJson.O("done", (double)files.Count(j => j.State == TState.Done), "skipped", (double)files.Count(j => j.State == TState.Skipped),
                    "failed", fin.Where(j => j.State == TState.Failed).Select(j => (object)MiniJson.O("path", j.Up ? j.Local : j.Remote, "error", j.Error)).ToList(),
                    "bytes", (double)bytes, "seconds", secs));
            }
            else
            {
                foreach (var j in fin.Where(j => j.State == TState.Failed)) Cli.Err("✗ " + (j.Up ? j.Local : j.Remote) + ": " + j.Error);
                Cli.Out(I18n.F("완료 {0}개 · 건너뜀 {1}개 · 실패 {2}개 — {3} ({4}/s)", files.Count(j => j.State == TState.Done), files.Count(j => j.State == TState.Skipped),
                    fin.Count(j => j.State == TState.Failed), Size(bytes), Size((long)(bytes / secs))));
            }
            return fin.Any(j => j.State == TState.Failed || j.State == TState.Canceled) ? 1 : 0;
        }

        static int Get(List<string> a)
        {
            var policy = PolicyFrom(a);
            var to = Cli.Opt(a, "--to") ?? Environment.CurrentDirectory;
            using (var s = Open(a, out var start))
            {
                if (a.Count == 0) throw new RemoteException(I18n.T("받을 원격 경로를 주세요."));
                Directory.CreateDirectory(to);
                var t = new Transfers(s) { Policy = policy, AskConflict = CliConflict };
                foreach (var p in a)
                {
                    var rp = Abs(s, start, p);
                    var st = s.Main.Stat(rp) ?? throw new RemoteException(I18n.F("없음: {0}", rp));
                    st.Name = RPath.Name(rp);
                    t.Download(st, RPath.Parent(rp), Path.GetFullPath(to));
                }
                return Wait(t);
            }
        }

        static int Put(List<string> a)
        {
            var policy = PolicyFrom(a);
            var to = Cli.Opt(a, "--to");
            using (var s = Open(a, out var start))
            {
                if (a.Count == 0) throw new RemoteException(I18n.T("올릴 파일이나 폴더를 주세요."));
                var dir = Abs(s, start, to);
                var st = s.Main.Stat(dir);
                if (st == null || !st.IsDir) throw new RemoteException(I18n.F("원격 폴더가 없습니다: {0}", dir));
                var t = new Transfers(s) { Policy = policy, AskConflict = CliConflict };
                foreach (var p in a)
                {
                    var full = Path.GetFullPath(p);
                    if (!File.Exists(full) && !Directory.Exists(full)) throw new RemoteException(I18n.F("없음: {0}", p));
                    t.Upload(full, dir);
                }
                return Wait(t);
            }
        }

        static int Rm(List<string> a)
        {
            using (var s = Open(a, out var start))
            {
                foreach (var p in a)
                {
                    var rp = Abs(s, start, p);
                    var st = s.Main.Stat(rp) ?? throw new RemoteException(I18n.F("없음: {0}", rp));
                    if (st.IsDir && !Cli.Confirm(I18n.F("폴더 {0} 와 안의 모든 것을 지울까요?", rp))) continue;
                    Transfers.DeleteTree(s.Main, rp, st.IsDir);
                    Cli.Out(I18n.F("지움: {0}", rp));
                }
                return 0;
            }
        }

        static int Mk(List<string> a)
        {
            using (var s = Open(a, out var start))
            {
                foreach (var p in a) { var rp = Abs(s, start, p); s.Main.Mkdir(rp); Cli.Out(I18n.F("만듦: {0}", rp)); }
                return 0;
            }
        }

        static int Mv(List<string> a)
        {
            using (var s = Open(a, out var start))
            {
                if (a.Count < 2) throw new RemoteException(I18n.T("원래 경로와 새 경로를 주세요."));
                s.Main.Rename(Abs(s, start, a[0]), Abs(s, start, a[1]));
                return 0;
            }
        }

        static int SiteCmd(List<string> a)
        {
            string sub = a.Count > 0 ? a[0].ToLowerInvariant() : "list"; if (a.Count > 0) a.RemoveAt(0);
            switch (sub)
            {
                case "list": case "ls":
                    if (Cli.Json) { Cli.JsonOut(Sites.All.Select(s => (object)MiniJson.O("name", s.Name, "url", s.Url, "proto", s.Proto, "savedPassword", s.PassEnc.Length > 0)).ToList()); return 0; }
                    if (Sites.All.Count == 0) { Cli.Out(I18n.T("저장한 사이트가 없습니다.")); return 0; }
                    Cli.Table(new[] { I18n.T("이름"), I18n.T("프로토콜"), I18n.T("주소") }, Sites.All.Select(s => (IList<string>)new[] { s.Name, Site.ProtoLabel(s.Proto), s.Url }));
                    return 0;
                case "add":
                    {
                        bool save = Cli.Flag(a, "--save-password"); var pw = Cli.Opt(a, "--password");
                        if (a.Count < 2) { Cli.Err(I18n.T("이름과 주소를 주세요.")); return 2; }
                        var s = Site.Parse(a[1]); s.Name = a[0];
                        if (pw != null) s.Password = pw;
                        else if (save && s.PassEnc.Length == 0 && s.User.Length > 0) s.Password = ReadSecret("비밀번호");
                        s.SavePass = save || s.PassEnc.Length > 0;
                        Sites.All.RemoveAll(x => string.Equals(x.Name, s.Name, StringComparison.OrdinalIgnoreCase));
                        Sites.All.Add(s); Sites.Save();
                        Cli.Out(I18n.F("저장함: {0} → {1}", s.Name, s.Url)); return 0;
                    }
                case "import":
                    {
                        // ServerNow nowlink pair --json 의 결과 (LauncherNow '앱 연결' 이 넘겨 줌)
                        if (a.Count < 1 || !File.Exists(a[0])) { Cli.Err(I18n.T("가져올 파일을 주세요.")); return 2; }
                        object o;
                        try { o = MiniJson.Parse(File.ReadAllText(a[0], Encoding.UTF8)); } catch (Exception ex) { Cli.Err(ex.Message); return 1; }
                        var tok = MiniJson.Str(o, "token"); var host = MiniJson.Str(o, "host") ?? "127.0.0.1";
                        if (string.IsNullOrEmpty(tok)) { Cli.Err(I18n.T("NowLink 토큰이 없습니다 — LauncherNow 에서 다시 연결하세요.")); return 1; }
                        var s = new Site { Name = MiniJson.Str(o, "name") ?? "NowLink", Proto = "now", Host = host, Port = (int)MiniJson.Num(o, 7980, "port"), User = MiniJson.Str(o, "user") ?? "", Link = true, SavePass = true };
                        s.Password = tok;
                        var fp = MiniJson.Str(o, "fp");
                        if (!string.IsNullOrEmpty(fp)) Trust.Set(Trust.Key("now", s.Host, s.RealPort), fp);
                        Sites.All.RemoveAll(x => (x.Link && x.IsLocal) || string.Equals(x.Name, s.Name, StringComparison.OrdinalIgnoreCase));
                        Sites.All.Insert(0, s); Sites.Save();
                        Cli.Out(I18n.F("저장함: {0} → {1}", s.Name, s.Url)); return 0;
                    }
                case "has-local":
                    // 종료 코드 0 = 이 PC 의 ServerNow 가 NowLink 사이트로 있음, 1 = 없음
                    return Sites.All.Any(x => x.Link && x.IsLocal && x.PassEnc.Length > 0) ? 0 : 1;
                case "del": case "rm": case "remove":
                    if (a.Count < 1 || Sites.All.RemoveAll(x => string.Equals(x.Name, a[0], StringComparison.OrdinalIgnoreCase)) == 0) { Cli.Err(I18n.T("그런 사이트가 없습니다.")); return 1; }
                    Sites.Save(); Cli.Out(I18n.F("지움: {0}", a[0])); return 0;
                default: Cli.Err(I18n.F("알 수 없는 명령: {0}", sub)); return 2;
            }
        }

        static int DiscoverCmd()
        {
            var f = Discover.Run();
            if (Cli.Json)
            {
                Cli.JsonOut(f.Select(x => (object)MiniJson.O("name", x.Name, "host", x.Host, "address", x.Address, "version", x.Version, "now", (double)x.Now, "sftp", (double)x.Sftp, "ftp", (double)x.Ftp, "dav", (double)x.Dav)).ToList());
                return 0;
            }
            if (f.Count == 0) { Cli.Out(I18n.T("찾은 ServerNow 가 없습니다 (서버의 \"네트워크에서 찾기\" 설정 · 방화벽을 확인하세요).")); return 0; }
            Cli.Table(new[] { I18n.T("이름"), I18n.T("주소"), I18n.T("연결") }, f.Select(x => (IList<string>)new[]
            {
                x.Name, x.Address, string.Join("  ", new[] { x.Now > 0 ? "now://" + x.Address + (x.Now != 7980 ? ":" + x.Now : "") : null, x.Sftp > 0 ? "sftp :" + x.Sftp : null, x.Ftp > 0 ? "ftp :" + x.Ftp : null, x.Dav > 0 ? (x.DavTls ? "davs :" : "dav :") + x.Dav : null }.Where(z => z != null))
            }));
            return 0;
        }

        static int TrustCmd(List<string> a)
        {
            string sub = a.Count > 0 ? a[0].ToLowerInvariant() : "list"; if (a.Count > 0) a.RemoveAt(0);
            var all = Trust.All();
            if (sub == "list" || sub == "ls")
            {
                if (Cli.Json) { Cli.JsonOut(all.Select(kv => (object)MiniJson.O("key", kv.Key, "fingerprint", kv.Value)).ToList()); return 0; }
                if (all.Count == 0) { Cli.Out(I18n.T("기억한 서버가 없습니다.")); return 0; }
                Cli.Table(new[] { I18n.T("서버"), I18n.T("지문") }, all.Select(kv => (IList<string>)new[] { kv.Key, kv.Value }));
                return 0;
            }
            if ((sub == "del" || sub == "rm") && a.Count > 0) { if (!Trust.Remove(a[0])) { Cli.Err(I18n.T("그런 항목이 없습니다.")); return 1; } Cli.Out(I18n.F("지움: {0}", a[0])); return 0; }
            Cli.Err(I18n.F("알 수 없는 명령: {0}", sub)); return 2;
        }
    }
}
