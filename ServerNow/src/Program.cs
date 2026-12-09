using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;
using NowKit;
using NowNet;
using NowNet.Ssh;
using System.Text;

namespace ServerNow
{
    internal static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            Kit.Meta = new AppMeta
            {
                Name = "ServerNow", Repo = "kgy9948/ServerNow", Brand = Color.FromArgb(0x6F, 0x83, 0xB8),
                DescKo = "파일 서버 (SFTP · SCP · FTP · WebDAV · SMB)", DescEn = "File server (SFTP, SCP, FTP, WebDAV, SMB)",
                NeedsAdmin = true, ExtraThemes = false, Cli = true,
            };
            Transport.Log = Kit.Log;
            if (Updater.HandleApplyUpdate(args)) return 0;
            if (args.Length >= 2 && args[0] == "--shot") { DevShot.Run(args, () => { MainForm.Demo(); return new MainForm(); }); return 0; }
            if (args.Length > 0 && args[0] == "--unregister") { Unregister(); return 0; }
            if (args.Length > 0 && (args[0] == "--help" || args[0] == "-h" || args[0] == "/?")) return CliMain(new[] { "help" });
            if (args.Length > 0 && !args[0].StartsWith("--")) return CliMain(args);
            bool tray = args.Contains("--tray");
            // 로그온 자동 실행(알림 방식): UAC 를 취소하면 오류 창 없이 조용히 끝
            if (tray && !Kit.IsAdmin) { Kit.RelaunchElevated(string.Join(" ", args)); return 0; }
            if (Kit.ElevateIfNeeded(args)) return 0;
            if (!Kit.SingleInstance()) return 0;
            Hub.Config = ServerConfig.Load();
            try { Sys.EnsureFirewall(); } catch (Exception ex) { Kit.Log("방화벽 규칙 실패: " + ex.Message); }
            Servers.Apply();
            MainForm.StartInTray = tray;
            Kit.RunGui(() => new MainForm());
            Servers.StopAll();
            return 0;
        }

        /// <summary>제거할 때: 자동 실행 작업 · 방화벽 규칙 지움 (공유 폴더 설정 · 사용자는 data 에 남김)</summary>
        static void Unregister()
        {
            // 자동 실행 작업은 관리자 권한으로 만든 것이라 지우는 데도 관리자 권한이 필요 → 있으면 올려서 다시 (끝날 때까지 기다림)
            try { if (Sys.AutoMode == "uac") Sys.SetAutoMode("off", out _); } catch { }
            if (!Kit.IsAdmin && (Sys.TaskExists || Sys.FirewallRuleExists())) { Kit.RelaunchElevated("--unregister", true); return; }
            try { Sys.SetAutoStart(false, out _); } catch { }
            try { Sys.RemoveFirewall(); } catch { }
        }

        // ═══════════ CLI ═══════════
        static int CliMain(string[] argv)
        {
            Cli.Begin();
            var a = Cli.Parse(argv);
            string cmd = a[0].ToLowerInvariant(); a.RemoveAt(0);
            Hub.Config = ServerConfig.Load();
            try
            {
                switch (cmd)
                {
                    case "serve": return Serve(a);
                    case "status": return Status();
                    case "user": case "users": return UserCmd(a);
                    case "mount": case "folder": return MountCmd(a);
                    case "set": return SetCmd(a);
                    case "smb": return SmbCmd(a);
                    case "autostart": return AutoCmd(a);
                    case "nowlink": case "link": return LinkCmd(a);
                    case "fingerprint": case "keys": return Fingerprints();
                    case "log": return LogCmd(a);
                    case "selftest": return SelfTest();
                    case "version": Cli.Out("ServerNow " + Kit.Version); return 0;
                    case "help": Help(); return 0;
                    default: Cli.Err(I18n.F("알 수 없는 명령: {0}", cmd)); Help(); return 2;
                }
            }
            catch (Exception ex) { Cli.Err(ex.GetBaseException().Message); return 1; }
        }

        static void Help()
        {
            Cli.Out("ServerNow " + Kit.Version + " — " + I18n.T("파일 서버 (SFTP · SCP · FTP · WebDAV · SMB)"));
            Cli.Out("");
            Cli.Out(I18n.T("사용법") + ": ServerNow <" + I18n.T("명령") + "> [" + I18n.T("옵션") + "]");
            Cli.Out("");
            Cli.Out("  serve                         " + I18n.T("설정대로 서버를 켜고 이 창에서 실행 (Ctrl+C 로 끝)"));
            Cli.Out("  status                        " + I18n.T("프로토콜 · 포트 · 사용자 · 주소"));
            Cli.Out("  user list                     " + I18n.T("사용자 목록"));
            Cli.Out("  user add <name> [--password P] [--path DIR] [--write]");
            Cli.Out("  user del|passwd|enable|disable <name>");
            Cli.Out("  user key <name> list|add <file.pub>|del <n>   " + I18n.T("SFTP 공개 키 로그인"));
            Cli.Out("  mount add <user> <path> [--name N] [--write]   " + I18n.T("사용자에게 폴더 공유"));
            Cli.Out("  mount del <user> <name>");
            Cli.Out("  set <key> <value>             sftp|ftp|dav|now|discovery|lan-only|ftp-tls-required|dav-tls on|off,");
            Cli.Out("                                sftp-port|ftp-port|dav-port|now-port|pasv-min|pasv-max <n>, name <text>");
            Cli.Out("                                web|web-tls on|off, web-port <n>, admin-password <pw>, admin-off   " + I18n.T("웹 (탐색기 · 관리)"));
            Cli.Out("  smb list | smb add <name> <path> [--user U] [--write] | smb del <name>   " + I18n.T("Windows 파일 공유 (관리자)"));
            Cli.Out("  autostart quiet|uac|off|status  " + I18n.T("로그온할 때 자동 실행: quiet = 조용히 (작업 스케줄러, 관리자), uac = UAC 창으로 확인"));
            Cli.Out("  nowlink pair [--user U] | unpair | status   " + I18n.T("이 PC 의 ClientNow 를 비밀번호 없이 연결"));
            Cli.Out("  fingerprint                   " + I18n.T("SSH 호스트 키 · TLS 인증서 지문"));
            Cli.Out("  log [-n 50]                   " + I18n.T("최근 활동"));
            Cli.Out("  version | help");
            Cli.Out("");
            Cli.Out(I18n.T("공통 옵션") + ": --json  -q  -y");
        }

        static int Serve(List<string> a)
        {
            if (Hub.Config.Users.Count == 0) Cli.Out(I18n.T("사용자가 없습니다. 먼저 'ServerNow user add <이름> --path <폴더>' 로 만드세요."));
            Hub.Logged += e => { if (!Cli.Quiet) Console.WriteLine($"{e.At:HH:mm:ss}  {e.Proto,-9} {e.User,-10} {e.Remote,-15} {I18n.T(e.Text)}"); };
            Servers.Apply();
            foreach (var l in Servers.All) if (l.Running) Cli.Out($"  {l.Name,-10} :{l.Port}");
            if (!Servers.All.Any(l => l.Running)) { Cli.Err(I18n.T("켜진 서버가 없습니다.")); return 1; }
            Cli.Out(I18n.T("주소") + ": " + string.Join(", ", Net.LocalIPs()) + "   (Ctrl+C)");
            var done = new ManualResetEvent(false);
            Console.CancelKeyPress += (s, e) => { e.Cancel = true; done.Set(); };
            // 다른 곳(GUI · CLI)에서 설정을 바꾸면 다시 읽음
            using (var w = Watch()) done.WaitOne();
            Servers.StopAll();
            return 0;
        }

        /// <summary>server.json 이 바뀌면 다시 읽고 적용</summary>
        public static FileSystemWatcher Watch()
        {
            Directory.CreateDirectory(Path.GetDirectoryName(ServerConfig.FilePath));
            var w = new FileSystemWatcher(Path.GetDirectoryName(ServerConfig.FilePath), "server.json") { NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName };
            System.Threading.Timer t = null;
            FileSystemEventHandler h = (s, e) =>
            {
                t?.Dispose();
                t = new System.Threading.Timer(_ => { try { Hub.Config = ServerConfig.Load(); Servers.Apply(); } catch { } }, null, 400, Timeout.Infinite);
            };
            w.Changed += h; w.Created += h; w.Renamed += (s, e) => h(s, e);
            w.EnableRaisingEvents = true;
            try { if (File.Exists(ServerConfig.FilePath) && File.GetLastWriteTimeUtc(ServerConfig.FilePath) >= ServerConfig.LoadedUtc.AddSeconds(-1)) h(null, null); } catch { }
            return w;
        }

        static string OnOff(bool b) => b ? I18n.T("켜짐") : I18n.T("꺼짐");

        static int Status()
        {
            var c = Hub.Config;
            if (Cli.Json)
            {
                Cli.JsonOut(MiniJson.O("name", c.ServerName, "sftp", c.Sftp, "sftpPort", (double)c.SftpPort, "ftp", c.Ftp, "ftpPort", (double)c.FtpPort, "dav", c.Dav, "davPort", (double)c.DavPort,
                    "now", c.Now, "nowPort", (double)c.NowPort, "lanOnly", c.LanOnly, "addresses", Net.LocalIPs().Cast<object>().ToList(), "users", c.Users.Select(u => (object)u.Name).ToList(),
                    "autostart", Sys.AutoStart));
                return 0;
            }
            Cli.Table(new[] { I18n.T("프로토콜"), I18n.T("상태"), I18n.T("포트") }, new List<IList<string>>
            {
                new[] { "SFTP / SCP", OnOff(c.Sftp), c.SftpPort.ToString() },
                new[] { "FTP / FTPS", OnOff(c.Ftp), c.FtpPort.ToString() + (c.FtpTlsRequired ? " (TLS)" : "") },
                new[] { "WebDAV", OnOff(c.Dav), c.DavPort.ToString() + (c.DavTls ? " (HTTPS)" : "") },
                new[] { "ClientNow", OnOff(c.Now), c.NowPort.ToString() },
            });
            Cli.Out(I18n.T("이름") + ": " + c.ServerName + "   " + I18n.T("주소") + ": " + string.Join(", ", Net.LocalIPs()));
            Cli.Out(I18n.T("로컬 네트워크만") + ": " + OnOff(c.LanOnly) + "   " + I18n.T("자동 실행") + ": " + OnOff(Sys.AutoStart));
            Cli.Out(I18n.T("사용자") + ": " + (c.Users.Count == 0 ? I18n.T("없음") : string.Join(", ", c.Users.Select(u => u.Name + (u.Enabled ? "" : " (" + I18n.T("꺼짐") + ")")))));
            return 0;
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
        static string NewPassword(List<string> a)
        {
            var pw = Cli.Opt(a, "--password");
            if (pw != null) return pw;
            pw = ReadSecret("비밀번호");
            if (ReadSecret("비밀번호 확인") != pw) throw new Exception(I18n.T("비밀번호가 서로 다릅니다."));
            return pw;
        }

        static int UserCmd(List<string> a)
        {
            var c = Hub.Config;
            string sub = a.Count > 0 ? a[0].ToLowerInvariant() : "list"; if (a.Count > 0) a.RemoveAt(0);
            if (sub == "list" || sub == "ls")
            {
                if (Cli.Json) { Cli.JsonOut(c.Users.Select(u => (object)MiniJson.O("name", u.Name, "enabled", u.Enabled, "lastLogin", u.LastLogin, "mounts", u.Mounts.Select(m => (object)MiniJson.O("name", m.Name, "path", m.Path, "write", m.Write)).ToList())).ToList()); return 0; }
                if (c.Users.Count == 0) { Cli.Out(I18n.T("사용자가 없습니다.")); return 0; }
                Cli.Table(new[] { I18n.T("이름"), I18n.T("상태"), I18n.T("폴더"), I18n.T("마지막 로그인") },
                    c.Users.Select(u => (IList<string>)new[] { u.Name, OnOff(u.Enabled), string.Join("; ", u.Mounts.Select(m => m.Name + "=" + m.Path + (m.Write ? " (R/W)" : " (R)"))), u.LastLogin }));
                return 0;
            }
            string name = a.Count > 0 ? a[0] : null; if (name == null) { Cli.Err(I18n.T("사용자 이름을 주세요.")); return 2; }
            a.RemoveAt(0);
            var u0 = c.Find(name);
            switch (sub)
            {
                case "add":
                    {
                        if (u0 != null) { Cli.Err(I18n.F("이미 있는 사용자: {0}", name)); return 1; }
                        if (!ValidName(name)) { Cli.Err(I18n.T("사용자 이름은 영문 · 숫자 · . _ - 로 1~32자")); return 2; }
                        string path = Cli.Opt(a, "--path"); bool write = Cli.Flag(a, "--write");
                        var u = new User { Name = name };
                        u.SetPassword(NewPassword(a));
                        if (path != null)
                        {
                            path = Path.GetFullPath(path);
                            if (!Directory.Exists(path)) { Cli.Err(I18n.F("폴더가 없습니다: {0}", path)); return 1; }
                            u.Mounts.Add(new Mount { Name = MountName(path), Path = path, Write = write });
                        }
                        c.Users.Add(u); c.Save();
                        Cli.Out(I18n.F("사용자를 만들었습니다: {0}", name));
                        return 0;
                    }
                case "del": case "rm": case "remove":
                    if (u0 == null) { Cli.Err(I18n.F("없는 사용자: {0}", name)); return 1; }
                    if (!Cli.Confirm(I18n.F("사용자 {0} 을(를) 지울까요?", name))) return 1;
                    c.Users.Remove(u0); c.Save(); Cli.Out(I18n.T("지웠습니다.")); return 0;
                case "passwd": case "password":
                    if (u0 == null) { Cli.Err(I18n.F("없는 사용자: {0}", name)); return 1; }
                    u0.SetPassword(NewPassword(a)); c.Save(); Cli.Out(I18n.T("비밀번호를 바꿨습니다.")); return 0;
                case "key": case "keys":
                    {
                        if (u0 == null) { Cli.Err(I18n.F("없는 사용자: {0}", name)); return 1; }
                        string op = a.Count > 0 ? a[0].ToLowerInvariant() : "list"; if (a.Count > 0) a.RemoveAt(0);
                        if (op == "list" || op == "ls")
                        {
                            if (Cli.Json) { Cli.JsonOut(u0.Keys.Select(k => (object)MiniJson.O("key", k, "fp", NowNet.Ssh.HostKey.Fingerprint(User.KeyBlob(k)))).ToList()); return 0; }
                            if (u0.Keys.Count == 0) { Cli.Out(I18n.T("공개 키가 없습니다.")); return 0; }
                            for (int i = 0; i < u0.Keys.Count; i++) { var kb = User.KeyBlob(u0.Keys[i]); Cli.Out((i + 1) + "  " + NowNet.Ssh.HostKey.KeyType(kb) + "  " + NowNet.Ssh.HostKey.Fingerprint(kb) + "  " + Comment(u0.Keys[i])); }
                            return 0;
                        }
                        if (op == "add")
                        {
                            if (a.Count == 0) { Cli.Err("user key <name> add <file.pub | \"ssh-ed25519 AAAA…\">"); return 2; }
                            var src = string.Join(" ", a);
                            var lines = File.Exists(src) ? File.ReadAllLines(src).ToList() : new List<string> { src };
                            int n = 0;
                            foreach (var l in lines.Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith("#")))
                            {
                                var kb = User.KeyBlob(l);
                                if (kb == null) { Cli.Err(I18n.F("공개 키 형식이 아닙니다: {0}", l.Length > 40 ? l.Substring(0, 40) + "…" : l)); return 1; }
                                if (u0.HasKey(kb)) continue;
                                u0.Keys.Add(l); n++;
                            }
                            c.Save(); Cli.Out(I18n.F("공개 키 {0}개를 더했습니다.", n)); return 0;
                        }
                        if (op == "del" || op == "rm" || op == "remove")
                        {
                            if (a.Count == 0 || !int.TryParse(a[0], out var idx) || idx < 1 || idx > u0.Keys.Count) { Cli.Err(I18n.T("지울 키 번호를 주세요 (user key <name> list).")); return 2; }
                            u0.Keys.RemoveAt(idx - 1); c.Save(); Cli.Out(I18n.T("지웠습니다.")); return 0;
                        }
                        Cli.Err(I18n.F("알 수 없는 명령: {0}", op)); return 2;
                    }
                case "enable": case "disable":
                    if (u0 == null) { Cli.Err(I18n.F("없는 사용자: {0}", name)); return 1; }
                    u0.Enabled = sub == "enable"; c.Save(); Cli.Out(OnOff(u0.Enabled)); return 0;
                default: Cli.Err(I18n.F("알 수 없는 명령: {0}", sub)); return 2;
            }
        }
        static string Comment(string line) { var p = line.Split(new[] { ' ' }, 3, StringSplitOptions.RemoveEmptyEntries); return p.Length > 2 ? p[2] : ""; }
        public static bool ValidName(string n) => n.Length >= 1 && n.Length <= 32 && n.All(ch => char.IsLetterOrDigit(ch) && ch < 128 || ch == '.' || ch == '_' || ch == '-');
        public static string MountName(string path)
        {
            var n = Path.GetFileName(path.TrimEnd('\\'));
            if (string.IsNullOrEmpty(n)) n = path.Substring(0, 1).ToUpperInvariant() + "-drive";
            return n;
        }

        static int MountCmd(List<string> a)
        {
            var c = Hub.Config;
            string sub = a.Count > 0 ? a[0].ToLowerInvariant() : ""; if (a.Count > 0) a.RemoveAt(0);
            string name = Cli.Opt(a, "--name"); bool write = Cli.Flag(a, "--write");
            if (a.Count < 2) { Cli.Err("mount add <user> <path> | mount del <user> <name>"); return 2; }
            var u = c.Find(a[0]); if (u == null) { Cli.Err(I18n.F("없는 사용자: {0}", a[0])); return 1; }
            if (sub == "add")
            {
                var path = Path.GetFullPath(a[1]);
                if (!Directory.Exists(path)) { Cli.Err(I18n.F("폴더가 없습니다: {0}", path)); return 1; }
                name = name ?? MountName(path);
                if (u.Mounts.Any(m => m.Name.Equals(name, StringComparison.OrdinalIgnoreCase))) { Cli.Err(I18n.F("이미 있는 이름: {0}", name)); return 1; }
                u.Mounts.Add(new Mount { Name = name, Path = path, Write = write }); c.Save();
                Cli.Out(I18n.F("{0} 에게 {1} 을(를) 공유했습니다.", u.Name, path)); return 0;
            }
            if (sub == "del" || sub == "rm")
            {
                int n = u.Mounts.RemoveAll(m => m.Name.Equals(a[1], StringComparison.OrdinalIgnoreCase));
                if (n == 0) { Cli.Err(I18n.F("없는 이름: {0}", a[1])); return 1; }
                c.Save(); Cli.Out(I18n.T("지웠습니다.")); return 0;
            }
            Cli.Err(I18n.F("알 수 없는 명령: {0}", sub)); return 2;
        }

        static int SetCmd(List<string> a)
        {
            if (a.Count < 2) { Cli.Err("set <key> <value>"); return 2; }
            var c = Hub.Config; string k = a[0].ToLowerInvariant(), v = a[1];
            bool B() { var x = v.ToLowerInvariant(); if (x == "on" || x == "true" || x == "1" || x == "yes") return true; if (x == "off" || x == "false" || x == "0" || x == "no") return false; throw new Exception(I18n.T("on 또는 off 를 주세요.")); }
            int P() { if (!int.TryParse(v, out var p) || p < 1 || p > 65535) throw new Exception(I18n.T("포트는 1~65535")); return p; }
            switch (k)
            {
                case "sftp": c.Sftp = B(); break; case "ftp": c.Ftp = B(); break; case "dav": case "webdav": c.Dav = B(); break; case "now": case "clientnow": c.Now = B(); break;
                case "web": c.Web = B(); break; case "web-tls": c.WebTls = B(); break; case "web-port": c.WebPort = P(); break;
                case "admin-password":
                    if (v.Length < 8) throw new Exception(I18n.T("관리자 비밀번호는 8자 이상이어야 합니다."));
                    c.Admin = new User { Name = "admin" }; c.Admin.SetPassword(v); c.Save(); Cli.Out(I18n.T("웹 관리자 비밀번호를 정했습니다.")); return 0;
                case "admin-off": c.Admin = new User { Name = "admin" }; c.Save(); Cli.Out(I18n.T("웹 관리를 껐습니다.")); return 0;
                case "discovery": c.Discovery = B(); break; case "lan-only": c.LanOnly = B(); break; case "ftp-tls-required": c.FtpTlsRequired = B(); break; case "dav-tls": c.DavTls = B(); break;
                case "sftp-port": c.SftpPort = P(); break; case "ftp-port": c.FtpPort = P(); break; case "dav-port": c.DavPort = P(); break; case "now-port": c.NowPort = P(); break;
                case "pasv-min": c.PasvMin = P(); break; case "pasv-max": c.PasvMax = P(); break;
                case "name": c.ServerName = v; break;
                default: Cli.Err(I18n.F("알 수 없는 설정: {0}", k)); return 2;
            }
            c.Save(); Cli.Out(k + " = " + v);
            return 0;
        }

        static int SmbCmd(List<string> a)
        {
            string sub = a.Count > 0 ? a[0].ToLowerInvariant() : "list"; if (a.Count > 0) a.RemoveAt(0);
            if (sub == "list" || sub == "ls")
            {
                var l = Sys.Shares().Where(s => !s.Special).ToList();
                if (Cli.Json) { Cli.JsonOut(l.Select(s => (object)MiniJson.O("name", s.Name, "path", s.Path, "access", s.Access)).ToList()); return 0; }
                if (l.Count == 0) { Cli.Out(I18n.T("공유한 폴더가 없습니다.")); return 0; }
                Cli.Table(new[] { I18n.T("이름"), I18n.T("폴더"), I18n.T("권한") }, l.Select(s => (IList<string>)new[] { "\\\\" + Environment.MachineName + "\\" + s.Name, s.Path, s.Access }));
                return 0;
            }
            if (!Cli.NeedAdmin()) return 1;
            string user = Cli.Opt(a, "--user"); bool write = Cli.Flag(a, "--write");
            if (sub == "add")
            {
                if (a.Count < 2) { Cli.Err("smb add <name> <path> [--user U] [--write]"); return 2; }
                if (!Sys.AddShare(a[0], Path.GetFullPath(a[1]), user ?? "everyone", write, out var err)) { Cli.Err(err); return 1; }
                Cli.Out(I18n.F("공유했습니다: {0}", "\\\\" + Environment.MachineName + "\\" + a[0])); return 0;
            }
            if (sub == "del" || sub == "rm")
            {
                if (a.Count < 1) { Cli.Err("smb del <name>"); return 2; }
                if (!Sys.RemoveShare(a[0], out var err)) { Cli.Err(err); return 1; }
                Cli.Out(I18n.T("공유를 끝냈습니다.")); return 0;
            }
            Cli.Err(I18n.F("알 수 없는 명령: {0}", sub)); return 2;
        }

        static int AutoCmd(List<string> a)
        {
            string sub = a.Count < 1 ? "status" : a[0].ToLowerInvariant();
            // status: 종료 코드 0 = 켜짐, 1 = 꺼짐 (LauncherNow '수정' 이 읽음)
            if (sub == "status")
            {
                var m = Sys.AutoMode;
                if (Cli.Json) Cli.JsonOut(MiniJson.O("on", m != "off", "mode", m));
                else Cli.Out(I18n.T("자동 실행") + ": " + I18n.T(Sys.AutoModeLabel(m)));
                return m != "off" ? 0 : 1;
            }
            string mode = sub == "on" || sub == "quiet" || sub == "task" ? "task" : sub == "uac" || sub == "prompt" ? "uac" : sub == "off" ? "off" : null;
            if (mode == null) { Cli.Err(I18n.F("알 수 없는 명령: {0}", a[0])); return 2; }
            if ((mode == "task" || Sys.TaskExists) && !Cli.NeedAdmin()) return 1;
            if (!Sys.SetAutoMode(mode, out var err)) { Cli.Err(err); return 1; }
            Cli.Out(I18n.T("자동 실행") + ": " + I18n.T(Sys.AutoModeLabel(mode))); return 0;
        }

        /// <summary>NowLink: 이 PC 의 ClientNow 를 비밀번호 없이 연결 (토큰은 이 PC(127.0.0.1)에서만 통함)</summary>
        static int LinkCmd(List<string> a)
        {
            string sub = a.Count > 0 ? a[0].ToLowerInvariant() : "status"; if (a.Count > 0) a.RemoveAt(0);
            var c = Hub.Config;
            switch (sub)
            {
                case "pair":
                    {
                        var name = Cli.Opt(a, "--user");
                        var u = name != null ? c.Find(name) : c.Users.FirstOrDefault(x => x.Enabled);
                        if (u == null) { Cli.Err(name != null ? I18n.F("그런 사용자가 없습니다: {0}", name) : I18n.T("먼저 사용자를 만드세요 (ServerNow user add <이름>).")); return 1; }
                        var o = Hub.NowLinkPair(u);
                        if (Cli.Json) Cli.JsonOut(o);
                        else
                        {
                            Cli.Out(I18n.F("NowLink 를 만들었습니다 — 사용자 {0}, now://127.0.0.1:{1}", u.Name, c.NowPort));
                            Cli.Out(I18n.T("ClientNow 에 넣으려면 LauncherNow 의 '앱 연결' 에서 자동 설정을 누르거나 --json 으로 받아 ClientNow site import 에 넘기세요."));
                        }
                        if (!c.Now) Cli.Err(I18n.T("ClientNow 서버가 꺼져 있습니다 — ServerNow set now on"));
                        return 0;
                    }
                case "unpair": case "off":
                    Hub.NowLinkUnpair(); Cli.Out(I18n.T("NowLink 를 끊었습니다.")); return 0;
                case "status":
                    {
                        var u = Hub.NowLinkUser;
                        if (Cli.Json) Cli.JsonOut(MiniJson.O("paired", u != null, "user", u?.Name));
                        else Cli.Out(u != null ? I18n.F("NowLink: 연결됨 (사용자 {0})", u.Name) : I18n.T("NowLink: 없음"));
                        return u != null ? 0 : 1;
                    }
                default: Cli.Err(I18n.F("알 수 없는 명령: {0}", sub)); return 2;
            }
        }

        static int Fingerprints()
        {
            var ssh = SshServer.LoadKey().Fingerprint();
            var tls = Cert.Fingerprint();
            if (Cli.Json) { Cli.JsonOut(MiniJson.O("ssh", ssh, "tls", tls)); return 0; }
            Cli.Out("SSH (RSA)  " + ssh);
            Cli.Out("TLS        SHA256 " + tls);
            return 0;
        }

        /// <summary>암호 구현 점검 (알려진 답 · 왕복)</summary>
        static int SelfTest()
        {
            string Hex(byte[] b) => BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
            byte[] Un(string h) => Enumerable.Range(0, h.Length / 2).Select(i => Convert.ToByte(h.Substring(i * 2, 2), 16)).ToArray();
            int bad = 0;
            void Check(string name, bool ok) { Cli.Out((ok ? "OK    " : "FAIL  ") + name); if (!ok) bad++; }
            Check("SHA3-256(abc)", Hex(Keccak.Sha3_256(System.Text.Encoding.ASCII.GetBytes("abc"))) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
            Check("SHA3-512('')", Hex(Keccak.Sha3_512(new byte[0])).StartsWith("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"));
            Check("SHAKE128('')", Hex(Keccak.Shake128().Squeeze(32)) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
            Check("SHAKE256('')", Hex(Keccak.Shake256(32, new byte[0])) == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
            Check("X25519 RFC7748", Hex(X25519.ScalarMult(Un("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), Un("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))) == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
            var (a1, b1) = X25519.KeyPair(); var (a2, b2) = X25519.KeyPair();
            Check("X25519 DH", Hex(X25519.Shared(a1, b2)) == Hex(X25519.Shared(a2, b1)));
            var epub = Un("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            var esig = Un("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
            Check("Ed25519 RFC8032", Ed25519.Verify(epub, esig, new byte[0]));
            var eseed = Un("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
            Check("Ed25519 pubkey", Hex(Ed25519.PublicKey(eseed)) == Hex(epub));
            Check("Ed25519 sign RFC8032", Hex(Ed25519.Sign(eseed, new byte[0])) == Hex(esig));
            esig[3] ^= 1; Check("Ed25519 forged rejected", !Ed25519.Verify(epub, esig, new byte[0]));
            var sw = System.Diagnostics.Stopwatch.StartNew(); bool all = true;
            for (int i = 0; i < 20; i++) { var (ek, dk) = MlKem768.KeyGen(); var (k1, ct) = MlKem768.Encaps(ek); all &= Hex(MlKem768.Decaps(dk, ct)) == Hex(k1); if (i == 0) { ct[5] ^= 1; all &= Hex(MlKem768.Decaps(dk, ct)) != Hex(k1); } }
            Check("ML-KEM-768 x20 (" + sw.ElapsedMilliseconds / 20 + " ms)", all);
            return bad == 0 ? 0 : 1;
        }

        static int LogCmd(List<string> a)
        {
            int n = int.TryParse(Cli.Opt(a, "-n", "50"), out var x) ? x : 50;
            var f = Path.Combine(Kit.DataDir, "activity.log");
            if (!File.Exists(f)) { Cli.Out(I18n.T("기록이 없습니다.")); return 0; }
            foreach (var l in File.ReadAllLines(f).Reverse().Take(n).Reverse()) Console.WriteLine(l.Replace('\t', ' '));
            return 0;
        }
    }
}
