using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using NowKit;
using NowKit.UI;
using NowNet;

namespace ServerNow
{
    public sealed class MainForm : KitForm
    {
        public static bool StartInTray;
        static NotifyIcon _tray;
        static bool _exit, _demo;
        readonly Timer _tick = new Timer { Interval = 1000 };
        Action _onTick;

        public MainForm() : base(1100, 740)
        {
            AddPage("home", "한눈에", "", BuildHome);
            AddFillPage("users", "사용자", "", BuildUsers);
            AddFillPage("sessions", "접속", "", BuildSessions);
            AddFillPage("activity", "활동", "", BuildActivity);
            AddPage("smb", "Windows 공유", "", BuildSmb);
            ExtraSettings = BuildMore;
            AddSettingsPage();
            _tick.Tick += (s, e) => { if (Visible) _onTick?.Invoke(); };
            _tick.Start();
            Action ch = () => { if (!IsDisposed && IsHandleCreated) BeginInvoke(new Action(() => { if (Page == "home") _onTick?.Invoke(); })); };
            Action<Hub.Ev> lg = e => { if (!IsDisposed && IsHandleCreated) BeginInvoke(new Action(() => { if (Page == "activity") RefreshPage(); })); };
            Servers.Changed += ch; Hub.Logged += lg;
            FormClosed += (s, e) => { Servers.Changed -= ch; Hub.Logged -= lg; _tick.Dispose(); };
            SetupTray();
            if (!_demo && _watch == null) _watch = Program.Watch();
            Shown += (s, e) =>
            {
                if (StartInTray) { StartInTray = false; BeginInvoke(new Action(ToTray)); }
                else Warn();
            };
        }
        static FileSystemWatcher _watch;

        protected override void OnLeavePage(string key) { _onTick = null; }

        // ═══════════ 알림 영역 ═══════════
        static bool TrayOn => Kit.GetBool("tray", true);
        void SetupTray()
        {
            if (_tray != null) return;
            _tray = new NotifyIcon { Icon = Icon, Text = "ServerNow", Visible = false };
            var m = new ContextMenuStrip { Renderer = new TMenuRenderer() };
            m.Items.Add(I18n.T("열기"), null, (s, e) => ShowMain());
            m.Items.Add(new ToolStripSeparator());
            m.Items.Add(I18n.T("끝내기 (서버 멈춤)"), null, (s, e) => { _exit = true; _tray.Visible = false; foreach (Form f in Application.OpenForms.Cast<Form>().ToList()) f.Close(); });
            _tray.ContextMenuStrip = m;
            _tray.DoubleClick += (s, e) => ShowMain();
            m.Opening += (s, e) => _tray.Text = TrayText();
        }
        static string TrayText()
        {
            var on = Servers.All.Where(l => l.Running).Select(l => l.Name).ToList();
            var t = "ServerNow — " + (on.Count == 0 ? I18n.T("꺼짐") : string.Join(", ", on)) + " · " + I18n.F("접속 {0}개", Hub.Sessions.Count);
            return t.Length > 63 ? t.Substring(0, 63) : t;
        }
        static void ShowMain()
        {
            var f = Application.OpenForms.OfType<MainForm>().FirstOrDefault(); if (f == null) return;
            f.ShowInTaskbar = true; f.Show(); f.WindowState = FormWindowState.Normal; f.Activate(); _tray.Visible = false;
        }
        void ToTray()
        {
            Hide();
            _tray.Icon = Icon; _tray.Text = TrayText(); _tray.Visible = true;
            if (!Kit.GetBool("tray.told", false))
            {
                Kit.Set("tray.told", true);
                _tray.ShowBalloonTip(4000, "ServerNow", I18n.T("알림 영역에서 서버를 계속 실행합니다. 끝내려면 아이콘을 오른쪽 클릭하세요."), ToolTipIcon.Info);
            }
        }
        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            bool running = Servers.All.Any(l => l.Running);
            if (!_exit && !Rebuilding && e.CloseReason == CloseReason.UserClosing && TrayOn && running) { e.Cancel = true; ToTray(); }
            base.OnFormClosing(e);
        }

        // ═══════════ 경고 (공용 네트워크 · sshd) ═══════════
        void Warn()
        {
            if (_demo) return;
            Task.Run(() => (pub: Sys.PublicNetworks(), sshd: Servers.Ssh.Error != null && Sys.SshdRunning())).ContinueWith(t =>
            {
                if (IsDisposed || t.IsFaulted) return;
                var (pub, sshd) = t.Result;
                BeginInvoke(new Action(() =>
                {
                    if (sshd) Banner(I18n.F("Windows OpenSSH 서버(sshd)가 {0}번 포트를 쓰고 있어 SFTP 를 켜지 못했습니다. 설정에서 SFTP 포트를 바꾸세요 (예: 2222).", Hub.Config.SftpPort), ("설정", () => ShowPage("settings"), true), ("닫기", () => Banner(null), false));
                    else if (pub.Count > 0) Banner(I18n.F("연결된 네트워크({0})가 '공용'이라 다른 기기에서 이 PC 가 막혀 있습니다.", string.Join(", ", pub)),
                        ("개인 네트워크로 바꾸기", () => { if (Sys.SetPrivate(out var err)) Banner(null); else Dialogs.Error(this, err); }, true), ("닫기", () => Banner(null), false));
                }));
            });
        }

        // ═══════════ 한눈에 ═══════════
        /// <summary>화면 예시(DevShot)에서는 실제 PC 이름 대신 예시 이름</summary>
        static string PcName => _demo ? "STUDIO-PC" : Environment.MachineName;
        static string Ip => Net.LocalIPs().FirstOrDefault() ?? "127.0.0.1";

        void BuildHome(FlowLayoutPanel f)
        {
            var t = T.Cur;
            var c0 = Hub.Config;
            Header(f, "한눈에", "이 PC 의 폴더를 같은 네트워크의 다른 기기(PC · 휴대폰 · NAS 앱)에서 쓰게 합니다.");

            if (c0.Users.Count == 0)
            {
                var s = new TCard("시작하기", "사용자를 만들고 공유할 폴더를 고르세요. 다른 기기에서 그 이름 · 비밀번호로 접속합니다.");
                var add = new TButton("사용자 만들기…", BtnKind.Primary, "");
                add.Click += (o, e) => { if (EditUser(null)) RefreshPage(); };
                Full(s, add);
                f.Controls.Add(s);
            }

            FlowLayoutPanel addrBox = null, recent = null; string lastAddr = null; int lastEv = -1;
            var card = new TCard("서버", "켜 둔 것만 이 PC 에서 연결을 기다립니다");
            var labels = new List<(IListener l, Label lb)>();
            void Proto(string name, IListener l, bool on, Action<bool> set, string note)
            {
                var ck = new TCheck("켜기") { Checked = on };
                var lb = L.Text("", true, 520);
                ck.CheckedChanged += (o, e) => { set(ck.Checked); Hub.Config.Save(); Servers.Apply(); UpdateLabels(); };
                Row(card, name, L.Row(ck, lb));
                if (note != null) Row(card, "", Sub(note));
                labels.Add((l, lb));
            }
            Proto("SFTP · SCP", Servers.Ssh, c0.Sftp, v => Hub.Config.Sftp = v, null);
            Proto("FTP · FTPS", Servers.Ftp, c0.Ftp, v => Hub.Config.Ftp = v, null);
            Proto("WebDAV", Servers.Dav, c0.Dav, v => Hub.Config.Dav = v, null);
            Proto("ClientNow", Servers.Now, c0.Now, v => Hub.Config.Now = v, null);
            Proto("웹 (브라우저)", Servers.Web, c0.Web, v => Hub.Config.Web = v, null);
            var smbBtn = new TButton("관리…", BtnKind.Normal, ""); smbBtn.Click += (o, e) => ShowPage("smb");
            Row(card, "Windows 공유 (SMB)", L.Row(smbBtn, L.Text("Windows 계정으로 접속 · Windows 가 처리", true, 420)));
            f.Controls.Add(card);

            var how = new TCard("접속 방법", I18n.F("이 PC: {0} ({1})", PcName, string.Join(", ", _demo ? new List<string> { "192.168.0.10" } : Net.LocalIPs())));
            addrBox = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, BackColor = Color.Transparent, Margin = Padding.Empty };
            Full(how, addrBox);
            f.Controls.Add(how);

            var act = new TCard("최근 활동");
            recent = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, BackColor = Color.Transparent, Margin = Padding.Empty };
            Full(act, recent);
            var all = new TButton("모두 보기", BtnKind.Ghost, ""); all.Click += (o, e) => ShowPage("activity");
            Full(act, all);
            f.Controls.Add(act);

            void UpdateLabels()
            {
                foreach (var (l, lb) in labels)
                {
                    bool want = l == Servers.Ssh ? Hub.Config.Sftp : l == Servers.Ftp ? Hub.Config.Ftp : l == Servers.Dav ? Hub.Config.Dav : l == Servers.Web ? Hub.Config.Web : Hub.Config.Now;
                    int port = l == Servers.Ssh ? Hub.Config.SftpPort : l == Servers.Ftp ? Hub.Config.FtpPort : l == Servers.Dav ? Hub.Config.DavPort : l == Servers.Web ? Hub.Config.WebPort : Hub.Config.NowPort;
                    bool run = l.Running || (_demo && want);
                    int n = Hub.Sessions.Values.Count(x => x.Proto == l.Name || (l == Servers.Ssh && x.Proto == "SCP"));
                    lb.Text = run ? I18n.F("실행 중 · 포트 {0}", port) + (n > 0 ? " · " + I18n.F("접속 {0}개", n) : "")
                        : want && l.Error != null ? I18n.T("시작 못 함") + ": " + I18n.T(l.Error) : I18n.T("꺼짐");
                    lb.ForeColor = run ? T.Cur.Accent : want && l.Error != null ? T.Cur.Danger : T.Cur.SubText;
                }
                // 주소
                var c = Hub.Config; string ip = _demo ? "192.168.0.10" : Ip;
                var lines = new List<(string what, string addr)>();
                if (c.Sftp) lines.Add(("SFTP", "sftp://" + ip + (c.SftpPort == 22 ? "" : ":" + c.SftpPort)));
                if (c.Ftp) lines.Add((c.FtpTlsRequired ? "FTPS" : "FTP", (c.FtpTlsRequired ? "ftpes://" : "ftp://") + ip + (c.FtpPort == 21 ? "" : ":" + c.FtpPort)));
                if (c.Dav) lines.Add(("WebDAV", (c.DavTls ? "https://" : "http://") + ip + ":" + c.DavPort + "/"));
                if (c.Now) lines.Add(("ClientNow", I18n.T("자동으로 찾음") + " · " + ip + (c.NowPort == NowProto.DefaultPort ? "" : ":" + c.NowPort)));
                if (c.Web) lines.Add((I18n.T("웹"), (c.WebTls ? "https://" : "http://") + ip + ":" + c.WebPort + "/"));
                lines.Add(("SMB", "\\\\" + PcName));
                var key = string.Join("|", lines.Select(x => x.addr));
                if (key != lastAddr)
                {
                    lastAddr = key;
                    addrBox.SuspendLayout(); addrBox.Controls.Clear();
                    var mono = new Font("Consolas", t.Font.Size);
                    int vw = lines.Max(x => TextRenderer.MeasureText(x.addr, mono).Width) + T.Dpi(6);   // 복사 버튼이 한 줄로 서도록 주소 칸 폭을 맞춤
                    foreach (var (what, addr) in lines)
                    {
                        var copy = new TButton("복사", BtnKind.Ghost, ""); var a = addr;
                        copy.Click += (o, e) => { try { Clipboard.SetText(a.Contains(" · ") ? a.Substring(a.LastIndexOf(' ') + 1) : a); } catch { } };
                        // 세 칸 모두 버튼 높이에 맞춰 가운데 정렬
                        var w = new Label { Text = what, AutoSize = false, Width = T.Dpi(96), Height = copy.Height, TextAlign = ContentAlignment.MiddleLeft, ForeColor = t.SubText, BackColor = Color.Transparent, Margin = Padding.Empty };
                        var v = new Label { Text = addr, AutoSize = false, Height = copy.Height, TextAlign = ContentAlignment.MiddleLeft, ForeColor = t.Text, BackColor = Color.Transparent, Margin = new Padding(0, 0, T.Dpi(10), 0), Font = mono, Width = vw };
                        var row = L.Row(w, v, copy);
                        w.Margin = Padding.Empty; v.Margin = new Padding(0, 0, T.Dpi(10), 0);   // L.Row 의 글자 위 여백 대신 높이로 가운데 맞춤
                        addrBox.Controls.Add(row);
                    }
                    if (c.Users.Count > 0) addrBox.Controls.Add(Sub(I18n.F("사용자 이름 · 비밀번호는 '사용자' 에서 만든 것 ({0})", string.Join(", ", c.Users.Select(u => u.Name)))));
                    addrBox.ResumeLayout(true);
                }
                // 최근 활동
                int evn; lock (Hub.Events) evn = Hub.Events.Count;
                if (evn != lastEv)
                {
                    lastEv = evn;
                    List<Hub.Ev> ev; lock (Hub.Events) ev = Hub.Events.AsEnumerable().Reverse().Take(6).ToList();
                    recent.SuspendLayout(); recent.Controls.Clear();
                    if (ev.Count == 0) recent.Controls.Add(Sub("아직 없습니다."));
                    foreach (var e in ev) recent.Controls.Add(L.Text($"{e.At:HH:mm}  {e.Proto}  {(e.User == "" ? "" : e.User + "  ")}{I18n.T(e.Text)}", true, 860));
                    recent.ResumeLayout(true);
                }
            }
            UpdateLabels();
            _onTick = UpdateLabels;
        }

        // ═══════════ 사용자 ═══════════
        Control BuildUsers()
        {
            var t = T.Cur;
            var p = new Panel { Dock = DockStyle.Fill, BackColor = t.Window, Padding = new Padding(T.Dpi(28), T.Dpi(20), T.Dpi(20), T.Dpi(16)) };
            var head = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, BackColor = t.Window };
            Header(head, "사용자", "SFTP · SCP · FTP · WebDAV · ClientNow 에 같은 사용자로 접속합니다. 사용자마다 보이는 폴더와 쓰기 권한을 정합니다.");
            var add = new TButton("사용자 추가…", BtnKind.Primary, "");
            var edit = new TButton("편집…", BtnKind.Normal, "");
            var pw = new TButton("비밀번호 바꾸기…", BtnKind.Normal, "");
            var en = new TButton("켜기 · 끄기", BtnKind.Normal, "");
            var del = new TButton("지우기", BtnKind.Danger, "");
            var tools = L.Row(add, edit, pw, en, del); tools.Margin = new Padding(0, 0, 0, T.Dpi(10));
            head.Controls.Add(tools);
            var list = new TList { Sortable = true };
            list.Col("이름", 160).Col("상태", 80).Col("폴더", 420).Col("마지막 로그인", 160);
            list.SetRowHeight(30);
            var frame = new Panel { Dock = DockStyle.Fill, BackColor = t.Border, Padding = new Padding(1) };
            list.Dock = DockStyle.Fill; frame.Controls.Add(list);
            p.Controls.Add(frame); p.Controls.Add(head);

            void Fill()
            {
                list.SetRows(Hub.Config.Users.Select(u => new TRow(u, u.Name, I18n.T(u.Enabled ? "켜짐" : "꺼짐"),
                    u.Mounts.Count == 0 ? I18n.T("(폴더 없음)") : string.Join("   ", u.Mounts.Select(m => m.Path + (m.Write ? "" : " " + I18n.T("(읽기 전용)")))), u.LastLogin)
                { Fore = u.Enabled ? (Color?)null : t.SubText }));
                bool any = Hub.Config.Users.Count > 0;
                foreach (var b in new[] { edit, pw, en, del }) b.Enabled = any;
            }
            User Sel() => list.SelectedRows.FirstOrDefault()?.Tag as User ?? (Hub.Config.Users.Count == 1 ? Hub.Config.Users[0] : null);
            User Need() { var u = Sel(); if (u == null) Dialogs.Info(this, "사용자를 고르세요."); return u; }
            add.Click += (s, e) => { if (EditUser(null)) Fill(); };
            edit.Click += (s, e) => { var u = Need(); if (u != null && EditUser(u)) Fill(); };
            list.RowActivated += r => { if (EditUser((User)r.Tag)) Fill(); };
            Action doPw = () =>
            {
                var u = Need(); if (u == null) return;
                var a = Dialogs.Input(this, I18n.F("{0} 의 새 비밀번호", u.Name), "", null, true); if (a == null) return;
                if (a.Length < 4) { Dialogs.Error(this, "비밀번호는 4자 이상이어야 합니다."); return; }
                var b = Dialogs.Input(this, "한 번 더 입력하세요", "", null, true); if (b == null) return;
                if (a != b) { Dialogs.Error(this, "비밀번호가 서로 다릅니다."); return; }
                u.SetPassword(a); Hub.Config.Save(); Banner(I18n.F("{0} 의 비밀번호를 바꿨습니다.", u.Name), ("닫기", () => Banner(null), false));
            };
            pw.Click += (s, e) => doPw();
            en.Click += (s, e) => { var u = Need(); if (u == null) return; u.Enabled = !u.Enabled; Hub.Config.Save(); if (!u.Enabled) Kick(u.Name); Fill(); };
            Action doDel = () =>
            {
                var u = Need(); if (u == null) return;
                if (!Dialogs.Confirm(this, I18n.F("사용자 {0} 을(를) 지울까요?\n\n공유 폴더 안의 파일은 그대로 둡니다.", u.Name), "지우기", "취소", true)) return;
                Hub.Config.Users.Remove(u); Hub.Config.Save(); Kick(u.Name); Fill();
            };
            del.Click += (s, e) => doDel();
            list.RowMenu = r =>
            {
                var m = new ContextMenuStrip();
                m.Items.Add(I18n.T("편집…"), null, (s2, e2) => { if (EditUser((User)r.Tag)) Fill(); });
                m.Items.Add(I18n.T("비밀번호 바꾸기…"), null, (s2, e2) => doPw());
                m.Items.Add(I18n.T("지우기"), null, (s2, e2) => doDel());
                return m;
            };
            Fill();
            return p;
        }

        static void Kick(string user) { foreach (var s in Hub.Sessions.Values.Where(x => string.Equals(x.User, user, StringComparison.OrdinalIgnoreCase)).ToList()) try { s.Kick?.Invoke(); } catch { } }

        /// <summary>사용자 만들기 · 편집 (u == null 이면 새로)</summary>
        bool EditUser(User u)
        {
            var t = T.Cur;
            bool isNew = u == null;
            var mounts = isNew ? new List<Mount>() : u.Mounts.Select(m => m.Clone()).ToList();
            TInput name = null, pw1 = null, pw2 = null, keys = null; TList ml = null;
            TCheck own = null; TNumber ukb = null, ucn = null;
            int r = Dialogs.Custom(this, isNew ? I18n.T("사용자 추가") : I18n.F("{0} 편집", u.Name), null, new[] { isNew ? "만들기" : "저장", "취소" }, b =>
            {
                Control Lab(string s) => new Label { Text = I18n.T(s), AutoSize = true, ForeColor = t.Text, BackColor = Color.Transparent, Margin = new Padding(0, T.Dpi(8), 0, T.Dpi(2)) };
                name = new TInput(300); name.Box.Text = u?.Name ?? ""; name.Enabled = isNew;
                pw1 = new TInput(300); pw1.Box.UseSystemPasswordChar = true;
                pw2 = new TInput(300); pw2.Box.UseSystemPasswordChar = true;
                b.Body.Controls.Add(Lab("이름 (영문 · 숫자)")); b.Body.Controls.Add(name);
                b.Body.Controls.Add(Lab(isNew ? "비밀번호" : "새 비밀번호 (바꾸지 않으려면 비워 두기)")); b.Body.Controls.Add(pw1);
                b.Body.Controls.Add(Lab("비밀번호 확인")); b.Body.Controls.Add(pw2);
                keys = new TInput(560); keys.Box.Multiline = true; keys.Box.ScrollBars = ScrollBars.Vertical; keys.Box.WordWrap = false;
                keys.Height = T.Dpi(70); keys.Box.Height = T.Dpi(60); keys.Box.Font = new Font("Consolas", t.Font.Size * 0.9f);
                keys.Box.Text = string.Join("\r\n", u?.Keys ?? new List<string>());
                b.Body.Controls.Add(Lab("SFTP 공개 키 (선택 · id_ed25519.pub 내용을 한 줄에 하나씩, 비밀번호 없이 로그인)")); b.Body.Controls.Add(keys);
                b.Body.Controls.Add(Lab("보이는 폴더"));
                ml = new TList { Width = T.Dpi(560), Height = T.Dpi(150) };
                ml.Col("이름", 120).Col("폴더", 300).Col("권한", 100);
                var fr = new Panel { BackColor = t.Border, Padding = new Padding(1), Width = T.Dpi(562), Height = T.Dpi(152) };
                ml.Dock = DockStyle.Fill; fr.Controls.Add(ml);
                b.Body.Controls.Add(fr);
                void Fill() => ml.SetRows(mounts.Select(m => new TRow(m, m.Name, m.Path, I18n.T(m.Write ? "읽기 · 쓰기" : "읽기 전용"))));
                var addF = new TButton("폴더 추가…", BtnKind.Normal, "");
                var rw = new TButton("읽기 · 쓰기 바꾸기", BtnKind.Normal, "");
                var ren = new TButton("이름…", BtnKind.Normal, "");
                var rm = new TButton("빼기", BtnKind.Normal, "");
                addF.Click += (s, e) =>
                {
                    using (var d = new FolderBrowserDialog { Description = I18n.T("이 사용자에게 보일 폴더") })
                    {
                        if (d.ShowDialog(b) != DialogResult.OK) return;
                        var path = d.SelectedPath;
                        if (mounts.Any(m => string.Equals(m.Path.TrimEnd('\\'), path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))) return;
                        if (IsSystemPath(path) && !Dialogs.Confirm(b, I18n.F("{0} 은(는) Windows · 프로그램 폴더입니다. 정말 공유할까요?", path), "공유", "취소", true)) return;
                        var nm = Program.MountName(path); int k = 2; var bn = nm;
                        while (mounts.Any(m => m.Name.Equals(nm, StringComparison.OrdinalIgnoreCase))) nm = bn + " " + k++;
                        bool write = Dialogs.Choose(b, I18n.F("{0}\n\n이 폴더에 파일을 올리고 지우는 것도 허용할까요?", path), "읽기 · 쓰기", "읽기 전용") == 0;
                        mounts.Add(new Mount { Name = nm, Path = path, Write = write }); Fill();
                    }
                };
                Mount SelM() => ml.SelectedRows.FirstOrDefault()?.Tag as Mount ?? (mounts.Count == 1 ? mounts[0] : null);
                rw.Click += (s, e) => { var m = SelM(); if (m == null) return; m.Write = !m.Write; Fill(); };
                ren.Click += (s, e) =>
                {
                    var m = SelM(); if (m == null) return;
                    var n = Dialogs.Input(b, "다른 기기에 보일 폴더 이름", m.Name); if (string.IsNullOrWhiteSpace(n)) return;
                    n = n.Trim();
                    if (n.IndexOfAny(new[] { '/', '\\', ':', '*', '?', '"', '<', '>', '|' }) >= 0 || mounts.Any(x => x != m && x.Name.Equals(n, StringComparison.OrdinalIgnoreCase))) { Dialogs.Error(b, "쓸 수 없는 이름입니다."); return; }
                    m.Name = n; Fill();
                };
                rm.Click += (s, e) => { var m = SelM(); if (m == null) return; mounts.Remove(m); Fill(); };
                var row = L.Row(addF, rw, ren, rm); row.Margin = new Padding(0, T.Dpi(6), 0, 0);
                b.Body.Controls.Add(row);
                b.Body.Controls.Add(new Label { Text = I18n.T("폴더가 하나면 그 폴더가 맨 위(/)로, 여럿이면 맨 위에 폴더 이름들이 보입니다."), AutoSize = true, MaximumSize = new Size(T.Dpi(560), 0), ForeColor = t.SubText, BackColor = Color.Transparent, Margin = new Padding(0, T.Dpi(8), 0, 0) });
                own = new TCheck("이 사용자만 따로 제한 (끄면 설정 › 트래픽 · 리소스를 따름)") { Checked = u != null && (u.MaxKBs >= 0 || u.MaxConn >= 0), Margin = new Padding(0, T.Dpi(12), 0, 0) };
                ukb = new TNumber(0, 100000, 110); ukb.Value = u != null && u.MaxKBs > 0 ? Math.Round(u.MaxKBs / 1024m, 2) : 0;
                ucn = new TNumber(0, 10000, 90); ucn.Value = u != null && u.MaxConn > 0 ? u.MaxConn : 0;
                var lr = L.Row(new Label { Text = I18n.T("속도 (MB/s)"), AutoSize = true, ForeColor = t.Text, BackColor = Color.Transparent, Margin = new Padding(0, T.Dpi(8), T.Dpi(6), 0) }, ukb,
                               new Label { Text = I18n.T("동시 연결"), AutoSize = true, ForeColor = t.Text, BackColor = Color.Transparent, Margin = new Padding(T.Dpi(14), T.Dpi(8), T.Dpi(6), 0) }, ucn,
                               new Label { Text = I18n.T("0 = 제한 없음"), AutoSize = true, ForeColor = t.SubText, BackColor = Color.Transparent, Margin = new Padding(T.Dpi(10), T.Dpi(8), 0, 0) });
                lr.Enabled = own.Checked; own.CheckedChanged += (s, e) => lr.Enabled = own.Checked;
                b.Body.Controls.Add(own); b.Body.Controls.Add(lr);
                Fill();
                b.Shown += (s, e) => (isNew ? name.Box : pw1.Box).Focus();
                b.CanClose = res =>
                {
                    if (res != 0) return true;
                    var n = name.Box.Text.Trim();
                    if (isNew)
                    {
                        if (!Program.ValidName(n)) { Dialogs.Error(b, "이름은 영문 · 숫자 · . _ - 로 1~32자입니다."); return false; }
                        if (Hub.Config.Find(n) != null) { Dialogs.Error(b, I18n.F("이미 있는 사용자: {0}", n)); return false; }
                        if (pw1.Box.Text.Length < 4) { Dialogs.Error(b, "비밀번호는 4자 이상이어야 합니다."); return false; }
                    }
                    if (pw1.Box.Text.Length > 0 && pw1.Box.Text.Length < 4) { Dialogs.Error(b, "비밀번호는 4자 이상이어야 합니다."); return false; }
                    if (pw1.Box.Text != pw2.Box.Text) { Dialogs.Error(b, "비밀번호가 서로 다릅니다."); return false; }
                    if (mounts.Count == 0) { Dialogs.Error(b, "보이는 폴더를 하나 이상 추가하세요."); return false; }
                    var bad = KeyLines(keys.Box.Text).FirstOrDefault(k => User.KeyBlob(k) == null);
                    if (bad != null) { Dialogs.Error(b, I18n.F("공개 키 형식이 아닙니다: {0}", bad.Length > 40 ? bad.Substring(0, 40) + "…" : bad)); return false; }
                    return true;
                };
            }, 620);
            if (r != 0) return false;
            if (isNew) { u = new User { Name = name.Box.Text.Trim() }; Hub.Config.Users.Add(u); }
            if (pw1.Box.Text.Length > 0) u.SetPassword(pw1.Box.Text);
            u.Mounts = mounts;
            u.Keys = KeyLines(keys.Box.Text).ToList();
            if (own.Checked) { u.MaxKBs = (int)Math.Round(ukb.Value * 1024); u.MaxConn = (int)ucn.Value; } else { u.MaxKBs = -1; u.MaxConn = -1; }
            Hub.Config.Save();
            if (!isNew) Kick(u.Name);  // 권한이 바뀌었을 수 있으니 다시 접속하게
            return true;
        }

        static IEnumerable<string> KeyLines(string s) => (s ?? "").Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith("#"));

        static bool IsSystemPath(string p)
        {
            p = p.TrimEnd('\\') + "\\";
            foreach (var sp in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
            {
                var s = Environment.GetFolderPath(sp); if (string.IsNullOrEmpty(s)) continue;
                if (p.StartsWith(s.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        // ═══════════ 접속 ═══════════
        Control BuildSessions()
        {
            var t = T.Cur;
            var p = new Panel { Dock = DockStyle.Fill, BackColor = t.Window, Padding = new Padding(T.Dpi(28), T.Dpi(20), T.Dpi(20), T.Dpi(16)) };
            var head = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, BackColor = t.Window };
            Header(head, "접속", "지금 연결된 기기와 주고받은 양");
            var kick = new TButton("연결 끊기", BtnKind.Danger, "");
            var tools = L.Row(kick); tools.Margin = new Padding(0, 0, 0, T.Dpi(10));
            head.Controls.Add(tools);
            var list = new TList { Sortable = true };
            list.Col("프로토콜", 100).Col("사용자", 120).Col("주소", 190).Col("접속한 지", 100, 1).Col("올림", 100, 1).Col("내려받음", 100, 1).Col("마지막 작업", 300);
            list.SetRowHeight(28);
            var frame = new Panel { Dock = DockStyle.Fill, BackColor = t.Border, Padding = new Padding(1) };
            list.Dock = DockStyle.Fill; frame.Controls.Add(list);
            var empty = new Label { Dock = DockStyle.Bottom, Height = T.Fh(30), ForeColor = t.SubText, BackColor = t.Window, TextAlign = ContentAlignment.MiddleLeft };
            p.Controls.Add(frame); p.Controls.Add(empty); p.Controls.Add(head);
            string lastIds = null;
            void Fill()
            {
                var ss = Hub.Sessions.Values.OrderBy(x => x.Id).ToList();
                string[] Cells(Hub.Session s) => new[] { s.Proto, s.User, s.Remote, Dur(DateTime.Now - s.Since), Kit.Size(s.Up), Kit.Size(s.Down), s.Doing };
                var ids = string.Join(",", ss.Select(x => x.Id));
                if (ids != lastIds)
                {
                    lastIds = ids;
                    list.SetRows(ss.Select(s => new TRow(s, Cells(s)).K(s.Proto, s.User, s.Remote, s.Since, s.Up, s.Down, s.Doing)));
                }
                else
                {
                    foreach (var r in list.Rows) if (r.Tag is Hub.Session s) r.Cells = Cells(s);
                    list.RefreshRows();
                }
                empty.Text = ss.Count == 0 ? I18n.T("연결된 기기가 없습니다.") : I18n.F("접속 {0}개 · 같은 기기가 여러 연결을 쓰기도 합니다 (ClientNow · WebDAV)", ss.Count);
                kick.Enabled = ss.Count > 0;
            }
            kick.Click += (s, e) =>
            {
                var sel = list.SelectedRows.Select(r => (Hub.Session)r.Tag).ToList();
                if (sel.Count == 0) { Dialogs.Info(this, "끊을 연결을 고르세요."); return; }
                foreach (var x in sel) try { x.Kick?.Invoke(); } catch { }
            };
            Fill();
            _onTick = Fill;
            return p;
        }
        static string Dur(TimeSpan d) => d.TotalMinutes < 1 ? I18n.F("{0}초", (int)d.TotalSeconds) : d.TotalHours < 1 ? I18n.F("{0}분", (int)d.TotalMinutes) : I18n.F("{0}시간 {1}분", (int)d.TotalHours, d.Minutes);

        // ═══════════ 활동 ═══════════
        Control BuildActivity()
        {
            var t = T.Cur;
            var p = new Panel { Dock = DockStyle.Fill, BackColor = t.Window, Padding = new Padding(T.Dpi(28), T.Dpi(20), T.Dpi(20), T.Dpi(16)) };
            var head = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, BackColor = t.Window };
            Header(head, "활동", "로그인 · 올림 · 내려받기 · 지우기 · 차단 (최근 500개, 전체는 기록 파일)");
            var open = new TButton("기록 파일 열기", BtnKind.Normal, "");
            open.Click += (s, e) => { var f = Path.Combine(Kit.DataDir, "activity.log"); if (File.Exists(f)) Kit.Open(f); else Dialogs.Info(this, "기록이 없습니다."); };
            var tools = L.Row(open); tools.Margin = new Padding(0, 0, 0, T.Dpi(10));
            head.Controls.Add(tools);
            var list = new TList { Sortable = true };
            list.Col("시각", 150).Col("프로토콜", 90).Col("사용자", 110).Col("주소", 130).Col("내용", 560);
            list.SetRowHeight(28);
            var frame = new Panel { Dock = DockStyle.Fill, BackColor = t.Border, Padding = new Padding(1) };
            list.Dock = DockStyle.Fill; frame.Controls.Add(list);
            p.Controls.Add(frame); p.Controls.Add(head);
            List<Hub.Ev> ev; lock (Hub.Events) ev = Hub.Events.AsEnumerable().Reverse().ToList();
            list.SetRows(ev.Select(e => new TRow(e, e.At.ToString("MM-dd HH:mm:ss"), e.Proto, e.User, e.Remote, I18n.T(e.Text))
            { Fore = e.Text.Contains("실패") || e.Text.Contains("차단") || e.Text.Contains("거부") ? (Color?)t.Danger : null }.K(e.At, e.Proto, e.User, e.Remote, e.Text)));
            return p;
        }

        // ═══════════ Windows 공유 (SMB) ═══════════
        static List<Sys.Share> _shares; static List<string> _pub; static bool _loading;
        void BuildSmb(FlowLayoutPanel f)
        {
            Header(f, "Windows 공유 (SMB)", "Windows 탐색기 · macOS Finder · 휴대폰 파일 앱이 '네트워크 드라이브' 로 여는 방식. Windows 계정으로 접속합니다.");
            if (_shares == null && !_demo)
            {
                f.Controls.Add(Sub("불러오는 중…"));
                if (!_loading)
                {
                    _loading = true;
                    Task.Run(() => { var s = Sys.Shares(); var p = Sys.PublicNetworks(); return (s, p); }).ContinueWith(tk =>
                    {
                        _loading = false;
                        if (!tk.IsFaulted) { _shares = tk.Result.s; _pub = tk.Result.p; }
                        else { _shares = new List<Sys.Share>(); _pub = new List<string>(); }
                        if (!IsDisposed) BeginInvoke(new Action(() => { if (Page == "smb") RefreshPage(); }));
                    });
                }
                return;
            }
            if (_pub != null && _pub.Count > 0)
            {
                var w = new TCard("네트워크가 '공용' 입니다", I18n.F("{0} — 공용 네트워크에서는 Windows 가 공유 폴더와 PC 찾기를 막습니다.", string.Join(", ", _pub)));
                var b = new TButton("개인 네트워크로 바꾸기", BtnKind.Primary, "");
                b.Click += (s, e) => { if (Sys.SetPrivate(out var err)) { _pub = null; RefreshPage(); } else Dialogs.Error(this, err); };
                Full(w, b);
                f.Controls.Add(w);
            }
            var c = new TCard("공유한 폴더", I18n.F("다른 PC 에서: 탐색기 주소창에 {0}", "\\\\" + PcName));
            var list = (_shares ?? new List<Sys.Share>()).Where(s => !s.Special).ToList();
            if (list.Count == 0) Full(c, Sub("공유한 폴더가 없습니다."));
            int nw = list.Count == 0 ? 0 : list.Max(x => TextRenderer.MeasureText("\\\\" + PcName + "\\" + x.Name, T.Cur.Bold).Width) + T.Dpi(4);   // 이름 칸 폭을 맞춰 버튼이 한 줄로
            foreach (var s in list)
            {
                var stop = new TButton("공유 끝내기", BtnKind.Normal, ""); var sh = s;
                stop.Click += (o, e) =>
                {
                    if (!Dialogs.Confirm(this, I18n.F("{0} 공유를 끝낼까요? 폴더와 파일은 그대로 남습니다.", sh.Name), "공유 끝내기", "취소")) return;
                    if (Sys.RemoveShare(sh.Name, out var err)) { _shares = null; RefreshPage(); } else Dialogs.Error(this, err);
                };
                var open = new TButton("열기", BtnKind.Ghost, ""); open.Click += (o, e) => Kit.Open(sh.Path);
                var nmL = new Label { Text = "\\\\" + PcName + "\\" + s.Name, AutoSize = false, Width = nw, Height = T.Dpi(24), ForeColor = T.Cur.Text, BackColor = Color.Transparent, Margin = new Padding(0, T.Dpi(8), T.Dpi(12), 0), Font = T.Cur.Bold };
                Full(c, L.Row(nmL, stop, open, L.Text(s.Path + (s.Access.Length > 0 ? "   ·   " + s.Access : ""), true, 520)));
            }
            f.Controls.Add(c);

            var n = new TCard("폴더 공유하기");
            var path = new TInput(380); var browse = new TButton("찾아보기…", BtnKind.Normal, "");
            var nm = new TInput(200);
            browse.Click += (o, e) =>
            {
                using (var d = new FolderBrowserDialog { Description = I18n.T("공유할 폴더") })
                    if (d.ShowDialog(this) == DialogResult.OK) { path.Box.Text = d.SelectedPath; if (nm.Box.Text == "") nm.Box.Text = Program.MountName(d.SelectedPath).Replace(" ", ""); }
            };
            var me = _demo ? "studio" : Environment.UserName;
            var who = new TCombo(T.Dpi(300), I18n.T("모든 사람 (Everyone)"), I18n.F("나만 ({0})", me));
            who.SelectedIndex = 1;
            var write = new TCheck("쓰기 허용 (파일 올리기 · 지우기)");
            var go = new TButton("공유", BtnKind.Primary, "");
            go.Click += (o, e) =>
            {
                if (!Directory.Exists(path.Box.Text)) { Dialogs.Error(this, "폴더를 고르세요."); return; }
                if (string.IsNullOrWhiteSpace(nm.Box.Text)) { Dialogs.Error(this, "공유 이름을 넣으세요."); return; }
                if (!Kit.IsAdmin) { Dialogs.Error(this, "관리자 권한이 필요합니다."); return; }
                bool ok = false; string err = null;
                Dialogs.Progress(this, I18n.T("공유하는 중"), async (pr, ct) =>
                {
                    pr(-1, I18n.T("공유하는 중"));
                    await Task.Run(() => ok = Sys.AddShare(nm.Box.Text.Trim(), path.Box.Text, who.SelectedIndex == 0 ? "everyone" : me, write.Checked, out err));
                }, false);
                if (!ok) { Dialogs.Error(this, err ?? "실패"); return; }
                _shares = null; RefreshPage();
                Banner(I18n.F("공유했습니다: {0}", "\\\\" + PcName + "\\" + nm.Box.Text.Trim()), ("닫기", () => Banner(null), false));
            };
            Row(n, "폴더", L.Row(path, browse));
            Row(n, "공유 이름", nm);
            Row(n, "접속할 수 있는 계정", who);
            Full(n, write);
            Full(n, go);
            Full(n, Sub("'나만' 은 다른 기기에서 이 PC 의 Windows 계정 이름 · 비밀번호로 접속합니다. 폴더 자체의 Windows 권한(NTFS)도 함께 적용됩니다. Microsoft 계정이면 그 메일 주소 · 비밀번호를 씁니다."));
            f.Controls.Add(n);
        }

        // ═══════════ 설정 ═══════════
        /// <summary>웹: 브라우저로 파일 탐색 (사용자) · 서버 관리 (관리자 비밀번호)</summary>
        void BuildWeb(FlowLayoutPanel f, ServerConfig c)
        {
            var wc = new TCard("웹 (브라우저)", "다른 기기의 브라우저에서 이 서버에 들어갑니다. 사용자는 탐색기처럼 파일을 보고 올리고 받으며, 관리자는 사용자 · 접속 · 설정을 모두 관리합니다.");
            var on = new TCheck("웹 켜기") { Checked = c.Web };
            on.CheckedChanged += (s, e) => { if (_demo) return; c.Web = on.Checked; c.Save(); Servers.Apply(); };
            var tls = new TCheck("HTTPS 로 (자체 서명 인증서 — 브라우저가 처음 한 번 경고)") { Checked = c.WebTls };
            tls.CheckedChanged += (s, e) => { if (_demo) return; c.WebTls = tls.Checked; c.Save(); Servers.Apply(); };
            Full(wc, on); Full(wc, tls);
            string url = (c.WebTls ? "https://" : "http://") + (_demo ? "192.168.0.10" : Net.LocalIPs().FirstOrDefault() ?? "localhost") + ":" + c.WebPort + "/";
            var open = new TButton("브라우저에서 열기", BtnKind.Normal, "");
            open.Click += (s, e) => { try { System.Diagnostics.Process.Start((c.WebTls ? "https" : "http") + "://localhost:" + c.WebPort + "/"); } catch { } };
            Row(wc, "주소", L.Row(L.Text(url, false, 420), open));
            var st = L.Text(I18n.T(c.Admin.Hash.Length > 0 ? "정해 둠 — 웹에서 '관리자로 로그인'" : "정하지 않음 — 웹 관리가 꺼져 있습니다"), true, 520);
            var setPw = new TButton(c.Admin.Hash.Length > 0 ? "바꾸기…" : "정하기…", BtnKind.Normal, "");
            var offPw = new TButton("끄기", BtnKind.Ghost, "") { Visible = c.Admin.Hash.Length > 0 };
            setPw.Click += (s, e) =>
            {
                if (_demo) return;
                var p = Dialogs.Input(this, "웹 관리자 비밀번호 (8자 이상)", "", null, true);
                if (p == null) return;
                if (p.Length < 8) { Dialogs.Error(this, "관리자 비밀번호는 8자 이상이어야 합니다."); return; }
                var a = new User { Name = "admin" }; a.SetPassword(p); c.Admin = a; c.Save();
                BeginInvoke((Action)RefreshPage);
            };
            offPw.Click += (s, e) => { if (_demo) return; c.Admin = new User { Name = "admin" }; c.Save(); BeginInvoke((Action)RefreshPage); };
            Row(wc, "관리자 비밀번호", L.Stack(L.Row(setPw, offPw), st));
            Full(wc, Sub("웹 관리에서는 Windows 공유 · 자동 실행 · NowLink 를 바꿀 수 없습니다 (이 창에서, 관리자 권한 필요)."));
            f.Controls.Add(wc);
        }

        /// <summary>트래픽 · 리소스: 프리셋 또는 직접 설정 (속도 MB/s, 연결 수, 우선순위, 효율 모드)</summary>
        void BuildLimits(FlowLayoutPanel f, ServerConfig c)
        {
            var lim = c.Limits;
            var lc = new TCard("트래픽 · 리소스", "서버가 네트워크와 PC 를 얼마나 쓸지 정합니다 (Windows 공유는 해당 없음).");
            var preset = new TCombo(320, Limits.PresetNames.Select(x => (object)I18n.T(x)).ToArray()) { SelectedIndex = Math.Max(0, Math.Min(3, lim.Preset)) };
            Row(lc, "사용량", preset);
            var sum = L.Text("", true, 760);
            Full(lc, sum);
            var rows = new List<Control>();
            void Save() { if (_demo) return; c.Save(); Throttle.ApplyProcess(); }
            TNumber Mb(int kb, Action<int> set)
            {
                var n = new TNumber(0, 100000, 120) { Increment = 1 };
                n.Value = Math.Round(kb / 1024m, 2);
                n.ValueChanged += (s, e) => { set((int)Math.Round(n.Value * 1024)); Save(); Summary(); };
                return n;
            }
            TNumber Cnt(int v, Action<int> set)
            {
                var n = new TNumber(0, 10000, 120) { Increment = 1 };
                n.Value = v;
                n.ValueChanged += (s, e) => { set((int)n.Value); Save(); Summary(); };
                return n;
            }
            void R(string label, Control v) { Row(lc, label, v); rows.Add(v); rows.Add(lc.Body.GetControlFromPosition(0, lc.Body.RowCount - 1)); }
            R("내려받기 전체 (MB/s)", Mb(lim.DownKBs, v => lim.DownKBs = v));
            R("올리기 전체 (MB/s)", Mb(lim.UpKBs, v => lim.UpKBs = v));
            R("연결 하나당 (MB/s)", Mb(lim.ConnKBs, v => lim.ConnKBs = v));
            R("사용자 한 명당 (MB/s)", Mb(lim.UserKBs, v => lim.UserKBs = v));
            R("전체 동시 연결", Cnt(lim.MaxConn, v => lim.MaxConn = v));
            R("사용자당 동시 연결", Cnt(lim.MaxPerUser, v => lim.MaxPerUser = v));
            var pri = new TCombo(220, new object[] { I18n.T("낮음"), I18n.T("낮은 편"), I18n.T("보통"), I18n.T("높은 편") }) { SelectedIndex = Math.Max(0, Math.Min(3, lim.Priority)) };
            pri.SelectedIndexChanged += (s, e) => { lim.Priority = pri.SelectedIndex; Save(); Summary(); };
            R("CPU 우선순위", pri);
            var eco = new TCheck("효율 모드 (Windows 가 전력을 아끼며 천천히 처리)") { Checked = lim.Eco };
            eco.CheckedChanged += (s, e) => { lim.Eco = eco.Checked; Save(); Summary(); };
            R("전력", eco);
            var hint = L.Text("0 = 제한 없음. 사용자마다 따로 정하려면 사용자 › 편집에서.", true, 760);
            Full(lc, hint); rows.Add(hint);

            void Summary()
            {
                var e = lim.Effective();
                string Sp(int kb) => kb <= 0 ? I18n.T("제한 없음") : (kb / 1024.0).ToString("0.##") + " MB/s";
                string[] pn = { "낮음", "낮은 편", "보통", "높은 편" };
                sum.Text = I18n.F("내려받기 {0} · 올리기 {1} · 동시 연결 {2} · CPU {3}{4}", Sp(e.DownKBs), Sp(e.UpKBs),
                    e.MaxConn > 0 ? e.MaxConn.ToString() : I18n.T("제한 없음"), I18n.T(pn[Math.Max(0, Math.Min(3, e.Priority))]), e.Eco ? " · " + I18n.T("효율 모드") : "");
                foreach (var x in rows) if (x != null) x.Visible = lim.Preset == Limits.Custom;
            }
            preset.SelectedIndexChanged += (s, e) =>
            {
                if (preset.SelectedIndex == Limits.Custom && lim.Preset != Limits.Custom && lim.Preset != Limits.None)
                {
                    // 프리셋에서 직접 설정으로: 그 프리셋 값에서 시작
                    var from = lim.Effective();
                    lim.UpKBs = from.UpKBs; lim.DownKBs = from.DownKBs; lim.ConnKBs = from.ConnKBs; lim.UserKBs = from.UserKBs;
                    lim.MaxConn = from.MaxConn; lim.MaxPerUser = from.MaxPerUser; lim.Priority = from.Priority; lim.Eco = from.Eco;
                    lim.Preset = Limits.Custom; Save();
                    BeginInvoke((Action)RefreshPage);   // 칸 값 다시 그리기 (지금 이벤트가 끝난 뒤)
                    return;
                }
                lim.Preset = preset.SelectedIndex; Save(); Summary();
            };
            Summary();
            f.Controls.Add(lc);
        }

        void BuildMore(FlowLayoutPanel f)
        {
            var c = Hub.Config;
            var pc = new TCard("포트", "바꾸면 그 서버만 다시 시작합니다");
            TNumber N(int v, int min = 1, int max = 65535) => new TNumber(min, max, T.Dpi(96)) { Value = v };
            var sp = N(c.SftpPort); var fp = N(c.FtpPort); var dp = N(c.DavPort); var np = N(c.NowPort); var wp = N(c.WebPort);
            var p1 = N(c.PasvMin, 1024); var p2 = N(c.PasvMax, 1024);
            Row(pc, "SFTP · SCP", sp); Row(pc, "FTP", fp); Row(pc, "WebDAV", dp); Row(pc, "ClientNow", np); Row(pc, "웹", wp);
            Row(pc, "FTP 패시브 포트 범위", L.Row(p1, L.Text("~", true), p2));
            var apply = new TButton("적용", BtnKind.Primary, "");
            apply.Click += (s, e) =>
            {
                var ports = new[] { (int)sp.Value, (int)fp.Value, (int)dp.Value, (int)np.Value, (int)wp.Value };
                if (ports.Distinct().Count() < 5) { Dialogs.Error(this, "포트가 서로 겹칩니다."); return; }
                if (p2.Value < p1.Value) { Dialogs.Error(this, "패시브 포트 범위가 잘못됐습니다."); return; }
                c.SftpPort = ports[0]; c.FtpPort = ports[1]; c.DavPort = ports[2]; c.NowPort = ports[3]; c.WebPort = ports[4]; c.PasvMin = (int)p1.Value; c.PasvMax = (int)p2.Value;
                c.Save(); Servers.Apply();
                var bad = Servers.All.Where(l => l.Error != null && l.Running == false).Select(l => l.Name + ": " + I18n.T(l.Error)).ToList();
                if (bad.Count > 0) Dialogs.Error(this, string.Join("\n", bad)); else Banner(I18n.T("적용했습니다."), ("닫기", () => Banner(null), false));
            };
            Full(pc, apply);
            f.Controls.Add(pc);

            var sc = new TCard("보안");
            var lan = new TCheck("같은 네트워크(LAN · VPN)에서만 접속 허용") { Checked = c.LanOnly };
            lan.CheckedChanged += (s, e) => { c.LanOnly = lan.Checked; c.Save(); Task.Run(() => Sys.EnsureFirewall()); };
            var ftls = new TCheck("FTP 는 암호화(FTPS) 연결만 받기") { Checked = c.FtpTlsRequired };
            ftls.CheckedChanged += (s, e) => { c.FtpTlsRequired = ftls.Checked; c.Save(); };
            var dtls = new TCheck("WebDAV 를 HTTPS 로 (자체 서명 인증서)") { Checked = c.DavTls };
            dtls.CheckedChanged += (s, e) => { c.DavTls = dtls.Checked; c.Save(); Servers.Apply(); };
            Full(sc, lan); Full(sc, ftls); Full(sc, dtls);
            Full(sc, Sub("로그인을 10분 안에 8번 틀린 주소는 15분 동안 막습니다. 인터넷에 열려면 '같은 네트워크에서만' 을 끄고 공유기에서 포트를 열어야 합니다 — SFTP 또는 ClientNow 만 여는 것을 권합니다 (FTP · HTTP WebDAV 는 암호화되지 않음)."));
            string sshFp = "…", tlsFp = "…";
            var fpl = L.Text("", true, 760);
            Full(sc, fpl);
            Task.Run(() =>
            {
                if (_demo) { sshFp = "SHA256:Xq3Lw9d8bVt2HnPz1kFj7RsY4mCe6oUa0gTiN5yBQhE"; tlsFp = "3F:A1:9C:42:D7:0B:6E:15:88:C4:21:F0:5A:9D:E3:7B:02:6C:B8:41:D5:93:7E:AA:10:4F:C6:28:E9:5B:73:0D"; return; }
                try { sshFp = SshServer.LoadKey().Fingerprint(); tlsFp = Cert.Fingerprint(); } catch (Exception ex) { sshFp = ex.Message; }
            })
                .ContinueWith(_ => { if (!IsDisposed && IsHandleCreated) BeginInvoke(new Action(() => { if (!fpl.IsDisposed) fpl.Text = I18n.T("처음 접속할 때 클라이언트가 보여 주는 지문과 같은지 확인하세요.") + "\nSSH  " + sshFp + "\nTLS  SHA256 " + tlsFp; })); });
            f.Controls.Add(sc);

            var rc = new TCard("실행");
            string am = _demo ? "task" : Sys.AutoMode;
            var auto = new TCombo(340, Sys.AutoModes.Select(m => (object)I18n.T(Sys.AutoModeLabel(m))).ToArray()) { SelectedIndex = Math.Max(0, Array.IndexOf(Sys.AutoModes, am)) };
            auto.SelectedIndexChanged += (s, e) =>
            {
                if (_demo) return;
                if (!Sys.SetAutoMode(Sys.AutoModes[auto.SelectedIndex], out var err)) { Dialogs.Error(this, err); auto.SelectedIndex = Math.Max(0, Array.IndexOf(Sys.AutoModes, Sys.AutoMode)); }
            };
            var tr = new TCheck("창을 닫아도 알림 영역에서 서버 계속 실행") { Checked = TrayOn };
            tr.CheckedChanged += (s, e) => Kit.Set("tray", tr.Checked);
            var disc = new TCheck("같은 네트워크의 ClientNow 가 이 서버를 찾을 수 있게") { Checked = c.Discovery };
            disc.CheckedChanged += (s, e) => { c.Discovery = disc.Checked; c.Save(); Servers.Apply(); };
            var nm = new TInput(260); nm.Box.Text = c.ServerName;
            nm.Box.Leave += (s, e) => { if (nm.Box.Text.Trim().Length > 0 && nm.Box.Text.Trim() != c.ServerName) { c.ServerName = nm.Box.Text.Trim(); c.Save(); } };
            Row(rc, "로그온할 때", auto);
            Full(rc, tr); Full(rc, disc);
            Row(rc, "서버 이름 (ClientNow 에 보임)", nm);
            f.Controls.Add(rc);
            BuildLimits(f, c);
            BuildWeb(f, c);

            // ── NowLink: 이 PC 의 ClientNow 를 비밀번호 없이 (토큰은 이 PC(127.0.0.1)에서만 통함) ──
            var lk = new TCard("ClientNow 연결 (NowLink)", "이 PC 의 ClientNow 가 비밀번호 없이 이 서버에 들어오게 합니다. 토큰은 이 PC 안에서만 통하고, 다시 만들면 옛것은 바로 무효가 됩니다.");
            var linked = _demo ? Hub.Config.Users.FirstOrDefault() : Hub.NowLinkUser;
            string cli = _demo ? "ClientNow.exe" : NowPair.FindExe("ClientNow");
            Full(lk, L.Text(linked != null ? I18n.F("연결됨 — 사용자 {0}", linked.Name) : I18n.T("아직 연결하지 않았습니다"), false, 760));
            var users = c.Users.Where(u => u.Enabled).ToList();
            var who = new TCombo(200, users.Select(u => (object)u.Name).ToArray());
            if (users.Count > 0) who.SelectedIndex = Math.Max(0, users.IndexOf(linked));
            Row(lk, "들어올 사용자", users.Count > 0 ? (Control)who : L.Text("먼저 '사용자' 에서 사용자를 만드세요.", true));
            var mk = new TButton(cli != null ? "이 PC 의 ClientNow 에 연결" : "NowLink 파일로 저장…", BtnKind.Primary, "");
            var save = new TButton("파일로 저장…", BtnKind.Normal, "");
            var un = new TButton("끊기", BtnKind.Danger, "");
            mk.Enabled = save.Enabled = users.Count > 0; un.Enabled = linked != null;
            string Json(User u) => MiniJson.Write(Hub.NowLinkPair(u));
            mk.Click += async (s, e) =>
            {
                if (_demo || users.Count == 0) return;
                var u = users[who.SelectedIndex];
                if (cli == null) { SaveLink(u); return; }
                string tmp = Path.Combine(Path.GetTempPath(), "nowlink-" + Guid.NewGuid().ToString("N") + ".json");
                int code = -1; string outp = null;
                try
                {
                    File.WriteAllText(tmp, Json(u), new UTF8Encoding(false));
                    mk.Enabled = false;
                    await Task.Run(() => code = Kit.Run(cli, "sites import " + Kit.Quote(tmp), out outp, 30000));
                }
                finally { try { File.Delete(tmp); } catch { } mk.Enabled = true; }
                if (code != 0) { Dialogs.Error(this, I18n.T("ClientNow 에 넣지 못했습니다.") + "\n" + (outp ?? "").Trim()); return; }
                if (!c.Now) Banner(I18n.T("연결했습니다. ClientNow 서버(프로토콜)가 꺼져 있으니 '한눈에' 에서 켜세요."), ("닫기", () => Banner(null), false));
                else Banner(I18n.F("연결했습니다 — ClientNow 의 사이트에 '{0}' 이(가) 생겼습니다.", "NowLink"), ("닫기", () => Banner(null), false));
                RefreshPage();
            };
            save.Click += (s, e) => { if (!_demo && users.Count > 0) SaveLink(users[who.SelectedIndex]); };
            un.Click += (s, e) =>
            {
                if (_demo || !Dialogs.Confirm(this, "NowLink 를 끊을까요? 이 PC 의 ClientNow 는 다시 연결할 때까지 이 서버에 비밀번호 없이 들어올 수 없습니다.", "끊기", "취소", true)) return;
                Hub.NowLinkUnpair(); RefreshPage();
            };
            void SaveLink(User u)
            {
                using (var d = new SaveFileDialog { FileName = "nowlink.json", Filter = I18n.T("NowLink 파일") + " (*.json)|*.json" })
                {
                    if (d.ShowDialog(this) != DialogResult.OK) return;
                    File.WriteAllText(d.FileName, Json(u), new UTF8Encoding(false));
                    Banner(I18n.T("저장했습니다. 이 PC 의 ClientNow › 사이트 › '가져오기…' 로 넣으세요. 이 파일은 비밀번호와 같으니 넣은 뒤 지우세요."), ("닫기", () => Banner(null), false));
                    RefreshPage();
                }
            }
            var bar = cli != null ? L.Row(mk, save, un) : L.Row(mk, un);
            Full(lk, bar);
            f.Controls.Add(lk);
        }

        // ═══════════ 스크린샷용 ═══════════
        public override IEnumerable<KeyValuePair<string, Action>> DevDialogs(string page)
        {
            if (page == "users") yield return new KeyValuePair<string, Action>("edit", () => EditUser(Hub.Config.Users[1]));
        }
        public static void Demo()
        {
            _demo = true;
            Hub.Sessions.Clear(); lock (Hub.Events) Hub.Events.Clear();   // 테마마다 다시 불려도 한 번만
            var c = new ServerConfig { Dav = true, Web = true, ServerName = "STUDIO-PC" };
            c.Limits = new Limits { Preset = Limits.Custom, DownKBs = 50 * 1024, UpKBs = 20 * 1024, ConnKBs = 0, UserKBs = 25 * 1024, MaxConn = 20, MaxPerUser = 4, Priority = 1 };
            var u1 = new User { Name = "family", LastLogin = DateTime.Now.AddMinutes(-12).ToString("yyyy-MM-dd HH:mm:ss") };
            u1.Mounts.Add(new Mount { Name = "Photos", Path = @"D:\Photos", Write = true }); u1.Mounts.Add(new Mount { Name = "Movies", Path = @"E:\Movies", Write = false });
            var u2 = new User { Name = "laptop", LastLogin = DateTime.Now.AddDays(-1).ToString("yyyy-MM-dd HH:mm:ss") };
            u2.Mounts.Add(new Mount { Name = "Work", Path = @"D:\Work", Write = true });
            u2.Keys.Add("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC+vsyX6YCLmLeJOtVG66rqFzGTrsPS6AUG6irbwu+nR laptop@studio");
            var u3 = new User { Name = "guest", Enabled = false }; u3.Mounts.Add(new Mount { Name = "Share", Path = @"D:\Share", Write = false });
            c.Users.AddRange(new[] { u1, u2, u3 });
            Hub.Config = c;
            var s1 = Hub.Open("ClientNow", new System.Net.IPEndPoint(System.Net.IPAddress.Parse("192.168.0.21"), 51522), null); s1.User = "laptop"; s1.Up = 1_288_490_188; s1.Down = 52_428_800; s1.Doing = "/Work/render-final.mov"; s1.Since = DateTime.Now.AddMinutes(-7);
            var s2 = Hub.Open("SFTP", new System.Net.IPEndPoint(System.Net.IPAddress.Parse("192.168.0.35"), 40112), null); s2.User = "family"; s2.Down = 734_003_200; s2.Doing = "/Photos/2026/Jeju"; s2.Since = DateTime.Now.AddMinutes(-23);
            var s3 = Hub.Open("WebDAV", new System.Net.IPEndPoint(System.Net.IPAddress.Parse("192.168.0.42"), 50211), null); s3.User = "family"; s3.Down = 18_874_368; s3.Doing = "GET /Movies/Trip.mp4"; s3.Since = DateTime.Now.AddMinutes(-2);
            void E(int min, string p, string u, string ip, string t) { lock (Hub.Events) Hub.Events.Add(new Hub.Ev { At = DateTime.Now.AddMinutes(-min), Proto = p, User = u, Remote = ip, Text = t }); }
            E(31, "SFTP", "family", "192.168.0.35", "로그인 (OpenSSH_9.5)"); E(29, "SFTP", "family", "192.168.0.35", "다운로드 /Photos/2026/Jeju/IMG_2041.HEIC (3.2 MB)");
            E(20, "FTP", "guest", "192.168.0.50", "로그인 실패"); E(12, "ClientNow", "laptop", "192.168.0.21", "로그인 (ClientNow 1.0.0)");
            E(9, "ClientNow", "laptop", "192.168.0.21", "업로드 /Work/render-final.mov (1.2 GB)"); E(3, "WebDAV", "family", "192.168.0.42", "다운로드 /Movies/Trip.mp4 (2.1 GB)");
            E(1, "SFTP", "family", "192.168.0.35", "업로드 /Photos/2026/Jeju/notes.txt (4 KB)");
            _shares = new List<Sys.Share> { new Sys.Share { Name = "Photos", Path = @"D:\Photos", Access = "Everyone (R)" }, new Sys.Share { Name = "Work", Path = @"D:\Work", Access = "studio (R/W)" } };
            _pub = new List<string>();
        }
    }
}
