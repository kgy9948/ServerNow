using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using NowKit;
using NowKit.UI;
using Timer = System.Windows.Forms.Timer;

namespace ClientNow
{
    public sealed class MainForm : KitForm
    {
        // 테마를 바꾸면 창을 새로 만들므로 연결 · 대기열은 정적으로 유지
        // 여러 서버에 동시에 연결: 연결마다 세션 · 전송 대기열 · 지금 폴더. 파일 화면 위의 탭으로 바꿈
        sealed class Conn { public Session Sess; public Transfers Tx; public string Remote = "/", Err; public List<RItem> Items = new List<RItem>(); }
        static readonly List<Conn> _conns = new List<Conn>();
        static Conn _cur;
        static bool _adding;   // '+ 새 연결' 을 눌러 주소 칸을 비워 둔 상태
        static Session _sess => _adding ? null : _cur?.Sess;
        static Transfers _tx => _adding ? null : _cur?.Tx;
        static string _local;
        static string _remote { get => _cur?.Remote ?? "/"; set { if (_cur != null) _cur.Remote = value; } }
        static List<RItem> _remoteItems { get => _adding || _cur == null ? new List<RItem>() : _cur.Items; set { if (_cur != null) _cur.Items = value; } }
        static string _remoteErr { get => _cur?.Err; set { if (_cur != null) _cur.Err = value; } }
        /// <summary>파일 화면 모양: commander = 내 PC | 서버 두 창, windows = 서버 한 창 (탐색기처럼)</summary>
        static bool WinView => Kit.Get("view", "commander") == "windows";
        static bool _demo, _connecting;
        static int _loadSeq;

        readonly Timer _tick = new Timer { Interval = 400 };
        Action _onTick;
        Action _refreshLocal, _refreshRemote, _refreshBar;

        public MainForm(string[] args = null) : base(1220, 800)
        {
            AddFillPage("files", "파일", "", BuildFiles);
            AddFillPage("sites", "사이트", "", BuildSites);
            AddPage("find", "네트워크에서 찾기", "", BuildFind);
            ExtraSettings = BuildMore;
            AddSettingsPage();
            if (_local == null) _local = Kit.Get("local.dir", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            if (_local.Length > 0 && !Directory.Exists(_local)) _local = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            Trust.Ask = AskTrust;
            Activated += (s, e) => { if (Sites.ReloadIfChanged() && Page == "sites") RefreshPage(); };
            _tick.Tick += (s, e) => { if (Visible) _onTick?.Invoke(); };
            _tick.Start();
            FormClosed += (s, e) => _tick.Dispose();
            // 시작 인자: ClientNow.exe sftp://user@host 처럼 주소를 주면 바로 연결
            var url = args?.FirstOrDefault(a => a.Contains("://") || a.StartsWith("\\\\"));
            if (url != null && !_demo) Shown += (s, e) => { try { Connect(ClientNow.Site.Parse(url)); } catch (Exception ex) { Dialogs.Error(this, ex.Message); } };
        }

        protected override void OnLeavePage(string key) { _onTick = null; _refreshLocal = _refreshRemote = _refreshBar = null; }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!Rebuilding && e.CloseReason == CloseReason.UserClosing && _conns.Any(c => c.Tx.Busy) && !_demo)
            {
                if (!Dialogs.Confirm(this, "아직 전송 중입니다. 멈추고 끝낼까요?", "끝내기", "취소", true)) { e.Cancel = true; return; }
            }
            if (!Rebuilding && !e.Cancel) foreach (var c in _conns) { c.Tx.Shutdown(); c.Sess.Dispose(); }
            base.OnFormClosing(e);
        }

        static MainForm Cur => Application.OpenForms.OfType<MainForm>().FirstOrDefault(f => !f.IsDisposed);
        static void Ui(Action a) { var f = Cur; if (f == null || !f.IsHandleCreated) return; try { f.BeginInvoke(a); } catch { } }
        static T UiWait<T>(Func<T> a, T def)
        {
            var f = Cur; if (f == null || !f.IsHandleCreated) return def;
            if (!f.InvokeRequired) return a();
            try { return (T)f.Invoke(a); } catch { return def; }
        }

        // ═══════════ 서버 키 · 겹침 묻기 (전송 스레드 → 화면) ═══════════
        static bool AskTrust(string host, string fp, bool changed) => UiWait(() =>
        {
            var f = Cur;
            if (changed)
                return Dialogs.Confirm(f, I18n.F("{0} 의 서버 키(인증서)가 전에 기억한 것과 다릅니다!\n\n서버를 다시 설치했다면 정상이지만, 누군가 중간에서 가로채는 것일 수도 있습니다.\n\n새 지문:\n{1}", host, fp),
                    "그래도 연결", "취소", true, "경고");
            return Dialogs.Confirm(f, I18n.F("처음 연결하는 서버입니다: {0}\n\n지문:\n{1}\n\nServerNow 라면 서버의 설정 › 보안에서 같은 지문인지 확인할 수 있습니다. 이 서버를 믿고 기억할까요?", host, fp),
                "믿고 연결", "취소", false, "서버 확인");
        }, false);

        static readonly object _askLock = new object();
        static Tuple<Conflict, bool> AskConflict(TJob j, RItem target)
        {
            lock (_askLock)
            {
                // 다른 스레드가 묻는 동안 "모두 적용"을 골랐으면 다시 묻지 않음
                if (_tx != null && _tx.Policy != Conflict.Ask) return Tuple.Create(_tx.Policy, false);
                return UiWait(() =>
                {
                    TCheck all = null;
                    var src = j.Up ? new FileInfo(j.Local) : null;
                    string Desc(long sz, DateTime m) => Fmt(sz) + (m > DateTime.MinValue ? " · " + m.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "");
                    var txt = I18n.F("{0} 이(가) 이미 있습니다.\n\n새 것: {1}\n있는 것: {2}", j.Up ? j.Remote : j.Local, Desc(j.Size, j.MTime), Desc(target.Size, target.MTime));
                    bool canResume = target.Size < j.Size && target.Size > 0 && !(j.Up && _sess?.Main is DavRemote);
                    var btns = canResume ? new[] { "덮어쓰기", "이어서", "건너뛰기", "새 이름으로" } : new[] { "덮어쓰기", "건너뛰기", "새 이름으로" };
                    int r = Dialogs.Custom(Cur, "이미 있는 파일", txt, btns, b =>
                    {
                        all = new TCheck("남은 파일에도 모두 적용") { Margin = new Padding(0, T.Dpi(10), 0, 0) };
                        b.Body.Controls.Add(all);
                    }, 560);
                    if (r < 0) return Tuple.Create(Conflict.Skip, false);
                    var map = canResume ? new[] { Conflict.Overwrite, Conflict.Resume, Conflict.Skip, Conflict.Rename } : new[] { Conflict.Overwrite, Conflict.Skip, Conflict.Rename };
                    return Tuple.Create(map[r], all.Checked);
                }, Tuple.Create(Conflict.Skip, false));
            }
        }

        public static string Fmt(long b) => b < 1024 ? b + " B" : b < 1 << 20 ? (b / 1024.0).ToString("0.#") + " KB" : b < 1L << 30 ? (b / 1048576.0).ToString("0.#") + " MB" : (b / 1073741824.0).ToString("0.##") + " GB";

        // ═══════════ 연결 ═══════════
        /// <summary>사이트로 연결 (사용자 · 비밀번호가 필요하면 먼저 물어봄)</summary>
        public void Connect(Site s, string pw = null)
        {
            if (_connecting) return;
            // 이미 열린 같은 서버면 그 탭으로
            var open = _conns.FirstOrDefault(c => c.Sess.Site.Url == s.Url && (s.Name.Length == 0 || c.Sess.Site.Name == s.Name));
            if (open != null) { _cur = open; _adding = false; if (Page == "files") RefreshPage(); else ShowPage("files"); return; }
            pw = pw ?? s.Password;
            bool needUser = (s.Proto == "sftp" || s.Proto == "now") && s.User.Length == 0;
            bool needPw = pw == null && (s.User.Length > 0 || needUser) && s.Proto != "smb" && !(s.Proto == "sftp" && !needUser && SshKeys.Likely(s.KeyFile));
            if (needUser || needPw)
            {
                var r = Login(s, out pw);
                if (!r) return;
            }
            _connecting = true;
            Banner(I18n.F("{0} 에 연결하는 중…", s.Url));
            ShowPage("files");
            Task.Run(() => Session.Open(s, pw ?? "")).ContinueWith(t => Ui(() =>
            {
                _connecting = false;
                if (t.IsFaulted)
                {
                    Banner(null);
                    var ex = t.Exception.GetBaseException();
                    var msg = ex is RemoteException ? ex.Message : Remotes.Friendly(ex);
                    if (msg.Contains(I18n.T("로그인 실패")) && Dialogs.Confirm(this, msg + "\n\n" + I18n.T("다시 입력할까요?"), "다시 입력", "취소"))
                    {
                        var s2 = s.Clone(); s2.PassEnc = ""; Connect(s2); return;
                    }
                    Dialogs.Error(this, msg, I18n.T("연결 실패"));
                    _refreshBar?.Invoke();
                    return;
                }
                Banner(null);
                Attach(t.Result);
                if (s.Name.Length > 0 && Sites.Find(s.Name) is Site saved && saved.SavePass && saved.PassEnc.Length == 0 && pw != null && s.User.Length > 0)
                {
                    saved.Password = pw; Sites.Save();
                }
                Kit.Set("last.addr", s.Url);
                _remote = s.Path.Length > 0 && s.Proto != "dav" && s.Proto != "davs" ? RPath.Norm(s.Proto == "smb" ? s.Path : s.Path) : t.Result.Main.Home;
                if (s.Proto == "smb") _remote = t.Result.Main.Home;
                if (s.LocalPath.Length > 0 && Directory.Exists(s.LocalPath)) _local = s.LocalPath;
                if (Page == "files") RefreshPage(); else ShowPage("files");
                LoadRemote(_remote);
            }));
        }

        static void Attach(Session s)
        {
            var c = new Conn { Sess = s, Tx = new Transfers(s) { Policy = (Conflict)(int)Kit.GetNum("conflict", 0), AskConflict = AskConflict } };
            _conns.Add(c); _cur = c; _adding = false;
            var _tx = c.Tx;
            _tx.DirChanged += d => Ui(() => { if (_sess == s && RPath.Norm(d) == RPath.Norm(_remote)) Cur?.LoadRemote(_remote, true); });
            _tx.LocalChanged += d => Ui(() => { if (string.Equals((d ?? "").TrimEnd('\\'), (_local ?? "").TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) Cur?._refreshLocal?.Invoke(); });
            _tx.Finished += j => { if (j.State == TState.Failed) Ui(() => Cur?._refreshBar?.Invoke()); };
        }

        /// <summary>지금 탭의 연결 끊기 (다른 탭은 그대로)</summary>
        public void Disconnect(bool refresh = true) => Close(_cur, refresh);

        void Close(Conn c, bool refresh = true)
        {
            if (c == null) return;
            c.Tx.Shutdown();
            var s = c.Sess; Task.Run(() => s?.Dispose());
            int i = _conns.IndexOf(c); _conns.Remove(c);
            if (_cur == c) _cur = _conns.Count == 0 ? null : _conns[Math.Max(0, Math.Min(i, _conns.Count) - 1)];
            if (_conns.Count == 0) _adding = false;
            if (refresh && Page == "files") RefreshPage();
        }

        bool Login(Site s, out string pw)
        {
            var t = T.Cur;
            TInput u = null, p = null; TCheck save = null;
            string pwv = null;
            int r = Dialogs.Custom(this, I18n.T("로그인"), I18n.F("{0} ({1})", s.Host, ClientNow.Site.ProtoLabel(s.Proto)), new[] { "연결", "취소" }, b =>
            {
                Control Lab(string x) => new Label { Text = I18n.T(x), AutoSize = true, ForeColor = t.Text, BackColor = Color.Transparent, Margin = new Padding(0, T.Dpi(8), 0, T.Dpi(2)) };
                u = new TInput(300); u.Box.Text = s.User;
                p = new TInput(300); p.Box.UseSystemPasswordChar = true;
                b.Body.Controls.Add(Lab("사용자 이름")); b.Body.Controls.Add(u);
                b.Body.Controls.Add(Lab("비밀번호")); b.Body.Controls.Add(p);
                if (s.Name.Length > 0 && Sites.Find(s.Name) != null) { save = new TCheck("비밀번호 저장 (이 PC 의 Windows 계정으로 암호화)") { Checked = true, Margin = new Padding(0, T.Dpi(10), 0, 0) }; b.Body.Controls.Add(save); }
                b.Shown += (o, e) => (s.User.Length > 0 ? p.Box : u.Box).Focus();
                p.Box.KeyDown += (o, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; b.Result = 0; b.Close(); } };
            }, 420);
            pw = null;
            if (r != 0) return false;
            s.User = u.Box.Text.Trim(); pwv = p.Box.Text; pw = pwv;
            var saved = s.Name.Length > 0 ? Sites.Find(s.Name) : null;
            if (saved != null)
            {
                saved.User = s.User; saved.SavePass = save?.Checked == true;
                saved.Password = saved.SavePass ? pwv : null; Sites.Save();
            }
            return true;
        }

        // ═══════════ 파일 (두 창) ═══════════
        sealed class Pane
        {
            public Panel Root; public Label Title, Status; public TInput Path; public TList List;
            public TButton Up, Refresh, NewDir, Go; public FlowLayoutPanel Bottom;
        }

        Pane MakePane(string title, string goText)
        {
            var t = T.Cur;
            var p = new Pane();
            p.Root = new Panel { Dock = DockStyle.Fill, BackColor = t.Window, Padding = new Padding(0) };
            var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false, BackColor = t.Window, Padding = new Padding(0, 0, 0, T.Dpi(6)) };
            p.Title = new Label { Text = I18n.T(title), AutoSize = true, Font = t.Bold, ForeColor = t.Text, Margin = new Padding(0, T.Dpi(7), T.Dpi(10), 0) };
            p.Path = new TInput(300);
            p.Up = new TButton("↑", BtnKind.Normal, "") { Margin = new Padding(0, 0, T.Dpi(4), 0), AutoWidth = false, Width = T.Dpi(36) };
            p.Refresh = new TButton("⟳", BtnKind.Normal, "") { Margin = new Padding(0, 0, T.Dpi(4), 0), AutoWidth = false, Width = T.Dpi(36) };
            p.NewDir = new TButton("새 폴더", BtnKind.Normal, "") { Margin = new Padding(0, 0, T.Dpi(4), 0) };
            top.Controls.AddRange(new Control[] { p.Title, p.Path, p.Up, p.Refresh, p.NewDir });
            p.List = new TList { Sortable = true, AllowDrop = true };
            p.List.Col("이름", 230).Col("크기", 80, 1).Col("수정한 날짜", 130);
            p.List.SetRowHeight(26);
            var frame = new Panel { Dock = DockStyle.Fill, BackColor = t.Border, Padding = new Padding(1) };
            p.List.Dock = DockStyle.Fill; frame.Controls.Add(p.List);
            var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = false, BackColor = t.Window, Padding = new Padding(0, T.Dpi(6), 0, 0) };
            p.Go = new TButton(goText, BtnKind.Primary, "");
            p.Status = new Label { AutoSize = true, ForeColor = t.SubText, Font = t.Small, Margin = new Padding(T.Dpi(6), T.Dpi(9), 0, 0) };
            bottom.Controls.AddRange(new Control[] { p.Go, p.Status }); p.Bottom = bottom;
            p.Root.Controls.Add(frame); p.Root.Controls.Add(bottom); p.Root.Controls.Add(top);
            p.Root.Resize += (s, e) => { p.Path.Width = Math.Max(T.Dpi(120), p.Root.Width - p.Title.Width - p.Up.Width - p.Refresh.Width - p.NewDir.Width - T.Dpi(40)); };
            return p;
        }

        static TRow FileRow(object tag, string name, bool dir, long size, DateTime mtimeUtc) =>
            new TRow(tag, name, dir ? I18n.T("폴더") : Fmt(size), mtimeUtc > DateTime.MinValue ? mtimeUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "")
                .K((dir ? "0" : "1") + name.ToLowerInvariant(), dir ? -1L : size, mtimeUtc);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, string l);
        static void Cue(TInput i, string text) { void Set() => SendMessage(i.Box.Handle, 0x1501, (IntPtr)1, I18n.T(text)); if (i.Box.IsHandleCreated) Set(); else i.Box.HandleCreated += (s, e) => Set(); }

        Control BuildFiles()
        {
            var t = T.Cur;
            var root = new Panel { Dock = DockStyle.Fill, BackColor = t.Window, Padding = new Padding(T.Dpi(20), T.Dpi(14), T.Dpi(16), T.Dpi(12)) };

            // ── 연결 줄 ──
            var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false, BackColor = t.Window, Padding = new Padding(0, 0, 0, T.Dpi(10)) };
            var sitesBtn = new TButton("사이트 ▾", BtnKind.Normal, "");
            var addr = new TInput(330); Cue(addr, "주소 (예: sftp://192.168.0.10, \\\\nas\\share)");
            var user = new TInput(130); Cue(user, "사용자");
            var pass = new TInput(130); pass.Box.UseSystemPasswordChar = true; Cue(pass, "비밀번호");
            var go = new TButton("연결", BtnKind.Primary, "");
            var state = new Label { AutoSize = true, ForeColor = t.SubText, Margin = new Padding(T.Dpi(8), T.Dpi(8), 0, 0) };
            bar.Controls.AddRange(new Control[] { sitesBtn, addr, user, pass, go, state });

            void Bar()
            {
                bool on = _sess != null;
                addr.Enabled = user.Enabled = pass.Enabled = !on && !_connecting;
                user.Visible = pass.Visible = !on;   // 연결 중에는 자리를 상태 표시에 양보
                go.Text = I18n.T(on ? "끊기" : _connecting ? "연결 중…" : "연결"); go.Kind = on ? BtnKind.Normal : BtnKind.Primary; go.Enabled = !_connecting; go.Invalidate();
                if (on)
                {
                    addr.Box.Text = _sess.Site.Url; user.Box.Text = _sess.Site.User; pass.Box.Text = "";
                    state.Text = "● " + I18n.F("{0} 에 연결됨 ({1})", _sess.Title, _sess.Main.Proto);
                    state.ForeColor = t.Accent;
                }
                else { state.Text = ""; }
            }
            _refreshBar = Bar;
            if (_sess == null) addr.Box.Text = Kit.Get("last.addr", "");
            Action doGo = () =>
            {
                if (_sess != null) { if (_tx.Busy && !Dialogs.Confirm(this, "전송 중인 작업을 멈추고 이 연결을 끊을까요?", "끊기", "취소", true)) return; Disconnect(); return; }
                var a = addr.Box.Text.Trim();
                if (a.Length == 0) { Dialogs.Info(this, "서버 주소를 입력하세요."); return; }
                Site s;
                var saved = Sites.Find(a);
                try { s = saved?.Clone() ?? ClientNow.Site.Parse(a); } catch (Exception ex) { Dialogs.Error(this, ex.Message); return; }
                if (saved == null)
                {
                    if (user.Box.Text.Trim().Length > 0) s.User = user.Box.Text.Trim();
                    s.Name = ""; s.Parallel = (int)Kit.GetNum("parallel", 4);
                }
                Connect(s, pass.Box.Text.Length > 0 ? pass.Box.Text : null);
            };
            go.Click += (s, e) => doGo();
            foreach (var i in new[] { addr, user, pass }) i.Box.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; doGo(); } };
            sitesBtn.Click += (s, e) =>
            {
                var m = new ContextMenuStrip { Renderer = new TMenuRenderer() };
                foreach (var site in Sites.All) { var st = site; m.Items.Add(st.Name + "   " + st.Url, null, (o, a) => Connect(st.Clone())); }
                if (Sites.All.Count > 0) m.Items.Add(new ToolStripSeparator());
                m.Items.Add(I18n.T("사이트 관리…"), null, (o, a) => ShowPage("sites"));
                m.Items.Add(I18n.T("네트워크에서 ServerNow 찾기…"), null, (o, a) => ShowPage("find"));
                if (_sess != null && Sites.Find(_sess.Site.Name) == null) m.Items.Add(I18n.T("지금 연결을 사이트로 저장…"), null, (o, a) => { var c = _sess.Site.Clone(); c.Name = _sess.Site.Host; if (EditSite(c, true)) Banner(I18n.F("사이트 '{0}' 을(를) 저장했습니다.", c.Name), ("닫기", () => Banner(null), false)); });
                I18n.HookStrip(m);
                m.Show(sitesBtn, new Point(0, sitesBtn.Height));
            };

            // ── 연결 탭 (여러 서버) + 보기 ──
            var tabs = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = true, BackColor = t.Window, Padding = new Padding(0, 0, 0, T.Dpi(8)) };
            foreach (var c in _conns)
            {
                var cc = c; bool on = c == _cur && !_adding;
                var tb = new TButton((c.Tx.Busy ? "⇅ " : "") + c.Sess.Title, on ? BtnKind.Primary : BtnKind.Normal, "") { Margin = new Padding(0, 0, T.Dpi(2), 0) };
                tb.Click += (s, e) => { _cur = cc; _adding = false; RefreshPage(); };
                var x = new TButton("×", BtnKind.Ghost, "") { AutoWidth = false, Width = T.Dpi(30), Margin = new Padding(0, 0, T.Dpi(10), 0) };
                x.Click += (s, e) => { if (cc.Tx.Busy && !Dialogs.Confirm(this, "전송 중인 작업을 멈추고 이 연결을 끊을까요?", "끊기", "취소", true)) return; Close(cc); };
                tabs.Controls.Add(tb); tabs.Controls.Add(x);
            }
            if (_conns.Count > 0)
            {
                var plus = new TButton("+ 새 연결", _adding ? BtnKind.Primary : BtnKind.Ghost, "");
                plus.Click += (s, e) => { _adding = true; RefreshPage(); };
                tabs.Controls.Add(plus);
            }
            var view = new TButton(WinView ? "보기: 한 창 (탐색기)" : "보기: 두 창 (커맨더)", BtnKind.Ghost, "") { Margin = new Padding(T.Dpi(_conns.Count > 0 ? 16 : 0), 0, 0, 0) };
            view.Click += (s, e) => { Kit.Set("view", WinView ? "commander" : "windows"); RefreshPage(); };
            tabs.Controls.Add(view);

            // ── 두 창 + 대기열 ──
            var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, BackColor = t.Window, SplitterWidth = T.Dpi(8), FixedPanel = FixedPanel.Panel2 };
            var panes = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical, BackColor = t.Window, SplitterWidth = T.Dpi(12) };
            split.Panel1.BackColor = split.Panel2.BackColor = panes.Panel1.BackColor = panes.Panel2.BackColor = t.Window;
            var L_ = MakePane("내 PC", "올리기 →");
            var R_ = MakePane("서버", "← 받기");
            panes.Panel1.Controls.Add(L_.Root); panes.Panel2.Controls.Add(R_.Root);
            split.Panel1.Controls.Add(panes);
            split.Panel2.Controls.Add(BuildQueue());
            root.Controls.Add(split); root.Controls.Add(tabs); root.Controls.Add(bar);
            // 한 창 (탐색기처럼): 내 PC 창을 접고, 서버 창에서 올리기… · 받기… (받을 폴더를 고름)
            if (WinView)
            {
                panes.Panel1Collapsed = true;
                R_.Go.Text = I18n.T("받기…");
                var upBtn = new TButton("올리기…", BtnKind.Normal, "");
                R_.Bottom.Controls.Add(upBtn); R_.Bottom.Controls.SetChildIndex(upBtn, 1);
                upBtn.Click += (s, e) =>
                {
                    if (_sess == null) { Dialogs.Info(this, "먼저 서버에 연결하세요."); return; }
                    using (var d = new OpenFileDialog { Multiselect = true, Title = I18n.T("올릴 파일") })
                        if (d.ShowDialog(this) == DialogResult.OK) foreach (var p in d.FileNames) _tx.Upload(p, _remote);
                };
            }
            root.HandleCreated += (s, e) => BeginInvoke(new Action(() =>
            {
                try { split.SplitterDistance = Math.Max(T.Dpi(200), split.Height - T.Dpi(230)); panes.SplitterDistance = (panes.Width - panes.SplitterWidth) / 2; } catch { }
                // 나눈 뒤 마지막 열을 다시 맞춰 가로 스크롤 막대가 남지 않게
                foreach (var l in new[] { L_.List, R_.List }) if (l.Columns.Count > 0) { int w = l.Columns[0].Width; l.Columns[0].Width = w - 1; l.Columns[0].Width = w; }
            }));

            // ── 내 PC ──
            bool hidden = Kit.GetBool("hidden", false);
            void FillLocal()
            {
                var rows = new List<TRow>();
                try
                {
                    if (_local.Length == 0)
                    {
                        foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady))
                        {
                            string label = d.Name.TrimEnd('\\'); try { if (d.VolumeLabel.Length > 0) label += "  " + d.VolumeLabel; } catch { }
                            rows.Add(new TRow(d.RootDirectory.FullName, label, Fmt(d.AvailableFreeSpace) + " " + I18n.T("남음"), "").K("0" + d.Name, -1L, DateTime.MinValue));
                        }
                        L_.Path.Box.Text = I18n.T("내 PC");
                    }
                    else
                    {
                        foreach (var i in new DirectoryInfo(_local).EnumerateFileSystemInfos())
                        {
                            if (!hidden && (i.Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0) continue;
                            rows.Add(FileRow(i.FullName, i.Name, i is DirectoryInfo, i is FileInfo fi ? fi.Length : 0, i.LastWriteTimeUtc));
                        }
                        L_.Path.Box.Text = _demo ? @"D:\Projects" : _local;
                    }
                    rows = rows.OrderBy(r => (string)r.Keys[0], StringComparer.Ordinal).ToList();
                    L_.Status.Text = I18n.F("{0}개 항목", rows.Count);
                    L_.Status.ForeColor = t.SubText;
                }
                catch (Exception ex) { L_.Status.Text = ex.Message; L_.Status.ForeColor = t.Danger; }
                L_.List.SetRows(rows);
                L_.Up.Enabled = _local.Length > 0;
            }
            void OpenLocal(string dir)
            {
                if (dir.Length > 0 && !Directory.Exists(dir)) { Dialogs.Error(this, I18n.F("폴더가 없습니다: {0}", dir)); return; }
                _local = dir; if (dir.Length > 0) Kit.Set("local.dir", dir); FillLocal();
            }
            _refreshLocal = FillLocal;
            L_.Up.Click += (s, e) => { if (_local.Length == 0) return; var p = Path.GetDirectoryName(_local.TrimEnd('\\')); OpenLocal(p == null || _local.TrimEnd('\\').Length <= 2 ? "" : p); };
            L_.Refresh.Click += (s, e) => FillLocal();
            L_.Path.Box.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; var p = Environment.ExpandEnvironmentVariables(L_.Path.Box.Text.Trim()); OpenLocal(p == I18n.T("내 PC") ? "" : p); } };
            L_.NewDir.Click += (s, e) =>
            {
                if (_local.Length == 0) return;
                var n = Dialogs.Input(this, "새 폴더 이름", I18n.T("새 폴더")); if (string.IsNullOrWhiteSpace(n)) return;
                try { Directory.CreateDirectory(Path.Combine(_local, Transfers.SafeName(n.Trim()))); FillLocal(); } catch (Exception ex) { Dialogs.Error(this, ex.Message); }
            };
            L_.List.RowActivated += r => { var p = (string)r.Tag; if (Directory.Exists(p)) OpenLocal(p); else try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(p) { UseShellExecute = true }); } catch (Exception ex) { Dialogs.Error(this, ex.Message); } };
            List<string> LocalSel() => L_.List.SelectedRows.Select(r => (string)r.Tag).Where(p => _local.Length > 0).ToList();
            void UploadPaths(IEnumerable<string> paths)
            {
                if (_sess == null) { Dialogs.Info(this, "먼저 서버에 연결하세요."); return; }
                int n = 0; foreach (var p in paths) { if (File.Exists(p) || Directory.Exists(p)) { _tx.Upload(p, _remote); n++; } }
                if (n == 0) Dialogs.Info(this, "올릴 파일이나 폴더를 고르세요.");
            }
            L_.Go.Click += (s, e) => UploadPaths(LocalSel());
            void DeleteLocal()
            {
                var sel = LocalSel(); if (sel.Count == 0) return;
                if (!Dialogs.Confirm(this, sel.Count == 1 ? I18n.F("{0} 을(를) 휴지통으로 보낼까요?", Path.GetFileName(sel[0])) : I18n.F("{0}개 항목을 휴지통으로 보낼까요?", sel.Count), "휴지통으로", "취소", true)) return;
                foreach (var p in sel)
                    try
                    {
                        if (Directory.Exists(p)) Microsoft.VisualBasic.FileIO.FileSystem.DeleteDirectory(p, Microsoft.VisualBasic.FileIO.UIOption.OnlyErrorDialogs, Microsoft.VisualBasic.FileIO.RecycleOption.SendToRecycleBin);
                        else Microsoft.VisualBasic.FileIO.FileSystem.DeleteFile(p, Microsoft.VisualBasic.FileIO.UIOption.OnlyErrorDialogs, Microsoft.VisualBasic.FileIO.RecycleOption.SendToRecycleBin);
                    }
                    catch (OperationCanceledException) { }
                    catch (Exception ex) { Dialogs.Error(this, ex.Message); break; }
                FillLocal();
            }
            void RenameLocal()
            {
                var p = LocalSel().FirstOrDefault(); if (p == null) return;
                var n = Dialogs.Input(this, "새 이름", Path.GetFileName(p)); if (string.IsNullOrWhiteSpace(n) || n == Path.GetFileName(p)) return;
                try { var dst = Path.Combine(Path.GetDirectoryName(p), n.Trim()); if (Directory.Exists(p)) Directory.Move(p, dst); else File.Move(p, dst); FillLocal(); } catch (Exception ex) { Dialogs.Error(this, ex.Message); }
            }
            L_.List.RowMenu = r =>
            {
                if (_local.Length == 0) return null;
                var m = new ContextMenuStrip();
                m.Items.Add(I18n.T("올리기"), null, (o, a) => UploadPaths(LocalSel())).Enabled = _sess != null;
                m.Items.Add(I18n.T("열기"), null, (o, a) => { var p = (string)r.Tag; if (Directory.Exists(p)) OpenLocal(p); else try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(p) { UseShellExecute = true }); } catch { } });
                m.Items.Add(I18n.T("탐색기에서 보기"), null, (o, a) => { try { System.Diagnostics.Process.Start("explorer.exe", "/select,\"" + (string)r.Tag + "\""); } catch { } });
                m.Items.Add(new ToolStripSeparator());
                m.Items.Add(I18n.T("이름 바꾸기"), null, (o, a) => RenameLocal());
                m.Items.Add(I18n.T("휴지통으로"), null, (o, a) => DeleteLocal());
                return m;
            };
            L_.List.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Back) { L_.Up.PerformClickSafe(); e.Handled = true; }
                else if (e.KeyCode == Keys.Delete) DeleteLocal();
                else if (e.KeyCode == Keys.F2) RenameLocal();
                else if (e.KeyCode == Keys.F5) FillLocal();
            };

            // ── 서버 ──
            void FillRemote()
            {
                R_.Up.Enabled = R_.Refresh.Enabled = R_.NewDir.Enabled = R_.Go.Enabled = R_.Path.Enabled = _sess != null;
                L_.Go.Enabled = _sess != null;
                if (_sess == null)
                {
                    R_.Title.Text = I18n.T("서버");
                    R_.Path.Box.Text = "";
                    R_.List.SetRows(new TRow[0]);
                    R_.Status.Text = I18n.T("연결되지 않음 — 위에 주소를 넣거나 '사이트 ▾' 에서 고르세요."); R_.Status.ForeColor = t.SubText;
                    return;
                }
                R_.Title.Text = _sess.Title;
                R_.Path.Box.Text = _remote;
                if (_remoteErr != null) { R_.Status.Text = _remoteErr; R_.Status.ForeColor = t.Danger; R_.List.SetRows(new TRow[0]); return; }
                var rows = _remoteItems.Select(i => FileRow(i, i.Name, i.IsDir, i.Size, i.MTime)).OrderBy(r => (string)r.Keys[0], StringComparer.Ordinal).ToList();
                R_.List.SetRows(rows);
                R_.Status.Text = I18n.F("{0}개 항목", rows.Count); R_.Status.ForeColor = t.SubText;
                R_.Up.Enabled = RPath.Norm(_remote) != "/";
            }
            _refreshRemote = FillRemote;
            R_.Up.Click += (s, e) => LoadRemote(RPath.Parent(_remote));
            R_.Refresh.Click += (s, e) => LoadRemote(_remote);
            R_.Path.Box.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; LoadRemote(RPath.Norm(R_.Path.Box.Text.Trim())); } };
            R_.List.RowActivated += r => { var i = (RItem)r.Tag; if (i.IsDir) LoadRemote(RPath.Join(_remote, i.Name)); else DownloadItems(new List<RItem> { i }); };
            List<RItem> RemoteSel() => R_.List.SelectedRows.Select(r => (RItem)r.Tag).ToList();
            R_.Go.Click += (s, e) =>
            {
                var sel = RemoteSel(); if (sel.Count == 0) { Dialogs.Info(this, "받을 파일이나 폴더를 고르세요."); return; }
                if (WinView)
                {
                    using (var d = new FolderBrowserDialog { Description = I18n.T("받을 폴더"), SelectedPath = Directory.Exists(_local) ? _local : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) })
                    {
                        if (d.ShowDialog(this) != DialogResult.OK) return;
                        _local = d.SelectedPath; Kit.Set("local.dir", _local);
                    }
                }
                DownloadItems(sel);
            };
            R_.NewDir.Click += (s, e) =>
            {
                var n = Dialogs.Input(this, "새 폴더 이름", I18n.T("새 폴더")); if (string.IsNullOrWhiteSpace(n)) return;
                var path = RPath.Join(_remote, n.Trim());
                RemoteOp(r => r.Mkdir(path));
            };
            void DeleteRemote()
            {
                var sel = RemoteSel(); if (sel.Count == 0 || _sess == null) return;
                if (!Dialogs.Confirm(this, (sel.Count == 1 ? I18n.F("서버에서 {0} 을(를) 지울까요?", sel[0].Name) : I18n.F("서버에서 {0}개 항목을 지울까요?", sel.Count)) + (sel.Any(x => x.IsDir) ? "\n\n" + I18n.T("폴더는 안의 모든 파일까지 지워집니다.") : "") + "\n\n" + I18n.T("되돌릴 수 없습니다."), "지우기", "취소", true)) return;
                var dir = _remote;
                RemoteOp(r => { foreach (var i in sel) Transfers.DeleteTree(r, RPath.Join(dir, i.Name), i.IsDir); });
            }
            void RenameRemote()
            {
                var i = RemoteSel().FirstOrDefault(); if (i == null) return;
                var n = Dialogs.Input(this, "새 이름", i.Name); if (string.IsNullOrWhiteSpace(n) || n == i.Name) return;
                var a = RPath.Join(_remote, i.Name); var b = n.Contains("/") ? RPath.Norm(n.StartsWith("/") ? n : RPath.Join(_remote, n)) : RPath.Join(_remote, n.Trim());
                RemoteOp(r => r.Rename(a, b));
            }
            R_.List.RowMenu = r =>
            {
                if (_sess == null) return null;
                var i = (RItem)r.Tag;
                var m = new ContextMenuStrip();
                m.Items.Add(I18n.T("받기"), null, (o, a) => DownloadItems(RemoteSel()));
                if (i.IsDir) m.Items.Add(I18n.T("열기"), null, (o, a) => LoadRemote(RPath.Join(_remote, i.Name)));
                m.Items.Add(new ToolStripSeparator());
                m.Items.Add(I18n.T("이름 바꾸기"), null, (o, a) => RenameRemote());
                m.Items.Add(I18n.T("지우기"), null, (o, a) => DeleteRemote());
                m.Items.Add(new ToolStripSeparator());
                m.Items.Add(I18n.T("경로 복사"), null, (o, a) => { try { Clipboard.SetText(RPath.Join(_remote, i.Name)); } catch { } });
                return m;
            };
            R_.List.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Back && _sess != null) { LoadRemote(RPath.Parent(_remote)); e.Handled = true; }
                else if (e.KeyCode == Keys.Delete) DeleteRemote();
                else if (e.KeyCode == Keys.F2) RenameRemote();
                else if (e.KeyCode == Keys.F5 && _sess != null) LoadRemote(_remote);
            };

            // ── 끌어다 놓기: 내 PC ↔ 서버, 탐색기 → 서버 ──
            L_.List.ItemDrag += (s, e) =>
            {
                var sel = LocalSel(); if (sel.Count == 0) return;
                var d = new DataObject(DataFormats.FileDrop, sel.ToArray());
                L_.List.DoDragDrop(d, DragDropEffects.Copy);
            };
            R_.List.ItemDrag += (s, e) =>
            {
                var sel = RemoteSel(); if (sel.Count == 0) return;
                R_.List.DoDragDrop(new DataObject("ClientNow.Remote", sel), DragDropEffects.Copy);
            };
            R_.List.DragEnter += (s, e) => e.Effect = _sess != null && e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
            R_.List.DragDrop += (s, e) => { if (e.Data.GetData(DataFormats.FileDrop) is string[] files) UploadPaths(files); };
            L_.List.DragEnter += (s, e) => e.Effect = _local.Length > 0 && e.Data.GetDataPresent("ClientNow.Remote") ? DragDropEffects.Copy : DragDropEffects.None;
            L_.List.DragDrop += (s, e) => { if (e.Data.GetData("ClientNow.Remote") is List<RItem> items) DownloadItems(items); };

            FillLocal(); FillRemote(); Bar();
            if (_sess != null && _remoteItems.Count == 0 && _remoteErr == null) LoadRemote(_remote);
            return root;
        }

        public void DownloadItems(List<RItem> items)
        {
            if (_sess == null || items.Count == 0) return;
            if (_local.Length == 0) { Dialogs.Info(this, "왼쪽(내 PC)에서 받을 폴더를 먼저 여세요."); return; }
            foreach (var i in items) _tx.Download(i, _remote, _local);
        }

        /// <summary>원격 작업 (만들기 · 지우기 · 이름) 을 배경에서 한 뒤 목록 새로 고침</summary>
        void RemoteOp(Action<IRemote> op)
        {
            var s = _sess; if (s == null) return;
            UseWaitCursor = true;
            Task.Run(() => s.Use(op)).ContinueWith(t => Ui(() =>
            {
                UseWaitCursor = false;
                if (t.IsFaulted) { var ex = t.Exception.GetBaseException(); Dialogs.Error(this, ex is RemoteException ? ex.Message : Remotes.Friendly(ex)); }
                LoadRemote(_remote, true);
            }));
        }

        public void LoadRemote(string path, bool quiet = false)
        {
            var s = _sess; if (s == null) return;
            int seq = ++_loadSeq;
            if (!quiet) UseWaitCursor = true;
            Task.Run(() => s.Use(r => r.List(path))).ContinueWith(t => Ui(() =>
            {
                UseWaitCursor = false;
                if (seq != _loadSeq || s != _sess) return;
                if (t.IsFaulted)
                {
                    var ex = t.Exception.GetBaseException();
                    var msg = ex is RemoteException ? ex.Message : Remotes.Friendly(ex);
                    if (path != _remote || quiet) { if (!quiet) Dialogs.Error(this, msg); }
                    else { _remoteErr = msg; _remoteItems = new List<RItem>(); }
                    if (!s.Main.Alive) { Dialogs.Error(this, msg, I18n.T("연결이 끊겼습니다")); Disconnect(); return; }
                }
                else { _remote = path; _remoteItems = t.Result; _remoteErr = null; }
                _refreshRemote?.Invoke();
            }));
        }

        // ── 전송 대기열 ──
        Control BuildQueue()
        {
            var t = T.Cur;
            var p = new Panel { Dock = DockStyle.Fill, BackColor = t.Window };
            var head = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false, BackColor = t.Window, Padding = new Padding(0, 0, 0, T.Dpi(6)) };
            var title = new Label { Text = I18n.T("전송"), AutoSize = true, Font = t.Bold, ForeColor = t.Text, Margin = new Padding(0, T.Dpi(7), T.Dpi(10), 0) };
            var cancel = new TButton("취소", BtnKind.Normal, "");
            var retry = new TButton("다시 시도", BtnKind.Normal, "");
            var clear = new TButton("끝난 것 지우기", BtnKind.Normal, "");
            var cancelAll = new TButton("모두 멈추기", BtnKind.Danger, "");
            var sum = new Label { AutoSize = true, ForeColor = t.SubText, Margin = new Padding(T.Dpi(10), T.Dpi(8), 0, 0) };
            head.Controls.AddRange(new Control[] { title, cancel, retry, clear, cancelAll, sum });
            var list = new TList { Sortable = false, BarColumn = 2 };
            list.Col("이름", 300).Col("방향", 84, 2).Col("진행", 260).Col("속도", 100, 1).Col("상태", 200);
            list.SetRowHeight(26);
            var frame = new Panel { Dock = DockStyle.Fill, BackColor = t.Border, Padding = new Padding(1) };
            list.Dock = DockStyle.Fill; frame.Controls.Add(list);
            p.Controls.Add(frame); p.Controls.Add(head);

            string StateText(TJob j)
            {
                switch (j.State)
                {
                    case TState.Queued: return I18n.T("기다리는 중");
                    case TState.Running: return j.IsDir ? I18n.T("폴더 읽는 중") : j.Size > 0 && j.Speed > 1 ? I18n.F("{0} 남음", Eta((j.Size - j.Done) / j.Speed)) : I18n.T("전송 중");
                    case TState.Done: return I18n.T("완료");
                    case TState.Skipped: return I18n.T("건너뜀 (이미 있음)");
                    case TState.Canceled: return I18n.T("취소함");
                    default: return I18n.T("실패") + ": " + j.Error;
                }
            }
            void Fill()
            {
                var jobs = _tx?.Snapshot() ?? new List<TJob>();
                // 폴더 작업은 끝나면 숨김 (안의 파일이 따로 보임)
                var show = jobs.Where(j => !(j.IsDir && j.State == TState.Done)).OrderBy(j => j.State == TState.Running ? 0 : j.State == TState.Queued ? 1 : j.State == TState.Failed ? 2 : 3).ThenBy(j => j.Id).Take(2000).ToList();
                list.SetRows(show.Select(j => new TRow(j, j.Name, j.Up ? I18n.T("↑ 올림") : I18n.T("↓ 받음"),
                    j.IsDir ? "" : j.Size > 0 ? Fmt(j.Done) + " / " + Fmt(j.Size) + "  (" + (int)(100.0 * j.Done / j.Size) + "%)" : "",
                    j.State == TState.Running && j.Speed > 0 ? Fmt((long)j.Speed) + "/s" : "", StateText(j))
                {
                    Bar = j.IsDir ? 0 : j.State == TState.Done ? 1 : j.Size > 0 ? (double)j.Done / j.Size : 0,
                    Fore = j.State == TState.Failed ? t.Danger : j.State == TState.Done || j.State == TState.Skipped || j.State == TState.Canceled ? (Color?)t.SubText : null
                }));
                var files = jobs.Where(j => !j.IsDir).ToList();
                int run = files.Count(j => j.State == TState.Running), wait = files.Count(j => j.State == TState.Queued), fail = jobs.Count(j => j.State == TState.Failed);
                double sp = files.Where(j => j.State == TState.Running).Sum(j => j.Speed);
                long left = files.Where(j => j.State == TState.Running || j.State == TState.Queued).Sum(j => Math.Max(0, j.Size - j.Done));
                sum.Text = jobs.Count == 0 ? I18n.T("파일을 양쪽 목록 사이로 끌어다 놓거나 '올리기 →' · '← 받기' 를 누르세요.")
                    : I18n.F("진행 {0} · 대기 {1} · 실패 {2}", run, wait, fail) + (sp > 0 ? "   " + Fmt((long)sp) + "/s · " + I18n.F("{0} 남음", Eta(left / sp)) : "");
                cancel.Enabled = retry.Enabled = clear.Enabled = jobs.Count > 0; cancelAll.Enabled = run + wait > 0;
            }
            cancel.Click += (s, e) => { foreach (var r in list.SelectedRows) _tx?.Cancel((TJob)r.Tag); Fill(); };
            retry.Click += (s, e) => { var sel = list.SelectedRows.Select(r => (TJob)r.Tag).ToList(); if (sel.Count == 0) sel = _tx?.Snapshot().Where(j => j.State == TState.Failed).ToList() ?? sel; foreach (var j in sel) _tx?.Retry(j); Fill(); };
            clear.Click += (s, e) => { _tx?.ClearFinished(); Fill(); };
            cancelAll.Click += (s, e) => { _tx?.CancelAll(); Fill(); };
            list.RowMenu = r =>
            {
                var j = (TJob)r.Tag; var m = new ContextMenuStrip();
                if (j.State == TState.Queued || j.State == TState.Running) m.Items.Add(I18n.T("취소"), null, (o, a) => _tx?.Cancel(j));
                if (j.State == TState.Failed || j.State == TState.Canceled) m.Items.Add(I18n.T("다시 시도"), null, (o, a) => _tx?.Retry(j));
                if (!j.Up && j.State == TState.Done) m.Items.Add(I18n.T("탐색기에서 보기"), null, (o, a) => { try { System.Diagnostics.Process.Start("explorer.exe", "/select,\"" + j.Local + "\""); } catch { } });
                if (j.Error != null) m.Items.Add(I18n.T("오류 복사"), null, (o, a) => { try { Clipboard.SetText(j.Error); } catch { } });
                return m.Items.Count > 0 ? m : null;
            };
            Fill();
            _onTick = () => { if (_tx != null) Fill(); _refreshBar?.Invoke(); };
            return p;
        }

        static string Eta(double sec)
        {
            if (double.IsInfinity(sec) || double.IsNaN(sec) || sec < 0) return "?";
            var ts = TimeSpan.FromSeconds(Math.Min(sec, 359999));
            return ts.TotalHours >= 1 ? I18n.F("{0}시간 {1}분", (int)ts.TotalHours, ts.Minutes) : ts.TotalMinutes >= 1 ? I18n.F("{0}분 {1}초", ts.Minutes, ts.Seconds) : I18n.F("{0}초", Math.Max(1, ts.Seconds));
        }

        // ═══════════ 사이트 ═══════════
        Control BuildSites()
        {
            var t = T.Cur;
            var p = new Panel { Dock = DockStyle.Fill, BackColor = t.Window, Padding = new Padding(T.Dpi(28), T.Dpi(20), T.Dpi(20), T.Dpi(16)) };
            var head = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, BackColor = t.Window };
            Header(head, "사이트", "자주 쓰는 서버를 저장해 두고 한 번에 연결합니다. 비밀번호는 이 PC 의 Windows 계정으로 암호화해 저장합니다.");
            var conn = new TButton("연결", BtnKind.Primary, "");
            var add = new TButton("추가…", BtnKind.Normal, "");
            var edit = new TButton("편집…", BtnKind.Normal, "");
            var dup = new TButton("복제", BtnKind.Normal, "");
            var del = new TButton("지우기", BtnKind.Danger, "");
            var imp = new TButton("가져오기…", BtnKind.Normal, "");
            var link = new TButton("이 PC 의 ServerNow 연결", BtnKind.Normal, "");
            var tools = L.Row(conn, add, edit, dup, del, imp, link); tools.Margin = new Padding(0, 0, 0, T.Dpi(10));
            head.Controls.Add(tools);
            var list = new TList { Sortable = true };
            list.Col("이름", 180).Col("프로토콜", 170).Col("주소", 380).Col("비밀번호", 100);
            list.SetRowHeight(30);
            var frame = new Panel { Dock = DockStyle.Fill, BackColor = t.Border, Padding = new Padding(1) };
            list.Dock = DockStyle.Fill; frame.Controls.Add(list);
            p.Controls.Add(frame); p.Controls.Add(head);
            void Fill()
            {
                list.SetRows(Sites.All.Select(s => new TRow(s, s.Name, ClientNow.Site.ProtoLabel(s.Proto), s.Url, I18n.T(s.PassEnc.Length > 0 ? "저장됨" : "-"))));
                foreach (var b in new[] { conn, edit, dup, del }) b.Enabled = Sites.All.Count > 0;
            }
            Site Sel() => list.SelectedRows.FirstOrDefault()?.Tag as Site ?? (Sites.All.Count == 1 ? Sites.All[0] : null);
            Site Need() { var s = Sel(); if (s == null) Dialogs.Info(this, "사이트를 고르세요."); return s; }
            conn.Click += (s, e) => { var x = Need(); if (x != null) Connect(x.Clone()); };
            // NowLink 파일 (ServerNow 설정 › 'ClientNow 연결' 에서 저장한 것)
            imp.Click += (s, e) =>
            {
                using (var d = new OpenFileDialog { Filter = I18n.T("NowLink 파일") + " (*.json)|*.json", Title = I18n.T("NowLink 가져오기") })
                {
                    if (d.ShowDialog(this) != DialogResult.OK) return;
                    try { var x = Sites.ImportLink(File.ReadAllText(d.FileName, Encoding.UTF8)); Fill(); Banner(I18n.F("저장함: {0} → {1}", x.Name, x.Url), ("닫기", () => Banner(null), false)); }
                    catch (Exception ex) { Dialogs.Error(this, I18n.T(ex.Message)); }
                }
            };
            // 이 PC 의 ServerNow 에 NowLink 를 만들게 하고 바로 넣기 (비밀번호 없이, 이 PC(127.0.0.1)에서만 통함)
            link.Click += async (s, e) =>
            {
                string srv = NowNet.NowPair.FindExe("ServerNow");
                if (srv == null) { Dialogs.Info(this, "이 PC 에서 ServerNow 를 찾지 못했습니다. ServerNow 를 설치하거나, ServerNow 설정의 'ClientNow 연결' 에서 파일로 저장해 '가져오기…' 로 넣으세요."); return; }
                link.Enabled = false;
                string json = null; int code = -1;
                await Task.Run(() => code = Kit.Run(srv, "nowlink pair --json", out json, 30000));
                link.Enabled = true;
                try
                {
                    if (code != 0) throw new InvalidOperationException((json ?? "").Trim().Length > 0 ? json.Trim() : I18n.T("ServerNow 가 NowLink 를 만들지 못했습니다."));
                    var x = Sites.ImportLink(json.Substring(json.IndexOf('{')));
                    Fill(); Banner(I18n.F("이 PC 의 ServerNow 와 연결했습니다: {0}", x.Name), ("연결", () => { Banner(null); Connect(x.Clone()); }, true), ("닫기", () => Banner(null), false));
                }
                catch (Exception ex) { Dialogs.Error(this, I18n.T(ex.Message)); }
            };
            list.RowActivated += r => Connect(((Site)r.Tag).Clone());
            add.Click += (s, e) => { var x = new Site { Parallel = (int)Kit.GetNum("parallel", 4) }; if (EditSite(x, true)) Fill(); };
            edit.Click += (s, e) => { var x = Need(); if (x != null && EditSite(x, false)) Fill(); };
            dup.Click += (s, e) =>
            {
                var x = Need(); if (x == null) return;
                var c = x.Clone(); var n = x.Name + " 2"; int k = 3; while (Sites.Find(n) != null) n = x.Name + " " + k++;
                c.Name = n; if (EditSite(c, true)) Fill();
            };
            Action doDel = () =>
            {
                var x = Need(); if (x == null) return;
                if (!Dialogs.Confirm(this, I18n.F("사이트 '{0}' 을(를) 지울까요?", x.Name), "지우기", "취소", true)) return;
                Sites.All.Remove(x); Sites.Save(); Fill();
            };
            del.Click += (s, e) => doDel();
            list.RowMenu = r =>
            {
                var m = new ContextMenuStrip();
                m.Items.Add(I18n.T("연결"), null, (o, a) => Connect(((Site)r.Tag).Clone()));
                m.Items.Add(I18n.T("편집…"), null, (o, a) => { if (EditSite((Site)r.Tag, false)) Fill(); });
                m.Items.Add(I18n.T("주소 복사"), null, (o, a) => { try { Clipboard.SetText(((Site)r.Tag).Url); } catch { } });
                m.Items.Add(new ToolStripSeparator());
                m.Items.Add(I18n.T("지우기"), null, (o, a) => doDel());
                return m;
            };
            Fill();
            return p;
        }

        /// <summary>사이트 편집 (isNew 면 목록에 추가)</summary>
        bool EditSite(Site s, bool isNew)
        {
            var t = T.Cur;
            TInput name = null, host = null, user = null, pw = null, path = null, local = null, key = null; TCombo proto = null; TNumber port = null, par = null; TCheck save = null;
            int r = Dialogs.Custom(this, isNew ? I18n.T("사이트 추가") : I18n.F("{0} 편집", s.Name), null, new[] { "저장", "취소" }, b =>
            {
                Control Lab(string x) => new Label { Text = I18n.T(x), AutoSize = true, ForeColor = t.Text, BackColor = Color.Transparent, Margin = new Padding(0, T.Dpi(8), 0, T.Dpi(2)) };
                name = new TInput(300); name.Box.Text = s.Name;
                proto = new TCombo(220, ClientNow.Site.Protos.Select(x => (object)I18n.T(ClientNow.Site.ProtoLabel(x))).ToArray()); proto.SelectedIndex = Math.Max(0, Array.IndexOf(ClientNow.Site.Protos, s.Proto));
                host = new TInput(300); host.Box.Text = s.Host; Cue(host, "192.168.0.10 · nas.local · example.com");
                port = new TNumber(0, 65535, 96) { Value = s.Port };
                user = new TInput(200); user.Box.Text = s.User;
                pw = new TInput(200); pw.Box.UseSystemPasswordChar = true; Cue(pw, s.PassEnc.Length > 0 ? "(저장됨 — 바꾸려면 입력)" : "");
                save = new TCheck("비밀번호 저장") { Checked = s.SavePass };
                path = new TInput(300); path.Box.Text = s.Path;
                local = new TInput(300); local.Box.Text = s.LocalPath;
                par = new TNumber(1, 16, 96) { Value = Math.Max(1, Math.Min(16, s.Parallel)) };
                var portHint = new Label { AutoSize = true, ForeColor = t.SubText, BackColor = Color.Transparent, Margin = new Padding(T.Dpi(6), T.Dpi(8), 0, 0) };
                void Hint() { var pr = ClientNow.Site.Protos[Math.Max(0, proto.SelectedIndex)]; portHint.Text = pr == "smb" ? I18n.T("SMB 는 포트를 쓰지 않습니다") : I18n.F("0 = 기본 ({0})", ClientNow.Site.DefaultPort(pr)); port.Enabled = pr != "smb"; }
                proto.SelectedIndexChanged += (o, e) => Hint(); Hint();
                key = new TInput(300); key.Box.Text = s.KeyFile; Cue(key, "(자동: ssh-agent · .ssh\\id_ed25519 …)");
                var kb = new TButton("찾아보기…", BtnKind.Normal, "");
                kb.Click += (o, e) => { using (var d = new OpenFileDialog { InitialDirectory = SshKeys.SshDir, FileName = key.Box.Text }) if (d.ShowDialog(b) == DialogResult.OK) key.Box.Text = d.FileName; };
                var keyLab = Lab("SFTP 키 파일 (비워 두면 ssh-agent 와 기본 키를 먼저 써 보고, 안 되면 비밀번호)");
                Control keyRow = null;
                void KeyVis() { bool on = ClientNow.Site.Protos[Math.Max(0, proto.SelectedIndex)] == "sftp"; keyLab.Visible = on; if (keyRow != null) keyRow.Visible = on; }
                var browse = new TButton("찾아보기…", BtnKind.Normal, "");
                browse.Click += (o, e) => { using (var d = new FolderBrowserDialog { SelectedPath = local.Box.Text }) if (d.ShowDialog(b) == DialogResult.OK) local.Box.Text = d.SelectedPath; };
                b.Body.Controls.Add(Lab("이름")); b.Body.Controls.Add(name);
                b.Body.Controls.Add(Lab("프로토콜")); b.Body.Controls.Add(proto);
                b.Body.Controls.Add(Lab("서버 주소")); b.Body.Controls.Add(host);
                b.Body.Controls.Add(Lab("포트")); b.Body.Controls.Add(L.Row(port, portHint));
                b.Body.Controls.Add(Lab("사용자 · 비밀번호")); b.Body.Controls.Add(L.Row(user, pw, save));
                keyRow = L.Row(key, kb);
                b.Body.Controls.Add(keyLab); b.Body.Controls.Add(keyRow);
                proto.SelectedIndexChanged += (o, e) => KeyVis(); KeyVis();
                b.Body.Controls.Add(Lab("처음 열 원격 폴더 (SMB 는 공유 이름\\폴더, WebDAV 는 주소의 경로)")); b.Body.Controls.Add(path);
                b.Body.Controls.Add(Lab("처음 열 내 PC 폴더")); b.Body.Controls.Add(L.Row(local, browse));
                b.Body.Controls.Add(Lab("동시 전송 수 (ServerNow 는 큰 파일을 이만큼 나눠서 보냄)")); b.Body.Controls.Add(par);
                b.Shown += (o, e) => (s.Name.Length == 0 ? name.Box : host.Box).Focus();
                b.CanClose = res =>
                {
                    if (res != 0) return true;
                    var n = name.Box.Text.Trim();
                    if (n.Length == 0) n = host.Box.Text.Trim();
                    if (n.Length == 0) { Dialogs.Error(b, "이름을 입력하세요."); return false; }
                    if (host.Box.Text.Trim().Length == 0) { Dialogs.Error(b, "서버 주소를 입력하세요."); return false; }
                    var other = Sites.Find(n); if (other != null && other != s) { Dialogs.Error(b, I18n.F("이미 있는 이름: {0}", n)); return false; }
                    name.Box.Text = n;
                    return true;
                };
            }, 640);
            if (r != 0) return false;
            s.Name = name.Box.Text.Trim(); s.Proto = ClientNow.Site.Protos[Math.Max(0, proto.SelectedIndex)];
            var h = host.Box.Text.Trim();
            // 주소 칸에 sftp://… 를 통째로 붙여 넣어도 알아듣기
            if (h.Contains("://") || h.StartsWith("\\\\")) { try { var x = ClientNow.Site.Parse(h); s.Proto = x.Proto; h = x.Host; if (x.Port > 0) port.Value = x.Port; if (x.User.Length > 0) user.Box.Text = x.User; if (x.Path.Length > 0) path.Box.Text = x.Path; } catch { } }
            s.Host = h; s.Port = (int)port.Value; s.User = user.Box.Text.Trim(); s.Path = path.Box.Text.Trim(); s.LocalPath = local.Box.Text.Trim(); s.Parallel = (int)par.Value; s.KeyFile = key.Box.Text.Trim();
            s.SavePass = save.Checked;
            if (pw.Box.Text.Length > 0) s.Password = pw.Box.Text;
            if (pw.Box.Text.Length > 0 || s.Proto != "now") s.Link = false;   // 비밀번호를 새로 넣으면 보통 로그인으로
            if (!s.SavePass) { s.PassEnc = ""; s.Link = false; }
            if (isNew) Sites.All.Add(s);
            Sites.Save();
            return true;
        }

        // ═══════════ 네트워크에서 찾기 ═══════════
        static List<Discover.Found> _found;
        static bool _finding;
        void BuildFind(FlowLayoutPanel f)
        {
            var t = T.Cur;
            Header(f, "네트워크에서 찾기", "같은 네트워크에서 켜져 있는 ServerNow 를 찾습니다. ClientNow 연결은 큰 파일을 여러 연결로 나눠 보내 가장 빠릅니다.");
            var c = new TCard(null);
            var find = new TButton(_finding ? "찾는 중…" : "다시 찾기", BtnKind.Primary, "") { Enabled = !_finding };
            find.Click += (s, e) => Find();
            Full(c, L.Row(find, L.Text(_found == null ? "" : I18n.F("{0}대 찾음", _found.Count), true)));
            f.Controls.Add(c);
            if (_found == null) { if (!_finding) BeginInvoke(new Action(Find)); return; }
            if (_found.Count == 0)
            {
                var e0 = new TCard("찾은 서버가 없습니다");
                Full(e0, Sub("• 다른 PC 에서 ServerNow 가 켜져 있는지, 설정 › 실행에서 '네트워크에서 찾기' 가 켜져 있는지 확인하세요.\n• 두 PC 가 같은 공유기(네트워크)에 있어야 합니다. 회사 · 학교 망은 찾기를 막기도 합니다.\n• 그래도 안 보이면 '파일' 에서 주소(예: 192.168.0.10)를 직접 넣어 연결하세요."));
                f.Controls.Add(e0);
                return;
            }
            foreach (var x in _found)
            {
                var card = new TCard(x.Name, x.Address + (x.Host.Length > 0 && x.Host != x.Name ? " · " + x.Host : "") + " · ServerNow " + x.Version);
                var btns = new List<Control>();
                if (x.Now > 0) { var b = new TButton("ClientNow 로 연결 (가장 빠름)", BtnKind.Primary, ""); var xx = x; b.Click += (s, e) => Connect(new Site { Proto = "now", Host = xx.Address, Port = xx.Now == 7980 ? 0 : xx.Now, Parallel = (int)Kit.GetNum("parallel", 4) }); btns.Add(b); }
                if (x.Sftp > 0) { var b = new TButton("SFTP", BtnKind.Normal, ""); var xx = x; b.Click += (s, e) => Connect(new Site { Proto = "sftp", Host = xx.Address, Port = xx.Sftp == 22 ? 0 : xx.Sftp, Parallel = (int)Kit.GetNum("parallel", 4) }); btns.Add(b); }
                if (x.Ftp > 0) { var b = new TButton("FTP", BtnKind.Normal, ""); var xx = x; b.Click += (s, e) => Connect(new Site { Proto = "ftpes", Host = xx.Address, Port = xx.Ftp == 21 ? 0 : xx.Ftp, Parallel = (int)Kit.GetNum("parallel", 4) }); btns.Add(b); }
                if (x.Dav > 0) { var b = new TButton("WebDAV", BtnKind.Normal, ""); var xx = x; b.Click += (s, e) => Connect(new Site { Proto = xx.DavTls ? "davs" : "dav", Host = xx.Address, Port = xx.Dav, Parallel = (int)Kit.GetNum("parallel", 4) }); btns.Add(b); }
                var sv = new TButton("사이트로 저장…", BtnKind.Normal, ""); var x2 = x;
                sv.Click += (s, e) => { var st = new Site { Name = x2.Name, Proto = x2.Now > 0 ? "now" : "sftp", Host = x2.Address, Port = x2.Now > 0 ? (x2.Now == 7980 ? 0 : x2.Now) : x2.Sftp, Parallel = (int)Kit.GetNum("parallel", 4) }; if (EditSite(st, true)) Banner(I18n.F("사이트 '{0}' 을(를) 저장했습니다.", st.Name), ("닫기", () => Banner(null), false)); };
                btns.Add(sv);
                Full(card, L.Row(btns.ToArray()));
                f.Controls.Add(card);
            }
        }
        void Find()
        {
            if (_finding) return;
            _finding = true; if (Page == "find") RefreshPage();
            Task.Run(() => { try { return Discover.Run(1500); } catch { return new List<Discover.Found>(); } }).ContinueWith(t => Ui(() =>
            {
                _finding = false; _found = t.Result;
                if (Cur?.Page == "find") Cur.RefreshPage();
            }));
        }

        // ═══════════ 설정 ═══════════
        void BuildMore(FlowLayoutPanel f)
        {
            var c = new TCard("전송");
            var par = new TNumber(1, 16, 96) { Value = (int)Kit.GetNum("parallel", 4) };
            par.ValueChanged += (s, e) => Kit.Set("parallel", (int)par.Value);
            Row(c, "동시 전송 수", L.Row(par, L.Text("빠른 연결 · 찾은 서버에 씀 (사이트는 사이트마다)", true)));
            var opts = new[] { "매번 묻기", "덮어쓰기", "이어서 받기 · 올리기", "건너뛰기", "더 새 것만" };
            var conf = new TCombo(220, opts.Select(o => (object)I18n.T(o)).ToArray()); conf.SelectedIndex = Math.Max(0, Math.Min(4, (int)Kit.GetNum("conflict", 0)));
            conf.SelectedIndexChanged += (s, e) => { Kit.Set("conflict", conf.SelectedIndex); if (_tx != null) _tx.Policy = (Conflict)conf.SelectedIndex; };
            Row(c, "같은 이름이 있을 때", conf);
            var vw = new TCombo(300, new object[] { I18n.T("두 창 — 커맨더처럼 (내 PC | 서버)"), I18n.T("한 창 — Windows 탐색기처럼 (서버만)") }) { SelectedIndex = WinView ? 1 : 0 };
            vw.SelectedIndexChanged += (s, e) => Kit.Set("view", vw.SelectedIndex == 1 ? "windows" : "commander");
            Row(c, "파일 화면", vw);
            var hid = new TCheck("내 PC 의 숨김 · 시스템 파일 보기") { Checked = Kit.GetBool("hidden", false) };
            hid.CheckedChanged += (s, e) => Kit.Set("hidden", hid.Checked);
            Full(c, hid);
            f.Controls.Add(c);

            var tc = new TCard("기억한 서버", "처음 연결할 때 확인한 서버 키 · 인증서입니다. 서버를 다시 설치해 키가 바뀌었다면 여기서 지우세요.");
            var tl = new TList { Width = T.Dpi(760), Height = T.Dpi(160) };
            tl.Col("서버", 260).Col("지문", 480);
            var fr = new Panel { BackColor = T.Cur.Border, Padding = new Padding(1), Width = T.Dpi(762), Height = T.Dpi(162) };
            tl.Dock = DockStyle.Fill; fr.Controls.Add(tl);
            void Fill() => tl.SetRows(Trust.All().Select(kv => new TRow(kv.Key, kv.Key, kv.Value)));
            var rm = new TButton("지우기", BtnKind.Normal, "");
            rm.Click += (s, e) => { foreach (var r in tl.SelectedRows) Trust.Remove((string)r.Tag); Fill(); };
            Fill();
            Full(tc, fr); Full(tc, rm);
            f.Controls.Add(tc);
        }

        // ═══════════ 화면 예시 (DevShot) ═══════════
        public override IEnumerable<KeyValuePair<string, Action>> DevDialogs(string page)
        {
            if (page == "sites") yield return new KeyValuePair<string, Action>("edit", () => EditSite(Sites.All[2].Clone(), false));
        }
        public static void Demo()
        {
            _demo = true;
            _conns.Clear(); _cur = null; _adding = false;
            Sites.All = new List<Site>
            {
                new Site { Name = "STUDIO-PC", Proto = "now", Host = "192.168.0.10", User = "laptop" },
                new Site { Name = "NAS", Proto = "smb", Host = "nas", Path = "media" },
                new Site { Name = "Web server", Proto = "sftp", Host = "example.com", User = "deploy", Port = 2222 },
                new Site { Name = "Nextcloud", Proto = "davs", Host = "cloud.example.com", User = "me", Path = "remote.php/dav/files/me" },
            };
            var dir = Path.Combine(Path.GetTempPath(), "ClientNow-demo", "Projects");
            try
            {
                Directory.CreateDirectory(Path.Combine(dir, "Brand assets")); Directory.CreateDirectory(Path.Combine(dir, "Footage"));
                void F(string n, int kb, int daysAgo) { var p = Path.Combine(dir, n); if (!File.Exists(p)) File.WriteAllBytes(p, new byte[kb * 1024]); File.SetLastWriteTime(p, DateTime.Now.AddDays(-daysAgo).AddHours(-daysAgo * 3)); }
                F("render-final.mov", 2048, 0); F("storyboard.pdf", 812, 2); F("notes.txt", 4, 5); F("thumbnail.png", 356, 1); F("budget.xlsx", 48, 9);
            }
            catch { }
            _local = dir;
            var demo = new DemoRemote();
            Attach(Session.Demo(new Site { Name = "STUDIO-PC", Proto = "now", Host = "192.168.0.10", User = "laptop" }, demo));
            _remote = "/Work"; _remoteItems = demo.List("/Work");
            _tx.AddFake(new TJob { Up = true, Local = Path.Combine(dir, "render-final.mov"), Remote = "/Work/render-final.mov", Size = 4_831_838_208, Done = 2_995_739_689, State = TState.Running, Speed = 612_000_000 });
            _tx.AddFake(new TJob { Up = false, Local = Path.Combine(dir, "Footage", "A001_C003.mp4"), Remote = "/Work/Footage/A001_C003.mp4", Size = 1_288_490_188, Done = 386_547_056, State = TState.Running, Speed = 98_000_000 });
            _tx.AddFake(new TJob { Up = false, Local = Path.Combine(dir, "Footage", "A001_C004.mp4"), Remote = "/Work/Footage/A001_C004.mp4", Size = 934_281_216, State = TState.Queued });
            _tx.AddFake(new TJob { Up = true, Local = Path.Combine(dir, "storyboard.pdf"), Remote = "/Work/storyboard.pdf", Size = 831_488, Done = 831_488, State = TState.Done });
            _tx.AddFake(new TJob { Up = true, Local = Path.Combine(dir, "notes.txt"), Remote = "/Work/notes.txt", Size = 4096, State = TState.Skipped });
            // 두 번째 연결 (탭)
            var first = _cur; var demo2 = new DemoRemote();
            Attach(Session.Demo(new Site { Name = "NAS", Proto = "smb", Host = "nas", Path = "media" }, demo2));
            _remote = "/Work"; _remoteItems = demo2.List("/Work");
            _cur = first;
            Trust.Fake(new Dictionary<string, object>
            {
                ["now://192.168.0.10:7980"] = "SHA256 3F:A1:9C:42:D7:0B:6E:15:88:C4:21:F0:5A:9D:E3:7B:02:6C:B8:41:D5:93:7E:AA:10:4F:C6:28:E9:5B:73:0D",
                ["ssh://example.com:2222"] = "ED25519 SHA256:q2Vw1n8kT0bH4yXr7cJm5LfZp9sGdA3uE6iN0oQhR1k",
                ["https://cloud.example.com:443"] = "SHA256 9B:22:E4:71:0C:5F:A8:3D:61:B7:F2:4E:90:1A:C3:58:7D:E6:2B:94:0F:A5:3C:D1:68:7A:B9:E0:42:15:CF:83",
            });
            Kit.Set("last.addr", "now://192.168.0.10");
            _found = new List<Discover.Found>
            {
                new Discover.Found { Name = "STUDIO-PC", Host = "STUDIO-PC", Address = "192.168.0.10", Version = Kit.Version, Now = 7980, Sftp = 22, Ftp = 21 },
                new Discover.Found { Name = "Living room", Host = "HTPC", Address = "192.168.0.24", Version = Kit.Version, Now = 7980, Sftp = 22, Dav = 8080 },
            };
        }

        sealed class DemoRemote : IRemote
        {
            public string Proto => "ClientNow"; public string Home => "/"; public bool Alive => true;
            static DateTime D(int d, int h = 0) => DateTime.UtcNow.AddDays(-d).AddHours(-h);
            public List<RItem> List(string path) => RPath.Norm(path) == "/Work" ? new List<RItem>
            {
                new RItem { Name = "Footage", IsDir = true, MTime = D(0, 2) }, new RItem { Name = "Exports", IsDir = true, MTime = D(1) }, new RItem { Name = "Audio", IsDir = true, MTime = D(6) },
                new RItem { Name = "render-final.mov", Size = 2_995_739_689, MTime = D(0) }, new RItem { Name = "storyboard.pdf", Size = 831_488, MTime = D(0, 1) },
                new RItem { Name = "notes.txt", Size = 3_912, MTime = D(3) }, new RItem { Name = "project.prproj", Size = 18_350_080, MTime = D(0, 5) }, new RItem { Name = "color-grade.cube", Size = 1_064_960, MTime = D(12) },
            } : new List<RItem> { new RItem { Name = "Work", IsDir = true, MTime = D(0) }, new RItem { Name = "Photos", IsDir = true, MTime = D(2) } };
            public RItem Stat(string path) => new RItem { Name = RPath.Name(path), IsDir = true };
            public void Download(string path, Stream dst, long offset, Action<long> progress, CancellationToken ct) { }
            public void Upload(Stream src, string path, long offset, long total, DateTime? mtimeUtc, Action<long> progress, CancellationToken ct) { }
            public void Mkdir(string path) { } public void Delete(string path, bool isDir) { } public void Rename(string from, string to) { }
            public IRemote Clone() => this; public void Dispose() { }
        }
    }

    static class Ext
    {
        public static void PerformClickSafe(this TButton b) { if (b.Enabled) b.GetType().GetMethod("OnClick", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)?.Invoke(b, new object[] { EventArgs.Empty }); }
    }
}
