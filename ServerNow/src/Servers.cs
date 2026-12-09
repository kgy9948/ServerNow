// 프로토콜별 서버를 설정대로 켜고 끔
using System;
using System.Collections.Generic;
using NowKit;

namespace NowNet
{
    public static class Servers
    {
        public static readonly SshServer Ssh = new SshServer();
        public static readonly FtpServer Ftp = new FtpServer();
        public static readonly DavServer Dav = new DavServer();
        public static readonly NowServer Now = new NowServer();
        public static readonly WebServer Web = new WebServer();
        public static IEnumerable<IListener> All => new IListener[] { Ssh, Ftp, Dav, Now, Web };
        public static event Action Changed;

        static bool Want(IListener l, out int port)
        {
            var c = Hub.Config;
            if (l == Ssh) { port = c.SftpPort; return c.Sftp; }
            if (l == Ftp) { port = c.FtpPort; return c.Ftp; }
            if (l == Dav) { port = c.DavPort; return c.Dav; }
            if (l == Web) { port = c.WebPort; return c.Web; }
            port = c.NowPort; return c.Now;
        }

        /// <summary>설정과 다른 것만 켜거나 끄거나 다시 켬</summary>
        public static void Apply()
        {
            lock (typeof(Servers))
            {
                Throttle.ApplyProcess();
                foreach (var l in All)
                {
                    bool want = Want(l, out int port);
                    if (l.Running && (!want || l.Port != port || NeedsRestart(l))) l.Stop();
                    if (want && !l.Running)
                    {
                        if (l.Start(port)) Hub.Event(l.Name, "", "", "시작 (포트 " + port + ")");
                        else Hub.Event(l.Name, "", "", "시작 실패: " + l.Error);
                    }
                }
                Discovery.Apply();
            }
            Changed?.Invoke();
        }
        static bool NeedsRestart(IListener l) => (l == Dav && Dav.Tls != Hub.Config.DavTls) || (l == Web && Web.Tls != Hub.Config.WebTls);

        public static void StopAll()
        {
            lock (typeof(Servers)) { foreach (var l in All) if (l.Running) l.Stop(); Discovery.Stop(); }
            Changed?.Invoke();
        }

        public static int Sessions => Hub.Sessions.Count;
    }
}
