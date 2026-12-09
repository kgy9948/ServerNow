// ServerNow ↔ ClientNow 짝 찾기: 설치된 (또는 같은 폴더 · 옆 폴더의 포터블) 다른 쪽 앱의 exe
using System;
using System.IO;
using Microsoft.Win32;
using NowKit;

namespace NowNet
{
    public static class NowPair
    {
        const string Uninst = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\";

        /// <summary>name = "ServerNow" 또는 "ClientNow". 못 찾으면 null</summary>
        public static string FindExe(string name)
        {
            string exe = name + ".exe";
            foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
            {
                try
                {
                    using (var k = hive.OpenSubKey(Uninst + name))
                    {
                        string dir = k?.GetValue("InstallLocation") as string;
                        if (!string.IsNullOrEmpty(dir) && File.Exists(Path.Combine(dir, exe))) return Path.Combine(dir, exe);
                    }
                }
                catch { }
            }
            // 포터블: 같은 폴더, 또는 나란히 둔 폴더 (…\ServerNow-1.0.0-Portable 옆 …\ClientNow-1.0.0-Portable)
            try
            {
                string me = Path.GetDirectoryName(Kit.ExePath);
                if (File.Exists(Path.Combine(me, exe))) return Path.Combine(me, exe);
                string parent = Path.GetDirectoryName(me);
                if (parent != null)
                    foreach (var d in Directory.GetDirectories(parent, name + "*"))
                        if (File.Exists(Path.Combine(d, exe))) return Path.Combine(d, exe);
            }
            catch { }
            return null;
        }
    }
}
