// Windows 연동: 로그온 시 자동 실행(작업 스케줄러) · 방화벽 규칙 · SMB(Windows 파일 공유) 관리
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;
using Microsoft.Win32;
using NowKit;

namespace NowNet
{
    public static class Sys
    {
        const string Task = "NAMU.LABS\\ServerNow";
        public const string Rule = "ServerNow";

        // ───── 자동 실행 ─────
        //   task = 조용히: 작업 스케줄러 (가장 높은 권한, 로그온 20초 뒤) — UAC 창 없음
        //   uac  = 알림: HKCU Run → 로그온할 때 UAC 창으로 관리자 권한 요청 (취소하면 조용히 끝)
        const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run", RunName = "ServerNow";
        public static readonly string[] AutoModes = { "off", "task", "uac" };
        public static string AutoModeLabel(string m) => m == "task" ? "조용히 실행 — 서비스처럼, UAC 창 없음 (권장)" : m == "uac" ? "알림 — 로그온할 때 UAC 창으로 확인" : "자동으로 실행하지 않음";
        public static bool TaskExists => Kit.Run("schtasks.exe", "/Query /TN \"" + Task + "\"", out _, 15000) == 0;
        static bool RunExists { get { try { using (var k = Registry.CurrentUser.OpenSubKey(RunKey)) return k?.GetValue(RunName) is string s && s.IndexOf(Kit.ExePath, StringComparison.OrdinalIgnoreCase) >= 0; } catch { return false; } } }
        public static string AutoMode => TaskExists ? "task" : RunExists ? "uac" : "off";
        public static bool AutoStart => AutoMode != "off";
        public static bool SetAutoStart(bool on, out string err) => SetAutoMode(on ? "task" : "off", out err);

        /// <summary>자동 실행 방식 바꾸기. 작업 스케줄러는 관리자 권한 필요 (ServerNow 창 · 관리자 터미널)</summary>
        public static bool SetAutoMode(string mode, out string err)
        {
            err = null; string o;
            try
            {
                using (var k = Registry.CurrentUser.CreateSubKey(RunKey))
                    if (mode == "uac") k.SetValue(RunName, "\"" + Kit.ExePath + "\" --tray"); else k.DeleteValue(RunName, false);
            }
            catch (Exception ex) { err = ex.Message; return false; }
            bool want = mode == "task", has = TaskExists;
            if (want == has) return true;
            int c = want
                ? Kit.Run("schtasks.exe", "/Create /F /TN \"" + Task + "\" /SC ONLOGON /RL HIGHEST /DELAY 0000:20 /TR \"\\\"" + Kit.ExePath + "\\\" --tray\"", out o, 20000)
                : Kit.Run("schtasks.exe", "/Delete /F /TN \"" + Task + "\"", out o, 20000);
            if (c != 0) err = (o ?? "").Trim();
            return c == 0;
        }

        // ───── 방화벽: 이 exe 의 들어오는 연결 허용 (개인 · 도메인 네트워크, 로컬만이 아니면 공용도) ─────
        public static void EnsureFirewall()
        {
            if (!Kit.IsAdmin) return;
            string profile = Hub.Config.LanOnly ? "private,domain" : "any";
            var key = Kit.ExePath + "|" + profile;
            if (Kit.Get("fw.done", "") == key && Kit.Run("netsh.exe", "advfirewall firewall show rule name=\"" + Rule + "\"", out _, 15000) == 0) return;
            Kit.Run("netsh.exe", "advfirewall firewall delete rule name=\"" + Rule + "\"", out _, 15000);
            int c1 = Kit.Run("netsh.exe", "advfirewall firewall add rule name=\"" + Rule + "\" dir=in action=allow protocol=TCP program=\"" + Kit.ExePath + "\" enable=yes profile=" + profile, out _, 15000);
            int c2 = Kit.Run("netsh.exe", "advfirewall firewall add rule name=\"" + Rule + "\" dir=in action=allow protocol=UDP localport=" + NowProto.DiscoveryPort + " program=\"" + Kit.ExePath + "\" enable=yes profile=" + profile, out _, 15000);
            if (c1 == 0 && c2 == 0) Kit.Set("fw.done", key);
        }
        public static void RemoveFirewall() => Kit.Run("netsh.exe", "advfirewall firewall delete rule name=\"" + Rule + "\"", out _, 15000);
        public static bool FirewallRuleExists() => Kit.Run("netsh.exe", "advfirewall firewall show rule name=\"" + Rule + "\"", out _, 15000) == 0;

        // ───── SMB ─────
        public sealed class Share { public string Name, Path, Desc, Access = ""; public bool Special; }

        public static List<Share> Shares()
        {
            var r = new List<Share>();
            try
            {
                using (var s = new ManagementObjectSearcher("SELECT Name, Path, Description, Type FROM Win32_Share"))
                    foreach (ManagementObject o in s.Get())
                    {
                        uint type = Convert.ToUInt32(o["Type"]);
                        if ((type & 0xFF) != 0) continue;   // 디스크만 (프린터 · IPC 제외)
                        r.Add(new Share { Name = (string)o["Name"], Path = (string)o["Path"], Desc = (string)o["Description"] ?? "", Special = (type & 0x80000000) != 0 || ((string)o["Name"]).EndsWith("$") });
                    }
            }
            catch (Exception ex) { Kit.Log("공유 목록 실패: " + ex.Message); }
            // 권한 (PowerShell 한 번으로)
            try
            {
                if (r.Any(x => !x.Special) && Kit.Run("powershell.exe", "-NoProfile -Command \"[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-SmbShareAccess -Name * -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + \\\"`t\\\" + $_.AccountName + \\\"`t\\\" + $_.AccessRight + \\\"`t\\\" + $_.AccessControlType }\"", out var o, 30000, Encoding.UTF8) == 0)
                {
                    foreach (var line in o.Split('\n'))
                    {
                        var f = line.Trim().Split('\t'); if (f.Length < 4 || f[3] != "Allow") continue;
                        var sh = r.FirstOrDefault(x => x.Name.Equals(f[0], StringComparison.OrdinalIgnoreCase)); if (sh == null) continue;
                        var who = f[1].Contains("\\") ? f[1].Substring(f[1].LastIndexOf('\\') + 1) : f[1];
                        sh.Access += (sh.Access.Length > 0 ? ", " : "") + who + " (" + (f[2] == "Full" ? "R/W" : f[2] == "Change" ? "R/W" : "R") + ")";
                    }
                }
            }
            catch { }
            return r;
        }

        /// <summary>who: "everyone" 또는 Windows 계정 이름. write: 변경 권한</summary>
        public static bool AddShare(string name, string path, string who, bool write, out string err)
        {
            err = null;
            if (string.IsNullOrWhiteSpace(name) || name.IndexOfAny(new[] { '\\', '/', ':', '*', '?', '"', '<', '>', '|', ',', ';', '=', '+', '[', ']' }) >= 0) { err = "공유 이름에 쓸 수 없는 문자가 있습니다."; return false; }
            if (!Directory.Exists(path)) { err = "폴더가 없습니다."; return false; }
            string acct = who == "everyone" ? "*S-1-1-0" : who;  // SID 로 쓰면 언어와 상관없음
            string ps = "New-SmbShare -Name '" + name.Replace("'", "''") + "' -Path '" + path.Replace("'", "''") + "' " + (write ? "-ChangeAccess" : "-ReadAccess") + " '" + acct.Replace("'", "''") + "' -Description 'ServerNow' -ErrorAction Stop | Out-Null";
            if (acct.StartsWith("*S-")) ps = ps.Replace("'" + acct + "'", "(New-Object Security.Principal.SecurityIdentifier('S-1-1-0')).Translate([Security.Principal.NTAccount]).Value");
            int c = Kit.Run("powershell.exe", "-NoProfile -Command \"[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + ps.Replace("\"", "\\\"") + "\"", out var o, 60000, Encoding.UTF8);
            if (c != 0) { err = Clean(o); return false; }
            EnableSmbFirewall();
            return true;
        }

        public static bool RemoveShare(string name, out string err)
        {
            err = null;
            int c = Kit.Run("net.exe", "share \"" + name + "\" /delete /y", out var o, 30000);
            if (c != 0) err = Clean(o);
            return c == 0;
        }

        /// <summary>"파일 및 프린터 공유" 방화벽 규칙 묶음 켜기 (언어와 상관없는 그룹 ID)</summary>
        public static void EnableSmbFirewall()
        {
            Kit.Run("powershell.exe", "-NoProfile -Command \"Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -ErrorAction SilentlyContinue\"", out _, 60000);
        }

        /// <summary>현재 연결된 네트워크가 공용 프로필이면 그 이름들 (공용이면 SMB · 찾기가 막힘)</summary>
        public static List<string> PublicNetworks()
        {
            var r = new List<string>();
            try
            {
                if (Kit.Run("powershell.exe", "-NoProfile -Command \"[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-NetConnectionProfile | Where-Object NetworkCategory -eq 'Public' | ForEach-Object { $_.Name }\"", out var o, 20000, Encoding.UTF8) == 0)
                    r.AddRange(o.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0));
            }
            catch { }
            return r;
        }
        public static bool SetPrivate(out string err)
        {
            int c = Kit.Run("powershell.exe", "-NoProfile -Command \"Get-NetConnectionProfile | Where-Object NetworkCategory -eq 'Public' | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction Stop\"", out var o, 30000, Encoding.UTF8);
            err = c == 0 ? null : Clean(o);
            return c == 0;
        }

        static string Clean(string o)
        {
            o = (o ?? "").Trim();
            var lines = o.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith("+ ") && !x.StartsWith("At line") && !x.StartsWith("위치 ") && !x.Contains("CategoryInfo") && !x.Contains("FullyQualifiedErrorId")).ToList();
            return lines.Count > 0 ? string.Join(" ", lines.Take(3)) : "실패";
        }

        /// <summary>Windows 자체 OpenSSH 서버(sshd)가 22 번을 쓰고 있는지</summary>
        public static bool SshdRunning()
        {
            try { using (var s = new System.ServiceProcess.ServiceController("sshd")) return s.Status == System.ServiceProcess.ServiceControllerStatus.Running; }
            catch { return false; }
        }
    }
}
