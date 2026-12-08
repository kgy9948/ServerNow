// SCP (기존 rcp 방식: scp -O, 또는 오래된 클라이언트) — 원격 쪽 "scp -t" (받기) / "scp -f" (보내기)
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using NowNet.Ssh;

namespace NowNet
{
    sealed class Scp
    {
        bool _to, _from, _recursive, _times, _dirTarget;
        string _path;
        Channel _c; Vfs _fs; Hub.Session _s; string _user; IPEndPoint _ep;

        /// <summary>"scp [-r] [-p] [-d] [-v] -t|-f [--] path" 이 아니면 null</summary>
        public static Scp Parse(string cmd)
        {
            var a = Split(cmd);
            if (a.Count < 2 || (a[0] != "scp" && !a[0].EndsWith("/scp") && !a[0].EndsWith("\\scp.exe"))) return null;
            var s = new Scp();
            int i = 1;
            for (; i < a.Count; i++)
            {
                var x = a[i];
                if (x == "--") { i++; break; }
                if (!x.StartsWith("-") || x.Length < 2) break;
                foreach (var ch in x.Substring(1))
                    switch (ch)
                    {
                        case 't': s._to = true; break;
                        case 'f': s._from = true; break;
                        case 'r': s._recursive = true; break;
                        case 'p': s._times = true; break;
                        case 'd': s._dirTarget = true; break;
                        case 'v': case 'q': case 'E': break;
                        default: return null;
                    }
            }
            if (s._to == s._from || i >= a.Count) return null;
            s._path = string.Join(" ", a.Skip(i));
            return s;
        }

        /// <summary>셸처럼 따옴표 · 백슬래시를 풀어서 나눔</summary>
        static List<string> Split(string s)
        {
            var r = new List<string>(); var cur = new StringBuilder(); bool any = false; char q = '\0';
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (q == '\'') { if (c == '\'') q = '\0'; else cur.Append(c); continue; }
                if (q == '"')
                {
                    if (c == '"') q = '\0';
                    else if (c == '\\' && i + 1 < s.Length && "\"\\$`".IndexOf(s[i + 1]) >= 0) cur.Append(s[++i]);
                    else cur.Append(c);
                    continue;
                }
                if (c == '\'' || c == '"') { q = c; any = true; continue; }
                if (c == '\\' && i + 1 < s.Length) { cur.Append(s[++i]); any = true; continue; }
                if (char.IsWhiteSpace(c)) { if (cur.Length > 0 || any) { r.Add(cur.ToString()); cur.Clear(); any = false; } continue; }
                cur.Append(c);
            }
            if (cur.Length > 0 || any) r.Add(cur.ToString());
            return r;
        }

        public void Run(Channel c, Vfs fs, Hub.Session s, string user, IPEndPoint ep)
        {
            _c = c; _fs = fs; _s = s; _user = user; _ep = ep;
            if (_to) Sink(); else Source();
        }

        // ───── 공통 입출력 ─────
        void Ack() => _c.Write(new byte[] { 0 }, 0, 1);
        void Warn(string m) { var b = Encoding.UTF8.GetBytes("\x01scp: " + m + "\n"); _c.Write(b, 0, b.Length); }
        void Fatal(string m) { var b = Encoding.UTF8.GetBytes("\x02scp: " + m + "\n"); _c.Write(b, 0, b.Length); }
        int ReadByte() { var b = new byte[1]; return _c.Read(b, 0, 1) == 0 ? -1 : b[0]; }
        string ReadLine(int first)
        {
            var ms = new MemoryStream(); if (first >= 0) ms.WriteByte((byte)first);
            for (int i = 0; i < 64 * 1024; i++)
            {
                int b = ReadByte();
                if (b < 0) throw new EndOfStreamException();
                if (b == '\n') return Encoding.UTF8.GetString(ms.ToArray());
                ms.WriteByte((byte)b);
            }
            throw new IOException("scp: 줄이 너무 김");
        }
        /// <summary>상대 응답 (0 = OK, 1 = 경고, 2 = 치명)</summary>
        bool WaitAck()
        {
            int b = ReadByte();
            if (b == 0) return true;
            if (b < 0) throw new EndOfStreamException();
            var m = ReadLine(-1);
            if (b == 2) throw new IOException("scp: " + m);
            return false;
        }
        void SendLine(string s) { var b = Encoding.UTF8.GetBytes(s + "\n"); _c.Write(b, 0, b.Length); }

        // ───── 받기 (클라이언트 → 서버) ─────
        void Sink()
        {
            var target = _fs.Resolve(_path);
            var st = _fs.Stat(target);
            bool targetIsDir = st != null && st.IsDir;
            if (_dirTarget && !targetIsDir) { Fatal(_path + ": Not a directory"); return; }
            var dirs = new Stack<VPath>();
            DateTime? mt = null, at = null;
            Ack();
            while (true)
            {
                int b = ReadByte();
                if (b < 0) break;
                if (b == 1 || b == 2) { ReadLine(-1); if (b == 2) break; continue; }
                var line = ReadLine(b);
                char k = line[0];
                try
                {
                    if (k == 'T')
                    {
                        var f = line.Substring(1).Split(' ');
                        mt = FromUnix(f[0]); at = FromUnix(f[2]); Ack(); continue;
                    }
                    if (k == 'E') { if (dirs.Count > 0) { var d = dirs.Pop(); } Ack(); continue; }
                    if (k != 'C' && k != 'D') { Fatal("protocol error: " + line); return; }
                    var parts = line.Substring(1).Split(new[] { ' ' }, 3);
                    long size = long.Parse(parts[1], CultureInfo.InvariantCulture);
                    string name = parts[2];
                    if (name.Contains("/") || name == ".." || name == ".") { Fatal("unexpected filename: " + name); return; }
                    VPath dest;
                    if (dirs.Count > 0) dest = _fs.Resolve(Vfs.Join(dirs.Peek().Virtual, name));
                    else dest = targetIsDir ? _fs.Resolve(Vfs.Join(target.Virtual, name)) : target;

                    if (k == 'D')
                    {
                        if (!_recursive) { Fatal("received directory without -r"); return; }
                        var e = _fs.Stat(dest);
                        if (e == null) _fs.Mkdir(dest); else if (!e.IsDir) { Fatal(dest.Virtual + ": Not a directory"); return; }
                        dirs.Push(dest);
                        if (mt.HasValue) { try { _fs.SetTimes(dest, mt, at); } catch { } mt = at = null; }
                        Ack(); continue;
                    }
                    // 파일
                    FileStream fsOut = null; string err = null;
                    try { fsOut = _fs.OpenWrite(dest, FileMode.Create); } catch (Exception ex) { err = VfsException.From(ex).Message; }
                    Ack();
                    var buf = new byte[128 * 1024]; long left = size;
                    try
                    {
                        while (left > 0)
                        {
                            int n = _c.Read(buf, 0, (int)Math.Min(buf.Length, left));
                            if (n == 0) throw new EndOfStreamException();
                            if (fsOut != null && err == null)
                            {
                                try { fsOut.Write(buf, 0, n); } catch (Exception ex) { err = VfsException.From(ex).Message; }
                            }
                            left -= n;
                            if (_s != null) _s.Up += n;
                        }
                    }
                    finally { fsOut?.Dispose(); }
                    WaitAck();  // 클라이언트가 보낸 끝 표시
                    if (err == null && mt.HasValue) { try { _fs.SetTimes(dest, mt, at); } catch { } }
                    mt = at = null;
                    if (err != null) { Warn(dest.Virtual + ": " + err); continue; }
                    Hub.Event("SCP", _user, _ep, "업로드 " + dest.Virtual + " (" + SftpServer.Fmt(size) + ")");
                    Ack();
                }
                catch (VfsException ex) { Warn(ex.Message); }
            }
        }
        static DateTime FromUnix(string s) => new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(long.Parse(s, CultureInfo.InvariantCulture));
        static long Unix(DateTime d) => Math.Max(0, (long)(d - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds);

        // ───── 보내기 (서버 → 클라이언트) ─────
        void Source()
        {
            if (!WaitAck()) return;
            VPath p;
            try { p = _fs.Resolve(_path); }
            catch (VfsException ex) { Warn(_path + ": " + ex.Message); return; }
            var e = _fs.Stat(p);
            if (e == null) { Warn(_path + ": No such file or directory"); return; }
            SendItem(p, e);
        }

        void SendItem(VPath p, VEntry e)
        {
            if (_times)
            {
                SendLine($"T{Unix(e.MTime)} 0 {Unix(e.ATime)} 0");
                if (!WaitAck()) return;
            }
            if (e.IsDir)
            {
                if (!_recursive) { Warn(p.Virtual + ": not a regular file"); return; }
                SendLine("D0" + (e.ReadOnly ? "555" : "755") + " 0 " + e.Name);
                if (!WaitAck()) return;
                foreach (var c in _fs.List(p).ToList())
                {
                    var cp = _fs.Resolve(Vfs.Join(p.Virtual, c.Name));
                    SendItem(cp, c);
                }
                SendLine("E");
                WaitAck();
                return;
            }
            FileStream f;
            try { f = _fs.OpenRead(p); }
            catch (Exception ex) { Warn(p.Virtual + ": " + VfsException.From(ex).Message); return; }
            using (f)
            {
                long size = f.Length;
                SendLine("C0" + (e.ReadOnly ? "444" : "644") + " " + size.ToString(CultureInfo.InvariantCulture) + " " + e.Name);
                if (!WaitAck()) return;
                var buf = new byte[128 * 1024]; long left = size;
                while (left > 0)
                {
                    int n = f.Read(buf, 0, (int)Math.Min(buf.Length, left));
                    if (n <= 0) { Array.Clear(buf, 0, buf.Length); n = (int)Math.Min(buf.Length, left); } // 읽는 중에 줄어든 파일: 0 으로 채움
                    _c.Write(buf, 0, n); left -= n;
                    if (_s != null) _s.Down += n;
                }
                Ack();
                WaitAck();
                Hub.Event("SCP", _user, _ep, "다운로드 " + p.Virtual + " (" + SftpServer.Fmt(size) + ")");
            }
        }
    }
}
