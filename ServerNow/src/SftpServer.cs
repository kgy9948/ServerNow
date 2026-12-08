// SFTP 서버 (draft-ietf-secsh-filexfer-02 = 버전 3, OpenSSH 확장 일부)
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using NowNet.Ssh;

namespace NowNet
{
    sealed class SftpServer
    {
        const byte INIT = 1, VERSION = 2, OPEN = 3, CLOSE = 4, READ = 5, WRITE = 6, LSTAT = 7, FSTAT = 8, SETSTAT = 9, FSETSTAT = 10, OPENDIR = 11, READDIR = 12,
            REMOVE = 13, MKDIR = 14, RMDIR = 15, REALPATH = 16, STAT = 17, RENAME = 18, READLINK = 19, SYMLINK = 20, STATUS = 101, HANDLE = 102, DATA = 103, NAME = 104, ATTRS = 105,
            EXTENDED = 200, EXTENDED_REPLY = 201;
        const uint OK = 0, EOF = 1, NO_SUCH_FILE = 2, DENIED = 3, FAILURE = 4, BAD_MESSAGE = 5, UNSUPPORTED = 8;
        const uint A_SIZE = 1, A_UIDGID = 2, A_PERM = 4, A_TIME = 8, A_EXT = 0x80000000;
        const int MaxIo = 255 * 1024;

        readonly Channel _c; readonly Vfs _fs; readonly Hub.Session _s; readonly string _user; readonly IPEndPoint _ep;
        readonly Dictionary<string, object> _h = new Dictionary<string, object>();
        int _hn;
        byte[] _buf = new byte[MaxIo + 1024];

        sealed class FH { public FileStream F; public VPath P; public bool Append, Wrote, Read; public long Bytes; }
        sealed class DH { public VPath P; public IEnumerator<VEntry> E; public bool Done; }

        public SftpServer(Channel c, Vfs fs, Hub.Session s, string user, IPEndPoint ep) { _c = c; _fs = fs; _s = s; _user = user; _ep = ep; }

        public void Run()
        {
            var hdr = new byte[4];
            try
            {
                while (true)
                {
                    try { _c.ReadExactly(hdr, 0, 4); } catch (EndOfStreamException) { break; }
                    int len = hdr[0] << 24 | hdr[1] << 16 | hdr[2] << 8 | hdr[3];
                    if (len < 1 || len > 512 * 1024) throw new IOException("bad sftp packet");
                    var body = len <= _buf.Length ? _buf : new byte[len];
                    _c.ReadExactly(body, 0, len);
                    Handle(new SshReader(body, 0, len));
                }
            }
            finally
            {
                foreach (var o in _h.Values) CloseHandle(o);
                _h.Clear();
            }
        }

        // ───── 응답 ─────
        void SendRaw(SshWriter w)
        {
            var b = w.ToArray();
            var pkt = new byte[4 + b.Length];
            pkt[0] = (byte)(b.Length >> 24); pkt[1] = (byte)(b.Length >> 16); pkt[2] = (byte)(b.Length >> 8); pkt[3] = (byte)b.Length;
            Buffer.BlockCopy(b, 0, pkt, 4, b.Length);
            _c.Write(pkt, 0, pkt.Length);
        }
        void Status(uint id, uint code, string msg = null)
        {
            if (msg == null) msg = code == OK ? "Success" : code == EOF ? "End of file" : code == NO_SUCH_FILE ? "No such file" : code == DENIED ? "Permission denied" : code == UNSUPPORTED ? "Operation unsupported" : "Failure";
            SendRaw(new SshWriter(STATUS).U32(id).U32(code).Str(msg).Str("en"));
        }
        void Error(uint id, Exception ex)
        {
            var v = VfsException.From(ex);
            uint code = v.Code == VErr.NoSuchFile ? NO_SUCH_FILE : v.Code == VErr.Denied ? DENIED : FAILURE;
            Status(id, code, v.Message);
        }

        static uint Perm(VEntry e)
        {
            uint p = e.IsDir ? 0x4000u | (e.ReadOnly ? 0x16Du : 0x1EDu) : 0x8000u | (e.ReadOnly ? 0x124u : 0x1A4u); // 555/755 · 444/644
            return p;
        }
        static uint Unix(DateTime utc) { var s = (utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds; return s < 0 ? 0 : s > uint.MaxValue ? uint.MaxValue : (uint)s; }
        static DateTime FromUnix(uint s) => new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(s);

        static void Attrs(SshWriter w, VEntry e)
        {
            w.U32(A_SIZE | A_UIDGID | A_PERM | A_TIME).U64((ulong)(e.IsDir ? 0 : e.Size)).U32(0).U32(0).U32(Perm(e)).U32(Unix(e.ATime)).U32(Unix(e.MTime));
        }

        static string LongName(VEntry e)
        {
            var p = Perm(e);
            var sb = new StringBuilder(e.IsDir ? "d" : "-");
            string rwx = "rwxrwxrwx";
            for (int i = 0; i < 9; i++) sb.Append((p & (1u << (8 - i))) != 0 ? rwx[i] : '-');
            var t = e.MTime.ToLocalTime();
            string date = (DateTime.Now - t).TotalDays > 180 ? t.ToString("MMM dd  yyyy", System.Globalization.CultureInfo.InvariantCulture) : t.ToString("MMM dd HH:mm", System.Globalization.CultureInfo.InvariantCulture);
            sb.Append($"    1 owner    group    {(e.IsDir ? 0 : e.Size),12} {date} {e.Name}");
            return sb.ToString();
        }

        sealed class SetAttr { public long? Size; public uint? Perm; public DateTime? A, M; }
        static SetAttr ReadAttrs(SshReader r)
        {
            var a = new SetAttr();
            uint f = r.U32();
            if ((f & A_SIZE) != 0) a.Size = (long)r.U64();
            if ((f & A_UIDGID) != 0) { r.U32(); r.U32(); }
            if ((f & A_PERM) != 0) a.Perm = r.U32();
            if ((f & A_TIME) != 0) { a.A = FromUnix(r.U32()); a.M = FromUnix(r.U32()); }
            if ((f & A_EXT) != 0) { uint n = r.U32(); for (int i = 0; i < n; i++) { r.Str(); r.Str(); } }
            return a;
        }

        void ApplyAttrs(VPath p, SetAttr a, FileStream f = null)
        {
            if (a.Size.HasValue) { if (f != null) f.SetLength(a.Size.Value); else _fs.Truncate(p, a.Size.Value); }
            if (a.M.HasValue || a.A.HasValue)
            {
                if (f != null) f.Flush();
                _fs.SetTimes(p, a.M, a.A);
            }
            if (a.Perm.HasValue && (a.Perm.Value & 0x4000) == 0 && p.CanWrite && !p.IsMountRoot) _fs.SetReadOnly(p, (a.Perm.Value & 0x80) == 0);
        }

        string NewHandle(object o) { var k = (++_hn).ToString(); _h[k] = o; return k; }

        void CloseHandle(object o)
        {
            if (o is FH f)
            {
                try { f.F.Dispose(); } catch { }
                if (f.Wrote) Hub.Event("SFTP", _user, _ep, "업로드 " + f.P.Virtual + " (" + Fmt(f.Bytes) + ")");
                else if (f.Read && f.Bytes > 0) Hub.Event("SFTP", _user, _ep, "다운로드 " + f.P.Virtual + " (" + Fmt(f.Bytes) + ")");
            }
        }
        public static string Fmt(long b) => b < 1024 ? b + " B" : b < 1 << 20 ? (b / 1024.0).ToString("0.#") + " KB" : b < 1L << 30 ? (b / 1048576.0).ToString("0.#") + " MB" : (b / 1073741824.0).ToString("0.##") + " GB";

        // ───── 요청 처리 ─────
        void Handle(SshReader r)
        {
            byte type = r.Byte();
            if (type == INIT)
            {
                r.U32();
                SendRaw(new SshWriter(VERSION).U32(3)
                    .Str("posix-rename@openssh.com").Str("1").Str("statvfs@openssh.com").Str("2").Str("fsync@openssh.com").Str("1")
                    .Str("limits@openssh.com").Str("1").Str("expand-path@openssh.com").Str("1"));
                return;
            }
            uint id = r.U32();
            try
            {
                switch (type)
                {
                    case OPEN: Open(id, r); break;
                    case CLOSE:
                        {
                            var k = r.Ascii();
                            if (!_h.TryGetValue(k, out var o)) { Status(id, FAILURE, "invalid handle"); break; }
                            _h.Remove(k); CloseHandle(o); Status(id, OK); break;
                        }
                    case READ: Read(id, r); break;
                    case WRITE: Write(id, r); break;
                    case LSTAT: case STAT:
                        {
                            var p = _fs.Resolve(r.Text());
                            var e = _fs.Stat(p);
                            if (e == null) { Status(id, NO_SUCH_FILE); break; }
                            var w = new SshWriter(ATTRS).U32(id); Attrs(w, e); SendRaw(w); break;
                        }
                    case FSTAT:
                        {
                            var o = H(r.Ascii());
                            var p = o is FH fh ? fh.P : (o as DH)?.P;
                            if (p == null) { Status(id, FAILURE, "invalid handle"); break; }
                            if (o is FH f2) f2.F.Flush();
                            var e = _fs.Stat(p);
                            var w = new SshWriter(ATTRS).U32(id); Attrs(w, e); SendRaw(w); break;
                        }
                    case SETSTAT:
                        {
                            var p = _fs.Resolve(r.Text());
                            var a = ReadAttrs(r);
                            if (_fs.Stat(p) == null) { Status(id, NO_SUCH_FILE); break; }
                            ApplyAttrs(p, a); Status(id, OK); break;
                        }
                    case FSETSTAT:
                        {
                            var o = H(r.Ascii()); var a = ReadAttrs(r);
                            if (o is FH f) ApplyAttrs(f.P, a, f.F);
                            else if (o is DH d) ApplyAttrs(d.P, a);
                            else { Status(id, FAILURE, "invalid handle"); break; }
                            Status(id, OK); break;
                        }
                    case OPENDIR:
                        {
                            var p = _fs.Resolve(r.Text());
                            var e = _fs.Stat(p);
                            if (e == null) { Status(id, NO_SUCH_FILE); break; }
                            if (!e.IsDir) { Status(id, FAILURE, "Not a directory"); break; }
                            var it = _fs.List(p).GetEnumerator();
                            SendRaw(new SshWriter(HANDLE).U32(id).Str(NewHandle(new DH { P = p, E = it }))); break;
                        }
                    case READDIR: ReadDir(id, r.Ascii()); break;
                    case REMOVE: { var p = _fs.Resolve(r.Text()); _fs.Delete(p); Status(id, OK); Hub.Event("SFTP", _user, _ep, "삭제 " + p.Virtual); break; }
                    case MKDIR: { var p = _fs.Resolve(r.Text()); _fs.Mkdir(p); Status(id, OK); break; }
                    case RMDIR: { var p = _fs.Resolve(r.Text()); _fs.Rmdir(p); Status(id, OK); Hub.Event("SFTP", _user, _ep, "폴더 삭제 " + p.Virtual); break; }
                    case REALPATH:
                        {
                            var v = Vfs.Normalize(r.Text());
                            var w = new SshWriter(NAME).U32(id).U32(1).Str(v).Str(v);
                            VEntry e = null; try { e = _fs.Stat(_fs.Resolve(v)); } catch { }
                            if (e != null) Attrs(w, e); else w.U32(0);
                            SendRaw(w); break;
                        }
                    case RENAME:
                        {
                            var a = _fs.Resolve(r.Text()); var b = _fs.Resolve(r.Text());
                            _fs.Rename(a, b, false); Status(id, OK); Hub.Event("SFTP", _user, _ep, "이름 변경 " + a.Virtual + " → " + b.Virtual); break;
                        }
                    case READLINK: case SYMLINK: Status(id, UNSUPPORTED); break;
                    case EXTENDED: Extended(id, r); break;
                    default: Status(id, UNSUPPORTED); break;
                }
            }
            catch (IOException) when (_c.Closed) { throw; }
            catch (SshException) { Status(id, BAD_MESSAGE); }
            catch (Exception ex) when (!(ex is EndOfStreamException)) { Error(id, ex); }
        }
        object H(string k) => _h.TryGetValue(k, out var o) ? o : null;

        void Open(uint id, SshReader r)
        {
            string path = r.Text(); uint pf = r.U32(); var a = ReadAttrs(r);
            var p = _fs.Resolve(path);
            bool rd = (pf & 1) != 0, wr = (pf & 2) != 0, app = (pf & 4) != 0, creat = (pf & 8) != 0, trunc = (pf & 0x10) != 0, excl = (pf & 0x20) != 0;
            FileStream f;
            if (!wr && !app) f = _fs.OpenRead(p);
            else
            {
                FileMode m = excl ? FileMode.CreateNew : creat ? (trunc ? FileMode.Create : FileMode.OpenOrCreate) : (trunc ? FileMode.Truncate : FileMode.Open);
                bool existed = File.Exists(p.Local);
                if (!existed && !creat) { Status(id, NO_SUCH_FILE); return; }
                f = _fs.OpenWrite(p, m, rd);
                if (!existed && a.Perm.HasValue && (a.Perm.Value & 0x80) == 0) { } // 읽기 전용으로 만들라는 요청은 닫을 때 반영 안 함 (쓰기 중이므로)
            }
            var h = new FH { F = f, P = p, Append = app, Read = !wr && !app };
            SendRaw(new SshWriter(HANDLE).U32(id).Str(NewHandle(h)));
            if (_s != null) _s.Doing = p.Virtual;
        }

        void Read(uint id, SshReader r)
        {
            var o = H(r.Ascii()); ulong off = r.U64(); uint len = r.U32();
            if (!(o is FH f)) { Status(id, FAILURE, "invalid handle"); return; }
            int n = (int)Math.Min(len, (uint)MaxIo);
            var outp = new byte[4 + 1 + 4 + 4 + n];
            if ((long)off != f.F.Position) f.F.Position = (long)off;
            int got = 0;
            while (got < n) { int k = f.F.Read(outp, 13 + got, n - got); if (k <= 0) break; got += k; }
            if (got == 0) { Status(id, EOF); return; }
            int body = 1 + 4 + 4 + got;
            outp[0] = (byte)(body >> 24); outp[1] = (byte)(body >> 16); outp[2] = (byte)(body >> 8); outp[3] = (byte)body;
            outp[4] = DATA;
            outp[5] = (byte)(id >> 24); outp[6] = (byte)(id >> 16); outp[7] = (byte)(id >> 8); outp[8] = (byte)id;
            outp[9] = (byte)(got >> 24); outp[10] = (byte)(got >> 16); outp[11] = (byte)(got >> 8); outp[12] = (byte)got;
            _c.Write(outp, 0, 4 + body);
            f.Bytes += got;
            if (_s != null) _s.Down += got;
        }

        void Write(uint id, SshReader r)
        {
            var o = H(r.Ascii()); ulong off = r.U64(); var (doff, dlen) = r.StrRef();
            if (!(o is FH f) || f.Read) { Status(id, o == null ? FAILURE : DENIED, o == null ? "invalid handle" : "opened read-only"); return; }
            if (f.Append) f.F.Seek(0, SeekOrigin.End);
            else if ((long)off != f.F.Position) f.F.Position = (long)off;
            f.F.Write(r.Raw, doff, dlen);
            f.Wrote = true; f.Bytes += dlen;
            if (_s != null) _s.Up += dlen;
            Status(id, OK);
        }

        void ReadDir(uint id, string k)
        {
            if (!(H(k) is DH d)) { Status(id, FAILURE, "invalid handle"); return; }
            if (d.Done) { Status(id, EOF); return; }
            var items = new List<VEntry>();
            int size = 0;
            while (items.Count < 200 && size < 200 * 1024)
            {
                bool more;
                try { more = d.E.MoveNext(); } catch (Exception ex) { if (items.Count == 0) throw; Transport.Log("readdir: " + ex.Message); more = false; }
                if (!more) { d.Done = true; break; }
                items.Add(d.E.Current); size += 100 + d.E.Current.Name.Length * 3;
            }
            if (items.Count == 0) { Status(id, EOF); return; }
            var w = new SshWriter(NAME).U32(id).U32((uint)items.Count);
            foreach (var e in items) { w.Str(e.Name).Str(LongName(e)); Attrs(w, e); }
            SendRaw(w);
        }

        void Extended(uint id, SshReader r)
        {
            string name = r.Ascii();
            switch (name)
            {
                case "posix-rename@openssh.com":
                    {
                        var a = _fs.Resolve(r.Text()); var b = _fs.Resolve(r.Text());
                        _fs.Rename(a, b, true); Status(id, OK); Hub.Event("SFTP", _user, _ep, "이름 변경 " + a.Virtual + " → " + b.Virtual); return;
                    }
                case "statvfs@openssh.com":
                    {
                        var p = _fs.Resolve(r.Text());
                        var (total, free) = _fs.Space(p);
                        const ulong bs = 4096;
                        SendRaw(new SshWriter(EXTENDED_REPLY).U32(id).U64(bs).U64(bs).U64((ulong)total / bs).U64((ulong)free / bs).U64((ulong)free / bs)
                            .U64(0).U64(0).U64(0).U64(0).U64(p.CanWrite ? 0UL : 1UL).U64(255));
                        return;
                    }
                case "fsync@openssh.com":
                    {
                        if (H(r.Ascii()) is FH f) { f.F.Flush(true); Status(id, OK); } else Status(id, FAILURE, "invalid handle");
                        return;
                    }
                case "limits@openssh.com":
                    SendRaw(new SshWriter(EXTENDED_REPLY).U32(id).U64(256 * 1024).U64(MaxIo).U64(MaxIo).U64(0));
                    return;
                case "expand-path@openssh.com":
                    {
                        var s = r.Text();
                        if (s == "~" || s.StartsWith("~/")) s = "/" + s.Substring(1);
                        var v = Vfs.Normalize(s);
                        SendRaw(new SshWriter(NAME).U32(id).U32(1).Str(v).Str(v).U32(0));
                        return;
                    }
                default: Status(id, UNSUPPORTED); return;
            }
        }
    }
}
