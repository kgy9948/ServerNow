// ClientNow ↔ ServerNow 전용 고속 연결 (NOW1 over TLS) + 큰 파일 병렬 조각 전송 + LAN 서버 찾기
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using NowKit;
using NowNet;
using static NowNet.NowProto;

namespace ClientNow
{
    sealed class NowRemote : IRemote
    {
        string _host, _user, _pw, _token; int _port;
        Socket _sock; Stream _s;
        bool _dead;
        public string Server { get; private set; }
        public string Proto => "ClientNow";
        public string Home => "/";
        public bool Alive => !_dead;

        /// <summary>이보다 큰 파일은 연결 여러 개로 나눠 보냄</summary>
        public const long SplitAbove = 64L << 20;

        public static NowRemote Connect(string host, int port, string user, string pw)
        {
            var r = new NowRemote { _host = host, _port = port, _user = user ?? "", _pw = pw ?? "" };
            r.Open(null);
            return r;
        }
        /// <summary>NowLink 토큰으로 (ServerNow nowlink pair)</summary>
        public static NowRemote ConnectToken(string host, int port, string token)
        {
            if (string.IsNullOrEmpty(token)) throw new RemoteException(I18n.T("NowLink 토큰이 없습니다 — LauncherNow 에서 다시 연결하세요."));
            var r = new NowRemote { _host = host, _port = port };
            r.Open(token);
            return r;
        }
        public IRemote Clone() { var r = new NowRemote { _host = _host, _port = _port, _user = _user, _pw = _pw, _token = _token }; r.Open(_token); return r; }

        void Open(string token)
        {
            _sock = Remotes.Dial(_host, _port);
            _sock.ReceiveTimeout = 30000; _sock.SendTimeout = 60000;
            string seen = null;
            var ssl = new SslStream(new NetworkStream(_sock, true), false, (o, cert, chain, err) =>
            {
                if (cert == null) return false;
                if (err == SslPolicyErrors.None) return true;
                seen = Trust.TlsFp(cert);
                return Trust.Check("now", _host, _port, seen);
            });
            try { ssl.AuthenticateAsClient(_host, null, SslProtocols.None, false); }
            catch (AuthenticationException) { _sock.Close(); throw new RemoteException(seen == null ? I18n.T("보안 연결에 실패했습니다.") : I18n.T("서버 인증서를 신뢰하지 않아 연결을 멈췄습니다.")); }
            catch (IOException ex) { _sock.Close(); throw new RemoteException(Remotes.Friendly(ex)); }
            _s = new BufferedStream(ssl, 256 * 1024);
            _s.Write(Encoding.ASCII.GetBytes(Magic), 0, 4);
            var h = MiniJson.O("op", "hello", "client", "ClientNow " + Kit.Version + " (" + Environment.MachineName + ")");
            if (token != null) h["token"] = token; else { h["user"] = _user; h["pass"] = _pw; }
            var r = Call(h);
            _token = S(r, "token"); Server = S(r, "server");
            _sock.ReceiveTimeout = 120000;
        }

        Dictionary<string, object> Call(Dictionary<string, object> req)
        {
            Dictionary<string, object> r;
            try { Write(_s, req); _s.Flush(); r = Read(_s); }
            catch (Exception ex) when (ex is IOException || ex is ObjectDisposedException || ex is SocketException) { Kill(); throw new RemoteException(I18n.T("연결이 끊겼습니다."), ex); }
            if (r == null) { Kill(); throw new RemoteException(I18n.T("연결이 끊겼습니다.")); }
            Check(r);
            return r;
        }

        static void Check(Dictionary<string, object> r)
        {
            if (B(r, "ok")) return;
            var code = S(r, "code"); var err = S(r, "err") ?? "?";
            throw new RemoteException(code == "auth" ? I18n.T("로그인 실패: 사용자 이름 또는 비밀번호가 틀렸습니다.") : code == "NoSuchFile" ? I18n.T("파일이나 폴더가 없습니다.")
                : code == "Denied" || code == "ReadOnly" ? I18n.T("권한이 없습니다 (읽기 전용).") : code == "Exists" ? I18n.T("같은 이름이 이미 있습니다.") : code == "NotEmpty" ? I18n.T("폴더가 비어 있지 않습니다.")
                : code == "NoSpace" ? I18n.T("서버 저장 공간이 부족합니다.") : I18n.T(err));
        }

        void Kill() { _dead = true; try { _sock?.Close(); } catch { } }

        static RItem Item(Dictionary<string, object> o) => new RItem
        {
            Name = S(o, "n") ?? "", IsDir = B(o, "d"), Size = L(o, "s"), MTime = L(o, "m") > 0 ? FromMs(L(o, "m")) : DateTime.MinValue, ReadOnly = B(o, "ro")
        };

        public List<RItem> List(string path)
        {
            var r = Call(MiniJson.O("op", "list", "path", path));
            return (MiniJson.Arr(r.TryGetValue("items", out var v) ? v : null) ?? new List<object>()).Select(o => Item(MiniJson.Obj(o))).ToList();
        }

        public RItem Stat(string path)
        {
            try { var it = Item(Call(MiniJson.O("op", "stat", "path", path))); if (path.Trim('/').Length == 0) it.Name = "/"; return it; }
            catch (RemoteException) when (!_dead) { return null; }
        }

        public (long total, long free) Space(string path) { var r = Call(MiniJson.O("op", "space", "path", path)); return (L(r, "total"), L(r, "free")); }

        public void Download(string path, Stream dst, long offset, Action<long> progress, CancellationToken ct) => GetRange(path, offset, -1, dst, progress, ct, true);

        /// <summary>off 부터 count 바이트 (count &lt; 0 = 끝까지)</summary>
        public long GetRange(string path, long off, long count, Stream dst, Action<long> progress, CancellationToken ct, bool log)
        {
            var req = MiniJson.O("op", "get", "path", path, "off", (double)off);
            if (count >= 0) req["count"] = (double)count;
            if (log) req["log"] = true;
            var r = Call(req);
            long n = L(r, "len");
            var buf = new byte[1 << 20];
            using (ct.Register(Kill))
            {
                try
                {
                    while (n > 0)
                    {
                        int k = _s.Read(buf, 0, (int)Math.Min(buf.Length, n));
                        if (k <= 0) throw new EndOfStreamException();
                        dst.Write(buf, 0, k); n -= k; progress?.Invoke(k);
                    }
                }
                catch (Exception ex) when (ex is IOException || ex is ObjectDisposedException) { Kill(); ct.ThrowIfCancellationRequested(); throw new RemoteException(I18n.T("연결이 끊겼습니다."), ex); }
            }
            return L(r, "size");
        }

        public void Upload(Stream src, string path, long offset, long total, DateTime? mtimeUtc, Action<long> progress, CancellationToken ct)
            => PutRange(src, path, offset, total < 0 ? -1 : total - offset, total, offset == 0, mtimeUtc, true, true, progress, ct);

        /// <summary>src 에서 len 바이트를 path 의 off 에 씀</summary>
        public void PutRange(Stream src, string path, long off, long len, long total, bool trunc, DateTime? mtimeUtc, bool last, bool log, Action<long> progress, CancellationToken ct)
        {
            if (len < 0) { var ms = new MemoryStream(); src.CopyTo(ms); ms.Position = 0; src = ms; len = ms.Length; }
            var req = MiniJson.O("op", "put", "path", path, "off", (double)off, "len", (double)len, "total", (double)total);
            if (trunc) req["trunc"] = true;
            if (last) req["last"] = true;
            if (log) req["log"] = true;
            if (mtimeUtc.HasValue) req["m"] = (double)ToMs(mtimeUtc.Value);
            var buf = new byte[1 << 20];
            Dictionary<string, object> r;
            using (ct.Register(Kill))
            {
                try
                {
                    Write(_s, req);
                    long n = len;
                    while (n > 0)
                    {
                        int k = src.Read(buf, 0, (int)Math.Min(buf.Length, n));
                        if (k <= 0) throw new RemoteException(I18n.T("올리는 중에 원본 파일이 바뀌었습니다."));
                        _s.Write(buf, 0, k); n -= k; progress?.Invoke(k);
                    }
                    _s.Flush();
                    r = Read(_s);
                }
                catch (Exception ex) when (ex is IOException || ex is ObjectDisposedException) { Kill(); ct.ThrowIfCancellationRequested(); throw new RemoteException(I18n.T("연결이 끊겼습니다."), ex); }
            }
            if (r == null) { Kill(); throw new RemoteException(I18n.T("연결이 끊겼습니다.")); }
            Check(r);
        }

        public void Mkdir(string path) => Call(MiniJson.O("op", "mkdir", "path", path));
        public void MkdirP(string path) => Call(MiniJson.O("op", "mkdir", "path", path, "p", true));
        public void Delete(string path, bool isDir) => Call(MiniJson.O("op", "delete", "path", path, "recursive", true));
        public void Rename(string from, string to) => Call(MiniJson.O("op", "rename", "path", from, "to", to));
        public void SetTime(string path, DateTime utc) => Call(MiniJson.O("op", "settime", "path", path, "m", (double)ToMs(utc)));
        public void Log(string what, string path, long size) { try { Call(MiniJson.O("op", "log", "what", what, "path", path, "size", (double)size)); } catch { } }
        public void Dispose() { Kill(); }

        // ═══════════ 큰 파일: 연결 여러 개로 조각 전송 ═══════════

        static long PartSize(long size, int n) { long p = (size + n - 1) / n; return Math.Max(8L << 20, (p + (1 << 20) - 1) & ~((1L << 20) - 1)); }

        /// <summary>끝나기 전에는 이 이름으로 받음 (중간에 끊긴 파일을 다 받은 것으로 착각하지 않게)</summary>
        public const string PartExt = ".clientnow-part";

        /// <summary>원격 → 로컬 파일 (임시 파일에 크기를 미리 잡고 조각마다 다른 연결로, 끝나면 이름 바꿈)</summary>
        public static void ParallelDownload(NowRemote main, string path, long size, string localFile, int n, Action<long> progress, CancellationToken ct)
        {
            long part = PartSize(size, n);
            var tmp = localFile + PartExt;
            using (var f = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.ReadWrite)) f.SetLength(size);
            var parts = new List<(long off, long len)>();
            for (long o = 0; o < size; o += part) parts.Add((o, Math.Min(part, size - o)));
            try
            {
                Run(main, parts, (rem, p) =>
                {
                    using (var f = new FileStream(tmp, FileMode.Open, FileAccess.Write, FileShare.ReadWrite, 1 << 16))
                    {
                        f.Position = p.off;
                        rem.GetRange(path, p.off, p.len, f, progress, ct, false);
                    }
                }, n, ct);
            }
            catch { try { File.Delete(tmp); } catch { } throw; }
            if (File.Exists(localFile)) { File.SetAttributes(localFile, FileAttributes.Normal); File.Delete(localFile); }
            File.Move(tmp, localFile);
            main.Log("down", path, size);
        }

        /// <summary>로컬 파일 → 원격 임시 이름 (먼저 0 바이트 요청으로 크기를 잡은 뒤 조각을 동시에) → 끝나면 이름 바꿈</summary>
        public static void ParallelUpload(NowRemote main, string localFile, string path, long size, DateTime mtimeUtc, int n, Action<long> progress, CancellationToken ct)
        {
            long part = PartSize(size, n);
            var tmp = path + PartExt;
            main.PutRange(Stream.Null, tmp, 0, 0, size, true, null, false, false, null, ct);
            var parts = new List<(long off, long len)>();
            for (long o = 0; o < size; o += part) parts.Add((o, Math.Min(part, size - o)));
            try
            {
                Run(main, parts, (rem, p) =>
                {
                    using (var f = new FileStream(localFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
                    {
                        f.Position = p.off;
                        rem.PutRange(f, tmp, p.off, p.len, size, false, null, false, false, progress, ct);
                    }
                }, n, ct);
            }
            catch
            {
                // 지울 수 있으면 임시 파일 정리 (연결이 끊겼으면 다음에 같은 이름으로 덮어씀)
                if (main.Alive) try { main.Delete(tmp, false); } catch { }
                throw;
            }
            main.Call(MiniJson.O("op", "rename", "path", tmp, "to", path, "overwrite", true));
            main.SetTime(path, mtimeUtc);
            main.Log("up", path, size);
        }

        static void Run(NowRemote main, List<(long off, long len)> parts, Action<NowRemote, (long off, long len)> work, int n, CancellationToken ct)
        {
            int next = -1; Exception err = null;
            var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var tasks = Enumerable.Range(0, Math.Max(1, Math.Min(n, parts.Count))).Select(i => Task.Factory.StartNew(() =>
            {
                NowRemote rem = null;
                try
                {
                    rem = (NowRemote)main.Clone();
                    int k;
                    while ((k = Interlocked.Increment(ref next)) < parts.Count && !cts.IsCancellationRequested) work(rem, parts[k]);
                }
                catch (Exception ex) { if (err == null) err = ex; cts.Cancel(); }
                finally { rem?.Dispose(); }
            }, TaskCreationOptions.LongRunning)).ToArray();
            Task.WaitAll(tasks);
            ct.ThrowIfCancellationRequested();
            if (err != null) throw err is RemoteException ? err : new RemoteException(Remotes.Friendly(err), err);
        }
    }

    /// <summary>LAN 의 ServerNow 찾기 (UDP 브로드캐스트)</summary>
    public static class Discover
    {
        public sealed class Found
        {
            public string Name, Host, Address, Version; public int Now, Sftp, Ftp, Dav; public bool DavTls;
            public override string ToString() => Name + " (" + Address + ")";
        }

        public static List<Found> Run(int waitMs = 1200)
        {
            var res = new List<Found>();
            using (var u = new UdpClient(AddressFamily.InterNetwork))
            {
                u.EnableBroadcast = true;
                var msg = Encoding.ASCII.GetBytes(DiscoverMagic);
                foreach (var b in Broadcasts()) try { u.Send(msg, msg.Length, new IPEndPoint(b, DiscoveryPort)); } catch { }
                var until = DateTime.UtcNow.AddMilliseconds(waitMs);
                while (true)
                {
                    int left = (int)(until - DateTime.UtcNow).TotalMilliseconds;
                    if (left <= 0) break;
                    u.Client.ReceiveTimeout = left;
                    try
                    {
                        var ep = new IPEndPoint(IPAddress.Any, 0);
                        var o = MiniJson.Obj(MiniJson.Parse(Encoding.UTF8.GetString(u.Receive(ref ep))));
                        if (o == null) continue;
                        var f = new Found
                        {
                            Name = S(o, "name") ?? "?", Host = S(o, "host") ?? "", Address = ep.Address.ToString(), Version = S(o, "ver") ?? "",
                            Now = (int)L(o, "now"), Sftp = (int)L(o, "sftp"), Ftp = (int)L(o, "ftp"), Dav = (int)L(o, "dav"), DavTls = B(o, "davTls")
                        };
                        // 같은 서버가 랜카드마다 답하므로 하나만 (가장 그럴듯한 LAN 주소로)
                        var dup = res.FirstOrDefault(x => x.Name == f.Name && x.Host == f.Host && x.Now == f.Now && x.Sftp == f.Sftp);
                        if (dup == null) res.Add(f);
                        else if (Rank(f.Address) < Rank(dup.Address)) dup.Address = f.Address;
                    }
                    catch (SocketException) { break; }
                    catch { }
                }
            }
            return res.OrderBy(f => f.Name).ToList();
        }

        static int Rank(string a)
        {
            if (a.StartsWith("192.168.")) return 0;
            if (a.StartsWith("10.")) return 1;
            var p = a.Split('.');
            if (p.Length == 4 && p[0] == "172" && int.TryParse(p[1], out var b) && b >= 16 && b <= 31) return 2;
            if (p.Length == 4 && p[0] == "100" && int.TryParse(p[1], out var c) && c >= 64 && c <= 127) return 4;   // Tailscale 등
            if (a.StartsWith("127.")) return 5;
            return 3;
        }

        static IEnumerable<IPAddress> Broadcasts()
        {
            var set = new HashSet<IPAddress> { IPAddress.Broadcast, IPAddress.Loopback };
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask == null) continue;
                        var a = ua.Address.GetAddressBytes(); var m = ua.IPv4Mask.GetAddressBytes();
                        for (int i = 0; i < 4; i++) a[i] = (byte)(a[i] | ~m[i]);
                        set.Add(new IPAddress(a));
                    }
                }
            }
            catch { }
            return set;
        }
    }
}
