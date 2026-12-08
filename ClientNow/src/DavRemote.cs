// WebDAV 클라이언트 (Nextcloud · Synology · ServerNow 등) — PROPFIND / GET(Range) / PUT / MKCOL / DELETE / MOVE
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Xml;
using NowKit;

namespace ClientNow
{
    sealed class DavRemote : IRemote
    {
        string _host, _user, _pw, _base; int _port; bool _tls;
        string _auth;
        public string Proto => _tls ? "WebDAV (HTTPS)" : "WebDAV";
        public string Home => "/";
        public bool Alive => true;

        static DavRemote() { ServicePointManager.DefaultConnectionLimit = 32; ServicePointManager.Expect100Continue = false; }

        public static DavRemote Connect(string host, int port, string user, string pw, bool tls, string basePath)
        {
            var d = new DavRemote { _host = host, _port = port, _user = user ?? "", _pw = pw ?? "", _tls = tls, _base = "/" + (basePath ?? "").Trim('/') };
            if (d._base == "/") d._base = "";
            if (d._user.Length > 0) d._auth = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(d._user + ":" + d._pw));
            var st = d.Stat("/");
            if (st == null) throw new RemoteException(I18n.T("WebDAV 폴더를 찾을 수 없습니다 (주소의 경로를 확인하세요)."));
            return d;
        }
        public IRemote Clone() => new DavRemote { _host = _host, _port = _port, _user = _user, _pw = _pw, _tls = _tls, _base = _base, _auth = _auth };

        string Url(string path)
        {
            var p = _base + RPath.Norm(path);
            var enc = string.Join("/", p.Split('/').Select(Uri.EscapeDataString));
            var hostPart = _host.Contains(":") && !_host.StartsWith("[") ? "[" + _host + "]" : _host;
            return (_tls ? "https://" : "http://") + hostPart + ":" + _port + enc;
        }

        string _fp;
        HttpWebRequest Req(string method, string path, string depth = null)
        {
            var r = (HttpWebRequest)WebRequest.Create(Url(path));
            r.Method = method; r.KeepAlive = true; r.Timeout = 30000; r.ReadWriteTimeout = 120000;
            r.UserAgent = "ClientNow/" + Kit.Version; r.AllowAutoRedirect = false;
            if (_auth != null) r.Headers["Authorization"] = _auth;
            if (depth != null) r.Headers["Depth"] = depth;
            r.AutomaticDecompression = DecompressionMethods.None;
            if (_tls) r.ServerCertificateValidationCallback = (o, cert, chain, err) =>
            {
                if (err == SslPolicyErrors.None) return true;
                if (cert == null) return false;
                var fp = Trust.TlsFp(cert);
                if (_fp == fp) return true;
                if (!Trust.Check("https", _host, _port, fp)) return false;
                _fp = fp; return true;
            };
            return r;
        }

        HttpWebResponse Do(HttpWebRequest r, params HttpStatusCode[] ok)
        {
            HttpWebResponse resp;
            try { resp = (HttpWebResponse)r.GetResponse(); }
            catch (WebException we) when (we.Response is HttpWebResponse er) { resp = er; }
            catch (WebException we) { throw new RemoteException(Remotes.Friendly((Exception)we.InnerException ?? we)); }
            if (ok.Length > 0 && !ok.Contains(resp.StatusCode))
            {
                var code = (int)resp.StatusCode; resp.Dispose();
                throw new RemoteException(code == 401 ? I18n.T("로그인 실패: 사용자 이름 또는 비밀번호가 틀렸습니다.") : code == 403 ? I18n.T("권한이 없습니다.") : code == 404 ? I18n.T("파일이나 폴더가 없습니다.")
                    : code == 507 ? I18n.T("서버 저장 공간이 부족합니다.") : "HTTP " + code + " " + resp.StatusDescription);
            }
            return resp;
        }

        List<RItem> PropFind(string path, string depth)
        {
            var r = Req("PROPFIND", path, depth);
            var body = Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:propfind xmlns:D=\"DAV:\"><D:prop><D:resourcetype/><D:getcontentlength/><D:getlastmodified/></D:prop></D:propfind>");
            r.ContentType = "application/xml; charset=utf-8"; r.ContentLength = body.Length;
            using (var s = r.GetRequestStream()) s.Write(body, 0, body.Length);
            using (var resp = Do(r, (HttpStatusCode)207, HttpStatusCode.OK, HttpStatusCode.NotFound))
            {
                if (resp.StatusCode == HttpStatusCode.NotFound) return null;
                var doc = new XmlDocument { XmlResolver = null };
                using (var rs = resp.GetResponseStream()) doc.Load(rs);
                var ns = new XmlNamespaceManager(doc.NameTable); ns.AddNamespace("D", "DAV:");
                var res = new List<RItem>();
                foreach (XmlNode n in doc.SelectNodes("//D:response", ns))
                {
                    var href = n.SelectSingleNode("D:href", ns)?.InnerText ?? "";
                    if (href.StartsWith("http", StringComparison.OrdinalIgnoreCase)) try { href = new Uri(href).AbsolutePath; } catch { }
                    var p = Uri.UnescapeDataString(href);
                    if (_base.Length > 0 && p.StartsWith(_base, StringComparison.OrdinalIgnoreCase)) p = p.Substring(_base.Length);
                    p = RPath.Norm(p);
                    RItem it = new RItem { Name = p == "/" ? "/" : RPath.Name(p), MTime = DateTime.MinValue };
                    foreach (XmlNode ps in n.SelectNodes("D:propstat", ns))
                    {
                        if (!(ps.SelectSingleNode("D:status", ns)?.InnerText ?? "200").Contains(" 200")) continue;
                        if (ps.SelectSingleNode("D:prop/D:resourcetype/D:collection", ns) != null) it.IsDir = true;
                        if (long.TryParse(ps.SelectSingleNode("D:prop/D:getcontentlength", ns)?.InnerText, out var sz)) it.Size = sz;
                        if (DateTime.TryParse(ps.SelectSingleNode("D:prop/D:getlastmodified", ns)?.InnerText, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var d)) it.MTime = d;
                    }
                    it.Name = it.Name ?? "";
                    res.Add(it);
                    it.ReadOnly = false;
                    _paths[it] = p;
                }
                return res;
            }
        }
        readonly Dictionary<RItem, string> _paths = new Dictionary<RItem, string>();

        public List<RItem> List(string path)
        {
            _paths.Clear();
            var all = PropFind(path, "1") ?? throw new RemoteException(I18n.T("파일이나 폴더가 없습니다."));
            var self = RPath.Norm(path);
            return all.Where(i => _paths.TryGetValue(i, out var p) && p != self).ToList();
        }

        public RItem Stat(string path)
        {
            _paths.Clear();
            var r = PropFind(path, "0");
            return r?.FirstOrDefault();
        }

        public void Download(string path, Stream dst, long offset, Action<long> progress, CancellationToken ct)
        {
            var r = Req("GET", path);
            if (offset > 0) r.AddRange(offset);
            using (var resp = Do(r, HttpStatusCode.OK, HttpStatusCode.PartialContent))
            {
                if (offset > 0 && resp.StatusCode != HttpStatusCode.PartialContent) throw new RemoteException(I18n.T("서버가 이어받기를 지원하지 않습니다."));
                using (var s = resp.GetResponseStream())
                {
                    var buf = new byte[256 * 1024]; int n;
                    while ((n = s.Read(buf, 0, buf.Length)) > 0) { ct.ThrowIfCancellationRequested(); dst.Write(buf, 0, n); progress?.Invoke(n); }
                }
            }
        }

        public void Upload(Stream src, string path, long offset, long total, DateTime? mtimeUtc, Action<long> progress, CancellationToken ct)
        {
            if (offset > 0) throw new RemoteException(I18n.T("WebDAV 는 이어 올리기를 지원하지 않습니다."));
            var r = Req("PUT", path);
            r.AllowWriteStreamBuffering = false; r.Timeout = Timeout.Infinite;
            if (total >= 0) r.ContentLength = total; else r.SendChunked = true;
            r.ContentType = "application/octet-stream";
            if (mtimeUtc.HasValue) r.Headers["X-OC-Mtime"] = ((long)(mtimeUtc.Value - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds).ToString();
            using (var s = r.GetRequestStream())
            {
                var buf = new byte[256 * 1024]; int n;
                while ((n = src.Read(buf, 0, buf.Length)) > 0) { ct.ThrowIfCancellationRequested(); s.Write(buf, 0, n); progress?.Invoke(n); }
            }
            Do(r, HttpStatusCode.OK, HttpStatusCode.Created, HttpStatusCode.NoContent).Dispose();
        }

        public void Mkdir(string path) => Do(Req("MKCOL", path), HttpStatusCode.Created, HttpStatusCode.OK).Dispose();
        public void Delete(string path, bool isDir) => Do(Req("DELETE", path), HttpStatusCode.NoContent, HttpStatusCode.OK, HttpStatusCode.Accepted).Dispose();
        public void Rename(string from, string to)
        {
            var r = Req("MOVE", from);
            r.Headers["Destination"] = Url(to); r.Headers["Overwrite"] = "F";
            Do(r, HttpStatusCode.Created, HttpStatusCode.NoContent).Dispose();
        }
        public void Dispose() { }
    }
}
