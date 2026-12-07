"""Centralised dashboard and collection endpoint (standard library HTTP server).

Binds to 127.0.0.1 by default. Every request needs the access token (header 'Authorization: Bearer
<token>', or '?token=' once in the browser, which sets a session cookie). Use --cert/--key for HTTPS
when hosts upload across the network. The API is read-only apart from /api/upload and /api/analyse.
"""
import hmac
import html
import http.server
import json
import os
import re
import secrets
import ssl
import threading
import time
import urllib.parse

MAX_UPLOAD = 4 * 1024 ** 3


class Hub:
    def __init__(self, store, pipeline, token):
        self.store, self.pipeline, self.token = store, pipeline, token
        self.lock = threading.Lock()
        self.state = {"running": False, "last": None, "log": [], "queued": False}

    def log(self, msg):
        self.state["log"] = (self.state["log"] + ["%s %s" % (time.strftime("%H:%M:%S"), msg)])[-200:]
        print(msg, flush=True)

    def kick(self):
        if self.state["running"]:
            self.state["queued"] = True
            return
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        with self.lock:
            self.state["running"] = True
            try:
                while True:
                    self.state["queued"] = False
                    self.pipeline(self.log)
                    self.state["last"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    if not self.state["queued"]:
                        break
            except Exception as ex:
                self.log("[hub] pipeline error: %s" % ex)
            finally:
                self.state["running"] = False


TOOLBAR = """<div id="hubbar" style="position:fixed;bottom:0;left:0;right:0;z-index:20;background:#14213d;color:#fff;font:13px Helvetica,Arial,sans-serif;padding:8px 16px;display:flex;gap:14px;align-items:center;flex-wrap:wrap">
<b>HCAT Hub</b><span id="hs">status...</span>
<form id="up" style="display:flex;gap:6px;align-items:center"><input type="file" id="f" multiple style="color:#fff"><button>Upload evidence</button></form>
<button id="re">Re-analyse</button><a style="color:#fbb315" href="/collect">Collection and deployment</a><a style="color:#9dc8f7" href="/reports/case-report.pdf">PDF</a><a style="color:#9dc8f7" href="/files">CSV and graphs</a><a style="color:#9dc8f7" href="/api/log">Log</a></div>
<script>
let last=null;async function st(){try{const r=await fetch('/api/status');const s=await r.json();
document.getElementById('hs').textContent=(s.running?'analysing...':'idle')+' | last analysis '+(s.last||'never')+' | hosts '+s.hosts+' | sources '+s.sources;
if(last&&s.last&&s.last!==last&&!s.running){document.getElementById('hs').innerHTML+=' | <a style="color:#fbb315" href="">new results: reload</a>'}last=last||s.last}catch(e){}}
setInterval(st,5000);st();
document.getElementById('up').onsubmit=async e=>{e.preventDefault();for(const f of document.getElementById('f').files){
document.getElementById('hs').textContent='uploading '+f.name;await fetch('/api/upload?name='+encodeURIComponent(f.name),{method:'POST',body:f})}st()};
document.getElementById('re').onclick=async()=>{await fetch('/api/analyse',{method:'POST'});st()};
</script>"""


def make_handler(hub):
    reports = os.path.join(hub.store.case_dir, "reports")
    incoming = os.path.join(hub.store.case_dir, "incoming")

    class H(http.server.BaseHTTPRequestHandler):
        server_version = "HCATHub/2.0"

        def log_message(self, fmt, *a):
            pass

        def _auth(self):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            got = None
            a = self.headers.get("Authorization", "")
            if a.startswith("Bearer "):
                got = a[7:].strip()
            elif "token" in q:
                got = q["token"][0]
            else:
                m = re.search(r"hcat_token=([A-Za-z0-9_\-]+)", self.headers.get("Cookie", ""))
                got = m.group(1) if m else None
            ok = bool(got) and hmac.compare_digest(got, hub.token)
            if not ok:
                self._send(401, b"Unauthorised: supply the hub token (Authorization: Bearer <token> or ?token=)", "text/plain")
            return ok, "token" in q

        def _send(self, code, body, ctype="application/json", extra=None):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline' data:; connect-src 'self'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _analysis(self):
            p = os.path.join(reports, "analysis.json")
            if not os.path.exists(p):
                return None
            with open(p, encoding="utf-8") as fh:
                return json.load(fh)

        def do_GET(self):
            ok, via_q = self._auth()
            if not ok:
                return
            u = urllib.parse.urlparse(self.path)
            extra = {"Set-Cookie": "hcat_token=%s; HttpOnly; SameSite=Strict; Path=/" % hub.token} if via_q else None
            path = u.path
            if path in ("/", "/index.html"):
                p = os.path.join(reports, "case-report.html")
                if os.path.exists(p):
                    with open(p, encoding="utf-8") as fh:
                        page = fh.read().replace("</body>", TOOLBAR + "</body>")
                else:
                    page = "<html><body style='font-family:Helvetica'><h2>No analysis yet</h2><p>Upload host archives or network logs below, or run 'hcat-hub ingest'.</p>%s</body></html>" % TOOLBAR
                return self._send(200, page, "text/html; charset=utf-8", extra)
            if path == "/api/status":
                s = hub.store
                return self._send(200, json.dumps({"running": hub.state["running"], "last": hub.state["last"], "hosts": s.q("SELECT COUNT(*) n FROM hosts")[0]["n"],
                                                   "sources": s.q("SELECT COUNT(*) n FROM sources")[0]["n"]}))
            if path == "/api/log":
                return self._send(200, "\n".join(hub.state["log"]), "text/plain; charset=utf-8")
            m = re.fullmatch(r"/api/(summary|hosts|edges|infection|paths|users|timeline|persistence|files|network|initial_access|root_cause|response|forensics|attackers)", path)
            if m:
                A = self._analysis()
                return self._send(200, json.dumps(A.get(m.group(1)) if A else None, default=str))
            if path in ("/collect", "/api/coverage", "/bundle.zip") or path.startswith(("/bootstrap/", "/dl/")):
                return self._collect(path, urllib.parse.parse_qs(u.query))
            if path == "/files":
                items = sorted(f for f in os.listdir(reports) if re.fullmatch(r"[\w.\-]+\.(csv|svg|json|pdf|html)", f))
                return self._send(200, "<html><body style='font-family:Helvetica'><h2>Case outputs</h2><ul>%s</ul></body></html>" % "".join(
                    "<li><a href='/reports/%s'>%s</a></li>" % (html.escape(f), html.escape(f)) for f in items), "text/html; charset=utf-8")
            m = re.fullmatch(r"/reports/([\w.\-]+\.(csv|svg|json|pdf|html))", path)
            if m:
                p = os.path.join(reports, m.group(1))
                if os.path.isfile(p):
                    with open(p, "rb") as fh:
                        data = fh.read()
                    ct = {"csv": "text/csv", "svg": "image/svg+xml", "json": "application/json", "pdf": "application/pdf", "html": "text/html"}[m.group(2)]
                    return self._send(200, data, ct + ("; charset=utf-8" if ct.startswith("text") else ""))
            return self._send(404, b"not found", "text/plain")

        def _base(self):
            if hub.public_url:
                return hub.public_url.rstrip("/")
            return "%s://%s" % ("https" if hub.tls else "http", self.headers.get("Host", "127.0.0.1"))

        def _collect(self, path, q):
            from . import deploy as dp
            base = self._base()
            ins = "1" if hub.insecure else ""
            if path == "/api/coverage":
                return self._send(200, json.dumps(dp.coverage(hub.store)))
            if path.startswith("/dl/"):
                name = path[4:]
                if name not in dp.FILES:
                    return self._send(404, b"not found", "text/plain")
                with open(dp.toolkit_file(name), "rb") as fh:
                    return self._send(200, fh.read(), "application/octet-stream", {"Content-Disposition": "attachment; filename=%s" % name})
            days = int((q.get("days") or ["30"])[0]) if (q.get("days") or ["30"])[0].isdigit() else 30
            samples = (q.get("samples") or ["0"])[0] == "1"
            if path == "/bootstrap/linux":
                return self._send(200, dp.bootstrap_linux(base, hub.token, hub.insecure, days, samples), "text/plain; charset=utf-8")
            if path == "/bootstrap/windows":
                return self._send(200, dp.bootstrap_windows(base, hub.token, hub.insecure, days, samples), "text/plain; charset=utf-8")
            if path == "/bundle.zip":
                data = dp.bundle(hub.store, base, hub.token if (q.get("token") or ["1"])[0] == "1" else None, hub.insecure, samples)
                return self._send(200, data, "application/zip", {"Content-Disposition": "attachment; filename=HCAT-collect.zip"})
            cov = dp.coverage(hub.store)
            e = html.escape
            k = "-k " if hub.insecure else ""
            lin = "curl -fsS %s-H 'Authorization: Bearer %s' '%s/bootstrap/linux?days=30' | sudo sh" % (k, hub.token, base)
            win = ("powershell -NoProfile -ExecutionPolicy Bypass -Command \"%s$h=@{Authorization='Bearer %s'}; iwr -UseBasicParsing -Headers $h '%s/bootstrap/windows?days=30' -OutFile $env:TEMP\\hcat-boot.ps1; & $env:TEMP\\hcat-boot.ps1\""
                   % ("[Net.ServicePointManager]::ServerCertificateValidationCallback={$true}; " if hub.insecure else "", hub.token, base))
            counts = {}
            for r in cov:
                key = "received" if r["report"].startswith("received") else r["deployment"]
                counts[key] = counts.get(key, 0) + 1
            rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % tuple(e(str(r[c])) for c in
                           ("target", "address", "os", "zone", "deployment", "report", "verdict", "message")) for r in cov)
            page = r"""<!DOCTYPE html><html lang="en-GB"><head><meta charset="utf-8"><title>HCAT collection</title><style>
body{font:14px/1.5 Helvetica,Arial,sans-serif;margin:0;background:#f5f6f8;color:#191919}header{background:#14213d;color:#fff;padding:16px 28px}main{max-width:1250px;margin:0 auto;padding:18px 24px 80px}
.card{background:#fff;border:1px solid #e3e6ea;border-radius:10px;padding:16px 18px;margin:0 0 16px}pre{background:#f1f3f5;padding:10px;border-radius:6px;white-space:pre-wrap;word-break:break-all;font-size:12px}
table{border-collapse:collapse;width:100%%;font-size:12.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e3e6ea;vertical-align:top}th{background:#eef1f5}a{color:#1b64be}</style></head><body>
<header><b>HCAT Hub: collection and deployment</b> &middot; <a style="color:#9dc8f7" href="/">back to the case report</a></header><main>
<div class="card"><h3>Coverage</h3><p>%s</p><table><tr><th>Target</th><th>Address</th><th>OS</th><th>Zone</th><th>Deployment</th><th>Host report</th><th>Verdict or status</th><th>Note</th></tr>%s</table>
<p style="color:#666">Add targets with <code>hcat-hub.py targets CASE hosts.csv</code>. Hosts seen in network data without a host report are listed so they can be collected next.</p></div>
<div class="card"><h3>1. Push from the hub over SSH (Linux, Unix, Windows with OpenSSH)</h3><p>The hub copies the script, runs it with root or administrator rights and copies the archive back, so the host needs no route to the hub.</p>
<pre>python3 hub/hcat-hub.py deploy CASE --user root --key ~/.ssh/ir_key --parallel 10 --days 30 --only-missing</pre></div>
<div class="card"><h3>2. Windows fleet without OpenSSH (from any Windows admin PC)</h3><p>Download the <a href="/bundle.zip">collection bundle</a>, extract it, then in an elevated PowerShell:</p>
<pre>.\Deploy-HCA.ps1 -ComputerName (Get-Content .\hosts.txt) -ThrottleLimit 20</pre><p>It uses WinRM and falls back to SMB with a one-time scheduled task, fetches the zips and uploads them here.</p></div>
<div class="card"><h3>3. Run on the host itself</h3><p>Linux (as root):</p><pre>%s</pre><p>Windows (elevated PowerShell):</p><pre>%s</pre>
<p>Or give the <a href="/bundle.zip">collection bundle</a> to the system owner or your software distribution: Run-HCA.cmd or run-hca.sh read <code>hcat-hub.conf</code> and upload here. <a href="/bundle.zip?token=0">Bundle without the token</a> (they set HCA_UPLOAD_TOKEN themselves). <a href="/bundle.zip?samples=1">Bundle that also collects neutralised samples</a>.</p></div>
<div class="card"><h3>4. Hosts that cannot reach the hub</h3><p>Run from USB with the bundle; the archive stays on the USB drive. Upload it on the case report page or copy it into <code>CASE/incoming</code>.</p></div>
<p style="color:#666">Commands on this page contain the case token: share them only with responders on this incident.</p></main></body></html>""" % (
                ", ".join("%s: %d" % kv for kv in sorted(counts.items())) or "No targets yet.", rows, e(lin), e(win))
            return self._send(200, page, "text/html; charset=utf-8")

        def do_POST(self):
            ok, _ = self._auth()
            if not ok:
                return
            u = urllib.parse.urlparse(self.path)
            if u.path == "/api/deploy-status":
                from .deploy import record
                n = int(self.headers.get("Content-Length") or 0)
                try:
                    o = json.loads(self.rfile.read(min(n, 65536)).decode("utf-8", "replace"))
                    t = re.sub(r"[^\w.\-:]", "_", str(o.get("target", "")))[:120]
                    st = str(o.get("state", ""))[:20]
                    if not t or st not in ("running", "done", "failed"):
                        raise ValueError("target and state (running, done, failed) are required")
                    rid = record(hub.store, t, str(o.get("method", "remote"))[:20], st, str(o.get("message", ""))[:500])
                    if st in ("done", "failed"):
                        record(hub.store, t, "", st, str(o.get("message", ""))[:500], archive=(str(o.get("archive") or "")[:200] or None), rid=rid)
                    return self._send(201, b'{"recorded": true}')
                except Exception as ex:
                    return self._send(400, json.dumps({"error": str(ex)}))
            if u.path == "/api/analyse":
                hub.kick()
                return self._send(202, b'{"queued": true}')
            if u.path == "/api/upload":
                name = urllib.parse.parse_qs(u.query).get("name", ["upload.bin"])[0]
                name = re.sub(r"[^\w.\-]", "_", os.path.basename(name))[:180] or "upload.bin"
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0 or n > MAX_UPLOAD:
                    return self._send(413, b'{"error": "missing or too large body"}')
                dest = os.path.join(incoming, "%s_%s" % (time.strftime("%Y%m%dT%H%M%S"), name))
                left = n
                with open(dest + ".part", "wb") as fh:
                    while left:
                        b = self.rfile.read(min(1 << 20, left))
                        if not b:
                            break
                        fh.write(b)
                        left -= len(b)
                if left:
                    os.remove(dest + ".part")
                    return self._send(400, b'{"error": "upload truncated"}')
                os.replace(dest + ".part", dest)
                hub.log("[hub] received %s (%d bytes) from %s" % (name, n, self.client_address[0]))
                hub.kick()
                return self._send(201, json.dumps({"saved": os.path.basename(dest), "bytes": n}))
            return self._send(404, b"not found", "text/plain")

    return H


def serve(store, pipeline, listen="127.0.0.1:8765", token=None, cert=None, key=None, on_ready=None, public_url=None, insecure=False):
    token = token or os.environ.get("HCAT_HUB_TOKEN") or secrets.token_urlsafe(24)
    host, _, port = listen.rpartition(":")
    hub = Hub(store, pipeline, token)
    hub.public_url, hub.tls, hub.insecure = public_url, bool(cert and key), insecure
    srv = http.server.ThreadingHTTPServer((host or "127.0.0.1", int(port)), make_handler(hub))
    scheme = "http"
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    elif host not in ("127.0.0.1", "localhost", "::1", ""):
        print("[hub] WARNING: listening on %s without TLS. Uploads and the token travel in clear text; use --cert and --key." % host)
    print("[hub] dashboard: %s://%s:%s/?token=%s" % (scheme, host or "127.0.0.1", port, token))
    print("[hub] collection and deployment page: %s://%s:%s/collect" % (scheme, host or "127.0.0.1", port))
    hub.kick()
    if on_ready:
        on_ready(hub)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
