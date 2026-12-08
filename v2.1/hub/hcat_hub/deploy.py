"""Deployment from the hub, using only what is already on the hub and the hosts.

- SSH push (Linux, Unix, and Windows with the OpenSSH server): copies the host script to a private
  temporary folder, runs it with root or administrator rights, copies the archive back into the case
  ('pull'), so hosts need no route to the hub. The script copy is removed afterwards; the results stay
  on the host as a second copy unless --cleanup is given.
- Collection bundle: a ZIP with the launchers, scripts, the case IOC list and hcat-hub.conf, so anyone
  (or any existing software distribution) can run it and results upload to the hub on their own.
- Coverage: targets, deployments, hosts reported and hosts seen only in network data, in one table.

Windows fleets without OpenSSH are deployed with Deploy-HCA.ps1 (WinRM, or SMB plus a one-time task)
from any Windows admin machine; it uses the same bundle and uploads to the hub.
"""
import concurrent.futures
import csv
import datetime
import io
import json
import os
import re
import secrets
import shlex
import subprocess
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FILES = ["Run-HCA.cmd", "hca-windows.ps1", "run-hca.sh", "hca-linux.sh", "hca-offline.sh", "hca-iocs.csv", "Sign-HCA.ps1", "Deploy-HCA.ps1"]
SAFE_NAME = re.compile(r"^[A-Za-z0-9._:\-\[\]]+$")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def toolkit_file(name):
    p = os.path.join(ROOT, name)
    if not os.path.isfile(p):
        raise SystemExit("HCAT file not found: %s. Run the hub from the HCAT repository folder." % p)
    return p


# --------------------------------------------------------------------------- targets
def import_targets(store, path, log=print):
    """CSV with header name,address,os,user,port,zone,note (only name is required), or one host per line."""
    rows = []
    with open(path, encoding="utf-8-sig") as fh:
        text = fh.read()
    first = text.splitlines()[0].lower() if text.strip() else ""
    if "name" in first and "," in first:
        for r in csv.DictReader(io.StringIO(text)):
            rows.append({k.strip().lower(): (v or "").strip() for k, v in r.items() if k})
    else:
        for line in text.splitlines():
            line = line.split("#")[0].strip()
            if line:
                rows.append({"name": line})
    n = 0
    for r in rows:
        name = r.get("name")
        if not name or not SAFE_NAME.match(name) or (r.get("address") and not SAFE_NAME.match(r["address"])):
            log("[deploy] skipped unsafe or empty target: %r" % name)
            continue
        if r.get("user") and not re.match(r"^[A-Za-z0-9._\\-]+$", r["user"]):
            log("[deploy] skipped target with unsafe user name: %s" % name)
            continue
        osn = (r.get("os") or "auto").lower()
        osn = "windows" if osn.startswith("win") else "linux" if osn in ("linux", "unix", "ubuntu", "rhel", "centos", "debian", "suse", "aix", "solaris") else "auto"
        with store.lock:
            store.db.execute("INSERT OR REPLACE INTO targets VALUES(?,?,?,?,?,?,?)", (name, r.get("address") or name, osn, r.get("user") or None,
                                                                                    int(r["port"]) if (r.get("port") or "").isdigit() else 22, r.get("zone") or "", r.get("note") or ""))
            store.db.commit()
        n += 1
    log("[deploy] %d target(s) in the case" % n)
    return n


def coverage(store):
    hosts = {h["name"].lower(): h for h in store.q("SELECT name, ips, collected, verdict, archive FROM hosts")}
    ip2h = {}
    for h in hosts.values():
        for ip in json.loads(h["ips"] or "[]"):
            ip2h[ip] = h["name"]
    last = {}
    for d in store.q("SELECT * FROM deployments ORDER BY id"):
        last[d["target"]] = d
    out = []
    for t in store.q("SELECT * FROM targets ORDER BY zone, name"):
        d = last.get(t["name"], {})
        h = hosts.get(t["name"].lower()) or hosts.get(ip2h.get(t["address"], "").lower())
        if not h and d.get("archive"):
            h = next((x for x in hosts.values() if (x.get("archive") or "").endswith(d["archive"])), None)
        out.append({"target": t["name"], "address": t["address"], "os": t["os"], "zone": t["zone"], "deployment": d.get("state") or "not started",
                    "method": d.get("method") or "", "message": d.get("message") or "", "finished": d.get("finished") or "",
                    "report": "received %s" % (h["collected"] or "") if h else "missing", "verdict": (h or {}).get("verdict") or ""})
    known = {t["name"].lower() for t in store.q("SELECT name FROM targets")} | {t["address"] for t in store.q("SELECT address FROM targets")}
    for r in out:
        if r["report"].startswith("received"):
            for h in hosts.values():
                if (h.get("archive") or "").startswith(r["target"] + "_") or h["name"].lower() == r["target"].lower():
                    known.add(h["name"].lower())
    for name, h in hosts.items():
        if name not in known and not any(ip in known for ip in json.loads(h["ips"] or "[]")):
            out.append({"target": h["name"], "address": ", ".join(json.loads(h["ips"] or "[]")), "os": "", "zone": "", "deployment": "outside target list",
                        "method": "upload", "message": "", "finished": "", "report": "received %s" % (h["collected"] or ""), "verdict": h["verdict"] or ""})
    p = os.path.join(store.case_dir, "reports", "analysis.json")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as fh:
            A = json.load(fh)
        for h in A.get("hosts", []):
            if not h.get("has_host_data") and h["name"] not in known:
                out.append({"target": h["name"], "address": h["name"], "os": "", "zone": "", "deployment": "not in target list",
                            "method": "", "message": "; ".join(h.get("why", [])), "finished": "", "report": "missing (seen in network data)", "verdict": h["status"]})
    return out


def record(store, target, method, state, message="", archive=None, rid=None):
    with store.lock:
        if rid is None:
            cur = store.db.execute("INSERT INTO deployments(target,method,state,started,message) VALUES(?,?,?,?,?)", (target, method, state, now(), message))
            store.db.commit()
            return cur.lastrowid
        store.db.execute("UPDATE deployments SET state=?, message=?, finished=?, archive=COALESCE(?, archive) WHERE id=?",
                         (state, message[:500], now() if state in ("done", "failed") else None, archive, rid))
        store.db.commit()
        return rid


# --------------------------------------------------------------------------- SSH push and pull
class SSH:
    def __init__(self, t, key=None, user=None, timeout=3600, known_hosts=None):
        self.addr, self.port = t["address"], int(t.get("port") or 22)
        self.user = t.get("usr") or user or "root"
        self.timeout = timeout
        self.opts = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30",
                     "-o", "StrictHostKeyChecking=%s" % ("yes" if known_hosts else "accept-new")]
        if known_hosts:
            self.opts += ["-o", "UserKnownHostsFile=%s" % known_hosts]
        if key:
            self.opts += ["-i", key]
        self.dest = "%s@%s" % (self.user, self.addr)

    def run(self, cmd, stdin=None, timeout=None):
        p = subprocess.run(["ssh", "-p", str(self.port)] + self.opts + [self.dest, cmd], input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout or self.timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

    def put(self, local, remote):
        p = subprocess.run(["scp", "-q", "-P", str(self.port)] + self.opts + [local, "%s:%s" % (self.dest, remote)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        if p.returncode:
            raise RuntimeError("copy to host failed: %s" % p.stderr.decode("utf-8", "replace").strip()[:300])

    def get(self, remote, local):
        p = subprocess.run(["scp", "-q", "-P", str(self.port)] + self.opts + ["%s:%s" % (self.dest, remote), local], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3600)
        if p.returncode:
            raise RuntimeError("copy from host failed: %s" % p.stderr.decode("utf-8", "replace").strip()[:300])


def detect_os(ssh):
    rc, out, _ = ssh.run("uname -s", timeout=40)
    if rc == 0 and out.strip() and "not recognized" not in out:
        return "linux"
    rc, out, _ = ssh.run("powershell -NoProfile -Command \"$PSVersionTable.PSVersion.Major\"", timeout=40)
    if rc == 0 and out.strip().isdigit():
        return "windows"
    return None


def deploy_one(store, t, opt, log):
    ssh = SSH(t, opt.get("key"), opt.get("user"), opt.get("timeout", 3600), opt.get("known_hosts"))
    rid = record(store, t["name"], "ssh", "connecting")
    try:
        osn = t["os"] if t["os"] != "auto" else detect_os(ssh)
        if not osn:
            raise RuntimeError("SSH login failed or the OS was not recognised (check key, user, port and host key)")
        tag = secrets.token_hex(4)
        incoming = os.path.join(store.case_dir, "incoming")
        if osn == "linux":
            d = "/var/tmp/hcat-%s" % tag
            rc, _, err = ssh.run("umask 077 && mkdir -p %s" % d, timeout=60)
            if rc:
                raise RuntimeError("cannot create %s: %s" % (d, err.strip()[:200]))
            record(store, t["name"], "ssh", "copying", rid=rid)
            ssh.put(toolkit_file("hca-linux.sh"), d + "/hca-linux.sh")
            args = ["-d", str(opt.get("days", 30)), "-o", d]
            if opt.get("iocs"):
                ssh.put(opt["iocs"], d + "/case-iocs.csv")
                args += ["-i", d + "/case-iocs.csv"]
            if opt.get("quick"):
                args.append("-q")
            if opt.get("samples"):
                args.append("-s")
            env = ""
            stdin = None
            if opt.get("push_url"):
                args += ["-u", opt["push_url"]]
                env = "read -r HCA_UPLOAD_TOKEN; export HCA_UPLOAD_TOKEN; "
                stdin = (opt.get("token", "") + "\n").encode()
                if opt.get("insecure"):
                    env += "export HCA_HUB_INSECURE=1; "
            inner = "%sexec nice -n 19 bash %s/hca-linux.sh %s" % (env, d, " ".join(shlex.quote(a) for a in args))
            sudo = "" if ssh.user == "root" else "sudo -n "
            record(store, t["name"], "ssh", "running", rid=rid)
            rc, out, err = ssh.run("%sbash -c %s" % (sudo, shlex.quote(inner)), stdin=stdin)
            if "a password is required" in err or "sudo:" in err and rc:
                raise RuntimeError("sudo needs a password for %s. Use root, or allow passwordless sudo for this run" % ssh.user)
            rc2, out2, _ = ssh.run("%sls -t %s/HCA_*.tar.gz 2>/dev/null | head -1" % (sudo, d), timeout=60)
            remote = out2.strip()
            if not remote:
                raise RuntimeError("no archive produced (exit %s): %s" % (rc, (err or out).strip()[-300:]))
            if ssh.user != "root":
                ssh.run("sudo -n chown %s %s" % (shlex.quote(ssh.user), shlex.quote(remote)), timeout=60)
            local = os.path.join(incoming, "%s_%s" % (t["name"].replace(":", "_"), os.path.basename(remote)))
            if not opt.get("no_fetch"):
                record(store, t["name"], "ssh", "fetching", rid=rid)
                ssh.get(remote, local)
            ssh.run("%srm -f %s/hca-linux.sh %s/case-iocs.csv" % (sudo, d, d), timeout=60)
            if opt.get("cleanup"):
                ssh.run("%srm -rf %s" % (sudo, d), timeout=120)
            msg = "archive %s%s" % (os.path.basename(remote), "" if opt.get("cleanup") else "; host copy kept in %s" % d)
        else:
            d = "C:/Windows/Temp/hcat-%s" % tag
            wd = d.replace("/", "\\")
            ps = lambda c: ssh.run('powershell -NoProfile -ExecutionPolicy Bypass -Command "%s"' % c.replace('"', '\\"'), timeout=opt.get("timeout", 3600))
            rc, _, err = ps("New-Item -ItemType Directory -Force -Path '%s' | Out-Null" % wd)
            if rc:
                raise RuntimeError("cannot create %s: %s" % (wd, err.strip()[:200]))
            record(store, t["name"], "ssh", "copying", rid=rid)
            ssh.put(toolkit_file("hca-windows.ps1"), d + "/hca-windows.ps1")
            args = "-Days %d -OutDir '%s'" % (int(opt.get("days", 30)), wd)
            if opt.get("iocs"):
                ssh.put(opt["iocs"], d + "/case-iocs.csv")
                args += " -IocFile '%s\\case-iocs.csv'" % wd
            if opt.get("quick"):
                args += " -Quick"
            if opt.get("samples"):
                args += " -CollectSamples"
            record(store, t["name"], "ssh", "running", rid=rid)
            rc, out, err = ssh.run('powershell -NoProfile -ExecutionPolicy Bypass -File "%s\\hca-windows.ps1" %s' % (wd, args))
            rc2, out2, _ = ps("(Get-ChildItem '%s\\HCA_*.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName" % wd)
            remote = out2.strip().replace("\\", "/")
            if not remote:
                raise RuntimeError("no archive produced (exit %s): %s" % (rc, (err or out).strip()[-300:]))
            local = os.path.join(incoming, "%s_%s" % (t["name"], os.path.basename(remote)))
            record(store, t["name"], "ssh", "fetching", rid=rid)
            ssh.get(remote, local)
            ps("Remove-Item -Force '%s\\hca-windows.ps1','%s\\case-iocs.csv' -ErrorAction SilentlyContinue" % (wd, wd))
            if opt.get("cleanup"):
                ps("Remove-Item -Recurse -Force '%s'" % wd)
            msg = "archive %s%s" % (os.path.basename(remote), "" if opt.get("cleanup") else "; host copy kept in %s" % wd)
        record(store, t["name"], "ssh", "done", msg, archive=os.path.basename(remote), rid=rid)
        log("[deploy] %s: done (%s)" % (t["name"], msg))
        return True
    except Exception as ex:
        msg = str(ex)
        if t["os"] in ("windows", "auto") and ("login failed" in msg or "not recognised" in msg):
            msg += ". Windows hosts without the OpenSSH server: run Deploy-HCA.ps1 from a Windows admin PC with the collection bundle"
        ex = msg
        record(store, t["name"], "ssh", "failed", msg, rid=rid)
        log("[deploy] %s: failed: %s" % (t["name"], ex))
        return False


def deploy(store, names=None, parallel=8, log=print, **opt):
    q = "SELECT name, address, os, usr, port, zone FROM targets"
    ts = store.q(q)
    if names:
        want = {n.lower() for n in names}
        ts = [t for t in ts if t["name"].lower() in want or (t["zone"] or "").lower() in want]
    if opt.get("only_missing"):
        have = {r["target"] for r in coverage(store) if r["report"].startswith("received")}
        ts = [t for t in ts if t["name"] not in have]
    if not ts:
        log("[deploy] no targets selected. Add them with: hcat-hub.py targets <case> hosts.csv")
        return 0
    log("[deploy] %d target(s), %d at a time" % (len(ts), parallel))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, parallel)) as ex:
        ok = sum(1 for r in ex.map(lambda t: deploy_one(store, t, opt, log), ts) if r)
    log("[deploy] finished: %d succeeded, %d failed. Run 'analyse' (or let 'serve' pick them up)." % (ok, len(ts) - ok))
    return ok


# --------------------------------------------------------------------------- collection bundle
def make_conf(url, token=None, insecure=False, samples=False, iocs=True):
    lines = ["# HCAT Hub settings read by Run-HCA.cmd, run-hca.sh and the host scripts (plain text, never executed)",
             "HUB_URL=%s" % url]
    if token:
        lines.append("HUB_TOKEN=%s" % token)
    if insecure:
        lines.append("HUB_INSECURE=1")
    if samples:
        lines.append("COLLECT_SAMPLES=1")
    if iocs:
        lines.append("IOC_FILE=case-iocs.csv")
    return "\r\n".join(lines) + "\r\n"


def bundle(store, url, token=None, insecure=False, samples=False, iocs_path=None):
    """Return ZIP bytes: launchers, scripts, case IOCs and hcat-hub.conf in one folder."""
    url = url.rstrip("/")
    if not url.endswith("/api/upload"):
        url += "/api/upload"
    buf = io.BytesIO()
    root = "HCAT-collect/"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in FILES:
            p = os.path.join(ROOT, f)
            if os.path.isfile(p):
                z.write(p, root + f)
        ip = iocs_path or os.path.join(store.case_dir, "iocs.csv")
        if not os.path.isfile(ip):
            ip = os.path.join(ROOT, "hca-iocs.csv")
        z.write(ip, root + "case-iocs.csv")
        z.writestr(root + "hcat-hub.conf", make_conf(url, token, insecure, samples))
        z.writestr(root + "HOW-TO-RUN.txt", (
            "HCAT collection bundle for case: %s\r\n\r\n"
            "Windows: right-click Run-HCA.cmd and choose Run as administrator.\r\n"
            "Linux/Unix: sudo sh run-hca.sh\r\n"
            "Windows fleet from an admin PC: .\\Deploy-HCA.ps1 -ComputerName (Get-Content hosts.txt)\r\n\r\n"
            "Results upload to %s when the run finishes.%s\r\n"
            "If the upload fails, the archive stays next to the run (Windows: this folder; Linux: /var/tmp);\r\n"
            "copy it to your incident handler.\r\n" % (store.meta("name") or os.path.basename(store.case_dir), url,
                                                      "" if token else " Set HCA_UPLOAD_TOKEN before running, or add HUB_TOKEN to hcat-hub.conf.")))
    return buf.getvalue()


def bootstrap_linux(base_url, token, insecure=False, days=30, samples=False):
    """Shell script served by the hub: downloads the host script over the same channel, checks its SHA-256, runs it, uploads."""
    import hashlib
    with open(toolkit_file("hca-linux.sh"), "rb") as fh:
        h = hashlib.sha256(fh.read()).hexdigest()
    k = "-k " if insecure else ""
    return """#!/bin/sh
# HCAT bootstrap served by HCAT Hub. Downloads hca-linux.sh, verifies its SHA-256, runs it read-only, uploads the archive.
set -eu
[ "$(id -u)" -eq 0 ] || {{ echo "Run as root: curl ... | sudo sh"; exit 1; }}
D=$(mktemp -d /var/tmp/hcat.XXXXXX)
printf 'header = "Authorization: Bearer %s"\\n' '{tok}' | curl -fsS {k}-K - -o "$D/hca-linux.sh" '{base}/dl/hca-linux.sh'
echo "{sha}  $D/hca-linux.sh" | sha256sum -c - >/dev/null || {{ echo "Checksum mismatch: not running"; exit 2; }}
export HCA_HUB_URL='{base}/api/upload' HCA_UPLOAD_TOKEN='{tok}' HCA_HUB_INSECURE='{ins}'
nice -n 19 bash "$D/hca-linux.sh" -d {days} -o "$D" {s} || true
rm -f "$D/hca-linux.sh"
echo "Results kept in $D"
""".format(tok=token, k=k, base=base_url.rstrip("/"), sha=h, ins="1" if insecure else "0", days=int(days), s="-s" if samples else "")


def bootstrap_windows(base_url, token, insecure=False, days=30, samples=False):
    import hashlib
    with open(toolkit_file("hca-windows.ps1"), "rb") as fh:
        h = hashlib.sha256(fh.read()).hexdigest().upper()
    base = base_url.rstrip("/")
    return """# HCAT bootstrap served by HCAT Hub. Downloads hca-windows.ps1, verifies its SHA-256, runs it read-only, uploads the zip.
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{ Write-Host 'Run from an elevated PowerShell.'; exit 1 }}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
{ins}
$d = Join-Path $env:SystemRoot ('Temp\\hcat-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $d | Out-Null
$s = Join-Path $d 'hca-windows.ps1'
Invoke-WebRequest -UseBasicParsing -Headers @{{ Authorization = 'Bearer {tok}' }} -Uri '{base}/dl/hca-windows.ps1' -OutFile $s
if ((Get-FileHash $s -Algorithm SHA256).Hash -ne '{sha}') {{ Write-Host 'Checksum mismatch: not running'; exit 2 }}
$env:HCA_UPLOAD_TOKEN = '{tok}'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $s -Days {days} -OutDir $d -UploadUrl '{base}/api/upload' {extra}
Remove-Item -Force $s
Write-Host "Results kept in $d"
""".format(tok=token, base=base, sha=h, days=int(days), ins="[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }" if insecure else "",
           extra=("-UploadInsecure " if insecure else "") + ("-CollectSamples" if samples else ""))
