
# ---------------------------------------------------------------------------- HCAT v2 hub export (Linux)
# Read-only. Writes structured exports for HCAT Hub under raw/hub and file dossiers under raw/files.
# Never copies credential material. Samples (only with -s) are XOR-neutralised and size-capped.
import csv as _csv
import glob as _glob
import gzip as _gzip
import os as _os
import pwd as _pwd
import re as _re
import socket as _socket
import stat as _stat
import subprocess as _sp
import time as _time

OUT, DAYS, SAMPLES, VER, IOCDIR = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1", sys.argv[4], sys.argv[5]
RAW = _os.path.join(OUT, "raw")
HUB = _os.path.join(RAW, "hub")
FDIR = _os.path.join(RAW, "files")
for d in (HUB, FDIR):
    _os.makedirs(d, exist_ok=True)
NOW = _time.time()
SINCE = NOW - DAYS * 86400
SECRET = _re.compile(r"(/etc/(g?shadow|sudoers)|id_(rsa|dsa|ecdsa|ed25519)\b|\.pem$|\.key$|\.p12$|\.pfx$|\.kdbx$|credentials|\.env$|\.netrc$|\.pgpass$|kubeconfig|/\.kube/config|/\.aws/|/\.docker/config\.json|\.git-credentials|wallet|\.ovpn$)", re.I)
SKIP = _re.compile(r"^/(proc|sys|dev)/|^/etc/(passwd|group|hosts|hostname|environment|resolv\.conf|fstab|os-release|issue|motd|login\.defs|nsswitch\.conf|sudoers(\.d/.*)?)$|_history$|/authorized_keys2?$|/known_hosts$|\.(log|txt|csv|conf|cfg|ini|xml|json|yml|yaml|md|html?|service|socket|timer|target|mount)$")
HCADIR = _re.compile(r"/HCA_[^/]+_\d{8}T\d{6}Z(/|\.tar\.gz$)|/hcat_hub/|/samples/[0-9a-f]{64}\.bin$")
INTERP = _re.compile(r"/(python[\d.]*|perl[\d.]*|ruby[\d.]*|node|nodejs|java|php[\d.]*|bash|dash|sh|zsh|busybox|lua[\d.]*|pwsh)$")
EXECX = _re.compile(r"\.(sh|bash|py|pl|rb|php\d?|phtml|jsp|jspx|war|jar|so(\.\d+)*|ko|elf|bin|run|js|lua|exe|dll|ps1)$", _re.I)


def exec_like(p, st):
    if st.st_mode & 0o111 or EXECX.search(p):
        return True
    try:
        with open(p, "rb") as fh:
            h = fh.read(4)
        return h[:4] == b"\x7fELF" or h[:2] == b"#!"
    except OSError:
        return False


def owner_pkg(p):
    out = run(["dpkg", "-S", p], 20) if _os.path.exists("/usr/bin/dpkg") else run(["rpm", "-qf", p], 20) if _os.path.exists("/usr/bin/rpm") else ""
    out = out.strip().splitlines()[0] if out.strip() else ""
    if not out or "not owned" in out or "no path found" in out:
        return None
    return out.split(":")[0] if ":" in out else out


def iso(t):
    return _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(t)) if t else None


def run(cmd, timeout=60):
    try:
        return _sp.run(cmd, stdout=_sp.PIPE, stderr=_sp.DEVNULL, timeout=timeout).stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def wjsonl(name, rows):
    with open(_os.path.join(HUB, name), "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


# host.json
ips = sorted(set(_re.findall(r"inet6? ([0-9a-f.:]+)/", run(["ip", "-o", "addr"])) ) - {"127.0.0.1", "::1"})
osn = ""
try:
    osn = _re.search(r'PRETTY_NAME="?([^"\n]+)', open("/etc/os-release").read()).group(1)
except Exception:
    pass
host = _socket.gethostname()
roles = [r for r, p in (("web", "/etc/nginx"), ("web", "/etc/apache2"), ("web", "/etc/httpd"), ("database", "/etc/mysql"), ("database", "/var/lib/pgsql"),
                        ("database", "/etc/postgresql"), ("container host", "/var/lib/docker"), ("kubernetes node", "/etc/kubernetes")) if _os.path.exists(p)]
with open(_os.path.join(HUB, "host.json"), "w") as fh:
    json.dump({"hostname": host, "fqdn": _socket.getfqdn(), "ips": [i for i in ips if not i.startswith("fe80")], "os": osn, "kernel": _os.uname().release,
               "role": ", ".join(sorted(set(roles))), "collected": iso(NOW), "window_days": DAYS, "hca_version": VER}, fh)

# logons from sshd (journal with ISO time first, then auth log files)
ACC = _re.compile(r"Accepted (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
FAIL = _re.compile(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
logons, fails = [], {}
txt = run(["journalctl", "--no-pager", "-o", "short-iso", "--since", "-%dd" % DAYS, "_COMM=sshd"], 120) + run(["journalctl", "--no-pager", "-o", "short-iso", "--since", "-%dd" % DAYS, "_COMM=sshd-session"], 120)
src_lines = [ln for ln in txt.splitlines() if ACC.search(ln) or FAIL.search(ln)]
if not src_lines:
    for p in sorted(_glob.glob("/var/log/auth.log*") + _glob.glob("/var/log/secure*")):
        try:
            op = _gzip.open if p.endswith(".gz") else open
            with op(p, "rt", errors="replace") as fh:
                src_lines += fh.read().splitlines()
        except Exception:
            pass
year = _time.gmtime().tm_year
for ln in src_lines:
    m = ACC.search(ln) or FAIL.search(ln)
    if not m:
        continue
    ts = ln[:25].split(" ")[0] if ln[:4].isdigit() else " ".join(ln.split()[:3])
    if ACC.search(ln):
        logons.append({"ts": ts, "kind": "logon", "src_ip": m.group(3), "usr": m.group(2), "process": "sshd", "dst_port": 22, "detail": "ssh accepted %s" % m.group(1)})
    else:
        k = (m.group(2), m.group(3))
        f = fails.setdefault(k, {"src_ip": m.group(3), "usr": m.group(2), "n": 0, "ts": []})
        f["n"] += 1
        if len(f["ts"]) < 50:
            f["ts"].append(ts)
for f in fails.values():
    # each failure keeps its own time (capped at 50 per account and source) so the hub can measure the attempt rate
    for t in f["ts"]:
        logons.append({"ts": t, "kind": "logon_fail", "src_ip": f["src_ip"], "usr": f["usr"], "process": "sshd", "dst_port": 22, "detail": "ssh failed (%d in window)" % f["n"]})
wjsonl("logons.jsonl", logons[:50000])

# connections and processes (point in time)
conns = []
for ln in run(["ss", "-tunapH"]).splitlines():
    p = ln.split()
    if len(p) < 6 or p[1] not in ("ESTAB", "SYN-SENT"):
        continue
    la, ra = p[4].rsplit(":", 1), p[5].rsplit(":", 1)
    proc = _re.search(r'"([^"]+)",pid=(\d+)', ln)
    conns.append({"ts": iso(NOW), "kind": "net_conn", "src_ip": la[0].strip("[]"), "dst_ip": ra[0].strip("[]"), "dst_port": int(ra[1]) if ra[1].isdigit() else None,
                  "process": proc.group(1) if proc else None, "detail": "%s %s:%s -> %s:%s pid %s" % (p[0], la[0], la[1], ra[0], ra[1], proc.group(2) if proc else "?")})
if not conns:
    import struct as _struct
    def _hexip(h):
        if len(h) == 8:
            return _socket.inet_ntoa(_struct.pack("<I", int(h, 16)))
        return _socket.inet_ntop(_socket.AF_INET6, b"".join(_struct.pack("<I", int(h[i:i + 8], 16)) for i in range(0, 32, 8)))
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            for ln in open(f).read().splitlines()[1:]:
                p = ln.split()
                if p[3] not in ("01", "02"):
                    continue
                (la, lp), (ra, rp) = [x.split(":") for x in (p[1], p[2])]
                conns.append({"ts": iso(NOW), "kind": "net_conn", "src_ip": _hexip(la), "dst_ip": _hexip(ra), "dst_port": int(rp, 16), "process": None,
                              "detail": "tcp %s:%d -> %s:%d (from %s)" % (_hexip(la), int(lp, 16), _hexip(ra), int(rp, 16), f)})
        except Exception:
            pass
wjsonl("connections.jsonl", conns)
btime = 0
try:
    btime = int(_re.search(r"btime (\d+)", open("/proc/stat").read()).group(1))
    hz = _os.sysconf("SC_CLK_TCK")
except Exception:
    hz = 100
procs, running = [], {}
for pid in _os.listdir("/proc"):
    if not pid.isdigit():
        continue
    try:
        st = open("/proc/%s/stat" % pid).read()
        start = btime + int(st.rsplit(")", 1)[1].split()[19]) / hz
        exe = _os.readlink("/proc/%s/exe" % pid) if _os.path.exists("/proc/%s/exe" % pid) else ""
        cmd = open("/proc/%s/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        uid = _os.stat("/proc/%s" % pid).st_uid
        try:
            user = _pwd.getpwuid(uid).pw_name
        except KeyError:
            user = str(uid)
        exe_clean = exe.replace(" (deleted)", "")
        running.setdefault(exe_clean, []).append(start)
        procs.append({"ts": iso(start), "kind": "process", "usr": user, "process": exe, "detail": cmd[:500] + (" [binary deleted]" if exe.endswith("(deleted)") else "")})
    except Exception:
        continue
wjsonl("processes.jsonl", procs)

# ---------------------------------------------------------------------------- file dossiers
cands = []


def addc(p, why):
    p = p.strip().rstrip(",;:)'\"")
    if not p.startswith("/"):
        return
    p = _os.path.realpath(p)
    if SKIP.search(p) or p.startswith(OUT) or SECRET.search(p) or HCADIR.search(p):
        return
    if any(c[0] == p for c in cands):
        return
    try:
        st = _os.stat(p)
        if _stat.S_ISREG(st.st_mode) and exec_like(p, st):
            cands.append((p, why))
    except OSError:
        pass


PATHRX = _re.compile(r"(/(?:[\w.@+-]+/)*[\w.@+-]+)")
try:
    with open(_os.path.join(OUT, "findings.csv"), newline="", errors="replace") as fh:
        for r in _csv.reader(fh):
            if len(r) >= 4 and r[0] in ("HIGH", "MEDIUM"):
                for p in PATHRX.findall(r[3]):
                    addc(p, "%s finding: %s" % (r[0], r[2]))
except Exception:
    pass
for name, why in (("temp-executables.txt", "executable in temporary directory"), ("hidden-executables.txt", "hidden executable"), ("ioc-name-hits.txt", "IOC name match")):
    try:
        for ln in open(_os.path.join(RAW, name), errors="replace"):
            for p in PATHRX.findall(ln.split("|")[1] if "|" in ln else ln):
                addc(p, why)
    except Exception:
        pass
for exe in running:
    if exe and not INTERP.search(exe) and _re.match(r"^/(tmp|var/tmp|dev/shm|run/shm|home/[^/]+/\.|root/\.|opt/[^/]+/\.|usr/local/bin)", exe):
        addc(exe, "running from unusual location")
for p in (_glob.glob("/etc/cron.d/*") + _glob.glob("/var/spool/cron/*") + _glob.glob("/var/spool/cron/crontabs/*") + _glob.glob("/etc/systemd/system/*.service")):
    try:
        if _os.stat(p).st_mtime >= SINCE:
            addc(p, "persistence file changed within window")
            for t in PATHRX.findall(open(p, errors="replace").read()):
                addc(t, "target of persistence entry %s" % p)
    except Exception:
        pass
cands = cands[:200]

# execution evidence sources
audit = []
for p in sorted(_glob.glob("/var/log/audit/audit.log*")):
    try:
        with open(p, errors="replace") as fh:
            audit += [ln for ln in fh if "type=EXECVE" in ln or "type=SYSCALL" in ln and "exe=" in ln]
    except Exception:
        pass
hist = {}
for p in _glob.glob("/root/.*_history") + _glob.glob("/home/*/.*_history"):
    try:
        hist[p] = open(p, errors="replace").read()
    except Exception:
        pass
refs = {}
for p in (_glob.glob("/etc/cron*/*") + _glob.glob("/var/spool/cron/*") + _glob.glob("/var/spool/cron/crontabs/*") + _glob.glob("/etc/systemd/system/*") +
          _glob.glob("/etc/systemd/system/*/*") + _glob.glob("/etc/rc.local") + _glob.glob("/etc/profile.d/*") + _glob.glob("/etc/ld.so.preload")):
    try:
        if _os.path.isfile(p) and _os.path.getsize(p) < 1 << 20:
            refs[p] = open(p, errors="replace").read()
    except Exception:
        pass

SAMPLE_MAX, TOTAL_MAX = 20 << 20, 200 << 20
total = 0
if SAMPLES:
    _os.makedirs(_os.path.join(OUT, "samples"), exist_ok=True)
with open(_os.path.join(FDIR, "files.jsonl"), "w") as out:
    for p, why in cands:
        try:
            st = _os.stat(p)
            info = analyse_path(p)
        except Exception as ex:
            continue
        ev, times = [], []
        if p in running:
            ev.append("running now (%d process(es))" % len(running[p]))
            times += running[p]
        a = [ln for ln in audit if p in ln]
        for ln in a:
            m = _re.search(r"audit\((\d+)\.", ln)
            if m:
                times.append(int(m.group(1)))
        if a:
            ev.append("auditd: %d records" % len(a))
        hh = [h for h, t in hist.items() if p in t or _os.path.basename(p) in t.split()]
        if hh:
            ev.append("named in shell history: " + ", ".join(hh[:3]))
        rr = [r for r, t in refs.items() if p in t]
        if rr:
            ev.append("referenced by: " + ", ".join(rr[:4]))
        if st.st_atime > st.st_mtime + 1 and st.st_atime >= SINCE:
            ev.append("last access %s (atime; may reflect reads, not runs)" % iso(st.st_atime))
        bt = None
        try:
            bt = getattr(st, "st_birthtime", None) or None
        except Exception:
            pass
        rec = dict(info)
        pkg = None if _re.match(r"^/(tmp|var/tmp|dev/shm|run)/", p) else owner_pkg(p)
        if INTERP.search(p) and not _re.match(r"^/(tmp|var/tmp|dev/shm|run)/", p):
            rec["interpreter"] = True
            if rec.get("confidence") in ("high", "medium"):
                rec["reasoning"] = "Script interpreter or shell: its strings match many rules by design. %s" % rec.get("reasoning", "")
                rec["confidence"] = "low"
        if pkg:
            rec["packaged"] = pkg
            ev.append("installed by package %s" % pkg)
            if rec.get("confidence") in ("high", "medium") and "IOC" not in why:
                rec["reasoning"] = "Owned by package %s, so its capabilities are expected unless package verification failed. %s" % (pkg, rec.get("reasoning", ""))
                rec["confidence"] = "low"
        rec.update({"path": p, "size": st.st_size, "modified": iso(st.st_mtime), "changed": iso(st.st_ctime), "accessed": iso(st.st_atime),
                    "created": iso(bt) if bt else iso(min(st.st_mtime, st.st_ctime)), "first_exec": iso(min(times)) if times else None,
                    "last_exec": iso(max(times)) if times else None, "exec_count": len(a) or (len(running.get(p, [])) or None), "exec_evidence": ev,
                    "owner": st.st_uid, "mode": oct(st.st_mode & 0o7777), "reason": why})
        if SAMPLES and not pkg and not SECRET.search(p) and st.st_size <= SAMPLE_MAX and total + st.st_size <= TOTAL_MAX and (
                rec.get("confidence") in ("high", "medium") or "IOC" in why or "temporary" in why or "persistence" in why):
            try:
                with open(p, "rb") as fh:
                    d = fh.read()
                with open(_os.path.join(OUT, "samples", rec["sha256"] + ".bin"), "wb") as fh:
                    fh.write(b"HCATSMP1" + bytes(x ^ 0x5A for x in d))
                total += len(d)
                rec["sample"] = True
            except Exception:
                pass
        out.write(json.dumps(rec) + "\n")
print("hub export: %d logons, %d connections, %d processes, %d file dossiers, %d MB samples" % (len(logons), len(conns), len(procs), len(cands), total >> 20))
