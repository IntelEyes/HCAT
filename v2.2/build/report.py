# -*- coding: utf-8 -*-
# HCA report generator: findings + knowledge base -> CSV, HTML, PDF, TXT.
# Pure standard library, Python 2.7 and 3.x. Usage: report.py <output_dir> <version>
from __future__ import print_function, division
import csv, io, json, os, re, sys, datetime

PY2 = sys.version_info[0] == 2
OUT = sys.argv[1]
VERSION = sys.argv[2] if len(sys.argv) > 2 else "2.1"
KB = json.loads(r'''@@KB@@''')

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
SEV_RGB = {"HIGH": (0.75, 0.13, 0.11), "MEDIUM": (0.82, 0.50, 0.02), "LOW": (0.20, 0.40, 0.75), "INFO": (0.45, 0.48, 0.52)}
TACTICS = ["Reconnaissance", "Initial access", "Execution", "Persistence", "Privilege escalation", "Defense evasion",
           "Credential access", "Discovery", "Lateral movement", "Collection", "Command and control", "Exfiltration",
           "Impact", "Exposure / posture", "Context"]


def u(s):
    if s is None:
        return u""
    if PY2 and isinstance(s, str):
        return s.decode("utf-8", "replace")
    return s if not PY2 else unicode(s)  # noqa: F821


def read_csv(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with io.open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read().lstrip(u"\ufeff")
    if PY2:
        data = text.encode("utf-8").splitlines()
        rdr = csv.reader(data)
        rows = [[c.decode("utf-8", "replace") for c in r] for r in rdr]
    else:
        rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return []
    hdr = rows[0]
    return [dict(zip(hdr, r)) for r in rows[1:] if r]


def write_csv(path, header, rows):
    if PY2:
        with open(path, "wb") as fh:
            fh.write(b"\xef\xbb\xbf")
            w = csv.writer(fh)
            w.writerow([h.encode("utf-8") for h in header])
            for r in rows:
                w.writerow([u(r.get(h, "")).encode("utf-8") for h in header])
    else:
        with io.open(path, "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            for r in rows:
                w.writerow([r.get(h, "") for h in header])


def kb_for(check, category):
    k = KB["checks"].get(check)
    if not k:
        for key, v in KB["checks"].items():
            if key.endswith("*") and check.startswith(key[:-1]):
                k = v
                break
    if not k:
        k = KB["categories"].get(category, KB["categories"]["_default"])
    return k


# ---------------------------------------------------------------- load data
base = read_csv(os.path.join(OUT, "findings.csv"))
timeline = read_csv(os.path.join(OUT, "timeline.csv"))
sysinfo = u""
for name in ("system.txt",):
    p = os.path.join(OUT, "raw", name)
    if os.path.exists(p):
        with io.open(p, "r", encoding="utf-8", errors="replace") as fh:
            sysinfo = fh.read()[:6000]


def sysval(label):
    m = re.search(r"^" + re.escape(label) + r":\s*(.+)$", sysinfo, re.M)
    return m.group(1).strip() if m else u""


host = sysval("Host").split()[0] if sysval("Host") else os.path.basename(OUT)
osname = sysval("OS") or u""
if not osname:
    m = re.search(r'PRETTY_NAME="([^"]+)"', sysinfo)
    osname = m.group(1) if m else u""
run_utc = sysval("Run (UTC)")
window = sysval("Window days")
admin = sysval("Root") or sysval("Admin")

findings = []
seen = set()
for r in base:
    sev = (r.get("severity") or "INFO").upper()
    key = (sev, r.get("check", ""), r.get("detail", ""))
    if key in seen:
        continue
    seen.add(key)
    k = kb_for(r.get("check", ""), r.get("category", ""))
    findings.append({
        "severity": sev, "category": r.get("category", ""), "check": r.get("check", ""),
        "detail": r.get("detail", ""), "evidence": r.get("evidence", ""),
        "tactic": k.get("tactic", "Context"), "technique": k.get("technique", ""),
        "basis": "IOC match" if r.get("check", "").startswith("Known IOC") else k.get("basis", "Behaviour"),
        "reasoning": k.get("why", ""), "recommendation": k.get("action", ""),
    })
findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), 0 if f["basis"] == "IOC match" else 1,
                             TACTICS.index(f["tactic"]) if f["tactic"] in TACTICS else 99, f["check"]))
for i, f in enumerate(findings, 1):
    f["id"] = "F-%03d" % i

cnt = dict((s, sum(1 for f in findings if f["severity"] == s)) for s in SEV_ORDER)
ioc_hits = [f for f in findings if f["basis"] == "IOC match"]
if ioc_hits or cnt["HIGH"]:
    verdict = u"Compromise indicators found: treat as an active incident"
    if ioc_hits:
        verdict = u"Known attacker indicators found: treat as compromised"
    vsev = "HIGH"
elif cnt["MEDIUM"]:
    verdict, vsev = u"Suspicious activity: analyst review required", "MEDIUM"
else:
    verdict, vsev = u"No strong indicators of compromise found", "INFO"

by_tactic = {}
for f in findings:
    if f["severity"] in ("HIGH", "MEDIUM"):
        by_tactic.setdefault(f["tactic"], []).append(f)

# key themes: distinct HIGH checks with counts
themes = []
tmp = {}
for f in findings:
    if f["severity"] == "HIGH":
        tmp.setdefault(f["check"], []).append(f)
for chk, lst in sorted(tmp.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    themes.append((chk, len(lst), lst[0]))

# recommended actions, de-duplicated, in severity order
actions = []
for f in findings:
    if f["severity"] in ("HIGH", "MEDIUM") and f["recommendation"] and f["recommendation"] not in actions:
        actions.append(f["recommendation"])
general = KB.get("next_steps", {}).get(vsev, [])


MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
def norm_time(s):
    """Return an ISO 8601 UTC string where the input format and offset are known, else the input trimmed."""
    s = (s or u"").strip()
    m = re.match(r"(\d{1,2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2})(?::(\d{2}))?(?: ([+-])(\d{2})(\d{2}))?", s)
    if m and m.group(2) in MONTHS:
        d = datetime.datetime(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6) or 0))
        if m.group(7):
            off = datetime.timedelta(hours=int(m.group(8)), minutes=int(m.group(9)))
            d = d - off if m.group(7) == "+" else d + off
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?", s)
    if m:
        d = datetime.datetime(*[int(m.group(i)) for i in range(1, 7)])
        z = m.group(7)
        if z and z != "Z":
            sign = 1 if z[0] == "+" else -1
            hh, mm = int(z[1:3]), int(z[-2:])
            d = d - sign * datetime.timedelta(hours=hh, minutes=mm)
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    return s
for t in timeline:
    t["time"] = norm_time(t.get("time", ""))
tl_rows = []
for t in timeline:
    tm = t.get("time", "")
    if tm:
        tl_rows.append(t)
tl_rows.sort(key=lambda t: t.get("time", ""))
tl_rows = tl_rows[:400]


# ---------------------------------------------------------------- correlation engine
ID_RE = re.compile(r"(CVE-\d{4}-\d{4,7}|Tomcat-Manager|Redis-write|ProxyShell-ProxyNotShell)")
ALIAS = {  # check -> (id, role)
    "GeoServer vulnerable to CVE-2024-36401": ("CVE-2024-36401", "vuln"),
    "GeoServer remote code execution attempts (CVE-2024-36401)": ("CVE-2024-36401", "exploit"),
    "Weak Tomcat Manager credentials": ("Tomcat-Manager", "vuln"),
    "Tomcat Manager account enabled": ("Tomcat-Manager", "vuln"),
    "Tomcat Manager deployment requests": ("Tomcat-Manager", "exploit"),
    "pkexec vulnerable to PwnKit (CVE-2021-4034)": ("CVE-2021-4034", "vuln"),
    "PwnKit exploitation artefact": ("CVE-2021-4034", "exploit"),
    "PwnKit exploitation attempt in logs": ("CVE-2021-4034", "exploit"),
    "SQL sa login enabled": ("MSSQL-abuse", "vuln"),
    "SQL Server OS command execution currently enabled": ("MSSQL-abuse", "vuln"),
    "SQL Server brute force or password spraying": ("MSSQL-abuse", "exploit"),
    "SQL Server command execution feature enabled": ("MSSQL-abuse", "exploit"),
    "Weak Tomcat Manager credentials ": ("Tomcat-Manager", "vuln"),
}
POST_TACTICS = ("Persistence", "Execution", "Privilege escalation", "Command and control", "Credential access", "Lateral movement", "Collection", "Exfiltration", "Impact", "Defense evasion")
chains = {}
for f in findings:
    role, ids = None, []
    if f["check"] in ALIAS:
        i, role = ALIAS[f["check"]]
        ids = [i]
    elif f["check"].startswith("Vulnerable software"):
        role, ids = "vuln", ID_RE.findall(f["check"]) or [f["check"].split("(")[-1].rstrip(")")]
    elif f["check"].startswith("Exploitation attempts"):
        role, ids = "exploit", ID_RE.findall(f["check"]) or [f["check"].split("(")[-1].rstrip(")")]
    for i in ids:
        c = chains.setdefault(i, {"id": i, "product": "", "vuln": [], "exploit": []})
        c[role].append(f)
        if not c["product"]:
            m = re.match(r"(?:Vulnerable software|Exploitation attempts): (.+?) \(", f["check"])
            c["product"] = m.group(1) if m else f["check"]
post = [f for f in findings if f["severity"] == "HIGH" and f["tactic"] in POST_TACTICS]
webshell = [f for f in findings if f["severity"] == "HIGH" and re.search(r"web shell|Web shell|Script file (inside|in) upload|spawned shell|webshell", f["check"])]
def success(fs):
    for f in fs:
        m = re.search(r"\((\d+) answered 2xx/5xx\)", f["detail"])
        if m and int(m.group(1)) > 0:
            return True
        if "artefact" in f["check"] or "Redis RDB header" in f["detail"] or "feature enabled" in f["check"]:
            return True
    return False
for c in chains.values():
    if c["exploit"] and (ioc_hits or webshell) and (c["vuln"] or success(c["exploit"])):
        c["outcome"], c["conf"] = "Exploited: attempts plus follow-on compromise evidence", "High"
    elif c["exploit"] and c["vuln"] and success(c["exploit"]):
        c["outcome"], c["conf"] = "Likely exploited: vulnerable and attempts received success responses", "Medium-High"
    elif c["exploit"] and c["vuln"]:
        c["outcome"], c["conf"] = "Attempted against a vulnerable component", "Medium"
    elif c["exploit"]:
        c["outcome"], c["conf"] = "Attempted; host not detected as vulnerable (verify version)", "Low-Medium"
    else:
        c["outcome"], c["conf"] = "Exposed; no attempt seen in available logs", "Exposure"
chain_list = sorted(chains.values(), key=lambda c: ({"High": 0, "Medium-High": 1, "Medium": 2, "Low-Medium": 3}.get(c["conf"], 4), c["id"]))

def tl_first(keyword_re):
    best = None
    for t in timeline:
        if re.search(keyword_re, t.get("event", "") + " " + t.get("detail", ""), re.I) and t.get("time"):
            if best is None or t["time"] < best["time"]:
                best = t
    return best
ia = []
for c in chain_list:
    if c["exploit"]:
        t = tl_first(re.escape(c["id"]) + "|" + re.escape(c["product"][:20]))
        ia.append((t["time"] if t else "zzzz", "Exploitation of %s (%s)" % (c["product"], c["id"]), c["conf"]))
for chk in ("Brute force followed by successful logon", "SSH logon from public IP", "Logon from public IP", "RDP connection from public IP", "Logins from overlay VPN (100.64.0.0/10) addresses", "Weak Tomcat Manager credentials", "Machine-speed request bursts in web logs", "Known IOC: attacker IP or domain in logs", "Known IOC: attacker IP, domain or URI in logs"):
    if any(f["check"] == chk for f in findings):
        rx = {"Machine-speed request bursts in web logs": r"machine-speed burst", "Known IOC: attacker IP or domain in logs": r"attacker-infrastructure",
              "Known IOC: attacker IP, domain or URI in logs": r"indicator line", "Weak Tomcat Manager credentials": r"Tomcat-Manager|Tomcat Manager"}.get(chk)
        t = tl_first(rx) if rx else None
        ia.append((t["time"] if t else "zzzz", chk, "Medium"))
ia.sort(key=lambda x: x[0])
logged = [t for t in tl_rows if t.get("source") not in ("filesystem", "process") and re.match(r"\d{4}-", t.get("time", ""))]
first_evt = logged[0] if logged else None

narr = []
for t in TACTICS:
    lst = [f for f in findings if f["tactic"] == t and f["severity"] in ("HIGH", "MEDIUM")]
    if not lst:
        continue
    names = []
    for f in sorted(lst, key=lambda f: SEV_ORDER[f["severity"]]):
        if f["check"] not in names:
            names.append(f["check"])
    narr.append((t, len(lst), names[:3], any(f["severity"] == "HIGH" for f in lst)))

def inv(pred):
    out, seen2 = [], set()
    for f in findings:
        if f["severity"] in ("HIGH", "MEDIUM") and pred(f) and f["detail"] not in seen2:
            seen2.add(f["detail"]); out.append(f)
    return out
inv_persist = inv(lambda f: f["tactic"] == "Persistence" or re.search(r"backdoor|Hidden|hidden|web shell|Web shell|dropper|socket", f["check"]))
inv_ai = inv(lambda f: re.search(r"AI |ARTEX|MCP|Offensive AI|agent|Machine-speed|tool user agent|Operator proof", f["check"]))
inv_creds = inv(lambda f: f["tactic"] == "Credential access" or re.search(r"API key|credentials|shadow|Credential", f["check"] + f["detail"]))

score = 0
score += 50 if ioc_hits else 0
score += min(30, 3 * cnt["HIGH"])
score += min(10, cnt["MEDIUM"])
score += min(20, 10 * sum(1 for c in chain_list if c["conf"] in ("High", "Medium-High")))
score = min(100, score)
level = "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 30 else "Low"
corr_rows = [{"id": c["id"], "product": c["product"], "vulnerable": "yes" if c["vuln"] else "not detected",
              "attempts": str(len(c["exploit"])), "outcome": c["outcome"], "confidence": c["conf"],
              "evidence": "; ".join(sorted(set(f["evidence"] for f in c["vuln"] + c["exploit"] if f["evidence"])))[:300]} for c in chain_list]

# ---------------------------------------------------------------- incident threads (entity correlation)
# Findings that concern the same artefact, campaign marker, account or address are joined into one thread, so one
# implant reported by six checks appears once, with the checks as corroboration. Threads are then placed in time.
TEMP_ROOTS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/mnt/", "/media/", "/root/", "/srv/", "/opt/")
PATH_RE = re.compile(r"(?<![\w.])(/(?:[\w.@+~-]+/)*[\w.@+~-]+)")
GENERIC_PATHS = re.compile(r"^/(etc/(passwd|shadow|group|gshadow)|proc|sys|dev/null)$")
SYSTEM_PATHS = re.compile(r"^/(usr/)?(s?bin|lib(32|64|exec)?)/|^/etc/(resolv\.conf|pam\.d)$|^/(bin|usr)$")
def entity_keys(f):
    keys = set()
    d = f["detail"]
    for host_ in re.findall(r"[a-z][a-z0-9+.-]*://([^/\s:]+)", d):
        keys.add("url:" + host_.lower())
    d = re.sub(r"[a-z][a-z0-9+.-]*://\S+", " ", d)
    d = re.split(r" contains: ", d)[0]
    d = re.sub(r"\b(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|PROPFIND) +/\S*", " ", d)
    for p in PATH_RE.findall(d):
        if p.startswith(("/proc/", "/sys/", "/dev/null")) or len(p) < 4 or p.count("/") == 1 and p in ("/etc", "/var", "/tmp", "/usr", "/opt", "/srv", "/home", "/root", "/mnt", "/media", "/dev", "/run", "/boot", "/lib", "/bin", "/sbin"):
            continue
        if GENERIC_PATHS.match(p):
            keys.add("accounts")
            continue
        if SYSTEM_PATHS.match(p) and not re.search(r"^Known IOC|differs from its package|binary changed|ELF program|Hidden executable", f["check"]):
            continue
        parts = p.strip("/").split("/")
        root = "/" + parts[0] + "/"
        if root in TEMP_ROOTS or p.startswith(("/var/tmp/", "/run/shm/")):
            depth = 3 if p.startswith(("/var/tmp/", "/run/shm/")) else 2
            keys.add("path:" + "/" + "/".join(parts[:depth]) if len(parts) > depth else "path:" + p)
        else:
            keys.add("path:" + p)
    for h in re.findall(r"\b[0-9a-f]{64}\b", d):
        keys.add("sha:" + h)
    for pid in re.findall(r"\b(?:PID|pid=?)\s*(\d{2,7})\b", d):
        keys.add("pid:" + pid)
    for m in re.findall(r"Campaign marker '([^']+)'", d):
        keys.add("marker:" + m.lower())
    if f["category"] == "Impact" or re.search(r"^Account (database|changed)|^Administrator|^Password changed|UID 0|no login shell|account (locked|expired)|nologin|Proxmox users", f["check"]):
        keys.add("accounts")
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", d):
        if not ip.startswith(("127.", "0.")) and f["check"] not in ("Custom hosts file entry", "IP target list in working folder"):
            keys.add("ip:" + ip)
    return keys

parent = {}
def find(x):
    while parent.setdefault(x, x) != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x
def union(a, b):
    ra, rb = find(a), find(b)
    if ra != rb:
        parent[rb] = ra
fkeys = {}
for f in findings:
    if f["severity"] == "INFO" or f["tactic"] == "Context":
        continue
    ks = entity_keys(f)
    fkeys[f["id"]] = ks
    union("f:" + f["id"], "f:" + f["id"])
    for k in ks:
        union("f:" + f["id"], k)
# A folder and the files inside it belong together
pkeys = sorted(set(k for ks in fkeys.values() for k in ks if k.startswith("path:")))
for i, a in enumerate(pkeys):
    for b in pkeys[i + 1:]:
        if b.startswith(a + "/") and a.count("/") >= 2:
            union(a, b)
groups = {}
for f in findings:
    if f["id"] in fkeys:
        groups.setdefault(find("f:" + f["id"]), []).append(f)

def tl_times(paths):
    ts = []
    for t in tl_rows:
        tt = norm_time(t.get("time", "")) if t.get("time") else ""
        if not re.match(r"\d{4}-", tt or ""):
            continue
        txt = t.get("event", "") + " " + t.get("detail", "")
        if any(p in txt for p in paths):
            ts.append(tt)
    return ts

threads = []
for root, fs in groups.items():
    keys = set()
    for f in fs:
        keys |= fkeys[f["id"]]
    paths = sorted(k[5:] for k in keys if k.startswith("path:"))
    markers = sorted(k[7:] for k in keys if k.startswith("marker:"))
    checks = []
    for f in sorted(fs, key=lambda f: SEV_ORDER[f["severity"]]):
        if f["check"] not in checks:
            checks.append(f["check"])
    bases = set(f["basis"] for f in fs)
    sev = min((f["severity"] for f in fs), key=lambda s: SEV_ORDER[s])
    running = any(re.search(r"[Pp]rocess|running", f["check"]) for f in fs)
    if ("IOC match" in bases and len(checks) >= 2) or (sev == "HIGH" and len(checks) >= 3):
        conf = "High"
    elif len(checks) >= 2 or "IOC match" in bases:
        conf = "Medium"
    else:
        conf = "Low (one check only)"
    if markers:
        title = u"Campaign marker '%s' (%d path(s))" % ("', '".join(markers), len(paths))
    elif "accounts" in keys and not paths:
        title = u"Account changes and administrator lockout"
    elif "accounts" in keys:
        title = u"Account changes and related files"
    elif paths:
        common = os.path.commonprefix(paths)
        common = common if common in paths else common.rsplit("/", 1)[0]
        if len(paths) == 1:
            title = u"Artefact %s" % paths[0]
        elif common.count("/") >= 2:
            title = u"Artefact %s/ (%d paths)" % (common.rstrip("/"), len(paths))
        else:
            title = u"Artefacts %s and %d related path(s)" % (paths[0], len(paths) - 1)
    else:
        ips = sorted(k[3:] for k in keys if k.startswith("ip:"))
        title = u"Activity involving %s" % (", ".join(ips[:3]) if ips else checks[0])
    ts = tl_times(paths) if paths else []
    for f in fs:
        for m in re.findall(r"(?:mtime[ =]|modified |changed )(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?)", f["detail"]):
            ts.append(norm_time(m))
    ts = sorted(t for t in ts if t)
    threads.append({"title": title, "severity": sev, "confidence": conf, "findings": fs, "checks": checks, "paths": paths,
                    "running": running, "first": ts[0] if ts else "", "last": ts[-1] if ts else "",
                    "ids": [f["id"] for f in fs], "ioc": "IOC match" in bases})
CONF_ORDER = {"High": 0, "Medium": 1}
threads.sort(key=lambda t: (CONF_ORDER.get(t["confidence"], 2), SEV_ORDER[t["severity"]], t["first"] or "9999"))
for i, t in enumerate(threads, 1):
    t["tid"] = "T-%02d" % i
    for f in t["findings"]:
        f["thread"] = t["tid"]
strong = [t for t in threads if t["confidence"] != "Low (one check only)"]
weak = [t for t in threads if t["confidence"] == "Low (one check only)"]

def thread_text(t):
    s = u"%d finding(s) from %d independent check(s): %s." % (len(t["findings"]), len(t["checks"]), u"; ".join(t["checks"][:6]))
    if t["running"]:
        s += u" A process from this artefact was running at collection time."
    if t["first"]:
        s += u" Observed %s%s." % (t["first"], (u" to " + t["last"]) if t["last"] and t["last"] != t["first"] else u"")
    if t.get("backdated"):
        s += u" Some file times predate the look-back window: back-dated (timestomped) or copied with original times."
    return s

# Local time for the story (the time zone recorded by the host script)
m = re.search(r"Time zone: [^(]*\(([+-]\d{2}), ([+-]\d{2})(\d{2})\)", sysinfo)
TZOFF = (int(m.group(2)) * 60 + (1 if m.group(2)[0] != "-" else -1) * int(m.group(3))) if m else 0
def local(ts):
    try:
        import datetime as _dt
        d = _dt.datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S") + _dt.timedelta(minutes=TZOFF)
        return d.strftime("%Y-%m-%d %H:%M") + (u" (UTC%+03d:%02d)" % (TZOFF // 60, abs(TZOFF) % 60) if TZOFF else u" UTC")
    except Exception:
        return ts
episodes = []
import datetime as _dt2
def _p(ts):
    try:
        return _dt2.datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")
    except Exception:
        return None
# Place each thread at the start of its activity inside the look-back window. Times before the window are usually
# copied or back-dated file times (timestomping) and would stretch an episode over years, so they are not used here.
try:
    _r = re.sub(r"[^0-9]", "", run_utc or "")[:14]
    _since = _dt2.datetime.strptime(_r, "%Y%m%d%H%M%S") - _dt2.timedelta(days=int(window or 30))
except Exception:
    _since = None
for t in threads:
    inw = [x for x in ([t["first"], t["last"]] + []) if _p(x) and (_since is None or _p(x) >= _since)]
    t["anchor"] = min(inw) if inw else ""
    t["anchor_end"] = max(inw) if inw else ""
    t["backdated"] = bool(t["first"] and _since and _p(t["first"]) and _p(t["first"]) < _since)
for t in sorted([t for t in strong if t["anchor"]], key=lambda t: t["anchor"]):
    if episodes and (_p(t["anchor"]) - _p(episodes[-1]["last"])).total_seconds() <= 6 * 3600:
        episodes[-1]["threads"].append(t)
        episodes[-1]["last"] = max(episodes[-1]["last"], t["anchor_end"])
    else:
        episodes.append({"first": t["anchor"], "last": t["anchor_end"], "threads": [t]})
hyper = [f for f in base if f.get("check") == "Host is a Proxmox VE hypervisor"]

# ---------------------------------------------------------------- CSV
hdr = ["id", "severity", "basis", "tactic", "technique", "category", "check", "detail", "evidence", "reasoning", "recommendation", "thread"]
write_csv(os.path.join(OUT, "findings.csv"), hdr, findings)
write_csv(os.path.join(OUT, "timeline.csv"), ["time", "source", "event", "detail"], tl_rows)
write_csv(os.path.join(OUT, "threads.csv"), ["thread", "title", "severity", "confidence", "first", "last", "findings", "checks", "paths"],
          [{"thread": t["tid"], "title": t["title"], "severity": t["severity"], "confidence": t["confidence"], "first": t["first"], "last": t["last"],
            "findings": " ".join(t["ids"]), "checks": "; ".join(t["checks"]), "paths": "; ".join(t["paths"][:30])} for t in threads])
write_csv(os.path.join(OUT, "correlation.csv"), ["id", "product", "vulnerable", "attempts", "outcome", "confidence", "evidence"], corr_rows)

# ---------------------------------------------------------------- TXT
L = []
L.append(u"HOST COMPROMISE ASSESSMENT REPORT  (HCA v%s)" % VERSION)
L.append(u"Host: %s   OS: %s" % (host, osname))
L.append(u"Collected (UTC): %s   Look-back window: %s days   Privileged run: %s" % (run_utc, window, admin))
L.append(u"VERDICT: %s" % verdict)
L.append(u"Findings: HIGH %d  MEDIUM %d  LOW %d  INFO %d   (IOC matches: %d)" % (cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["INFO"], len(ioc_hits)))
L.append(u"Risk score: %d/100 (%s)" % (score, level))
L.append(u"")
L.append(u"CORRELATED ASSESSMENT")
for t, n, names, hot in narr:
    L.append(u"  %s (%d): %s" % (t, n, u"; ".join(names)))
if ia:
    L.append(u"  Probable initial access: " + u" | ".join(u"%s [%s]" % (x[1], x[2]) for x in ia[:3]))
for c in corr_rows:
    L.append(u"  %s %s: vulnerable=%s attempts=%s -> %s" % (c["id"], c["product"], c["vulnerable"], c["attempts"], c["outcome"]))
L.append(u"")
for f in findings:
    L.append(u"%s [%s] %s  (%s; %s %s)" % (f["id"], f["severity"], f["check"], f["basis"], f["tactic"], f["technique"]))
    L.append(u"   Detail:   " + f["detail"])
    L.append(u"   Evidence: " + f["evidence"])
    L.append(u"   Why:      " + f["reasoning"])
    L.append(u"   Action:   " + f["recommendation"])
    L.append(u"")
with io.open(os.path.join(OUT, "report.txt"), "w", encoding="utf-8") as fh:
    fh.write(u"\n".join(L))

# ---------------------------------------------------------------- HTML
def esc(s):
    s = u(s)
    return s.replace(u"&", u"&amp;").replace(u"<", u"&lt;").replace(u">", u"&gt;").replace(u'"', u"&quot;")


H = []
H.append(u"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HCA report: %s</title><style>
:root{--hi:#b8211c;--me:#c77d05;--lo:#3366bf;--in:#6b7078;--bd:#d9dde3;--bg:#f6f7f9;--tx:#1b1f24}
*{box-sizing:border-box}body{font-family:"Segoe UI",Roboto,Arial,sans-serif;margin:0;color:var(--tx);background:#fff;font-size:14px;line-height:1.45}
header{background:#14213d;color:#fff;padding:22px 32px}header h1{margin:0 0 6px;font-size:22px}header .meta{opacity:.85;font-size:13px}
main{padding:20px 32px;max-width:1400px}h2{font-size:18px;margin:28px 0 10px;border-bottom:2px solid var(--bd);padding-bottom:4px}
.verdict{display:inline-block;padding:10px 16px;border-radius:6px;font-weight:700;font-size:16px;margin:4px 0 12px}
.v-HIGH{background:#fde2e1;color:var(--hi)}.v-MEDIUM{background:#fff1d6;color:#8a5600}.v-INFO{background:#e9f6ec;color:#1d6b33}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid var(--bd);border-radius:8px;padding:10px 16px;min-width:120px;background:var(--bg)}
.card b{display:block;font-size:24px}.c-HIGH b{color:var(--hi)}.c-MEDIUM b{color:var(--me)}.c-LOW b{color:var(--lo)}.c-INFO b{color:var(--in)}
table{border-collapse:collapse;width:100%%;font-size:13px}th,td{border:1px solid var(--bd);padding:6px 8px;text-align:left;vertical-align:top}th{background:var(--bg)}
.sev{font-weight:700;color:#fff;border-radius:4px;padding:1px 7px;font-size:12px;white-space:nowrap}.s-HIGH{background:var(--hi)}.s-MEDIUM{background:var(--me)}.s-LOW{background:var(--lo)}.s-INFO{background:var(--in)}
.basis{font-size:11px;border:1px solid var(--bd);border-radius:4px;padding:1px 6px;margin-left:6px}.ioc{background:#14213d;color:#fff;border-color:#14213d}
.f{border:1px solid var(--bd);border-left:6px solid var(--in);border-radius:6px;margin:10px 0;padding:10px 14px}.f.HIGH{border-left-color:var(--hi)}.f.MEDIUM{border-left-color:var(--me)}.f.LOW{border-left-color:var(--lo)}
.f h3{margin:0 0 6px;font-size:15px}.f dl{display:grid;grid-template-columns:150px 1fr;gap:4px 12px;margin:6px 0 0}.f dt{color:#555;font-weight:600}.f dd{margin:0;word-break:break-word}
.mono{font-family:Consolas,Menlo,monospace;font-size:12px}.toolbar{position:sticky;top:0;background:#fff;padding:8px 0;border-bottom:1px solid var(--bd);z-index:2}
.toolbar button{border:1px solid var(--bd);background:var(--bg);border-radius:4px;padding:4px 10px;margin-right:4px;cursor:pointer}.toolbar button.on{background:#14213d;color:#fff}
.toolbar input{padding:5px 8px;border:1px solid var(--bd);border-radius:4px;width:280px}
.chain{display:flex;flex-wrap:wrap;gap:8px}.step{border:1px solid var(--bd);border-radius:6px;padding:8px 10px;min-width:170px;max-width:260px;background:var(--bg)}.step.hot{border-color:var(--hi);background:#fff5f4}
.step b{display:block;font-size:13px}.step small{color:#555}footer{color:#666;font-size:12px;padding:20px 32px}
@media print{.toolbar{display:none}.f{break-inside:avoid}}
</style></head><body>""" % esc(host))
H.append(u"<header><h1>Host Compromise Assessment Report</h1><div class='meta'>Host <b>%s</b> &middot; %s &middot; collected %s UTC &middot; window %s days &middot; privileged run: %s &middot; HCA v%s</div></header><main>"
         % (esc(host), esc(osname), esc(run_utc), esc(window), esc(admin), esc(VERSION)))
H.append(u"<h2>1. Verdict</h2><div class='verdict v-%s'>%s</div>" % (vsev, esc(verdict)))
H.append(u"<div class='cards'>")
for s in ("HIGH", "MEDIUM", "LOW", "INFO"):
    H.append(u"<div class='card c-%s'><b>%d</b>%s</div>" % (s, cnt[s], s.title()))
H.append(u"<div class='card'><b>%d</b>IOC matches</div><div class='card'><b>%d</b>Timeline events</div></div>" % (len(ioc_hits), len(tl_rows)))
if hyper:
    H.append(u"<p><b>Hypervisor.</b> %s</p>" % esc(hyper[0].get("detail", "")))
if episodes:
    H.append(u"<h2>What happened, in order</h2><p>Threads with corroborating evidence, grouped into episodes of activity (a gap of more than six hours starts a new episode). Times are host local time.</p><ol>")
    for e in episodes:
        H.append(u"<li><b>%s to %s</b><ul>" % (esc(local(e["first"])), esc(local(e["last"]))))
        for t in e["threads"]:
            H.append(u"<li><span class='sev s-%s'>%s</span> <b>%s</b> %s: %s</li>" % (t["severity"], t["severity"], t["tid"], esc(t["title"]), esc(u"; ".join(t["checks"][:4]))))
        H.append(u"</ul></li>")
    H.append(u"</ol>")
H.append(u"<h2>Incident threads (correlated findings)</h2><p>Findings about the same file, folder, process, campaign marker, account or address are joined into one thread. Confidence rises with the number of independent checks that agree. Single-check threads are listed separately below as unconfirmed observations.</p>")
H.append(u"<table><tr><th>Thread</th><th>What</th><th>Severity</th><th>Confidence</th><th>Corroborating evidence</th><th>Findings</th></tr>")
for t in strong:
    H.append(u"<tr><td>%s</td><td><b>%s</b>%s</td><td><span class='sev s-%s'>%s</span></td><td>%s</td><td>%s</td><td class='mono'>%s</td></tr>" % (
        t["tid"], esc(t["title"]), (u"<br><span class='mono'>%s</span>" % esc(u", ".join(t["paths"][:6]))) if t["paths"] else u"",
        t["severity"], t["severity"], esc(t["confidence"]), esc(thread_text(t)), esc(u" ".join(t["ids"]))))
H.append(u"</table>")
if weak:
    H.append(u"<h3>Unconfirmed observations (%d, one check each)</h3><p>Each rests on a single check with no other evidence pointing at the same artefact. Review them, but do not treat them as proof.</p><ul>" % len(weak))
    for t in weak[:80]:
        f = t["findings"][0]
        H.append(u"<li><span class='sev s-%s'>%s</span> %s %s: <span class='mono'>%s</span></li>" % (f["severity"], f["severity"], f["id"], esc(f["check"]), esc(f["detail"][:200])))
    H.append(u"</ul>")
H.append(u"<h2>Correlated assessment</h2><div class='cards'><div class='card c-HIGH'><b>%d/100</b>Risk score: %s</div>" % (score, esc(level)))
if first_evt:
    H.append(u"<div class='card'><b style='font-size:14px'>%s</b>Earliest logged attacker activity</div>" % esc(first_evt.get("time")))
H.append(u"</div><h3>How the intrusion fits together</h3><table><tr><th>Stage (ATT&amp;CK tactic)</th><th>Findings</th><th>Main evidence</th></tr>")
for t, n, names, hot in narr:
    H.append(u"<tr><td>%s%s</td><td>%d</td><td>%s</td></tr>" % (u"<span class='sev s-HIGH'>HIGH</span> " if hot else u"", esc(t), n, esc(u"; ".join(names))))
H.append(u"</table>")
if ia:
    H.append(u"<h3>Probable initial access</h3><ol>")
    for x in ia[:4]:
        H.append(u"<li>%s <small>(confidence: %s%s)</small></li>" % (esc(x[1]), esc(x[2]), (u", first seen " + esc(x[0])) if x[0] != "zzzz" else u""))
    H.append(u"</ol>")
if corr_rows:
    H.append(u"<h3>Vulnerabilities and exploitation</h3><table><tr><th>Weakness</th><th>Component</th><th>Vulnerable</th><th>Attempts</th><th>Assessment</th><th>Confidence</th></tr>")
    for c in corr_rows:
        H.append(u"<tr><td class='mono'>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % tuple(esc(c[k]) for k in ("id", "product", "vulnerable", "attempts", "outcome", "confidence")))
    H.append(u"</table>")
for title, lst in ((u"Persistence and backdoor inventory", inv_persist), (u"AI-assisted attack indicators", inv_ai), (u"Credentials and secrets at risk", inv_creds)):
    if lst:
        H.append(u"<h3>%s (%d)</h3><ul>" % (title, len(lst)))
        for f in lst[:40]:
            H.append(u"<li><span class='sev s-%s'>%s</span> %s: <span class='mono'>%s</span></li>" % (f["severity"], f["severity"], esc(f["check"]), esc(f["detail"][:220])))
        H.append(u"</ul>")

if themes:
    H.append(u"<h2>2. Key findings</h2><table><tr><th>Finding</th><th>Count</th><th>ATT&amp;CK</th><th>Why it matters</th></tr>")
    for chk, n, f in themes[:25]:
        H.append(u"<tr><td><span class='sev s-HIGH'>HIGH</span> %s</td><td>%d</td><td>%s<br><span class='mono'>%s</span></td><td>%s</td></tr>" % (esc(chk), n, esc(f["tactic"]), esc(f["technique"]), esc(f["reasoning"])))
    H.append(u"</table>")
H.append(u"<h2>3. Attack chain view (HIGH and MEDIUM findings by ATT&amp;CK tactic)</h2><div class='chain'>")
for t in TACTICS:
    lst = by_tactic.get(t, [])
    if not lst:
        continue
    hot = any(x["severity"] == "HIGH" for x in lst)
    names = sorted(set(x["check"] for x in lst))
    H.append(u"<div class='step %s'><b>%s</b><small>%d finding(s)</small><br>%s</div>" % ("hot" if hot else "", esc(t), len(lst), u"<br>".join(u"&bull; " + esc(n) for n in names[:6])))
H.append(u"</div>")
if ioc_hits:
    H.append(u"<h2>4. Indicator (IOC) matches</h2><table><tr><th>ID</th><th>Match type</th><th>Detail</th><th>Evidence</th></tr>")
    for f in ioc_hits:
        H.append(u"<tr><td>%s</td><td>%s</td><td class='mono'>%s</td><td class='mono'>%s</td></tr>" % (f["id"], esc(f["check"].replace("Known IOC: ", "")), esc(f["detail"]), esc(f["evidence"])))
    H.append(u"</table>")
H.append(u"<h2>5. Detailed findings</h2><div class='toolbar'>")
for s in ("ALL", "HIGH", "MEDIUM", "LOW", "INFO"):
    H.append(u"<button data-s='%s' class='%s'>%s</button>" % (s, "on" if s == "ALL" else "", s.title()))
H.append(u"<input id='q' placeholder='Search findings (path, IP, technique...)'></div><div id='fl'>")
for f in findings:
    H.append(u"<div class='f %s' data-s='%s'><h3><span class='sev s-%s'>%s</span> %s &nbsp;%s<span class='basis %s'>%s</span></h3><dl>"
             % (f["severity"], f["severity"], f["severity"], f["severity"], f["id"], esc(f["check"]), "ioc" if f["basis"] == "IOC match" else "", esc(f["basis"])))
    H.append(u"<dt>ATT&amp;CK</dt><dd>%s &middot; <span class='mono'>%s</span></dd>" % (esc(f["tactic"]), esc(f["technique"])))
    if f.get("thread"):
        H.append(u"<dt>Thread</dt><dd>%s</dd>" % esc(f["thread"]))
    H.append(u"<dt>What was found</dt><dd class='mono'>%s</dd>" % esc(f["detail"]))
    H.append(u"<dt>Evidence</dt><dd class='mono'>%s</dd>" % esc(f["evidence"]))
    H.append(u"<dt>Why it matters</dt><dd>%s</dd>" % esc(f["reasoning"]))
    H.append(u"<dt>Recommended action</dt><dd>%s</dd></dl></div>" % esc(f["recommendation"]))
H.append(u"</div>")
if tl_rows:
    H.append(u"<h2>6. Timeline of notable events</h2><table><tr><th>Time</th><th>Source</th><th>Event</th><th>Detail</th></tr>")
    for t in tl_rows:
        H.append(u"<tr><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td class='mono'>%s</td></tr>" % (esc(t.get("time")), esc(t.get("source")), esc(t.get("event")), esc(t.get("detail"))))
    H.append(u"</table>")
H.append(u"<h2>7. Recommended next steps</h2><ol>")
for a in general + actions[:30]:
    H.append(u"<li>%s</li>" % esc(a))
H.append(u"</ol><h2>8. Scope, method and limits</h2><p>%s</p><pre class='mono' style='white-space:pre-wrap;background:#f6f7f9;padding:10px;border:1px solid #d9dde3'>%s</pre></main>"
         % (esc(KB.get("method", "")), esc(sysinfo[:3000])))
H.append(u"<footer>Generated by Host Compromise Assessment v%s. A finding is an indicator for review; a clean result cannot rule out kernel or firmware-level implants.</footer>" % esc(VERSION))
H.append(u"""<script>
var bs=document.querySelectorAll('.toolbar button'),q=document.getElementById('q'),cur='ALL';
function ap(){var t=q.value.toLowerCase();document.querySelectorAll('#fl .f').forEach(function(e){var ok=(cur=='ALL'||e.dataset.s==cur)&&(!t||e.textContent.toLowerCase().indexOf(t)>=0);e.style.display=ok?'':'none';});}
bs.forEach(function(b){b.onclick=function(){bs.forEach(function(x){x.classList.remove('on')});b.classList.add('on');cur=b.dataset.s;ap();};});q.oninput=ap;
</script></body></html>""")
with io.open(os.path.join(OUT, "report.html"), "w", encoding="utf-8") as fh:
    fh.write(u"\n".join(H))

# ---------------------------------------------------------------- PDF (minimal writer, base-14 fonts)
HW = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + \
     [278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
      778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556,
      556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]


def tw(s, font, size):
    if font == "F3":
        return len(s) * 0.6 * size
    k = 1.06 if font == "F2" else 1.0
    tot = 0
    for ch in s:
        o = ord(ch)
        tot += HW[o - 32] if 32 <= o <= 126 else 556
    return tot * size / 1000.0 * k


def pdfsafe(s):
    s = u(s)
    rep = {u"\u2018": u"'", u"\u2019": u"'", u"\u201c": u'"', u"\u201d": u'"', u"\u2013": u"-", u"\u2014": u"-", u"\u2026": u"...", u"\u00a0": u" ", u"\t": u"    "}
    for a, b in rep.items():
        s = s.replace(a, b)
    out = []
    for ch in s:
        o = ord(ch)
        out.append(ch if (32 <= o <= 126) else (u"?" if o > 255 or o < 32 else ch))
    return u"".join(out)


def wrap(s, font, size, width):
    lines = []
    for para in pdfsafe(s).split(u"\n"):
        words = para.split(u" ")
        line = u""
        for w in words:
            cand = (line + u" " + w) if line else w
            if tw(cand, font, size) <= width:
                line = cand
                continue
            if line:
                lines.append(line)
            while tw(w, font, size) > width:
                cut = max(1, int(len(w) * width / max(tw(w, font, size), 1)))
                while cut > 1 and tw(w[:cut], font, size) > width:
                    cut -= 1
                lines.append(w[:cut])
                w = w[cut:]
            line = w
        lines.append(line)
    return lines


class PDF(object):
    W, H, M = 595.0, 842.0, 42.0

    def __init__(self):
        self.pages = []
        self.cur = None
        self.y = 0

    def esc(self, s):
        return pdfsafe(s).replace(u"\\", u"\\\\").replace(u"(", u"\\(").replace(u")", u"\\)")

    def new_page(self):
        self.cur = []
        self.pages.append(self.cur)
        self.y = self.H - self.M

    def need(self, h):
        if self.cur is None or self.y - h < self.M + 20:
            self.new_page()

    def rect(self, x, y, w, h, rgb):
        self.cur.append(u"%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (rgb[0], rgb[1], rgb[2], x, y, w, h))

    def line(self, x1, y1, x2, y2, rgb=(0.8, 0.8, 0.8), w=0.6):
        self.cur.append(u"%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (rgb[0], rgb[1], rgb[2], w, x1, y1, x2, y2))

    def text(self, x, y, s, font="F1", size=10, rgb=(0.1, 0.12, 0.14)):
        self.cur.append(u"BT %.3f %.3f %.3f rg /%s %.1f Tf %.2f %.2f Td (%s) Tj ET" % (rgb[0], rgb[1], rgb[2], font, size, x, y, self.esc(s)))

    def para(self, s, font="F1", size=9.5, indent=0, rgb=(0.1, 0.12, 0.14), gap=2, width=None):
        width = width or (self.W - 2 * self.M - indent)
        for ln in wrap(s, font, size, width):
            self.need(size + gap)
            self.y -= size + gap
            self.text(self.M + indent, self.y, ln, font, size, rgb)

    def heading(self, s, size=14):
        self.need(size + 22)
        self.y -= size + 12
        self.text(self.M, self.y, s, "F2", size, (0.08, 0.13, 0.24))
        self.y -= 5
        self.line(self.M, self.y, self.W - self.M, self.y, (0.08, 0.13, 0.24), 1)
        self.y -= 4

    def field(self, label, value, mono=False):
        lab_w = 92
        font = "F3" if mono else "F1"
        size = 8.2 if mono else 9
        lines = wrap(value or u"-", font, size, self.W - 2 * self.M - lab_w - 8)
        first = True
        for ln in lines:
            self.need(size + 3)
            self.y -= size + 3
            if first:
                self.text(self.M + 8, self.y, label, "F2", 8.5, (0.3, 0.32, 0.35))
                first = False
            self.text(self.M + 8 + lab_w, self.y, ln, font, size)

    def save(self, path):
        objs = []
        objs.append(u"<< /Type /Catalog /Pages 2 0 R >>")
        n = len(self.pages)
        kids = u" ".join(u"%d 0 R" % (6 + 2 * i) for i in range(n))
        objs.append(u"<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, n))
        objs.append(u"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objs.append(u"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objs.append(u"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        for i, pg in enumerate(self.pages):
            foot = u"BT 0.45 0.45 0.45 rg /F1 7.5 Tf %.2f 22 Td (%s) Tj ET" % (self.M, self.esc(u"HCA v%s  |  %s  |  page %d of %d  |  CONFIDENTIAL: incident response use only" % (VERSION, host, i + 1, n)))
            stream = u"\n".join(pg + [foot])
            data = stream.encode("latin-1", "replace")
            objs.append(u"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>" % (int(self.W), int(self.H), 7 + 2 * i))
            objs.append((u"<< /Length %d >>\nstream\n" % len(data), data, u"\nendstream"))
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offs = []
        for i, o in enumerate(objs):
            offs.append(len(out))
            out += (u"%d 0 obj\n" % (i + 1)).encode("latin-1")
            if isinstance(o, tuple):
                out += o[0].encode("latin-1") + o[1] + o[2].encode("latin-1")
            else:
                out += o.encode("latin-1", "replace")
            out += b"\nendobj\n"
        xref = len(out)
        out += (u"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)).encode("latin-1")
        for o in offs:
            out += (u"%010d 00000 n \n" % o).encode("latin-1")
        out += (u"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)).encode("latin-1")
        with open(path, "wb") as fh:
            fh.write(bytes(out))


pdf = PDF()
pdf.new_page()
pdf.rect(0, pdf.H - 110, pdf.W, 110, (0.08, 0.13, 0.24))
pdf.text(pdf.M, pdf.H - 52, u"Host Compromise Assessment Report", "F2", 20, (1, 1, 1))
pdf.text(pdf.M, pdf.H - 74, u"%s   |   %s" % (host, osname[:70]), "F1", 10.5, (0.9, 0.92, 0.95))
pdf.text(pdf.M, pdf.H - 92, u"Collected %s UTC  |  look-back %s days  |  privileged run: %s  |  HCA v%s" % (run_utc, window, admin, VERSION), "F1", 9, (0.85, 0.87, 0.9))
pdf.y = pdf.H - 130
vr = {"HIGH": (0.99, 0.89, 0.88), "MEDIUM": (1, 0.95, 0.84), "INFO": (0.91, 0.96, 0.92)}[vsev]
pdf.rect(pdf.M, pdf.y - 34, pdf.W - 2 * pdf.M, 34, vr)
pdf.text(pdf.M + 12, pdf.y - 22, u"VERDICT: " + verdict, "F2", 12.5, SEV_RGB.get(vsev, (0.1, 0.4, 0.2)) if vsev != "INFO" else (0.11, 0.42, 0.2))
pdf.y -= 50
x = pdf.M
for s in ("HIGH", "MEDIUM", "LOW", "INFO"):
    pdf.rect(x, pdf.y - 40, 96, 40, SEV_RGB[s])
    pdf.text(x + 10, pdf.y - 22, u"%d" % cnt[s], "F2", 16, (1, 1, 1))
    pdf.text(x + 10, pdf.y - 34, s.title(), "F1", 8.5, (1, 1, 1))
    x += 104
pdf.rect(x, pdf.y - 40, 96, 40, (0.08, 0.13, 0.24))
pdf.text(x + 10, pdf.y - 22, u"%d" % len(ioc_hits), "F2", 16, (1, 1, 1))
pdf.text(x + 10, pdf.y - 34, u"IOC matches", "F1", 8.5, (1, 1, 1))
pdf.y -= 52

pdf.heading(u"1. Summary")
summ = (u"This report covers %d findings from a read-only assessment of %s. " % (len(findings), host))
if ioc_hits:
    summ += u"%d findings match known attacker indicators (file hashes, names, strings, addresses or URIs), which is strong evidence that this host is part of a known intrusion. " % len(ioc_hits)
if cnt["HIGH"]:
    summ += u"%d HIGH findings describe behaviour that is rarely legitimate. " % cnt["HIGH"]
if cnt["MEDIUM"]:
    summ += u"%d MEDIUM findings need checking against change records. " % cnt["MEDIUM"]
summ += u"Each finding below states what was found, the evidence file, why it matters and what to do."
pdf.para(summ, size=9.5)
if hyper:
    pdf.para(u"Hypervisor. " + hyper[0].get("detail", ""), "F1", 9)
if episodes:
    pdf.heading(u"What happened, in order")
    pdf.para(u"Corroborated threads grouped into episodes of activity (a gap of more than six hours starts a new episode). Host local time.", "F1", 8.8, rgb=(0.3, 0.32, 0.35))
    for n, e in enumerate(episodes, 1):
        pdf.para(u"Episode %d: %s to %s" % (n, local(e["first"]), local(e["last"])), "F2", 9.5)
        for t in e["threads"]:
            pdf.para(u"- %s [%s] %s: %s" % (t["tid"], t["severity"], t["title"], u"; ".join(t["checks"][:4])), "F1", 8.8, indent=10, rgb=SEV_RGB.get(t["severity"]) if t["severity"] == "HIGH" else (0.2, 0.22, 0.25))
pdf.heading(u"Incident threads (correlated findings)")
pdf.para(u"Findings about the same file, folder, process, campaign marker, account or address are joined into one thread; confidence rises with the number of independent checks that agree.", "F1", 8.8, rgb=(0.3, 0.32, 0.35))
for t in strong:
    pdf.para(u"%s  [%s, confidence %s]  %s" % (t["tid"], t["severity"], t["confidence"], t["title"]), "F2", 9.3, rgb=SEV_RGB.get(t["severity"]) if t["severity"] != "INFO" else (0.2, 0.2, 0.2))
    if t["paths"]:
        pdf.para(u", ".join(t["paths"][:6]), "F3", 7.8, indent=12)
    pdf.para(thread_text(t) + u" Findings: " + u" ".join(t["ids"]), "F1", 8.6, indent=12)
if weak:
    pdf.para(u"Unconfirmed observations (%d, one check each; review, but not proof):" % len(weak), "F2", 9.3)
    for t in weak[:60]:
        f = t["findings"][0]
        pdf.para(u"- %s [%s] %s: %s" % (f["id"], f["severity"], f["check"], f["detail"][:180]), "F1", 8.4, indent=10)
pdf.heading(u"Correlated assessment")
pdf.para(u"Risk score: %d/100 (%s)%s" % (score, level, (u".  Earliest logged attacker activity: " + first_evt.get("time", "")) if first_evt else u""), "F2", 10.5, rgb=SEV_RGB["HIGH"] if score >= 60 else SEV_RGB["MEDIUM"])
pdf.para(u"How the intrusion fits together, by ATT&CK stage:", "F2", 9.5)
for t, n, names, hot in narr:
    pdf.para(u"%s (%d): %s" % (t, n, u"; ".join(names)), "F1", 8.8, indent=10, rgb=SEV_RGB["HIGH"] if hot else (0.2, 0.22, 0.25))
if ia:
    pdf.para(u"Probable initial access:", "F2", 9.5)
    for x in ia[:4]:
        pdf.para(u"- %s (confidence %s%s)" % (x[1], x[2], (u", first seen " + x[0]) if x[0] != "zzzz" else u""), "F1", 8.8, indent=10)
if corr_rows:
    pdf.para(u"Vulnerabilities and exploitation:", "F2", 9.5)
    for c in corr_rows:
        pdf.para(u"- %s  %s: vulnerable %s, attempts %s -> %s [%s]" % (c["id"], c["product"], c["vulnerable"], c["attempts"], c["outcome"], c["confidence"]), "F1", 8.6, indent=10)
for title, lst in ((u"Persistence and backdoor inventory", inv_persist), (u"AI-assisted attack indicators", inv_ai), (u"Credentials and secrets at risk", inv_creds)):
    if lst:
        pdf.para(u"%s (%d):" % (title, len(lst)), "F2", 9.5)
        for f in lst[:25]:
            pdf.para(u"- [%s] %s: %s" % (f["severity"], f["check"], f["detail"][:200]), "F1", 8.4, indent=10)

if themes:
    pdf.heading(u"2. Key findings")
    for chk, n, f in themes[:20]:
        pdf.para(u"- %s (%d)  [%s, %s]" % (chk, n, f["tactic"], f["technique"]), "F2", 9)
        pdf.para(f["reasoning"], "F1", 8.6, indent=12, rgb=(0.25, 0.27, 0.3))
pdf.heading(u"3. Attack chain view")
for t in TACTICS:
    lst = by_tactic.get(t, [])
    if not lst:
        continue
    hot = any(xx["severity"] == "HIGH" for xx in lst)
    pdf.para(u"%s  (%d)" % (t, len(lst)), "F2", 9.5, rgb=SEV_RGB["HIGH"] if hot else SEV_RGB["MEDIUM"])
    pdf.para(u"; ".join(sorted(set(xx["check"] for xx in lst))[:8]), "F1", 8.6, indent=12)
if ioc_hits:
    pdf.heading(u"4. Indicator (IOC) matches")
    for f in ioc_hits[:120]:
        pdf.para(u"%s  %s" % (f["id"], f["check"].replace(u"Known IOC: ", u"")), "F2", 8.8)
        pdf.para(f["detail"], "F3", 7.8, indent=12)
pdf.heading(u"5. Detailed findings")
for f in findings:
    pdf.need(60)
    pdf.y -= 6
    pdf.rect(pdf.M, pdf.y - 16, pdf.W - 2 * pdf.M, 16, (0.95, 0.96, 0.97))
    pdf.rect(pdf.M, pdf.y - 16, 4, 16, SEV_RGB.get(f["severity"], SEV_RGB["INFO"]))
    title = u"%s  [%s]  %s" % (f["id"], f["severity"], f["check"])
    tl1 = wrap(title, "F2", 9.5, pdf.W - 2 * pdf.M - 20)[0]
    pdf.text(pdf.M + 10, pdf.y - 12, tl1, "F2", 9.5, SEV_RGB.get(f["severity"]) if f["severity"] != "INFO" else (0.2, 0.2, 0.2))
    pdf.y -= 18
    pdf.field(u"Basis", f["basis"])
    pdf.field(u"ATT&CK", u"%s  %s" % (f["tactic"], f["technique"]))
    if f.get("thread"):
        pdf.field(u"Thread", f["thread"])
    pdf.field(u"What was found", f["detail"], mono=True)
    pdf.field(u"Evidence", f["evidence"], mono=True)
    pdf.field(u"Why it matters", f["reasoning"])
    pdf.field(u"Action", f["recommendation"])
if tl_rows:
    pdf.heading(u"6. Timeline of notable events")
    for t in tl_rows[:250]:
        pdf.para(u"%s  %s  %s" % (t.get("time", ""), t.get("event", ""), t.get("detail", "")), "F3", 7.6)
pdf.heading(u"7. Recommended next steps")
for i, a in enumerate(general + actions[:25], 1):
    pdf.para(u"%d. %s" % (i, a), "F1", 9)
pdf.heading(u"8. Scope, method and limits")
pdf.para(KB.get("method", ""), "F1", 9)
pdf.y -= 6
for ln in sysinfo.splitlines()[:40]:
    pdf.para(ln, "F3", 7.6)
pdf.save(os.path.join(OUT, "report.pdf"))
print("reports written: report.pdf, report.html, findings.csv, timeline.csv, report.txt")
