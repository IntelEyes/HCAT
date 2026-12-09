"""Case analysis: correlates host findings, host exports, network logs and file dossiers into
an incident picture: compromised hosts and users, lateral movement, attack paths, timeline,
persistence, initial access, root cause, response plan and forensic record.

Every conclusion carries `why` (the reasoning) and `evidence` (references back to the data), so the
reports can show how each statement was reached. Nothing here contacts the network.
"""
import collections
import csv
import datetime
import ipaddress
import json
import math
import os
import re
import statistics

from .parsers import iso

ADMIN_PORTS = {22: "SSH", 23: "Telnet", 135: "RPC/WMI", 139: "SMB", 445: "SMB", 3389: "RDP", 5985: "WinRM", 5986: "WinRM",
               5900: "VNC", 1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 2375: "Docker API",
               2376: "Docker API", 10250: "Kubelet", 6443: "Kubernetes API", 8080: "Web admin", 8443: "Web admin",
               9200: "Elasticsearch", 27017: "MongoDB", 11211: "Memcached", 5000: "Registry/admin", 873: "rsync", 111: "RPC"}
TUNNEL_PORTS = {41641: "Tailscale/WireGuard", 51820: "WireGuard", 1080: "SOCKS", 9050: "Tor SOCKS", 9001: "Tor relay",
                7000: "frp", 4443: "ngrok/tunnel", 8787: "ARTEX console", 8788: "ARTEX API", 3478: "STUN/DERP relay"}
TUNNEL_DOMAINS = re.compile(r"(tailscale\.(com|io)|ts\.net|ngrok(-free)?\.(io|app)|trycloudflare\.com|loca\.lt|serveo\.net|"
                            r"duckdns\.org|portmap\.io|pinggy\.io|playit\.gg|bore\.pub|zrok\.io)$", re.I)
SUSP_UA = re.compile(r"(python-requests|python-urllib|go-http-client|curl/|wget/|libwww|httpx|aiohttp|okhttp|"
                     r"nuclei|sqlmap|nikto|zgrab|masscan|gobuster|ffuf|dirbuster|artex|hexstrike|pentagi|strix)", re.I)
INTERNAL_DEFAULT = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"]
CGNAT = ipaddress.ip_network("100.64.0.0/10")

TACTIC_ORDER = ["Reconnaissance", "Initial access", "Execution", "Persistence", "Privilege escalation", "Defense evasion",
                "Credential access", "Discovery", "Lateral movement", "Collection", "Command and control", "Exfiltration", "Impact"]
TACTIC_WORDS = [
    ("Impact", r"ransom|encrypt|wipe|miner|xmrig|defac|destroy"),
    ("Exfiltration", r"exfil|upload to|large outbound|bytes out|rclone|megasync"),
    ("Command and control", r"beacon|tunnel|tailscale|socks|\bc2\b|implant|callback|reverse shell|ngrok|cloudflared|frp"),
    ("Lateral movement", r"lateral|psexec|wmiexec|smbexec|logon type (3|10)|type (3|10) |rdp|ssh .*accepted|accepted .*ssh|winrm|pass.the"),
    ("Credential access", r"lsass|mim.katz|shadow|credential|dump|kerberoast|brute|password spray|secretsdump|ai-keys|api key"),
    ("Discovery", r"scan|whoami|enumerat|discovery|nmap|net (user|group)|bloodhound"),
    ("Defense evasion", r"log.clear|cleared|timestomp|history (clear|wipe)|disable.*(defender|av|edr)|hidden|ld_preload|rootkit"),
    ("Privilege escalation", r"sudo|uid 0|privilege|special_priv|setuid|pkexec|polkit|admin group|group_add"),
    ("Persistence", r"cron|systemd|service_install|service install|scheduled task|task_create|authorized_keys|run key|startup|persist|web ?shell deploy"),
    ("Execution", r"web ?shell|command param|exec|process|powershell|cmd\.exe|/bin/sh|bash -c"),
    ("Initial access", r"exploit|cve-|deploy|manager|first exploitation|initial|phish|logon from public|valid account"),
    ("Reconnaissance", r"recon|probe|crawl|fingerprint"),
]


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tparse(s):
    try:
        return datetime.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
    except Exception:
        return None


def classify(text, default=None):
    t = (text or "").lower()
    for tac, rx in TACTIC_WORDS:
        if re.search(rx, t):
            return tac
    return default


def entropy(s):
    if not s:
        return 0.0
    c = collections.Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


IPRX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


class Ctx:
    def __init__(self, store, iocs_path=None, internal=None):
        self.s = store
        nets = internal or json.loads(store.meta("internal_cidrs") or "null") or INTERNAL_DEFAULT
        self.internal = [ipaddress.ip_network(n, strict=False) for n in nets]
        self.hosts = {h["name"]: h for h in store.q("SELECT * FROM hosts")}
        self.ip2host = {}
        for n, h in self.hosts.items():
            for ip in json.loads(h.get("ips") or "[]"):
                self.ip2host.setdefault(ip, n)
        self.ioc = {"ip": set(), "cidr": [], "domain": set(), "sha256": set(), "ua": [], "uri": [], "desc": {}}
        self._load_iocs(iocs_path)

    def _load_iocs(self, path):
        cands = [path] if path else []
        here = os.path.dirname(os.path.abspath(__file__))
        cands += [os.path.join(self.s.case_dir, "iocs.csv"), os.path.join(here, "..", "..", "hca-iocs.csv"), os.path.join(here, "..", "..", "build", "iocs.csv")]
        for p in cands:
            if p and os.path.exists(p):
                with open(p, encoding="utf-8-sig", errors="replace") as fh:
                    for r in csv.DictReader(fh):
                        t, v = (r.get("type") or "").strip().lower(), (r.get("value") or "").strip()
                        if not v:
                            continue
                        self.ioc["desc"][v.lower()] = r.get("description", "")
                        if t == "ip":
                            self.ioc["ip"].add(v)
                        elif t == "cidr":
                            try:
                                self.ioc["cidr"].append(ipaddress.ip_network(v, strict=False))
                            except ValueError:
                                pass
                        elif t == "domain":
                            self.ioc["domain"].add(v.lower())
                        elif t == "sha256":
                            self.ioc["sha256"].add(v.lower())
                        elif t in ("ua", "uri"):
                            try:
                                self.ioc[t].append(re.compile(v, re.I))
                            except re.error:
                                self.ioc[t].append(re.compile(re.escape(v), re.I))
                self.ioc_path = p
                return
        self.ioc_path = None

    def is_ip(self, x):
        try:
            ipaddress.ip_address(x)
            return True
        except Exception:
            return False

    def is_internal(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except Exception:
            return False
        return any(a in n for n in self.internal) or a.is_loopback or a.is_link_local

    def is_ioc_ip(self, ip):
        if ip in self.ioc["ip"]:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except Exception:
            return False
        return any(a in n for n in self.ioc["cidr"])

    def is_ioc_domain(self, d):
        d = (d or "").lower().rstrip(".")
        while d:
            if d in self.ioc["domain"]:
                return True
            if "." not in d:
                return False
            d = d.split(".", 1)[1]
        return False

    def node(self, ip):
        return self.ip2host.get(ip, ip)


# --------------------------------------------------------------------------- host status
def host_status(c):
    out = {}
    for n, h in c.hosts.items():
        v = (h.get("verdict") or "").upper()
        why = []
        ioc, high, med = h.get("ioc") or 0, h.get("high") or 0, h.get("medium") or 0
        if "COMPROMISED" in v or ioc > 0:
            st = "compromised"
            why.append("host verdict '%s' with %d IOC matches" % (h.get("verdict") or "n/a", ioc))
        elif high >= 3 or "LIKELY" in v:
            st = "compromised"
            why.append("%d HIGH findings" % high)
        elif high > 0 or med >= 3:
            st = "suspicious"
            why.append("%d HIGH and %d MEDIUM findings" % (high, med))
        else:
            st = "no evidence"
            why.append("no HIGH findings and fewer than 3 MEDIUM findings")
        out[n] = {"name": n, "status": st, "why": why, "risk": h.get("risk"), "ioc": ioc, "high": high, "medium": med,
                  "os": h.get("os"), "ips": json.loads(h.get("ips") or "[]"), "verdict": h.get("verdict"), "has_host_data": True}
    return out


# --------------------------------------------------------------------------- attacker infrastructure
def attacker_nodes(c):
    att = {}

    def add(ip, why, ev, ts=None):
        if not ip or c.is_internal(ip) or not c.is_ip(ip):
            return
        a = att.setdefault(ip, {"ip": ip, "why": [], "evidence": [], "first": None, "last": None, "ioc": c.is_ioc_ip(ip),
                                "ioc_desc": c.ioc["desc"].get(ip.lower(), "")})
        if why not in a["why"]:
            a["why"].append(why)
        if ev and ev not in a["evidence"] and len(a["evidence"]) < 12:
            a["evidence"].append(ev)
        if ts:
            a["first"] = min(a["first"] or ts, ts)
            a["last"] = max(a["last"] or ts, ts)

    for f in c.s.q("SELECT host,fid,chk,detail,tactic,category FROM findings WHERE severity='HIGH'"):
        if f["category"] in ("IOC", "Web", "Command and control") or (f["tactic"] or "") in ("Initial access", "Command and control"):
            for ip in set(IPRX.findall(f["detail"] or "")):
                if c.is_ioc_ip(ip):
                    add(ip, "IOC listed address in host finding", "%s %s: %s" % (f["host"], f["fid"], f["chk"]))
                elif f["category"] in ("Web",) or "attack" in (f["chk"] or "").lower() or "exploit" in (f["chk"] or "").lower():
                    add(ip, "source of exploitation or attack traffic in host logs", "%s %s: %s" % (f["host"], f["fid"], f["chk"]))
    for col_a, col_b in (("src", "dst"),):
        for r in c.s.q("SELECT src,dst,MIN(ts) f,MAX(ts) l,COUNT(*) n,SUM(bytes) b FROM flows GROUP BY src,dst"):
            for ip in (r["src"], r["dst"]):
                if ip and c.is_ioc_ip(ip):
                    add(ip, "IOC listed address in network flows", "flows %s -> %s x%d (%s bytes)" % (r["src"], r["dst"], r["n"], r["b"] or 0), r["f"])
                    att[ip]["last"] = max(att[ip]["last"] or "", r["l"] or "")
    for r in c.s.q("SELECT ts,client,query,answer FROM dns"):
        if c.is_ioc_domain(r["query"]):
            for ip in IPRX.findall(r["answer"] or ""):
                add(ip, "resolved from IOC domain %s" % r["query"], "dns %s queried %s" % (r["client"], r["query"]), r["ts"])
    for r in c.s.q("SELECT ts,client,server,host,uri,ua FROM http"):
        hit = [p.pattern for p in c.ioc["ua"] if r["ua"] and p.search(r["ua"])] + [p.pattern for p in c.ioc["uri"] if r["uri"] and p.search(r["uri"])]
        if hit:
            for ip in (r["client"], r["server"]):
                add(ip, "HTTP with IOC user agent or URI (%s)" % hit[0], "http %s -> %s %s" % (r["client"], r["server"], (r["uri"] or "")[:80]), r["ts"])
    for r in c.s.q("SELECT ts,src,dst,signature,severity FROM alerts"):
        if str(r["severity"]) in ("1", "high", "HIGH", "critical"):
            for ip in (r["src"], r["dst"]):
                add(ip, "endpoint of high-severity IDS alert", "alert %s" % r["signature"], r["ts"])
    for r in c.s.q("SELECT ts,host,src_ip,usr,detail,source FROM events WHERE kind IN ('logon','rdp_auth') AND src_ip IS NOT NULL"):
        if c.is_ioc_ip(r["src_ip"]):
            add(r["src_ip"], "IOC listed address with successful logon", "%s logon %s on %s" % (r["source"], r["usr"], r["host"]), r["ts"])
    for ip in list(att):
        ev = c.s.get_enrich(ip, "internetdb") or {}
        if ev:
            att[ip]["enrich"] = {"ports": ev.get("ports"), "tags": ev.get("tags"), "hostnames": ev.get("hostnames"), "vulns": (ev.get("vulns") or [])[:10]}
        for p in ("abuseipdb", "threatfox"):
            e = c.s.get_enrich(ip, p)
            if e:
                att[ip].setdefault("enrich", {})[p] = e
    return att


# --------------------------------------------------------------------------- lateral movement edges
def build_edges(c, status, att):
    edges = {}
    bad = {n for n, h in status.items() if h["status"] in ("compromised", "suspicious")} | set(att)

    def add(src, dst, kind, ts, ev, conf, user=None, port=None, n=1):
        if not src or not dst or src == dst:
            return
        k = (src, dst, kind)
        e = edges.setdefault(k, {"src": src, "dst": dst, "kind": kind, "first": None, "last": None, "count": 0, "users": [],
                                 "ports": [], "evidence": [], "confidence": conf})
        e["count"] += n
        if ts:
            e["first"] = min(e["first"] or ts, ts)
            e["last"] = max(e["last"] or ts, ts)
        if user and user not in e["users"] and len(e["users"]) < 10:
            e["users"].append(user)
        if port and port not in e["ports"]:
            e["ports"].append(port)
        if ev and len(e["evidence"]) < 8 and ev not in e["evidence"]:
            e["evidence"].append(ev)
        if conf == "high":
            e["confidence"] = "high"

    # Authenticated logons recorded by the destination host
    for r in c.s.q("SELECT ts,host,source,kind,src_ip,usr,detail,dst_port FROM events WHERE kind IN ('logon','rdp_auth','explicit_cred') AND src_ip IS NOT NULL"):
        ip = r["src_ip"]
        if ip in ("127.0.0.1", "::1", "-", "") or ip in status.get(r["host"], {}).get("ips", []):
            continue
        typ = re.search(r"type (\d+)", r["detail"] or "")
        kind = {"3": "network logon (SMB/WMI/WinRM)", "10": "RDP logon", "2": "interactive logon"}.get(typ.group(1) if typ else "", "SSH logon" if "ssh" in (r["source"] + (r["detail"] or "")).lower() else "logon")
        src = c.node(ip)
        conf = "high" if (src in bad or r["host"] in bad) else "medium"
        add(src, r["host"], kind, r["ts"], "%s: %s %s" % (r["source"], r["usr"], (r["detail"] or "")[:80]), conf, r["usr"], r["dst_port"])
    # Admin protocol flows between internal hosts, and flows with attacker infrastructure
    q = "SELECT src,dst,dport,MIN(ts) f,MAX(ts) l,COUNT(*) n,SUM(bytes) b,GROUP_CONCAT(DISTINCT source) srcs FROM flows GROUP BY src,dst,dport"
    fan = collections.defaultdict(set)
    probes = {}
    for r in c.s.q(q):
        s, d, p = r["src"], r["dst"], r["dport"]
        if not s or not d:
            continue
        si, di = c.is_internal(s), c.is_internal(d)
        sn, dn = c.node(s), c.node(d)
        if si and di and p in ADMIN_PORTS:
            fan[(sn, p)].add(dn)
            if sn in bad or dn in bad:
                probes.setdefault((sn, p), []).append((dn, r["b"] or 0))
                add(sn, dn, "%s connection" % ADMIN_PORTS[p], r["f"], "flows %s -> %s:%s x%d (%s)" % (s, d, p, r["n"], r["srcs"]), "medium", port=p, n=r["n"])
        elif s in att and di:
            add(s, dn, "inbound from attacker", r["f"], "flows %s -> %s:%s x%d (%s)" % (s, d, p, r["n"], r["srcs"]), "high", port=p, n=r["n"])
        elif d in att and si:
            add(sn, d, "outbound to attacker (C2 or exfiltration)", r["f"], "flows %s -> %s:%s x%d, %s bytes (%s)" % (s, d, p, r["n"], r["b"] or 0, r["srcs"]), "high", port=p, n=r["n"])
    # Internal hosts named in lateral movement evidence on a host
    for f in c.s.q("SELECT host,fid,chk,detail,tactic FROM findings WHERE severity IN ('HIGH','MEDIUM')"):
        if (f["tactic"] or "") == "Lateral movement" or re.search(r"ssh .*@|known_hosts|psexec|wmic /node|invoke-command|scp |rsync ", (f["detail"] or ""), re.I):
            for ip in set(IPRX.findall(f["detail"] or "")):
                if c.is_internal(ip) and ip not in status.get(f["host"], {}).get("ips", []):
                    add(f["host"], c.node(ip), "lateral tooling or access evidence", None, "%s %s: %s" % (f["host"], f["fid"], f["chk"]), "medium")
    # Internal HTTP relays to implant URIs
    for r in c.s.q("SELECT ts,client,server,uri,method,ua FROM http"):
        if r["client"] and r["server"] and c.is_internal(r["client"]) and c.is_internal(r["server"]):
            if any(p.search(r["uri"] or "") for p in c.ioc["uri"]) or any(p.search(r["ua"] or "") for p in c.ioc["ua"]):
                add(c.node(r["client"]), c.node(r["server"]), "internal C2 relay over HTTP", r["ts"], "http %s %s" % (r["method"], (r["uri"] or "")[:80]), "high")
    # Same suspicious binary on several hosts
    for r in c.s.q("SELECT sha256, GROUP_CONCAT(DISTINCT host) hs, MIN(COALESCE(NULLIF(first_exec,''),NULLIF(created,''),NULLIF(modified,''))) t, MAX(purpose) p FROM files WHERE sha256<>'' AND purpose NOT LIKE 'No %' GROUP BY sha256 HAVING COUNT(DISTINCT host)>1"):
        hs = r["hs"].split(",")
        times = {}
        for h in hs:
            t = c.s.q("SELECT MIN(COALESCE(NULLIF(first_exec,''),NULLIF(created,''),NULLIF(modified,''))) t FROM files WHERE sha256=? AND host=?", (r["sha256"], h))[0]["t"]
            times[h] = t or "9999"
        order = sorted(hs, key=lambda h: times[h])
        for a, b in zip(order, order[1:]):
            add(a, b, "same tool deployed (%s)" % (r["p"] or "file"), times[b] if times[b] != "9999" else None, "sha256 %s on %s" % (r["sha256"][:16], ", ".join(hs)), "medium")
    scans = []
    for (sn, p), ds in fan.items():
        if len(ds) >= 15:
            # A fan-out is reported once as a scan; only targets with a real session (>10 kB) or host evidence keep their own edge
            for dn, b in probes.get((sn, p), []):
                k = (sn, dn, "%s connection" % ADMIN_PORTS[p])
                if k in edges and b < 10240 and dn not in c.hosts and dn not in bad and len(edges[k]["evidence"]) <= 1:
                    del edges[k]
            scans.append({"src": sn, "port": p, "service": ADMIN_PORTS[p], "targets": len(ds), "sample": sorted(ds)[:10],
                          "why": "%s reached %s on %d internal hosts, a fan-out typical of discovery or worm-like spread" % (sn, ADMIN_PORTS[p], len(ds))})
    return sorted(edges.values(), key=lambda e: (e["first"] or "9999", e["src"])), scans


# --------------------------------------------------------------------------- network analytics
def network_analytics(c, att):
    out = {"beacons": [], "exfil": [], "tunnels": [], "dns": [], "http": [], "alerts": [], "ioc_hits": [], "volume": {}}
    for t in ("flows", "dns", "http", "alerts", "events"):
        out["volume"][t] = c.s.q("SELECT COUNT(*) n, MIN(NULLIF(ts,'')) f, MAX(ts) l FROM %s" % t)[0]
    cands = c.s.q("SELECT src,dst,dport,COUNT(*) n,SUM(bytes) b FROM flows WHERE ts<>'' GROUP BY src,dst,dport HAVING n>=8 ORDER BY n DESC LIMIT 3000")
    for r in cands:
        if not r["src"] or not r["dst"] or not c.is_internal(r["src"]) or c.is_internal(r["dst"]):
            continue
        ts = [tparse(x["ts"]) for x in c.s.q("SELECT ts FROM flows WHERE src=? AND dst=? AND dport=? ORDER BY ts", (r["src"], r["dst"], r["dport"]))]
        ts = [t for t in ts if t]
        gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:]) if (b - a).total_seconds() > 1]
        if len(gaps) < 6:
            continue
        med = statistics.median(gaps)
        if not 10 <= med <= 6 * 3600:
            continue
        mad = statistics.median([abs(g - med) for g in gaps])
        jitter = mad / med if med else 1
        if jitter <= 0.2:
            score = round((1 - jitter) * min(1, len(gaps) / 30) * 100)
            out["beacons"].append({"src": c.node(r["src"]), "src_ip": r["src"], "dst": r["dst"], "dport": r["dport"], "count": r["n"],
                                   "interval_s": round(med), "jitter": round(jitter, 3), "score": score, "attacker": r["dst"] in att,
                                   "first": ts[0].strftime("%Y-%m-%dT%H:%M:%SZ"), "last": ts[-1].strftime("%Y-%m-%dT%H:%M:%SZ"),
                                   "why": "%d connections at a median interval of %ds with %.0f%% jitter: regular, automated check-ins rather than human browsing" % (r["n"], med, jitter * 100)})
    out["beacons"].sort(key=lambda b: (-b["attacker"], -b["score"]))
    out["beacons"] = out["beacons"][:100]
    rows = c.s.q("SELECT src,dst,SUM(bytes) b,COUNT(*) n,MIN(ts) f,MAX(ts) l,GROUP_CONCAT(DISTINCT dport) ports FROM flows GROUP BY src,dst ORDER BY b DESC LIMIT 4000")
    outb = [r for r in rows if r["src"] and r["dst"] and c.is_internal(r["src"]) and not c.is_internal(r["dst"]) and (r["b"] or 0) > 0]
    if outb:
        vols = sorted(r["b"] for r in outb)
        p95 = vols[int(len(vols) * 0.95)] if len(vols) > 20 else 0
        for r in outb[:400]:
            reasons = []
            if r["dst"] in att and r["b"] >= 1048576:
                reasons.append("more than 1 MB sent to attacker infrastructure")
            if r["b"] >= 100 * 1024 * 1024:
                reasons.append("more than 100 MB sent")
            elif p95 and r["b"] > p95 * 5 and r["b"] > 10 * 1024 * 1024:
                reasons.append("over five times the 95th percentile of outbound volume")
            if reasons:
                out["exfil"].append({"src": c.node(r["src"]), "src_ip": r["src"], "dst": r["dst"], "bytes": r["b"], "flows": r["n"], "first": r["f"],
                                     "last": r["l"], "ports": r["ports"], "why": "; ".join(reasons)})
    for r in c.s.q("SELECT src,dst,dport,COUNT(*) n,MIN(ts) f,MAX(ts) l,SUM(bytes) b FROM flows GROUP BY src,dst,dport"):
        why = None
        if r["dport"] in TUNNEL_PORTS:
            why = "port %s is used by %s" % (r["dport"], TUNNEL_PORTS[r["dport"]])
        else:
            try:
                if r["dst"] and ipaddress.ip_address(r["dst"]) in CGNAT and not c.is_internal(r["src"] or ""):
                    why = "CGNAT peer, typical of Tailscale tailnet addressing"
            except ValueError:
                pass
        if why:
            out["tunnels"].append({"src": c.node(r["src"]), "dst": r["dst"], "dport": r["dport"], "count": r["n"], "bytes": r["b"], "first": r["f"], "last": r["l"], "why": why})
    dns_by = collections.defaultdict(lambda: {"long": 0, "nx": 0, "txt": 0, "ioc": set(), "tunnel": set(), "samples": []})
    for r in c.s.q("SELECT ts,client,query,qtype,rcode FROM dns"):
        q = (r["query"] or "").lower().rstrip(".")
        d = dns_by[c.node(r["client"] or "?")]
        lab = q.split(".")[0] if q else ""
        if len(lab) >= 40 or (len(lab) >= 25 and entropy(lab) > 4.0):
            d["long"] += 1
            if len(d["samples"]) < 5:
                d["samples"].append(q[:120])
        if (r["rcode"] or "").upper() in ("NXDOMAIN", "3"):
            d["nx"] += 1
        if (r["qtype"] or "").upper() in ("TXT", "16"):
            d["txt"] += 1
        if c.is_ioc_domain(q):
            d["ioc"].add(q)
            out["ioc_hits"].append({"ts": r["ts"], "type": "dns", "who": c.node(r["client"] or "?"), "value": q, "desc": "query for IOC domain"})
        if TUNNEL_DOMAINS.search(q):
            d["tunnel"].add(q)
    for cl, d in dns_by.items():
        why = []
        if d["ioc"]:
            why.append("queried IOC domains: %s" % ", ".join(sorted(d["ioc"])[:5]))
        if d["tunnel"]:
            why.append("queried tunnel or relay services: %s" % ", ".join(sorted(d["tunnel"])[:5]))
        if d["long"] >= 20:
            why.append("%d long or high-entropy names, a sign of DNS tunnelling or DGA" % d["long"])
        if d["txt"] >= 50:
            why.append("%d TXT queries" % d["txt"])
        if d["nx"] >= 200:
            why.append("%d NXDOMAIN answers, a sign of DGA or scanning" % d["nx"])
        if why:
            out["dns"].append({"client": cl, "why": "; ".join(why), "samples": d["samples"], "long": d["long"], "nx": d["nx"], "txt": d["txt"]})
    ua = collections.defaultdict(lambda: {"n": 0, "clients": set(), "servers": set(), "first": None, "uris": []})
    for r in c.s.q("SELECT ts,client,server,host,method,uri,status,ua FROM http"):
        key = None
        if r["ua"] and (SUSP_UA.search(r["ua"]) or any(p.search(r["ua"]) for p in c.ioc["ua"])):
            key = "UA " + r["ua"][:80]
        elif r["uri"] and any(p.search(r["uri"]) for p in c.ioc["uri"]):
            key = "URI " + r["uri"][:80]
        if key:
            u = ua[key]
            u["n"] += 1
            u["clients"].add(c.node(r["client"] or "?"))
            u["servers"].add(c.node(r["server"] or r["host"] or "?"))
            u["first"] = min(u["first"] or r["ts"] or "9999", r["ts"] or "9999")
            if len(u["uris"]) < 5:
                u["uris"].append("%s %s %s" % (r["method"], (r["uri"] or "")[:100], r["status"]))
    for k, u in sorted(ua.items(), key=lambda x: -x[1]["n"])[:60]:
        out["http"].append({"indicator": k, "count": u["n"], "clients": sorted(u["clients"])[:10], "servers": sorted(u["servers"])[:10], "first": u["first"],
                            "samples": u["uris"], "why": "automation, scanner or attack framework user agent, or a URI from the IOC list"})
    out["alerts"] = c.s.q("SELECT signature, COUNT(*) n, MIN(ts) f, MAX(ts) l, COUNT(DISTINCT src) srcs, COUNT(DISTINCT dst) dsts FROM alerts GROUP BY signature ORDER BY n DESC LIMIT 50")
    for r in c.s.q("SELECT src,dst,dport,COUNT(*) n,MIN(ts) f FROM flows GROUP BY src,dst,dport"):
        for ip in (r["src"], r["dst"]):
            if ip and c.is_ioc_ip(ip):
                out["ioc_hits"].append({"ts": r["f"], "type": "flow", "who": c.node(r["src"] if ip == r["dst"] else r["dst"]), "value": ip,
                                        "desc": "%s -> %s:%s x%d. %s" % (r["src"], r["dst"], r["dport"], r["n"], c.ioc["desc"].get(ip, ""))})
                break
    out["ioc_hits"] = sorted(out["ioc_hits"], key=lambda x: x["ts"] or "")[:500]
    return out


# --------------------------------------------------------------------------- users
def compromised_users(c, status, att, edges):
    users = {}

    def add(u, host, why, ev, ts=None, conf="medium"):
        if not u or u in ("-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON") or u.endswith("$"):
            return
        key = u.split("\\")[-1].split("@")[0].lower()
        x = users.setdefault(key, {"user": u, "aliases": [], "hosts": [], "why": [], "evidence": [], "first": None, "confidence": "medium"})
        if u != x["user"] and u not in x["aliases"]:
            x["aliases"].append(u)
        if host and host not in x["hosts"]:
            x["hosts"].append(host)
        if why not in x["why"]:
            x["why"].append(why)
        if ev and len(x["evidence"]) < 10 and ev not in x["evidence"]:
            x["evidence"].append(ev)
        if ts:
            x["first"] = min(x["first"] or ts, ts)
        if conf == "high":
            x["confidence"] = "high"

    for r in c.s.q("SELECT ts,host,source,src_ip,usr,detail FROM events WHERE kind IN ('logon','rdp_auth') AND src_ip IS NOT NULL"):
        ip = r["src_ip"]
        if ip in att:
            add(r["usr"], r["host"], "successful logon from attacker infrastructure", "%s %s from %s" % (r["host"], r["source"], ip), r["ts"], "high")
        elif c.is_ip(ip) and not c.is_internal(ip) and status.get(r["host"], {}).get("status") == "compromised":
            add(r["usr"], r["host"], "logon from a public address on a compromised host", "%s %s from %s" % (r["host"], r["source"], ip), r["ts"])
    for e in edges:
        if e["confidence"] == "high" or status.get(e["dst"], {}).get("status") == "compromised":
            for u in e["users"]:
                add(u, e["dst"], "account used for lateral movement (%s)" % e["kind"], "%s -> %s (%s)" % (e["src"], e["dst"], e["kind"]), e["first"],
                    "high" if e["confidence"] == "high" else "medium")
    for r in c.s.q("SELECT ts,host,usr,detail,kind FROM events WHERE kind IN ('account_create','group_add')"):
        add(r["usr"], r["host"], "account created or added to a privileged group during the incident window" if r["kind"] == "account_create" else "added to a group",
            "%s %s" % (r["host"], r["detail"]), r["ts"])
    rx = [(re.compile(r"[Aa]ccount '([a-z_][a-z0-9_.-]{0,31})'[^.']{0,40}?UID 0"), "extra UID 0 account"),
          (re.compile(r"(?:new|recent|unexpected|created)\s+(?:local\s+)?(?:account|user)[s]?[: ]+'?(?:name=)?([A-Za-z0-9_.$-]{2,32})", re.I), "new or unexpected account"),
          (re.compile(r"authorized_keys[^\n]*?/home/([a-z_][a-z0-9_.-]{0,31})/", re.I), "SSH key added for account"),
          (re.compile(r"/root/\.ssh/authorized_keys", re.I), "SSH key added for account"),
          (re.compile(r"sudoers[^\n]*?\b([a-z_][a-z0-9_.-]{1,31})\s+ALL", re.I), "sudo rights granted"),
          (re.compile(r"accepted (?:password|publickey) for ([A-Za-z0-9_.$-]{1,32}) from", re.I), "SSH logon accepted"),
          (re.compile(r"Account changed during the window '([A-Za-z0-9_.$\\-]{1,64})'"), "account changed during the incident window (password, lock, group or attributes)"),
          (re.compile(r"(?:password changed during the incident window|account locked|no login shell|account expired|account disabled)[^']*'([A-Za-z0-9_.$-]{1,64})'", re.I), "administrator account taken over or locked out")]
    for f in c.s.q("SELECT host,fid,chk,detail,category,severity FROM findings WHERE severity IN ('HIGH','MEDIUM') AND category IN ('Accounts','Users','Credentials','Logons','Persistence','IOC','Credential access','Privilege escalation','Lateral movement','Impact')"):
        txt = (f["chk"] or "") + " " + (f["detail"] or "")
        for p, why in rx:
            for m in p.finditer(txt):
                u = m.group(1) if p.groups else "root"
                if u.lower() in ("from", "the", "for", "with", "and", "user", "account", "accounts", "to", "on", "is", "has"):
                    continue
                add(u, f["host"], why, "%s %s: %s" % (f["host"], f["fid"], f["chk"]), None, "high" if f["severity"] == "HIGH" else "medium")
    for r in c.s.q("SELECT host,usr,COUNT(*) n FROM events WHERE kind='logon_fail' GROUP BY host,usr HAVING n>=20"):
        ok = c.s.q("SELECT MIN(ts) t FROM events WHERE kind='logon' AND host=? AND usr=?", (r["host"], r["usr"]))[0]["t"]
        if ok:
            add(r["usr"], r["host"], "successful logon after %d failures (brute force or spraying succeeded)" % r["n"], "%s 4625 x%d then 4624" % (r["host"], r["n"]), ok, "high")
    return sorted(users.values(), key=lambda u: (u["confidence"] != "high", u["first"] or "9999"))


# --------------------------------------------------------------------------- timeline
def build_timeline(c, status, att, edges, net, users):
    tl = []

    def add(ts, host, tactic, what, detail, source, sev="MEDIUM", ref=None):
        if ts and ts[:4].isdigit() and ts[:4] >= "1995":
            tl.append({"ts": ts, "host": host, "tactic": tactic or classify(what + " " + detail, "Execution"), "event": what[:160],
                       "detail": (detail or "")[:400], "source": source, "severity": sev, "ref": ref or ""})

    for r in c.s.q("SELECT ts,host,kind,detail FROM events WHERE source='host:timeline'"):
        ev, _, de = (r["detail"] or "").partition(" | ")
        src = r["kind"][3:] if r["kind"].startswith("tl:") else r["kind"]
        add(r["ts"], r["host"], None, ev, de, "host timeline (%s)%s" % (src, ", file time may be altered" if src == "filesystem" else ""),
            "LOW" if src == "filesystem" else "HIGH")
    for r in c.s.q("SELECT ts,host,source,kind,src_ip,usr,detail,process FROM events WHERE kind IN ('service_install','task_create','account_create','group_add','log_clear','remote_thread','process_access') OR (kind IN ('logon','rdp_auth') AND src_ip IS NOT NULL)"):
        if r["kind"] in ("logon", "rdp_auth") and not (r["src_ip"] in att or status.get(c.node(r["src_ip"]), {}).get("status") in ("compromised", "suspicious")):
            continue
        tac = {"service_install": "Persistence", "task_create": "Persistence", "account_create": "Persistence", "group_add": "Privilege escalation",
               "log_clear": "Defense evasion", "remote_thread": "Defense evasion", "process_access": "Credential access"}.get(r["kind"], "Lateral movement")
        add(r["ts"], r["host"], tac, "%s %s" % (r["kind"].replace("_", " "), r["usr"] or ""), "%s %s %s" % (r["src_ip"] or "", r["process"] or "", r["detail"] or ""), r["source"],
            "HIGH" if r["kind"] in ("log_clear", "service_install") else "MEDIUM")
    for e in edges:
        tac = "Initial access" if e["kind"].startswith("inbound") else "Command and control" if e["kind"].startswith("outbound") else "Lateral movement"
        add(e["first"], e["src"] if tac == "Command and control" else e["dst"], tac, "%s: %s -> %s" % (e["kind"], e["src"], e["dst"]), "; ".join(e["evidence"][:2]), "correlated edge", "HIGH" if e["confidence"] == "high" else "MEDIUM")
    for b in net["beacons"][:30]:
        add(b["first"], b["src"], "Command and control", "Beaconing to %s:%s every ~%ss" % (b["dst"], b["dport"], b["interval_s"]), b["why"], "network flows", "HIGH" if b["attacker"] else "MEDIUM")
    for x in net["exfil"][:30]:
        add(x["first"], x["src"], "Exfiltration", "Large transfer to %s (%d MB)" % (x["dst"], (x["bytes"] or 0) // 1048576), x["why"], "network flows", "HIGH")
    for t in net["tunnels"][:30]:
        add(t["first"], t["src"], "Command and control", "Tunnel traffic to %s:%s" % (t["dst"], t["dport"]), t["why"], "network flows", "MEDIUM")
    for h in net["ioc_hits"][:200]:
        tac = "Initial access" if h["type"] == "flow" and (h["desc"] or "").startswith(h["value"] + " ") else "Command and control"
        add(h["ts"], h["who"], tac, "IOC %s %s" % (h["type"], h["value"]), h["desc"], "network", "HIGH")
    for a in net["alerts"][:30]:
        add(a["f"], "", None, "IDS alert: %s (x%d)" % (a["signature"], a["n"]), "%d sources, %d destinations" % (a["srcs"], a["dsts"]), "IDS", "MEDIUM")
    for f in c.s.q("SELECT host,path,purpose,first_exec,last_exec,created,modified,exec_count FROM files WHERE purpose NOT LIKE 'No %' OR reason<>''"):
        if f["first_exec"]:
            add(f["first_exec"], f["host"], "Execution", "First execution: %s" % os.path.basename(f["path"] or ""), "%s; %s; runs: %s" % (f["path"], f["purpose"], f["exec_count"] or "?"), "execution evidence", "HIGH")
        elif f["created"]:
            add(f["created"], f["host"], None, "File created: %s" % os.path.basename(f["path"] or ""), "%s; %s (file time may be altered)" % (f["path"], f["purpose"]), "file system", "LOW")
    tl.sort(key=lambda x: x["ts"])
    seen, out = set(), []
    for t in tl:
        k = (t["ts"][:16], t["host"], t["event"][:60])
        if k not in seen:
            seen.add(k)
            out.append(t)
    return out[:8000]


def first_bad_times(c, status, tl, edges):
    fb = {}
    for t in tl:
        if t["severity"] == "LOW" or not t["host"]:
            continue
        fb[t["host"]] = min(fb.get(t["host"], "9999"), t["ts"])
    for e in edges:
        if e["first"] and (e["confidence"] == "high" or status.get(e["src"], {}).get("status") == "compromised"):
            fb[e["dst"]] = min(fb.get(e["dst"], "9999"), e["first"])
    return {k: v for k, v in fb.items() if v != "9999"}


# --------------------------------------------------------------------------- infection order and attack paths
def infection_chain(c, status, att, edges, fb):
    bad = {n for n, h in status.items() if h["status"] in ("compromised", "suspicious")}
    for e in edges:
        if e["confidence"] == "high" and c.is_internal(e["dst"] if c.is_ip(e["dst"]) else "10.0.0.1"):
            bad.add(e["dst"])
    inbound = collections.defaultdict(list)
    for e in edges:
        inbound[e["dst"]].append(e)
    order = sorted([n for n in bad if n in fb], key=lambda n: fb[n]) + sorted([n for n in bad if n not in fb])
    tree, pz = [], None
    for n in order:
        cands = []
        for e in inbound.get(n, []):
            if e["src"] in att or e["src"] in bad:
                st = fb.get(e["src"], "0000") if e["src"] not in att else (att[e["src"]].get("first") or e["first"] or "0000")
                et = e["first"] or fb.get(n) or "9999"
                if e["src"] in att or st <= et:
                    cands.append((0 if e["src"] in att and e["kind"].startswith("inbound") else 1, et, e))
        if cands:
            cands.sort(key=lambda x: (x[1], x[0]))
            e = cands[0][2]
            t0 = tparse(cands[0][1])
            for _, et, ce in cands:
                te = tparse(et)
                if ce["confidence"] == "high" and t0 and te and (te - t0).total_seconds() <= 1800:
                    e = ce
                    break
            tree.append({"host": n, "parent": e["src"], "via": e["kind"], "at": e["first"] or fb.get(n), "first_bad": fb.get(n), "confidence": e["confidence"],
                         "why": "earliest recorded movement into %s (%s) from %s %s, at or before its first malicious activity" % (n, e["kind"], "attacker address" if e["src"] in att else "already compromised host", e["src"]),
                         "evidence": e["evidence"][:3]})
        else:
            tree.append({"host": n, "parent": None, "via": None, "at": fb.get(n), "first_bad": fb.get(n), "confidence": "low",
                         "why": "no inbound movement recorded in the collected data; the entry route needs host or network evidence that was not supplied",
                         "evidence": []})
    roots = [t for t in tree if t["parent"] in att or t["parent"] is None]
    if roots:
        withatt = [t for t in roots if t["parent"] in att]
        pz = (withatt or roots)[0]["host"] if (withatt or roots) else None
        if withatt:
            pz = sorted(withatt, key=lambda t: t["first_bad"] or t["at"] or "9999")[0]["host"]
        else:
            pz = sorted(roots, key=lambda t: t["first_bad"] or "9999")[0]["host"]
    return tree, pz


def attack_paths(c, att, edges, status, limit=25):
    adj = collections.defaultdict(list)
    for e in edges:
        adj[e["src"]].append(e)
    targets = {n for n, h in status.items() if h["status"] in ("compromised", "suspicious")}
    paths = []
    starts = sorted(att, key=lambda a: att[a].get("first") or "9999")
    for s in starts:
        stack = [(s, [], "0000")]
        while stack and len(paths) < limit * 4:
            node, path, t = stack.pop()
            if len(path) > 8:
                continue
            for e in sorted(adj.get(node, []), key=lambda e: e["first"] or "9999"):
                if e["dst"] in [p["src"] for p in path] or e["dst"] == s:
                    continue
                et = e["first"] or t
                if et < t and e["confidence"] != "high":
                    continue
                np = path + [e]
                if e["dst"] in targets:
                    paths.append(np)
                if not e["kind"].startswith("outbound"):
                    stack.append((e["dst"], np, max(t, et)))
    rank = lambda e: (e["confidence"] != "high", e["first"] is None, e["kind"].startswith("lateral tooling"), e["first"] or "9999")
    alts = {}
    for e in edges:
        alts.setdefault((e["src"], e["dst"]), []).append(e)
    norm = {}
    for p in paths:
        q = [sorted(alts[(e["src"], e["dst"])], key=rank)[0] for e in p]
        norm[tuple([q[0]["src"]] + [e["dst"] for e in q])] = q
    keys = list(norm)
    maximal = [k for k in keys if not any(len(o) > len(k) and o[:len(k)] == k for o in keys)]
    paths = [norm[k] for k in maximal]
    best = {}
    for p in paths:
        k = (p[0]["src"], p[-1]["dst"])
        if k not in best or (len(p), p[0]["first"] or "9999") < (len(best[k]), best[k][0]["first"] or "9999"):
            best[k] = p
    for p in sorted(paths, key=len, reverse=True)[:5]:
        best.setdefault(tuple([p[0]["src"]] + [x["dst"] for x in p]), p)
    res, seen = [], set()
    for p in sorted(best.values(), key=lambda p: (-len(p), p[0]["first"] or "9999")):
        k = tuple([p[0]["src"]] + [e["dst"] for e in p])
        if k in seen or len(res) >= limit:
            continue
        seen.add(k)
        res.append({"nodes": [p[0]["src"]] + [e["dst"] for e in p],
                    "steps": [{"from": e["src"], "to": e["dst"], "how": e["kind"], "at": e["first"], "users": e["users"], "confidence": e["confidence"], "evidence": e["evidence"][:2]} for e in p],
                    "confidence": "high" if all(e["confidence"] == "high" for e in p) else "medium",
                    "why": "time-ordered chain of %d correlated movements starting at attacker infrastructure" % len(p)})
    return res


# --------------------------------------------------------------------------- persistence, files, initial access
PERSIST_TYPES = [("Web shell", r"web ?shell|\.jsp|\.php|\.aspx|\.ashx"), ("Cron / at", r"cron|/var/spool|\bat job"),
                 ("Systemd unit or timer", r"systemd|\.service|\.timer"), ("Windows service", r"service|7045|4697|sc\.exe"),
                 ("Scheduled task", r"scheduled task|schtasks|4698|\\tasks\\"), ("Registry run key / IFEO", r"\\run\b|runonce|image file execution|winlogon|appinit"),
                 ("SSH authorised key", r"authorized_keys"), ("Account creation", r"new account|account_create|uid 0|useradd|net user|account database|passwd"),
                 ("Package manager hook", r"package manager hook|apt::|dpkg|yum.*plugin|post-invoke|pre-invoke"),
                 ("Sudoers / privilege", r"sudoers|nopasswd"), ("PAM / library hijack", r"\bpam\b|pam_|ld_preload|ld\.so\.preload"),
                 ("Web server or application change", r"nginx|apache|iis|tomcat|webapp|web application|web server config|php\.ini|\.htaccess"),
                 ("WMI subscription", r"wmi|__eventfilter|commandlineeventconsumer"), ("Startup / profile script", r"startup|bashrc|profile|rc\.local|init\.d"),
                 ("Container or image", r"docker|container|image|kubernetes"), ("Kernel module / rootkit", r"kernel module|insmod|rootkit|\.ko\b"),
                 ("Hidden or planted executable", r"hidden executable|/usr/local/bin|/usr/local/sbin|planted|dropped"),
                 ("Remote access tool or tunnel", r"tailscale|anydesk|teamviewer|ngrok|cloudflared|frp|rustdesk|screenconnect"),
                 ("AI agent automation", r"\bai\b|agent|mcp|claude|artex|llm")]


def persistence(c):
    items = []
    for f in c.s.q("SELECT host,fid,severity,chk,detail,evidence,tactic,category,recommendation FROM findings WHERE (tactic='Persistence' OR category='Persistence' OR chk LIKE '%persist%' OR chk LIKE '%cron%' OR chk LIKE '%service%' OR chk LIKE '%task%' OR chk LIKE '%authorized_keys%' OR chk LIKE '%web shell%') AND severity IN ('HIGH','MEDIUM')"):
        txt = (f["chk"] or "") + " " + (f["detail"] or "")
        typ = next((t for t, rx in PERSIST_TYPES if re.search(rx, txt, re.I)), "Other")
        items.append({"host": f["host"], "type": typ, "what": f["chk"], "detail": (f["detail"] or "")[:300], "severity": f["severity"],
                      "ref": "%s %s" % (f["host"], f["fid"]), "evidence": f["evidence"], "remove": f["recommendation"]})
    for r in c.s.q("SELECT ts,host,kind,detail,usr FROM events WHERE kind IN ('service_install','task_create')"):
        items.append({"host": r["host"], "type": "Windows service" if r["kind"] == "service_install" else "Scheduled task", "what": r["kind"].replace("_", " "),
                      "detail": "%s (by %s at %s)" % (r["detail"], r["usr"], r["ts"]), "severity": "MEDIUM", "ref": "event log", "evidence": "", "remove": "Confirm the item is unauthorised, record it, then remove it and its binary."})
    by = collections.Counter(i["type"] for i in items)
    return items, dict(by.most_common())


def files_summary(c):
    rows = c.s.q("SELECT host,path,sha256,size,created,modified,first_exec,last_exec,exec_count,exec_evidence,signer,ftype,arch,compiled,capabilities,purpose,confidence,iocs,reason,sample,info FROM files")
    out = []
    for r in rows:
        caps = json.loads(r["capabilities"] or "[]")
        malicious = not (r["purpose"] or "").startswith("No ") or r["sha256"] in c.ioc["sha256"]
        r["capabilities"] = caps
        r["iocs"] = json.loads(r["iocs"] or "{}")
        r["exec_evidence"] = json.loads(r["exec_evidence"] or "[]")
        r["info"] = json.loads(r["info"] or "{}")
        r["ioc_hash"] = r["sha256"] in c.ioc["sha256"]
        if (r["info"].get("packaged") or r["info"].get("interpreter")) and not r["ioc_hash"]:
            r["flag"] = "reviewed"
            out.append(r)
            continue
        r["flag"] = "malicious or offensive tool" if (r["ioc_hash"] or r["confidence"] == "high") and malicious else "suspicious" if malicious or r["reason"] else "reviewed"
        out.append(r)
    spread = c.s.q("SELECT sha256, COUNT(DISTINCT host) n, GROUP_CONCAT(DISTINCT host) hs, MAX(purpose) p, MAX(path) path FROM files WHERE sha256<>'' GROUP BY sha256 HAVING n>1 ORDER BY n DESC")
    purposes = collections.Counter(r["purpose"] for r in out if r["flag"] != "reviewed")
    out.sort(key=lambda r: ({"malicious or offensive tool": 0, "suspicious": 1}.get(r["flag"], 2), r["first_exec"] or r["created"] or "9999"))
    return out, spread, dict(purposes.most_common())


VECTOR_RULES = [
    ("Exploitation of a public-facing application", r"exploit|cve-|deploy|manager|log4|geoserver|confluence|exchange|struts|weblogic|jenkins|upload", "T1190"),
    ("Web shell on an internet-facing server", r"web ?shell|\.jsp|\.php|\.aspx", "T1505.003"),
    ("Valid or brute-forced credentials on a remote service", r"brute|password spray|logon from public|valid account|ssh accepted|rdp|vpn", "T1078 / T1110"),
    ("Exposed database or cache service abused", r"redis|mongodb|elasticsearch|mssql|xp_cmdshell|postgres|mysql", "T1190"),
    ("Exposed container or orchestration API", r"docker api|2375|kubelet|kubernetes|container escape", "T1610"),
    ("Phishing or user execution", r"winword|excel|outlook|macro|\.lnk|\.iso|\.hta|mshta", "T1566"),
    ("Supply chain or trusted relationship", r"supply chain|update server|vendor|third.party|backdoored image|docker hub", "T1195 / T1199"),
    ("AI agent or automation abuse", r"ai agent|mcp|artex|claude|llm|agentic", "T1059"),
]


def initial_access(c, status, att, tree, pz, fb):
    cands = []
    for ch in c.s.q("SELECT * FROM chains"):
        if (ch["outcome"] or "").lower().startswith("exploited") or (ch["attempts"] or 0) > 0:
            vec = "Exploitation of a public-facing application"
            if re.search(r"redis|mongo|elastic|sql", ch["product"] or "", re.I):
                vec = "Exposed database or cache service abused"
            cands.append({"host": ch["host"], "vector": vec, "technique": "T1190", "what": "%s (%s)" % (ch["product"], ch["cid"]),
                          "outcome": ch["outcome"], "confidence": (ch["confidence"] or "medium").lower(), "evidence": [ch["evidence"] or ""],
                          "first": None})
    for f in c.s.q("SELECT host,fid,chk,detail,tactic,severity,evidence FROM findings WHERE tactic='Initial access' AND severity IN ('HIGH','MEDIUM')"):
        txt = (f["chk"] or "") + " " + (f["detail"] or "")
        for vec, rx, tech in VECTOR_RULES:
            if re.search(rx, txt, re.I):
                cands.append({"host": f["host"], "vector": vec, "technique": tech, "what": f["chk"], "outcome": "", "confidence": "high" if f["severity"] == "HIGH" else "medium",
                              "evidence": ["%s %s (%s)" % (f["host"], f["fid"], f["evidence"])], "first": None})
                break
    for t in tree:
        if t["parent"] in att:
            cands.append({"host": t["host"], "vector": "Network access from attacker infrastructure (%s)" % t["via"], "technique": "T1190 / T1133", "what": "%s from %s" % (t["via"], t["parent"]),
                          "outcome": "first malicious activity %s" % (t["first_bad"] or "?"), "confidence": t["confidence"], "evidence": t["evidence"], "first": t["at"]})
    for r in c.s.q("SELECT ts,host,process,detail FROM events WHERE kind='process' AND (detail LIKE '%WINWORD%' OR detail LIKE '%EXCEL%' OR detail LIKE '%OUTLOOK%' OR detail LIKE '%mshta%')"):
        if re.search(r"(powershell|cmd\.exe|wscript|cscript|mshta|rundll32)", r["detail"] or "", re.I):
            cands.append({"host": r["host"], "vector": "Phishing or user execution", "technique": "T1566 / T1204", "what": (r["detail"] or "")[:160], "outcome": "",
                          "confidence": "medium", "evidence": ["process event %s" % r["ts"]], "first": r["ts"]})
    tlx = c.s.q("SELECT ts,host,detail FROM events WHERE source='host:timeline' AND kind<>'tl:filesystem' AND ts<>'' ORDER BY ts")
    for cd in cands:
        if not cd["first"]:
            keys = [k for k in re.split(r"[ ()]+", cd["what"]) if len(k) > 3]
            hit = next((t["ts"] for t in tlx if t["host"] == cd["host"] and any(k.lower() in (t["detail"] or "").lower() for k in keys)), None)
            cd["first"] = hit
            cd["timed_by"] = "earliest logged event naming %s" % cd["what"] if hit else "first malicious activity on host (no event names this vector)"
            cd["timed"] = bool(hit)
        else:
            cd.setdefault("timed", True)
            cd.setdefault("timed_by", "time of the recorded movement or event")
        cd["first"] = cd["first"] or fb.get(cd["host"])
        cd["patient_zero"] = cd["host"] == pz
    rank = {"high": 0, "medium": 1, "low": 2}
    cands.sort(key=lambda x: (not x["patient_zero"], x["first"] or "9999", not x["timed"], rank.get(x["confidence"], 2), x["what"].startswith("Exploitation attempts")))
    probable = cands[0] if cands else None
    return cands[:60], probable


# --------------------------------------------------------------------------- root cause, response, forensics
def root_cause(c, status, att, edges, users, inv, probable, pers, files, net, fb, scans):
    rc = {"direct_cause": None, "root_causes": [], "contributing": [], "five_whys": [], "control_gaps": []}
    F = lambda sql, a=(): c.s.q(sql, a)
    if probable:
        rc["direct_cause"] = {"statement": "%s on %s: %s" % (probable["vector"], probable["host"], probable["what"]),
                              "confidence": probable["confidence"], "evidence": probable["evidence"],
                              "why": "highest-ranked initial access candidate on the earliest compromised host (patient zero)" if probable.get("patient_zero") else "highest-ranked initial access candidate"}

    def cause(kind, statement, evidence, csf, fix, why):
        (rc["root_causes"] if kind == "root" else rc["contributing"]).append({"statement": statement, "evidence": evidence[:6], "csf": csf, "fix": fix, "why": why})

    vulns = F("SELECT host,fid,chk,detail FROM findings WHERE (category='Vulnerability' OR tactic='Initial access') AND severity='HIGH'")
    kev = [k for k in (c.s.get_enrich("kev", "cisa") or {}).get("ids", [])]
    if vulns or (probable and "public-facing" in probable["vector"]):
        kevhit = [v for v in vulns if any(k in (v["chk"] or "") + (v["detail"] or "") for k in kev)] if kev else []
        cause("root", "Internet-facing software was vulnerable or exposed and was not patched or restricted in time",
              ["%s %s: %s" % (v["host"], v["fid"], v["chk"]) for v in vulns[:6]], "ID.RA-01, PR.PS-02, ID.AM-01",
              "Keep an inventory of exposed services, patch known exploited vulnerabilities within days, and put admin consoles behind VPN or allow lists.",
              "exploitation of exposed software is the recorded entry point%s" % (" and %d finding(s) match the CISA KEV catalogue" % len(kevhit) if kevhit else ""))
    cred = [u for u in users if u["confidence"] == "high"]
    reuse = [u for u in users if len(u["hosts"]) >= 3]
    if cred:
        cause("root" if not vulns else "contributing", "Credentials were exposed, weak or reused, letting the attacker log on as legitimate accounts",
              ["%s on %s: %s" % (u["user"], ", ".join(u["hosts"][:4]), u["why"][0]) for u in cred[:6]], "PR.AA-01, PR.AA-03, PR.AA-05",
              "Reset the listed accounts, enforce MFA on remote access and admin paths, remove shared local admin and service passwords (LAPS or a vault).",
              "%d account(s) were used from attacker infrastructure or along the lateral path" % len(cred))
    if reuse:
        cause("contributing", "The same account worked on many servers (credential reuse or over-broad privileges)",
              ["%s used on %d hosts" % (u["user"], len(u["hosts"])) for u in reuse[:6]], "PR.AA-05", "Use unique credentials per server and tier admin accounts.",
              "one credential opened several hosts")
    internal_edges = [e for e in edges if not e["kind"].startswith(("inbound", "outbound")) and e["src"] not in att]
    if internal_edges or scans:
        cause("root" if len(internal_edges) >= 3 else "contributing", "Flat network: servers could reach each other on administrative protocols without restriction",
              ["%s -> %s (%s)" % (e["src"], e["dst"], e["kind"]) for e in internal_edges[:5]] + [s["why"] for s in scans[:2]], "PR.IR-01, PR.AA-05",
              "Segment by zone and role, allow admin protocols only from hardened jump hosts, and alert on server-to-server SSH, SMB, RDP and WinRM.",
              "%d internal movement edge(s) and %d fan-out pattern(s) were observed" % (len(internal_edges), len(scans)))
    outb = [e for e in edges if e["kind"].startswith("outbound")] + net["beacons"][:3] + net["tunnels"][:3]
    if outb:
        cause("contributing", "Unrestricted outbound access let implants and tunnels reach the internet",
              [("%s -> %s" % (x.get("src"), x.get("dst"))) for x in outb[:6]], "PR.IR-01, DE.CM-01",
              "Default-deny egress from servers, proxy required web access, block tunnel services (Tailscale, ngrok, Cloudflare tunnels) unless approved.",
              "servers held direct outbound sessions to attacker or tunnel endpoints")
    logclr = F("SELECT host,ts FROM events WHERE kind='log_clear'") + F("SELECT host,fid FROM findings WHERE category IN ('Logs','Coverage') AND severity IN ('HIGH','MEDIUM')")
    starts = [v for v in fb.values() if v]
    dwell = None
    if starts:
        first = min(starts)
        col = [h.get("collected") for h in c.hosts.values() if h.get("collected")]
        det = c.s.meta("detected") or (min(col) if col else None)
        a, b = tparse(first), tparse(iso(det) if det else "")
        if a and b and b > a:
            dwell = round((b - a).total_seconds() / 86400, 1)
    if logclr or (dwell and dwell > 1):
        cause("contributing", "Detection and logging did not raise the alarm in time" + (" (attacker active for about %s days before detection)" % dwell if dwell else ""),
              ["%s: %s" % (x.get("host"), x.get("fid") or "log cleared at %s" % x.get("ts")) for x in logclr[:6]], "DE.CM-01, DE.CM-09, DE.AE-02",
              "Forward host logs centrally in real time, alert on log clearing, new services, cron changes and web shell patterns, and keep 90 days of NetFlow.",
              "gaps or tampering in logs and the length of dwell time")
    ai = F("SELECT host,fid,chk FROM findings WHERE (chk LIKE '%AI %' OR chk LIKE 'AI%' OR chk LIKE '%ARTEX%' OR chk LIKE '%MCP%' OR chk LIKE '%offensive framework%') AND severity IN ('HIGH','MEDIUM')")
    if ai:
        cause("contributing", "AI agent tooling or keys on servers gave the attacker automation and reach",
              ["%s %s: %s" % (x["host"], x["fid"], x["chk"]) for x in ai[:6]], "PR.PS-01, PR.AA-02",
              "Remove unapproved AI agents and offensive frameworks from servers, rotate exposed AI API keys, and restrict MCP servers and unattended permissions.",
              "AI agent frameworks or keys were present on compromised hosts")
    if pers[1]:
        cause("contributing", "Persistence was not detected by existing controls", ["%s: %d" % (k, v) for k, v in list(pers[1].items())[:6]], "DE.CM-09",
              "Baseline cron, services, tasks, keys and web roots, and alert on change (file integrity monitoring).", "several persistence types survived undetected")
    if probable:
        v = probable["vector"]
        rc["five_whys"] = [
            "Why were servers compromised? The attacker gained a foothold on %s and moved on from there." % probable["host"],
            "Why did the foothold succeed? %s (%s)." % (v, probable["what"]),
            "Why was that possible? " + (rc["root_causes"][0]["statement"] if rc["root_causes"] else "the weakness was present and reachable") + ".",
            "Why did it spread? " + ("Network paths and reused credentials let the attacker reach other servers." if internal_edges or reuse else "Spread is not evidenced in the supplied data."),
            "Why was it not stopped earlier? " + ("Monitoring did not alert on the activity" + (" for about %s days" % dwell if dwell else "") + "." if (logclr or dwell) else "Not determined from the supplied data.")]
    gaps = collections.OrderedDict()
    for x in rc["root_causes"] + rc["contributing"]:
        for k in x["csf"].split(","):
            gaps.setdefault(k.strip(), []).append(x["statement"])
    csfnames = {"ID": "Identify", "PR": "Protect", "DE": "Detect", "RS": "Respond", "RC": "Recover", "GV": "Govern"}
    rc["control_gaps"] = [{"control": k, "function": csfnames.get(k[:2], k[:2]), "issues": v} for k, v in gaps.items()]
    rc["dwell_days"] = dwell
    return rc


def response_plan(c, status, att, users, pers, files, rc, net, missing):
    comp = [n for n, h in status.items() if h["status"] == "compromised"]
    susp = [n for n, h in status.items() if h["status"] == "suspicious"]
    mal = [f for f in files if f["flag"] != "reviewed"]
    plan = {"framework": "NIST SP 800-61 Rev. 3 (April 2025), mapped to CSF 2.0 functions", "phases": []}

    def ph(name, func, items):
        plan["phases"].append({"phase": name, "csf": func, "actions": [{"n": i + 1, "action": a, "why": w, "targets": t} for i, (a, w, t) in enumerate(items)]})

    ph("Detect and analyse (scope)", "DE.AE, DE.CM", [
        ("Collect HCAT from every host seen in the network data that has no host report", "these hosts talked to compromised or attacker nodes but have no host evidence yet", missing[:50]),
        ("Hunt for the attacker addresses, domains and hashes across all logs and EDR", "confirms the full scope before containment tips the attacker off", sorted(att)[:50]),
        ("Review the suspicious hosts and decide compromised or clean", "suspicious hosts sit between clean and confirmed", susp),
        ("Keep NetFlow, DNS and proxy logs for at least 90 days and preserve them now", "these show beacons and spread that hosts may not record", [])])
    ph("Contain", "RS.MI", [
        ("Isolate compromised hosts at the switch or EDR, keep them powered on for memory capture", "stops further spread while keeping volatile evidence", comp),
        ("Block attacker infrastructure at the perimeter and DNS (deny in and out)", "cuts command and control and exfiltration", sorted(att)[:100]),
        ("Disable or reset the compromised accounts, revoke sessions, keys and tokens", "the attacker holds these credentials", [u["user"] for u in users][:100]),
        ("Block tunnel services and unapproved remote access tools", "tunnels bypass the perimeter", sorted({t["dst"] for t in net["tunnels"]})[:50]),
        ("Restrict server-to-server admin protocols to jump hosts", "closes the lateral movement paths seen", [])])
    ph("Eradicate", "RS.MI", [
        ("Remove each persistence item listed in the Persistence tab, after evidence is preserved", "leftover persistence brings the attacker back", sorted({"%s: %s" % (p["host"], p["type"]) for p in pers[0]})[:100]),
        ("Delete or quarantine the malicious and suspicious files by hash on all hosts", "the same tools were deployed on several hosts", sorted({f["sha256"] for f in mal if f["sha256"]})[:100]),
        ("Rotate all credentials and API keys that were present on compromised hosts, including AI service keys", "secrets on those hosts must be treated as known to the attacker", []),
        ("Patch or take offline the exploited services", (rc["root_causes"][0]["statement"] if rc["root_causes"] else "remove the entry point"), [])])
    ph("Recover", "RC.RP", [
        ("Rebuild compromised hosts from known-good media rather than cleaning in place", "rootkits and hidden persistence are hard to rule out", comp),
        ("Restore data from backups taken before the first malicious activity", "later backups may contain implants", []),
        ("Re-run HCAT on rebuilt and suspicious hosts and watch network beacons for 30 days", "confirms eradication", comp + susp)])
    ph("Improve (lessons learned)", "ID.IM, GV", [(x["fix"], x["statement"], []) for x in rc["root_causes"] + rc["contributing"]])
    return plan


def forensics(c, missing):
    src = c.s.q("SELECT path,kind,sha256,size,ingested,records,note FROM sources ORDER BY ingested")
    try:
        from .deploy import coverage
        cov = [r for r in coverage(c.s) if r["deployment"] != "not in target list"]
    except Exception:
        cov = []
    counts = {t: c.s.q("SELECT COUNT(*) n FROM %s" % t)[0]["n"] for t in ("hosts", "findings", "events", "flows", "dns", "http", "alerts", "files", "chains")}
    return {"standard": "NIST SP 800-86 forensic process (collection, examination, analysis, reporting)",
            "collection": {"sources": src, "note": "Each source is recorded with its SHA-256 at ingest. Host archives carry their own SHA256SUMS. Archives are read in memory and never extracted."},
            "examination": {"records": counts, "parsers": sorted({s["kind"] for s in src})},
            "analysis": ["Host verdicts from HCAT checks (IOC, behaviour, vulnerability, exploitation chains)",
                         "Network: beacon detection by interval regularity (median absolute deviation), outbound volume outliers, tunnel ports and domains, DNS entropy, IOC matching",
                         "Lateral movement: logons recorded by destination hosts, admin protocol flows between internal hosts, internal HTTP relays, the same tool hash across hosts",
                         "Infection order: earliest high-confidence activity per host, parent chosen as the earliest inbound edge from an attacker or already compromised node",
                         "Attack paths: time-respecting walk from attacker nodes over correlated edges",
                         "Files: static analysis of headers, imports, strings and entropy, mapped to capabilities and a likely purpose; execution evidence from Prefetch, BAM, Sysmon, audit and process data"],
            "coverage": cov,
            "gaps": (["No host data for: %s" % ", ".join(missing[:30])] if missing else []) +
                    (["Targets without a host report: %s" % ", ".join(r["target"] for r in cov if not r["report"].startswith("received"))[:600]]
                     if any(not r["report"].startswith("received") for r in cov) else []),
            "limitations": ["File system times can be altered (timestomping); such events are marked LOW and are not used to set first activity.",
                            "Network-only evidence shows connections, not intent; edges from flows alone are rated medium.",
                            "Conclusions depend on the data supplied; absent logs mean absent evidence, not absent activity."]}


# --------------------------------------------------------------------------- main
def tactic_matrix(c, tl):
    m = collections.defaultdict(lambda: collections.Counter())
    for f in c.s.q("SELECT host,tactic FROM findings WHERE severity IN ('HIGH','MEDIUM')"):
        t = f["tactic"] if f["tactic"] in TACTIC_ORDER else classify(f["tactic"] or "", None)
        if t:
            m[f["host"]][t] += 1
    for t in tl:
        if t["host"] and t["severity"] != "LOW":
            m[t["host"]][t["tactic"]] += 1
    return {h: dict(v) for h, v in m.items()}


# --------------------------------------------------------------------------- machine-speed (agentic) actors
AGENTIC_CHECKS = re.compile(r"Accounts created seconds apart|Machine-speed|Password spraying followed|LLM API called|Attack tool user agent|Offensive AI framework|AI agent run unattended|"
                            r"Remote logins to many hosts|Open admin sessions to many hosts|Cloud instance metadata|Secret store|Kubernetes service-account|wallets or seed|throwaway web endpoint", re.I)


def machine_speed(c, edges):
    """Score each source address on how fast and how broadly it acted. Agentic frameworks (ARTEX and similar) log on, spray,
    create accounts and move between hosts at a pace people do not reach; this puts a number on that pace per actor."""
    acts = collections.defaultdict(list)
    for r in c.s.q("SELECT ts,host,kind,src_ip,usr FROM events WHERE ts<>'' AND src_ip IS NOT NULL AND kind IN ('logon','logon_fail','explicit_cred','rdp_auth','account_create')"):
        ip = r["src_ip"]
        if ip in ("127.0.0.1", "::1", "-", "") or not c.is_ip(ip):
            continue
        t = tparse(r["ts"])
        if t:
            acts[ip].append((t, r["host"], r["kind"], r["usr"] or ""))
    out = []
    for ip, ev in acts.items():
        if len(ev) < 5:
            continue
        ev.sort()
        per_min = collections.Counter(t.strftime("%Y-%m-%dT%H:%M") for t, _, _, _ in ev)
        peak_min, peak = per_min.most_common(1)[0]
        gaps = [(b[0] - a[0]).total_seconds() for a, b in zip(ev, ev[1:])]
        med = sorted(gaps)[len(gaps) // 2] if gaps else None
        fails = [e for e in ev if e[2] == "logon_fail"]
        tried = {e[3].lower() for e in fails if e[3]}
        ok = [e for e in ev if e[2] in ("logon", "rdp_auth", "explicit_cred")]
        reuse = None
        if fails and ok:
            after = [e for e in ok if e[0] >= fails[-1][0]]
            if after:
                reuse = (after[0][0] - fails[-1][0]).total_seconds()
        first_on = {}
        for t, h, k, _ in ok:
            first_on.setdefault(h, t)
        hosts = sorted(first_on, key=lambda h: first_on[h])
        spread_h = None
        if len(hosts) >= 3:
            spread_h = (first_on[hosts[-1]] - first_on[hosts[0]]).total_seconds() / 3600.0
        score, why = 0, []
        if peak >= 60:
            score += 40; why.append("%d authentication events in one minute (%s)" % (peak, peak_min))
        elif peak >= 20:
            score += 30; why.append("%d authentication events in one minute (%s)" % (peak, peak_min))
        if med is not None and len(ev) >= 20 and med < 2:
            score += 15; why.append("median gap of %.1f s between %d events" % (med, len(ev)))
        if len(tried) >= 8:
            score += 20; why.append("password spraying across %d accounts" % len(tried))
        if reuse is not None and len(tried) >= 3 and reuse <= 300:
            score += 15; why.append("successful logon %d s after the last failure" % reuse)
        if spread_h is not None and spread_h <= 1:
            score += 25; why.append("reached %d hosts within %.0f minutes" % (len(hosts), spread_h * 60))
        elif spread_h is not None and spread_h <= 6:
            score += 10; why.append("reached %d hosts within %.1f hours" % (len(hosts), spread_h))
        if c.is_ioc_ip(ip):
            why.append("listed attacker address")
        if score < 25:
            continue
        out.append({"actor": ip, "node": c.node(ip), "score": min(score, 100), "label": "machine-speed" if score >= 50 else "possibly automated",
                    "events": len(ev), "peak_per_min": peak, "peak_minute": peak_min, "median_gap_s": med, "accounts_tried": len(tried),
                    "hosts": hosts[:15], "first": ev[0][0].isoformat(), "last": ev[-1][0].isoformat(), "why": "; ".join(why)})
    out.sort(key=lambda a: -a["score"])
    hostind = []
    for f in c.s.q("SELECT host,fid,severity,chk,detail FROM findings WHERE severity IN ('HIGH','MEDIUM')"):
        if AGENTIC_CHECKS.search(f["chk"] or ""):
            hostind.append({"host": f["host"], "fid": f["fid"], "severity": f["severity"], "check": f["chk"], "detail": (f["detail"] or "")[:240]})
    return {"actors": out, "host_indicators": hostind}


def analyse(store, iocs_path=None, internal=None, log=print):
    c = Ctx(store, iocs_path, internal)
    log("[hub] analysing %d hosts" % len(c.hosts))
    status = host_status(c)
    att = attacker_nodes(c)
    edges, scans = build_edges(c, status, att)
    for e in edges:
        for n in (e["src"], e["dst"]):
            if n not in status and n not in att and c.is_ip(n) and c.is_internal(n):
                status[n] = {"name": n, "status": "suspicious" if e["confidence"] == "high" else "touched", "why": ["seen only in network data: %s" % e["kind"]],
                             "risk": None, "ioc": 0, "high": 0, "medium": 0, "os": "", "ips": [n], "verdict": "", "has_host_data": False}
    net = network_analytics(c, att)
    for b in net["beacons"]:
        h = status.get(b["src"])
        if h and h["status"] in ("no evidence", "touched") and b["attacker"]:
            h["status"] = "compromised"
            h["why"].append("beacons to attacker infrastructure %s" % b["dst"])
    users = compromised_users(c, status, att, edges)
    tl = build_timeline(c, status, att, edges, net, users)
    fb = first_bad_times(c, status, tl, edges)
    tree, pz = infection_chain(c, status, att, edges, fb)
    paths = attack_paths(c, att, edges, status)
    pers = persistence(c)
    files, spread, purposes = files_summary(c)
    inv, probable = initial_access(c, status, att, tree, pz, fb)
    rc = root_cause(c, status, att, edges, users, inv, probable, pers, files, net, fb, scans)
    missing = sorted(n for n, h in status.items() if not h["has_host_data"])
    plan = response_plan(c, status, att, users, pers, files, rc, net, missing)
    fx = forensics(c, missing)
    agentic = machine_speed(c, edges)
    comp = [n for n, h in status.items() if h["status"] == "compromised"]
    phases = collections.OrderedDict()
    for t in tl:
        if t["severity"] == "LOW":
            continue
        p = phases.setdefault(t["tactic"], {"tactic": t["tactic"], "first": t["ts"], "last": t["ts"], "events": 0, "hosts": set()})
        p["last"] = t["ts"]
        p["events"] += 1
        p["hosts"].add(t["host"])
    phases = sorted(({**p, "hosts": sorted(x for x in p["hosts"] if x)} for p in phases.values()), key=lambda p: TACTIC_ORDER.index(p["tactic"]) if p["tactic"] in TACTIC_ORDER else 99)
    key = []
    if comp:
        key.append({"judgement": "%d host(s) compromised: %s" % (len(comp), ", ".join(sorted(comp)[:12])), "confidence": "high",
                    "why": "host verdicts, IOC matches and correlated network evidence"})
    if pz:
        t0 = next((t for t in tree if t["host"] == pz), {})
        key.append({"judgement": "Earliest compromised host (patient zero): %s, first malicious activity %s" % (pz, t0.get("first_bad") or "unknown"),
                    "confidence": t0.get("confidence", "medium"), "why": t0.get("why", "")})
    if probable:
        key.append({"judgement": "Probable initial access: %s (%s)" % (probable["vector"], probable["what"]), "confidence": probable["confidence"],
                    "why": "ranked first among %d candidates (patient zero, confidence, time)" % len(inv)})
    lat = [e for e in edges if not e["kind"].startswith(("inbound", "outbound"))]
    if lat:
        key.append({"judgement": "%d lateral movement link(s) between hosts; main methods: %s" % (len(lat), ", ".join(k for k, _ in collections.Counter(e["kind"] for e in lat).most_common(3))),
                    "confidence": "high" if any(e["confidence"] == "high" for e in lat) else "medium", "why": "logons, admin protocol flows and shared tools"})
    if users:
        key.append({"judgement": "%d account(s) to treat as compromised: %s" % (len(users), ", ".join(u["user"] for u in users[:10])), "confidence": users[0]["confidence"],
                    "why": "logons from attacker infrastructure, use along the lateral path, or unauthorised changes"})
    if net["beacons"] or net["exfil"]:
        key.append({"judgement": "%d beaconing channel(s) and %d large outbound transfer(s) detected" % (len(net["beacons"]), len(net["exfil"])), "confidence": "medium",
                    "why": "network flow analysis"})
    fast = [a for a in agentic["actors"] if a["label"] == "machine-speed"]
    if fast or len(agentic["host_indicators"]) >= 3:
        parts = []
        if fast:
            parts.append("%d source(s) acted at machine speed (%s)" % (len(fast), ", ".join(a["actor"] for a in fast[:5])))
        if agentic["host_indicators"]:
            parts.append("%d agentic indicator(s) on %d host(s)" % (len(agentic["host_indicators"]), len({h["host"] for h in agentic["host_indicators"]})))
        key.append({"judgement": "Autonomous (agentic) operation likely: " + "; ".join(parts),
                    "confidence": "high" if fast and agentic["host_indicators"] else "medium",
                    "why": "event rates, spraying followed by immediate credential use, speed of host-to-host spread, and host findings such as accounts created seconds apart or LLM API use"})
    if rc.get("dwell_days"):
        key.append({"judgement": "Attacker dwell time before detection: about %s days" % rc["dwell_days"], "confidence": "medium", "why": "first logged malicious activity to first collection"})
    score = min(100, 20 * min(3, len(comp)) + 10 * min(2, len(lat) // 2) + (15 if net["exfil"] else 0) + (10 if net["beacons"] else 0) + (5 if users else 0))
    level = "Critical" if score >= 80 else "High" if score >= 55 else "Medium" if score >= 25 else "Low"
    A = {"generated": now(), "case": store.meta("name") or os.path.basename(os.path.abspath(store.case_dir)), "ioc_file": c.ioc_path,
         "summary": {"level": level, "score": score, "hosts": len(c.hosts), "compromised": len(comp), "suspicious": sum(1 for h in status.values() if h["status"] == "suspicious"),
                     "network_only": len(missing), "attacker_nodes": len(att), "users": len(users), "lateral_edges": len(lat), "persistence": len(pers[0]),
                     "malicious_files": sum(1 for f in files if f["flag"] != "reviewed"), "patient_zero": pz,
                     "first_activity": min(fb.values()) if fb else None, "last_activity": max((t["ts"] for t in tl if t["severity"] != "LOW"), default=None),
                     "dwell_days": rc.get("dwell_days"), "key_judgements": key},
         "hosts": sorted(status.values(), key=lambda h: ({"compromised": 0, "suspicious": 1, "touched": 2}.get(h["status"], 3), -(h["risk"] or 0), h["name"])),
         "first_bad": fb, "attackers": sorted(att.values(), key=lambda a: a["first"] or "9999"), "edges": edges, "scans": scans,
         "infection": tree, "patient_zero": pz, "paths": paths, "users": users, "timeline": tl, "phases": phases,
         "persistence": pers[0], "persistence_types": pers[1], "files": files, "file_spread": spread, "file_purposes": purposes,
         "initial_access": inv, "probable_initial_access": probable, "root_cause": rc, "network": net, "response": plan, "forensics": fx,
         "matrix": tactic_matrix(c, tl), "tactics": TACTIC_ORDER, "agentic": agentic}
    with open(os.path.join(store.case_dir, "reports", "analysis.json"), "w", encoding="utf-8") as fh:
        json.dump(A, fh, indent=1, default=str)
    log("[hub] %s: %d compromised, %d suspicious, %d attacker nodes, %d edges, %d users, %d timeline events" % (level, len(comp), A["summary"]["suspicious"], len(att), len(edges), len(users), len(tl)))
    return A
