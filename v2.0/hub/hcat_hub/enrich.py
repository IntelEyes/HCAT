"""Optional online enrichment. OFF unless the operator passes --online.

Only public indicators leave the network: external IP addresses and file hashes. Internal addresses,
host names, user names and file contents are never sent. Results are cached in the case database.
Keys are read from environment variables: ABUSEIPDB_KEY, ABUSECH_KEY (ThreatFox / MalwareBazaar), VT_KEY.
"""
import datetime
import ipaddress
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "HCAT-Hub/2.0 (incident response enrichment)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _get(url, headers=None, data=None, timeout=20):
    req = urllib.request.Request(url, data=data, headers=dict({"User-Agent": UA, "Accept": "application/json"}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global
    except ValueError:
        return False


def enrich(store, A, log=print, max_ips=200, max_hashes=100):
    done = {"kev": 0, "internetdb": 0, "abuseipdb": 0, "threatfox": 0, "malwarebazaar": 0, "virustotal": 0, "errors": 0}
    try:
        if not store.get_enrich("kev", "cisa"):
            k = _get(KEV_URL, timeout=60)
            ids = [v.get("cveID") for v in k.get("vulnerabilities", [])]
            store.put_enrich("kev", "cisa", {"ids": ids, "version": k.get("catalogVersion")}, _now())
            done["kev"] = len(ids)
    except Exception as ex:
        done["errors"] += 1
        log("[enrich] CISA KEV failed: %s" % ex)
    ips = [a["ip"] for a in A.get("attackers", []) if public(a["ip"])]
    ips += [b["dst"] for b in A["network"]["beacons"] if public(b["dst"])] + [x["dst"] for x in A["network"]["exfil"] if public(x["dst"])]
    seen = []
    for ip in ips:
        if ip not in seen:
            seen.append(ip)
    abuse, tfk, vt = os.environ.get("ABUSEIPDB_KEY"), os.environ.get("ABUSECH_KEY"), os.environ.get("VT_KEY")
    for ip in seen[:max_ips]:
        if store.get_enrich(ip, "internetdb") is None:
            try:
                store.put_enrich(ip, "internetdb", _get("https://internetdb.shodan.io/%s" % ip), _now())
                done["internetdb"] += 1
            except urllib.error.HTTPError as ex:
                store.put_enrich(ip, "internetdb", {"status": ex.code}, _now())
            except Exception as ex:
                done["errors"] += 1
                log("[enrich] InternetDB %s: %s" % (ip, ex))
            time.sleep(0.2)
        if abuse and store.get_enrich(ip, "abuseipdb") is None:
            try:
                d = _get("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}), {"Key": abuse}).get("data", {})
                store.put_enrich(ip, "abuseipdb", {k: d.get(k) for k in ("abuseConfidenceScore", "countryCode", "isp", "usageType", "totalReports", "lastReportedAt")}, _now())
                done["abuseipdb"] += 1
            except Exception as ex:
                done["errors"] += 1
                log("[enrich] AbuseIPDB %s: %s" % (ip, ex))
        if tfk and store.get_enrich(ip, "threatfox") is None:
            try:
                d = _get("https://threatfox-api.abuse.ch/api/v1/", {"Auth-Key": tfk, "Content-Type": "application/json"}, json.dumps({"query": "search_ioc", "search_term": ip}).encode())
                rows = d.get("data") if isinstance(d.get("data"), list) else []
                store.put_enrich(ip, "threatfox", [{k: r.get(k) for k in ("malware_printable", "threat_type", "first_seen", "confidence_level", "tags")} for r in rows[:5]], _now())
                done["threatfox"] += 1
            except Exception as ex:
                done["errors"] += 1
                log("[enrich] ThreatFox %s: %s" % (ip, ex))
    hashes = []
    for f in A.get("files", []):
        if f.get("sha256") and f["flag"] != "reviewed" and f["sha256"] not in hashes:
            hashes.append(f["sha256"])
    for h in hashes[:max_hashes]:
        if tfk and store.get_enrich(h, "malwarebazaar") is None:
            try:
                d = _get("https://mb-api.abuse.ch/api/v1/", {"Auth-Key": tfk}, urllib.parse.urlencode({"query": "get_info", "hash": h}).encode())
                rows = d.get("data") if isinstance(d.get("data"), list) else []
                store.put_enrich(h, "malwarebazaar", [{k: r.get(k) for k in ("signature", "file_type", "first_seen", "tags")} for r in rows[:3]], _now())
                done["malwarebazaar"] += 1
            except Exception as ex:
                done["errors"] += 1
                log("[enrich] MalwareBazaar %s: %s" % (h[:12], ex))
        if vt and store.get_enrich(h, "virustotal") is None:
            try:
                d = _get("https://www.virustotal.com/api/v3/files/%s" % h, {"x-apikey": vt}).get("data", {}).get("attributes", {})
                st = d.get("last_analysis_stats", {})
                store.put_enrich(h, "virustotal", {"malicious": st.get("malicious"), "suspicious": st.get("suspicious"), "label": (d.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                                                   "names": (d.get("names") or [])[:5]}, _now())
                done["virustotal"] += 1
                time.sleep(15)  # public API: 4 requests per minute
            except urllib.error.HTTPError as ex:
                store.put_enrich(h, "virustotal", {"status": ex.code}, _now())
            except Exception as ex:
                done["errors"] += 1
                log("[enrich] VirusTotal %s: %s" % (h[:12], ex))
    log("[enrich] %s" % ", ".join("%s %d" % kv for kv in done.items()))
    return done


def attach(store, A):
    """Copy cached enrichment into the analysis (used after enrich, and on every analysis if cache exists)."""
    kev = set((store.get_enrich("kev", "cisa") or {}).get("ids", []))
    for f in A.get("files", []):
        e = {p: store.get_enrich(f.get("sha256") or "", p) for p in ("malwarebazaar", "virustotal")}
        e = {k: v for k, v in e.items() if v}
        if e:
            f["enrich"] = e
    if kev:
        for i in A.get("initial_access", []):
            hit = [k for k in kev if k in (i.get("what") or "")]
            if hit:
                i["kev"] = hit
                i["outcome"] = ("%s; in CISA KEV" % i.get("outcome", "")).strip("; ")
    return A
