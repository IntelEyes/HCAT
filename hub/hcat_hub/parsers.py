"""Parsers for network and log sources. Each parser yields (table, row) tuples for the case store.

Detected automatically from content: nfdump CSV, NetFlow JSONL (from the HCAT collector), Zeek
(conn/dns/http/ssl, TSV or JSON), Suricata eve.json, FortiGate, Palo Alto traffic CSV, Cisco ASA,
pfSense filterlog, Squid access log, BIND query log, Windows DNS debug log, Windows event XML
(wevtutil /f:xml) and EVTX (needs the optional python-evtx package), ECS/Elastic JSON,
and generic CSV/JSONL with recognisable column names.
"""
import csv
import datetime
import io
import json
import re
import xml.etree.ElementTree as ET

MON = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
PROTO = {"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "58": "icmp6"}


def iso(v, default_year=None):
    """Normalise many timestamp styles to ISO 8601 UTC."""
    if v is None or v == "":
        return ""
    if isinstance(v, (int, float)) or re.fullmatch(r"\d{9,13}(\.\d+)?", str(v)):
        f = float(v)
        if f > 1e12:
            f /= 1000.0
        return datetime.datetime.fromtimestamp(f, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    s = str(v).strip()
    m = re.fullmatch(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z?", s)
    if m:
        return "%s-%s-%sT%s:%s:%sZ" % m.groups()
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,]\d+)?\s*(Z|[+-]\d{2}:?\d{2})?", s)
    if m:
        d = datetime.datetime(*[int(m.group(i)) for i in range(1, 7)])
        z = m.group(7)
        if z and z != "Z":
            sg = 1 if z[0] == "+" else -1
            d -= sg * datetime.timedelta(hours=int(z[1:3]), minutes=int(z[-2:]))
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    m = re.match(r"(\d{1,2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-])(\d{2})(\d{2}))?", s)
    if m:
        d = datetime.datetime(int(m.group(3)), MON[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)))
        if m.group(7):
            off = datetime.timedelta(hours=int(m.group(8)), minutes=int(m.group(9)))
            d = d - off if m.group(7) == "+" else d + off
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    m = re.match(r"([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})", s)
    if m:
        y = default_year or datetime.datetime.now(datetime.timezone.utc).year
        return datetime.datetime(y, MON[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))).strftime("%Y-%m-%dT%H:%M:%SZ")
    m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{4}) (\d{1,2}):(\d{2}):(\d{2})(?: ?([AP]M))?", s)
    if m:
        h = int(m.group(4))
        if m.group(7) == "PM" and h < 12:
            h += 12
        if m.group(7) == "AM" and h == 12:
            h = 0
        return datetime.datetime(int(m.group(3)), int(m.group(1)), int(m.group(2)), h, int(m.group(5)), int(m.group(6))).strftime("%Y-%m-%dT%H:%M:%SZ")
    return s[:25]


def toint(v):
    try:
        return int(float(v))
    except Exception:
        return None


def flow(ts, src, dst, sport, dport, proto, byts, pkts=None, te=None, action=None, source=""):
    p = str(proto or "").lower()
    p = PROTO.get(p, p)
    return ("flows", {"ts": iso(ts), "te": iso(te) if te else "", "src": src, "dst": dst, "sport": toint(sport), "dport": toint(dport),
                      "proto": p, "bytes": toint(byts) or 0, "pkts": toint(pkts), "action": action, "source": source})


# --------------------------------------------------------------------------- individual formats
def p_nfdump(lines, src):
    rdr = csv.DictReader(lines)
    for r in rdr:
        if not r.get("sa") or r.get("ts", "").startswith("Summary"):
            continue
        yield flow(r.get("ts"), r.get("sa"), r.get("da"), r.get("sp"), r.get("dp"), r.get("pr"), (toint(r.get("ibyt")) or 0) + (toint(r.get("obyt")) or 0),
                   r.get("ipkt"), r.get("te"), None, src)


def p_jsonl_generic(lines, src):
    for line in lines:
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        yield from map_json(o, src)


def g(o, *keys):
    for k in keys:
        cur = o
        ok = True
        for part in k.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok and cur not in (None, ""):
            return cur
    return None


def map_json(o, src):
    """Map Suricata eve, Zeek JSON, ECS/Elastic, HCAT collector and generic JSON records."""
    et = o.get("event_type")
    if et:  # Suricata eve.json
        ts = o.get("timestamp")
        if et == "flow":
            f = o.get("flow", {})
            yield flow(ts, o.get("src_ip"), o.get("dest_ip"), o.get("src_port"), o.get("dest_port"), o.get("proto"),
                       (f.get("bytes_toserver", 0) or 0) + (f.get("bytes_toclient", 0) or 0), (f.get("pkts_toserver", 0) or 0) + (f.get("pkts_toclient", 0) or 0), f.get("end"), None, src)
        elif et == "alert":
            a = o.get("alert", {})
            yield ("alerts", {"ts": iso(ts), "src": o.get("src_ip"), "dst": o.get("dest_ip"), "dport": toint(o.get("dest_port")), "signature": a.get("signature"), "severity": str(a.get("severity")), "source": src})
        elif et == "dns":
            dq = o.get("dns", {})
            yield ("dns", {"ts": iso(ts), "client": o.get("src_ip"), "query": dq.get("rrname"), "qtype": dq.get("rrtype"), "answer": json.dumps(dq.get("answers", ""))[:300] if dq.get("answers") else dq.get("rdata"), "rcode": dq.get("rcode"), "source": src})
        elif et == "http":
            h = o.get("http", {})
            yield ("http", {"ts": iso(ts), "client": o.get("src_ip"), "server": o.get("dest_ip"), "host": h.get("hostname"), "method": h.get("http_method"), "uri": h.get("url"), "status": str(h.get("status", "")), "ua": h.get("http_user_agent"), "bytes": toint(h.get("length")), "source": src})
        return
    if "id.orig_h" in o:  # Zeek JSON
        yield from zeek_row(o, src)
        return
    s_ip = g(o, "source.ip", "src_ip", "src", "srcaddr", "sa", "client.ip", "SourceIp", "src_addr", "ipv4_src_addr")
    d_ip = g(o, "destination.ip", "dst_ip", "dst", "dstaddr", "da", "server.ip", "DestinationIp", "dst_addr", "ipv4_dst_addr", "dest_ip")
    ts = g(o, "@timestamp", "timestamp", "ts", "event.start", "time", "_time", "first_switched", "start")
    q = g(o, "dns.question.name", "query", "dns_query", "QueryName")
    if q and (s_ip or g(o, "client.ip")):
        yield ("dns", {"ts": iso(ts), "client": s_ip, "query": q, "qtype": g(o, "dns.question.type", "qtype"), "answer": str(g(o, "dns.answers.data", "answer", "dns.resolved_ip") or "")[:300], "rcode": g(o, "dns.response_code", "rcode"), "source": src})
        return
    url = g(o, "url.original", "url.full", "uri", "url")
    if url and s_ip:
        yield ("http", {"ts": iso(ts), "client": s_ip, "server": d_ip, "host": g(o, "url.domain", "host"), "method": g(o, "http.request.method", "method"), "uri": url, "status": str(g(o, "http.response.status_code", "status") or ""), "ua": g(o, "user_agent.original", "ua", "user_agent"), "bytes": toint(g(o, "http.response.bytes", "bytes")), "source": src})
        return
    if s_ip and d_ip:
        b = g(o, "network.bytes", "bytes", "in_bytes", "octets", "byts")
        if b is None:
            b = (toint(g(o, "source.bytes")) or 0) + (toint(g(o, "destination.bytes")) or 0)
        yield flow(ts, s_ip, d_ip, g(o, "source.port", "src_port", "sport", "sp", "l4_src_port"), g(o, "destination.port", "dst_port", "dport", "dp", "l4_dst_port", "dest_port"),
                   g(o, "network.transport", "proto", "protocol", "pr"), b, g(o, "network.packets", "pkts", "packets", "in_pkts"), g(o, "event.end", "te", "last_switched", "end"), g(o, "event.action", "action"), src)
        return
    code = g(o, "event.code", "EventID", "event_id", "winlog.event_id")
    if code:
        d = dict(o)
        d.update(g(o, "winlog.event_data", "event_data", "EventData") or {})
        yield from evt_record(str(code), ts, g(o, "winlog.computer_name", "host.name", "Computer", "hostname"), d, src, str(g(o, "winlog.channel", "Channel", "channel") or ""))


def zeek_row(r, src):
    ts = r.get("ts")
    if "conn_state" in r or "orig_bytes" in r:
        yield flow(ts, r.get("id.orig_h"), r.get("id.resp_h"), r.get("id.orig_p"), r.get("id.resp_p"), r.get("proto"),
                   (toint(r.get("orig_bytes")) or 0) + (toint(r.get("resp_bytes")) or 0), (toint(r.get("orig_pkts")) or 0) + (toint(r.get("resp_pkts")) or 0), None, r.get("conn_state"), src)
    elif "query" in r:
        yield ("dns", {"ts": iso(ts), "client": r.get("id.orig_h"), "query": r.get("query"), "qtype": r.get("qtype_name"), "answer": str(r.get("answers"))[:300], "rcode": r.get("rcode_name"), "source": src})
    elif "method" in r or "uri" in r:
        yield ("http", {"ts": iso(ts), "client": r.get("id.orig_h"), "server": r.get("id.resp_h"), "host": r.get("host"), "method": r.get("method"), "uri": r.get("uri"), "status": str(r.get("status_code", "")), "ua": r.get("user_agent"), "bytes": toint(r.get("response_body_len")), "source": src})
    elif "server_name" in r:
        yield ("dns", {"ts": iso(ts), "client": r.get("id.orig_h"), "query": r.get("server_name"), "qtype": "TLS-SNI", "answer": r.get("id.resp_h"), "rcode": "", "source": src})


def p_zeek_tsv(lines, src):
    fields = None
    for line in lines:
        line = line.rstrip("\n")
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if line.startswith("#") or not fields:
            continue
        v = [None if x in ("-", "(empty)") else x for x in line.split("\t")]
        yield from zeek_row(dict(zip(fields, v)), src)


KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def p_fortigate(lines, src):
    for line in lines:
        if "srcip=" not in line:
            continue
        kv = {k: v.strip('"') for k, v in KV.findall(line)}
        ts = (kv.get("date", "") + " " + kv.get("time", "")).strip() or kv.get("eventtime")
        if kv.get("type") in ("traffic", None) and kv.get("dstip"):
            yield flow(ts, kv.get("srcip"), kv.get("dstip"), kv.get("srcport"), kv.get("dstport"), kv.get("proto"),
                       (toint(kv.get("sentbyte")) or 0) + (toint(kv.get("rcvdbyte")) or 0), (toint(kv.get("sentpkt")) or 0) + (toint(kv.get("rcvdpkt")) or 0), None, kv.get("action"), src)
        if kv.get("hostname") and kv.get("url"):
            yield ("http", {"ts": iso(ts), "client": kv.get("srcip"), "server": kv.get("dstip"), "host": kv.get("hostname"), "method": kv.get("method"), "uri": kv.get("url"), "status": kv.get("action"), "ua": kv.get("agent"), "bytes": None, "source": src})
        if kv.get("qname"):
            yield ("dns", {"ts": iso(ts), "client": kv.get("srcip"), "query": kv.get("qname"), "qtype": kv.get("qtype"), "answer": kv.get("ipaddr"), "rcode": kv.get("action"), "source": src})


def p_paloalto(lines, src):
    for line in lines:
        i = line.find(",TRAFFIC,")
        if i < 0:
            continue
        start = line.rfind(" ", 0, max(0, line.find(",") )) + 1
        f = next(csv.reader([line[start:]]))
        if len(f) < 32:
            continue
        yield flow(f[1] or f[6], f[7], f[8], f[24], f[25], f[29], f[31], f[32] if len(f) > 32 else None, None, f[30], src)


ASA_BUILT = re.compile(r"%(?:ASA|FTD)-\d-30201[35]: Built (inbound|outbound) (TCP|UDP) connection \d+ for [\w-]+:([\d.]+)/(\d+) .*? to [\w-]+:([\d.]+)/(\d+)")
ASA_TEAR = re.compile(r"%(?:ASA|FTD)-\d-30201[46]: Teardown (TCP|UDP) connection \d+ for [\w-]+:([\d.]+)/(\d+) to [\w-]+:([\d.]+)/(\d+) duration [\d:]+ bytes (\d+)")
ASA_DENY = re.compile(r"%(?:ASA|FTD)-\d-106023: Deny (\w+) src [\w-]+:([\d.]+)/(\d+) dst [\w-]+:([\d.]+)/(\d+)")


def line_ts(line):
    """Timestamp at the start of a syslog line, after an optional <PRI> and version."""
    s = re.sub(r"^<\d{1,3}>\d?\s*", "", line)
    return iso(s[:25]) if re.match(r"\d{4}-|[A-Z][a-z]{2} ", s) else ""


def p_asa(lines, src):
    for line in lines:
        ts = line_ts(line)
        m = ASA_TEAR.search(line)
        if m:
            yield flow(ts, m.group(2), m.group(4), m.group(3), m.group(5), m.group(1).lower(), m.group(6), None, None, "teardown", src)
            continue
        m = ASA_DENY.search(line)
        if m:
            yield flow(ts, m.group(2), m.group(4), m.group(3), m.group(5), m.group(1).lower(), 0, None, None, "deny", src)


def p_pfsense(lines, src):
    for line in lines:
        i = line.find("filterlog")
        if i < 0:
            continue
        body = line[line.find(":", i) + 1:].strip()
        f = body.split(",")
        if len(f) < 22 or f[8] != "4":
            continue
        ts = line_ts(line)
        yield flow(ts, f[18], f[19], f[20] if f[16] in ("tcp", "udp") else None, f[21] if f[16] in ("tcp", "udp") else None, f[16], toint(f[17]) or 0, 1, None, f[6], src)


def p_squid(lines, src):
    for line in lines:
        f = line.split()
        if len(f) < 7 or not re.match(r"\d{9,10}\.\d+", f[0]):
            continue
        url = f[6]
        host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
        code = f[3].split("/")[-1]
        yield ("http", {"ts": iso(f[0]), "client": f[2], "server": f[8].split("/")[-1] if len(f) > 8 else "", "host": host, "method": f[5], "uri": url, "status": code, "ua": None, "bytes": toint(f[4]), "source": src})


BIND = re.compile(r"client (?:@\S+ )?([\d.a-f:]+)#\d+ \(([^)]+)\): query: (\S+) IN (\S+)")
WINDNS = re.compile(r"^(\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2}(?: [AP]M)?) .*?PACKET .*?UDP (Rcv|Snd) ([\d.]+) .*?\] (\w+)\s+(\(\d+\).+)$")


def p_dnslogs(lines, src):
    for line in lines:
        m = BIND.search(line)
        if m:
            yield ("dns", {"ts": iso(line[:24]) if re.match(r"\d", line) else iso(line[:15]), "client": m.group(1), "query": m.group(3), "qtype": m.group(4), "answer": "", "rcode": "", "source": src})
            continue
        m = WINDNS.search(line)
        if m and m.group(2) == "Rcv":
            q = re.sub(r"\(\d+\)", ".", m.group(5)).strip(".")
            yield ("dns", {"ts": iso(m.group(1)), "client": m.group(3), "query": q, "qtype": m.group(4), "answer": "", "rcode": "", "source": src})


def p_csv_generic(lines, src):
    rdr = csv.DictReader(lines)
    for r in rdr:
        yield from map_json({k.strip(): v for k, v in r.items() if k}, src)


# --------------------------------------------------------------------------- Windows events
KIND = {"4624": "logon", "4625": "logon_fail", "4648": "explicit_cred", "4672": "special_priv", "4688": "process", "4697": "service_install",
        "7045": "service_install", "4698": "task_create", "4720": "account_create", "4728": "group_add", "4732": "group_add", "4756": "group_add",
        "1102": "log_clear", "104": "log_clear", "1149": "rdp_auth", "18456": "sql_login_fail", "15457": "sql_config"}
SYSMON = {"1": "process", "3": "net_conn", "8": "remote_thread", "10": "process_access", "11": "file_create", "13": "reg_set", "22": "dns"}


def evt_record(eid, ts, host, d, src, channel=""):
    sysmon = "Sysmon" in channel or "sysmon" in src.lower() and eid in SYSMON
    kind = SYSMON.get(eid) if sysmon else KIND.get(eid)
    if not kind:
        return
    def v(*k):
        for x in k:
            if d.get(x) not in (None, "", "-"):
                return str(d.get(x))
        return None
    usr = v("TargetUserName", "SubjectUserName", "User", "AccountName")
    dom = v("TargetDomainName")
    if usr and dom and "\\" not in usr:
        usr = dom + "\\" + usr
    detail = {"4624": lambda: "type %s auth %s from %s" % (v("LogonType"), v("AuthenticationPackageName"), v("WorkstationName")),
              "7045": lambda: "%s -> %s" % (v("ServiceName"), v("ImagePath")), "4697": lambda: "%s -> %s" % (v("ServiceName"), v("ServiceFileName")),
              "4698": lambda: "%s" % v("TaskName"), "4688": lambda: "%s (parent %s)" % (v("CommandLine") or v("NewProcessName"), v("ParentProcessName"))}.get(eid, lambda: "")()
    if sysmon:
        detail = {"1": lambda: "%s (parent %s)" % (v("CommandLine"), v("ParentImage")), "3": lambda: "%s -> %s:%s" % (v("Image"), v("DestinationIp"), v("DestinationPort")),
                  "11": lambda: v("TargetFilename") or "", "13": lambda: "%s = %s" % (v("TargetObject"), v("Details")), "22": lambda: "%s by %s" % (v("QueryName"), v("Image")),
                  "8": lambda: "%s -> %s" % (v("SourceImage"), v("TargetImage")), "10": lambda: "%s -> %s %s" % (v("SourceImage"), v("TargetImage"), v("GrantedAccess"))}.get(eid, lambda: "")()
    row = {"ts": iso(ts), "host": host, "source": src, "kind": kind, "src_ip": v("IpAddress", "SourceIp", "ClientAddress"),
           "dst_ip": v("DestinationIp"), "dst_port": toint(v("DestinationPort")), "usr": usr, "process": v("NewProcessName", "Image", "ProcessName"),
           "detail": ("EID %s %s" % (eid, detail or ""))[:600], "severity": None}
    yield ("events", row)
    if sysmon and eid == "3" and row["src_ip"] and row["dst_ip"]:
        yield flow(ts, v("SourceIp"), v("DestinationIp"), v("SourcePort"), v("DestinationPort"), v("Protocol"), 0, None, None, "sysmon", src)
    if sysmon and eid == "22":
        yield ("dns", {"ts": iso(ts), "client": host, "query": v("QueryName"), "qtype": "", "answer": (v("QueryResults") or "")[:300], "rcode": v("QueryStatus"), "source": src})


NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def xml_events(text, src):
    for chunk in re.findall(r"<Event[ >].*?</Event>", text, re.S):
        try:
            e = ET.fromstring(chunk)
        except ET.ParseError:
            continue
        sysn = e.find(NS + "System")
        if sysn is None:
            continue
        eid = (sysn.findtext(NS + "EventID") or "").strip()
        tc = sysn.find(NS + "TimeCreated")
        ts = tc.get("SystemTime") if tc is not None else ""
        host = sysn.findtext(NS + "Computer")
        ch = sysn.findtext(NS + "Channel") or ""
        data = {}
        for dn in e.iter(NS + "Data"):
            if dn.get("Name"):
                data[dn.get("Name")] = dn.text
        ud = e.find(NS + "UserData")
        if ud is not None:
            for x in ud.iter():
                if x.text and x.text.strip():
                    data[x.tag.split("}")[-1]] = x.text.strip()
        yield from evt_record(eid, ts, host, data, src, ch)


def evtx_file(path, src):
    try:
        import Evtx.Evtx as evtx  # optional dependency: pip install python-evtx
    except ImportError:
        raise RuntimeError("EVTX parsing needs the optional 'python-evtx' package (pip install python-evtx), "
                           "or export with: wevtutil qe Security /lf:true /f:xml > security.xml")
    with evtx.Evtx(path) as log:
        for rec in log.records():
            try:
                yield from xml_events(rec.xml(), src)
            except Exception:
                continue


# --------------------------------------------------------------------------- detection
def detect(path, head):
    low = path.lower()
    h = head[:4000]
    if low.endswith(".evtx"):
        return "evtx"
    if "<Event xmlns" in h or "<Events>" in h:
        return "winxml"
    if h.startswith("ts,te,td,sa,da") or ",sa,da,sp,dp," in h:
        return "nfdump"
    if h.startswith("#separator") or "#fields\tts\tuid" in h:
        return "zeek"
    if "srcip=" in h and ("devname=" in h or "logid=" in h):
        return "fortigate"
    if ",TRAFFIC," in h:
        return "paloalto"
    if "%ASA-" in h or "%FTD-" in h:
        return "asa"
    if "filterlog" in h:
        return "pfsense"
    if re.search(r"^\d{9,10}\.\d{3}\s+\d+\s+[\d.a-f:]+\s+\w+/\d{3}", h, re.M):
        return "squid"
    if "query: " in h and "client " in h or "PACKET" in h and "UDP Rcv" in h:
        return "dnslog"
    if h.lstrip().startswith("{"):
        return "jsonl"
    if "," in h.split("\n")[0]:
        return "csv"
    return None


PARSERS = {"nfdump": p_nfdump, "zeek": p_zeek_tsv, "fortigate": p_fortigate, "paloalto": p_paloalto, "asa": p_asa,
           "pfsense": p_pfsense, "squid": p_squid, "dnslog": p_dnslogs, "jsonl": p_jsonl_generic, "csv": p_csv_generic}


def parse_text(path, text, kind=None):
    src = path.split("/")[-1].split("\\")[-1]
    kind = kind or detect(path, text)
    if kind == "winxml":
        return kind, xml_events(text, src)
    if kind in PARSERS:
        return kind, PARSERS[kind](io.StringIO(text), src)
    return None, iter(())
