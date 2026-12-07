"""Collectors: live NetFlow v5/v9/IPFIX and syslog receivers, and pulls from Elasticsearch/OpenSearch and Splunk.

Everything is written to JSONL or text files under <case>/collected/ and then ingested like any other file,
so collected data is preserved as evidence in its original form.
"""
import base64
import datetime
import json
import os
import socket
import socketserver
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request

from .parsers import PROTO


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


class RotatingWriter:
    def __init__(self, folder, prefix):
        self.folder, self.prefix, self.cur, self.fh = folder, prefix, None, None
        self.lock = threading.Lock()
        os.makedirs(folder, exist_ok=True)

    def write(self, line):
        with self.lock:
            key = _now().strftime("%Y%m%d-%H")
            if key != self.cur:
                if self.fh:
                    self.fh.close()
                self.fh = open(os.path.join(self.folder, "%s-%s.jsonl" % (self.prefix, key)), "a", encoding="utf-8")
                self.cur = key
            self.fh.write(line + "\n")
            self.fh.flush()


# --------------------------------------------------------------------------- NetFlow / IPFIX
FIELDS = {1: "bytes", 2: "pkts", 4: "proto", 7: "sport", 8: "src", 11: "dport", 12: "dst", 21: "last_ms", 22: "first_ms",
          27: "src6", 28: "dst6", 85: "bytes", 86: "pkts", 150: "start_s", 151: "end_s", 152: "start_ms", 153: "end_ms", 6: "tcp_flags"}


def _ip(b):
    return socket.inet_ntop(socket.AF_INET6 if len(b) == 16 else socket.AF_INET, b)


class NetflowDecoder:
    def __init__(self):
        self.templates = {}

    def decode(self, data, exporter):
        ver = struct.unpack_from("!H", data, 0)[0]
        if ver == 5:
            return list(self._v5(data))
        if ver in (9, 10):
            return list(self._v9(data, exporter, ver))
        return []

    def _v5(self, d):
        count, uptime, secs, nsecs = struct.unpack_from("!HIII", d, 2)
        base = secs * 1000 + nsecs // 1000000 - uptime
        for i in range(count):
            o = 24 + i * 48
            if o + 48 > len(d):
                break
            src, dst, _, _, _, pk, by, first, last, sp, dp, _, flags, proto = struct.unpack_from("!4s4s4sHHIIIIHHBBB", d, o)
            yield {"ts": _ms_iso(base + first), "te": _ms_iso(base + last), "src": _ip(src), "dst": _ip(dst), "sport": sp, "dport": dp,
                   "proto": PROTO.get(str(proto), str(proto)), "bytes": by, "pkts": pk}

    def _v9(self, d, exporter, ver):
        if ver == 9:
            _, count, uptime, secs, _, srcid = struct.unpack_from("!HHIIII", d, 0)
            o = 20
        else:
            _, length, secs, _, srcid = struct.unpack_from("!HHIII", d, 0)
            uptime = None
            o = 16
        while o + 4 <= len(d):
            sid, slen = struct.unpack_from("!HH", d, o)
            if slen < 4:
                break
            body = d[o + 4:o + slen]
            if sid in (0, 2):
                p = 0
                while p + 4 <= len(body):
                    tid, fc = struct.unpack_from("!HH", body, p)
                    p += 4
                    fields = []
                    for _ in range(fc):
                        ftype, flen = struct.unpack_from("!HH", body, p)
                        p += 4
                        if ftype & 0x8000:
                            p += 4
                            ftype &= 0x7fff
                        fields.append((ftype, flen))
                    self.templates[(exporter, srcid, tid)] = fields
            elif sid >= 256:
                tpl = self.templates.get((exporter, srcid, sid))
                if tpl:
                    rl = sum(f[1] for f in tpl)
                    p = 0
                    while rl and p + rl <= len(body):
                        rec = {}
                        for ftype, flen in tpl:
                            raw = body[p:p + flen]
                            p += flen
                            name = FIELDS.get(ftype)
                            if not name:
                                continue
                            if name in ("src", "dst", "src6", "dst6"):
                                rec[name.rstrip("6")] = _ip(raw)
                            else:
                                rec[name] = int.from_bytes(raw, "big")
                        out = {"src": rec.get("src"), "dst": rec.get("dst"), "sport": rec.get("sport"), "dport": rec.get("dport"),
                               "proto": PROTO.get(str(rec.get("proto")), str(rec.get("proto"))), "bytes": rec.get("bytes", 0), "pkts": rec.get("pkts")}
                        if "start_ms" in rec:
                            out["ts"], out["te"] = _ms_iso(rec["start_ms"]), _ms_iso(rec.get("end_ms", rec["start_ms"]))
                        elif "start_s" in rec:
                            out["ts"], out["te"] = _ms_iso(rec["start_s"] * 1000), _ms_iso(rec.get("end_s", rec["start_s"]) * 1000)
                        elif uptime is not None and "first_ms" in rec:
                            base = secs * 1000 - uptime
                            out["ts"], out["te"] = _ms_iso(base + rec["first_ms"]), _ms_iso(base + rec.get("last_ms", rec["first_ms"]))
                        else:
                            out["ts"] = _ms_iso(secs * 1000)
                        if out["src"]:
                            yield out
            o += slen


def _ms_iso(ms):
    return datetime.datetime.fromtimestamp(ms / 1000.0, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_netflow(case_dir, listen, stop=None):
    host, port = listen.rsplit(":", 1)
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, int(port)))
    sock.settimeout(1.0)
    w = RotatingWriter(os.path.join(case_dir, "collected", "netflow"), "netflow")
    dec = NetflowDecoder()
    n = 0
    print("[hub] NetFlow/IPFIX collector listening on udp/%s; writing to collected/netflow" % listen)
    while not (stop and stop.is_set()):
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        try:
            for f in dec.decode(data, addr[0]):
                f["exporter"] = addr[0]
                w.write(json.dumps(f))
                n += 1
        except Exception:
            continue
        if n and n % 10000 == 0:
            print("[hub] %d flows collected" % n)


# --------------------------------------------------------------------------- syslog
def run_syslog(case_dir, listen, stop=None):
    host, port = listen.rsplit(":", 1)
    folder = os.path.join(case_dir, "collected", "syslog")
    os.makedirs(folder, exist_ok=True)
    lock = threading.Lock()

    def save(sender, line):
        with lock:
            fn = os.path.join(folder, "%s-%s.log" % (sender.replace(":", "_"), _now().strftime("%Y%m%d")))
            with open(fn, "a", encoding="utf-8", errors="replace") as fh:
                fh.write(line.rstrip("\r\n") + "\n")  # device time is kept; see parsers.line_ts

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            save(self.client_address[0], self.request[0].decode("utf-8", "replace"))

    class TCP(socketserver.StreamRequestHandler):
        def handle(self):
            for line in self.rfile:
                save(self.client_address[0], line.decode("utf-8", "replace"))

    u = socketserver.ThreadingUDPServer((host, int(port)), UDP)
    t = socketserver.ThreadingTCPServer((host, int(port)), TCP)
    for s in (u, t):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("[hub] syslog receiver on udp+tcp/%s; writing to collected/syslog" % listen)
    try:
        while not (stop and stop.is_set()):
            time.sleep(1)
    finally:
        u.shutdown()
        t.shutdown()


# --------------------------------------------------------------------------- SIEM pulls
def _ctx(insecure):
    c = ssl.create_default_context()
    if insecure:
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    return c


def pull_elastic(case_dir, url, index, since="7d", query=None, api_key=None, user=None, password=None, insecure=False, max_docs=2000000):
    """Pull documents from Elasticsearch/OpenSearch using search_after paging. ECS fields are mapped at ingest."""
    hdr = {"Content-Type": "application/json"}
    if api_key:
        hdr["Authorization"] = "ApiKey " + api_key
    elif user:
        hdr["Authorization"] = "Basic " + base64.b64encode(("%s:%s" % (user, password or "")).encode()).decode()
    q = {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-" + since}}}]}}
    if query:
        q["bool"]["must"] = [{"query_string": {"query": query}}]
    body = {"size": 5000, "query": q, "sort": [{"@timestamp": "asc"}, {"_doc": "asc"}]}
    out = os.path.join(case_dir, "collected", "siem", "elastic-%s-%s.jsonl" % (index.replace("*", "x").replace(",", "_"), _now().strftime("%Y%m%dT%H%M%SZ")))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    n = 0
    with open(out, "w", encoding="utf-8") as fh:
        while n < max_docs:
            req = urllib.request.Request(url.rstrip("/") + "/" + urllib.parse.quote(index) + "/_search", data=json.dumps(body).encode(), headers=hdr, method="POST")
            with urllib.request.urlopen(req, context=_ctx(insecure), timeout=120) as r:
                res = json.load(r)
            hits = res.get("hits", {}).get("hits", [])
            if not hits:
                break
            for h in hits:
                fh.write(json.dumps(h.get("_source", {})) + "\n")
            n += len(hits)
            body["search_after"] = hits[-1]["sort"]
            print("[hub] pulled %d documents" % n)
    return out, n


def pull_splunk(case_dir, url, search, since="-7d", token=None, user=None, password=None, insecure=False):
    """Run a Splunk search through the REST export endpoint and save JSON results."""
    if not search.strip().startswith("search") and not search.strip().startswith("|"):
        search = "search " + search
    data = urllib.parse.urlencode({"search": search, "earliest_time": since, "output_mode": "json"}).encode()
    hdr = {}
    if token:
        hdr["Authorization"] = "Bearer " + token
    elif user:
        hdr["Authorization"] = "Basic " + base64.b64encode(("%s:%s" % (user, password or "")).encode()).decode()
    req = urllib.request.Request(url.rstrip("/") + "/services/search/jobs/export", data=data, headers=hdr, method="POST")
    out = os.path.join(case_dir, "collected", "siem", "splunk-%s.jsonl" % _now().strftime("%Y%m%dT%H%M%SZ"))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    n = 0
    with urllib.request.urlopen(req, context=_ctx(insecure), timeout=600) as r, open(out, "w", encoding="utf-8") as fh:
        for line in r:
            try:
                o = json.loads(line)
            except Exception:
                continue
            res = o.get("result")
            if res:
                if "_time" in res and "@timestamp" not in res:
                    res["@timestamp"] = res["_time"]
                fh.write(json.dumps(res) + "\n")
                n += 1
    return out, n
