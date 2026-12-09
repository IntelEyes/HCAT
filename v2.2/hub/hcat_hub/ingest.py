"""Ingest HCAT host archives, network/log files and folders into the case store.

Archives are read in memory (never extracted to disk), so a crafted archive cannot write outside the case.
Every source is hashed and recorded for chain of custody.
"""
import csv
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import tarfile
import zipfile

from . import fileanalysis
from .parsers import iso, parse_text, evtx_file, toint


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class ArchiveReader:
    def __init__(self, path):
        self.path = path
        if path.lower().endswith(".zip"):
            self.z = zipfile.ZipFile(path)
            self.names = [n.replace("\\", "/") for n in self.z.namelist()]
            self._map = dict(zip(self.names, self.z.namelist()))
            self.kind = "zip"
        else:
            self.t = tarfile.open(path, "r:*")
            self.members = {m.name: m for m in self.t.getmembers() if m.isfile()}
            self.names = list(self.members)
            self.kind = "tar"
        prefixes = [n.split("/")[0] for n in self.names if "/" in n]
        self.root = max(set(prefixes), key=prefixes.count) + "/" if prefixes else ""

    def read(self, rel):
        n = self.root + rel
        if self.kind == "zip":
            if n in self._map:
                return self.z.read(self._map[n])
        elif n in self.members:
            return self.t.extractfile(self.members[n]).read()
        return None

    def glob(self, prefix, suffix=""):
        return [n[len(self.root):] for n in self.names if n.startswith(self.root + prefix) and n.endswith(suffix)]

    def text(self, rel):
        b = self.read(rel)
        return b.decode("utf-8-sig", "replace") if b is not None else None


def jcap(o, n):
    """JSON text no longer than n characters that is still valid JSON (lists and strings are shortened)."""
    s = json.dumps(o, default=str)
    if len(s) <= n:
        return s

    def shrink(x, k):
        if isinstance(x, dict):
            return {a: shrink(b, k) for a, b in x.items()}
        if isinstance(x, list):
            return [shrink(b, k) for b in x[:k]]
        if isinstance(x, str):
            return x[:k * 10]
        return x
    for k in (20, 10, 5, 2, 1):
        s = json.dumps(shrink(o, k), default=str)
        if len(s) <= n:
            return s
    return json.dumps({"truncated": True})


def csv_rows(text):
    return list(csv.DictReader(io.StringIO(text))) if text else []


def is_host_archive(path):
    return bool(re.search(r"(^|_)HCA_.+\.(zip|tar\.gz|tgz)$", os.path.basename(path)))


def ingest_host_archive(store, path):
    ar = ArchiveReader(path)
    sysinfo = ar.text("raw/system.txt") or ""
    hj = json.loads(ar.text("raw/hub/host.json") or "{}")
    m = re.search(r"^Host:\s*(\S+)", sysinfo, re.M)
    name = hj.get("hostname") or (m.group(1) if m else re.sub(r"^(?:.*?_)?HCA_(.+?)_\d{8}T.*$", r"\1", os.path.basename(path)))
    ips = hj.get("ips") or sorted(set(x for x in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", sysinfo) if not x.startswith(("127.", "255.", "0.")) and not x.endswith(".255")))
    osn = hj.get("os") or (re.search(r"^OS:\s*(.+)$", sysinfo, re.M) or re.search(r'PRETTY_NAME="([^"]+)"', sysinfo) or [None, ""])[1]
    findings = csv_rows(ar.text("findings.csv"))
    cnt = {s: sum(1 for f in findings if f.get("severity") == s) for s in ("HIGH", "MEDIUM", "LOW", "INFO")}
    ioc = sum(1 for f in findings if (f.get("check") or "").startswith("Known IOC"))
    rep = ar.text("report.txt") or ""
    rm = re.search(r"Risk score: (\d+)", rep)
    vm = re.search(r"VERDICT: (.+)", rep)
    store.upsert_host({"name": name, "ips": json.dumps(ips), "os": osn, "role": hj.get("role", ""), "domain": hj.get("domain", ""),
                       "archive": os.path.basename(path), "collected": hj.get("collected") or (re.search(r"Run \(UTC\):\s*(\S+)", sysinfo) or [None, ""])[1],
                       "verdict": vm.group(1).strip() if vm else "", "risk": int(rm.group(1)) if rm else None, "ioc": ioc,
                       "high": cnt["HIGH"], "medium": cnt["MEDIUM"], "info": json.dumps({"sysinfo": sysinfo[:4000], "hub": hj})})
    store.insert("findings", [{"host": name, "fid": f.get("id"), "severity": f.get("severity"), "basis": f.get("basis"), "tactic": f.get("tactic"),
                               "technique": f.get("technique"), "category": f.get("category"), "chk": f.get("check"), "detail": f.get("detail"),
                               "evidence": f.get("evidence"), "reasoning": f.get("reasoning"), "recommendation": f.get("recommendation")} for f in findings])
    store.insert("chains", [{"host": name, "cid": c.get("id"), "product": c.get("product"), "vulnerable": c.get("vulnerable"),
                             "attempts": toint(c.get("attempts")), "outcome": c.get("outcome"), "confidence": c.get("confidence"),
                             "evidence": c.get("evidence")} for c in csv_rows(ar.text("correlation.csv"))])
    ev = []
    for t in csv_rows(ar.text("timeline.csv")):
        ev.append({"ts": iso(t.get("time")), "host": name, "source": "host:timeline", "kind": "tl:" + (t.get("source") or ""), "src_ip": None, "dst_ip": None,
                   "dst_port": None, "usr": None, "process": None, "detail": ("%s | %s" % (t.get("event"), t.get("detail")))[:900], "severity": None})
    # Structured exports from v2 host scripts
    for rel in ar.glob("raw/hub/", ".jsonl"):
        for line in (ar.text(rel) or "").splitlines():
            try:
                o = json.loads(line)
            except Exception:
                continue
            o.setdefault("host", name)
            o["source"] = "host:" + rel.split("/")[-1]
            o["ts"] = iso(o.get("ts"))
            ev.append({k: o.get(k) for k in ("ts", "host", "source", "kind", "src_ip", "dst_ip", "dst_port", "usr", "process", "detail", "severity")})
    # Backward compatible extracts from v1 host archives
    if not ar.glob("raw/hub/", ".jsonl"):
        for r in csv_rows(ar.text("raw/logons-4624.csv")):
            ev.append({"ts": iso(r.get("Time")), "host": name, "source": "host:logons-4624", "kind": "logon", "src_ip": r.get("SrcIP"), "dst_ip": None,
                       "dst_port": None, "usr": r.get("User"), "process": r.get("Process"), "detail": "type %s %s" % (r.get("Type"), r.get("Auth")), "severity": None})
        for line in (ar.text("raw/ssh-accepted.txt") or "").splitlines():
            p = line.split()
            if len(p) >= 3:
                ev.append({"ts": "", "host": name, "source": "host:ssh-accepted", "kind": "logon", "src_ip": p[2], "dst_ip": None, "dst_port": 22,
                           "usr": p[1], "process": "sshd", "detail": "ssh %s x%s" % (p[3] if len(p) > 3 else "", p[0]), "severity": None})
    # Event logs copied by the offline (dead-box) script
    evx = ar.glob("raw/evtx/", ".evtx")
    if evx:
        import tempfile
        for rel in evx:
            with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tf:
                tf.write(ar.read(rel))
            try:
                for table, row in evtx_file(tf.name, "host:" + rel.split("/")[-1]):
                    if table == "events":
                        row["host"] = row.get("host") or name
                        ev.append(row)
                    else:
                        store.insert(table, [row])
            except Exception as ex:
                ev.append({"ts": "", "host": name, "source": "hub", "kind": "note", "src_ip": None, "dst_ip": None, "dst_port": None, "usr": None,
                           "process": None, "detail": "event log %s not parsed: %s" % (rel, ex), "severity": None})
            finally:
                os.unlink(tf.name)
    store.insert("events", ev)
    store.insert("flows", [{"ts": e["ts"], "te": "", "src": e["src_ip"], "dst": e["dst_ip"], "sport": None, "dport": toint(e["dst_port"]), "proto": "tcp", "bytes": 0,
                            "pkts": None, "action": "host-observed", "source": "host:%s:%s" % (name, e["source"][5:])} for e in ev if e.get("kind") == "net_conn" and e.get("src_ip") and e.get("dst_ip")])
    # File dossiers and samples
    files = []
    for rel in ar.glob("raw/files/", ".jsonl"):
        for line in (ar.text(rel) or "").splitlines():
            try:
                files.append(json.loads(line))
            except Exception:
                pass
    samples = {os.path.basename(r).split(".")[0]: r for r in ar.glob("samples/", ".bin")}
    rows = []
    for f in files:
        sha = (f.get("sha256") or "").lower()
        info = f
        if sha in samples:
            blob = fileanalysis.decode_sample(ar.read(samples[sha]))
            deep = fileanalysis.analyse_bytes(f.get("path", ""), blob)
            info = dict(f, **{k: v for k, v in deep.items() if k not in ("path",)})
            info["sample"] = True
            sp = os.path.join(store.case_dir, "samples", sha + ".bin")
            if not os.path.exists(sp):
                with open(sp, "wb") as fh:
                    fh.write(ar.read(samples[sha]))
        rows.append({"host": name, "path": info.get("path"), "sha256": sha, "size": info.get("size"), "created": iso(info.get("created")),
                     "modified": iso(info.get("modified")), "first_exec": iso(info.get("first_exec")), "last_exec": iso(info.get("last_exec")),
                     "exec_count": toint(info.get("exec_count")), "exec_evidence": jcap(info.get("exec_evidence", []), 4000),
                     "signer": info.get("signer"), "ftype": info.get("ftype"), "arch": info.get("arch"), "compiled": info.get("compiled"),
                     "capabilities": jcap(info.get("capabilities", []), 8000), "purpose": info.get("purpose"), "confidence": info.get("confidence"),
                     "iocs": jcap(info.get("indicators", {}), 6000), "reason": info.get("reason"), "sample": 1 if info.get("sample") else 0,
                     "info": jcap({k: info.get(k) for k in ("imports", "sections", "toolchain", "subsystem", "dll", "dotnet", "elf_type", "stripped", "static", "reasoning", "secondary", "md5", "entropy", "references", "packaged", "interpreter", "owner", "mode", "accessed", "changed")}, 20000)})
    store.insert("files", rows)
    return name, len(findings), len(ev), len(rows)


def read_any(path):
    with open(path, "rb") as fh:
        b = fh.read()
    if path.endswith(".gz"):
        b = gzip.decompress(b)
    return b.decode("utf-8-sig", "replace")


def ingest_log_file(store, path, kind=None):
    if path.lower().endswith(".evtx"):
        it = evtx_file(path, os.path.basename(path))
        k = "evtx"
    else:
        k, it = parse_text(path, read_any(path), kind)
    if not k:
        return None, 0
    buckets = {}
    n = 0
    for table, row in it:
        buckets.setdefault(table, []).append(row)
        n += 1
        if len(buckets[table]) >= 20000:
            store.insert(table, buckets.pop(table))
    for t, rows in buckets.items():
        store.insert(t, rows)
    return k, n


def ingest_paths(store, paths, kind=None, log=print):
    todo = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, fs in os.walk(p):
                for f in sorted(fs):
                    todo.append(os.path.join(root, f))
        else:
            todo.append(p)
    for p in todo:
        if p.endswith(".part"):
            continue
        try:
            h = sha256_file(p)
        except OSError as ex:
            log("[hub] skip %s: %s" % (p, ex))
            continue
        if store.source_seen(h):
            log("[hub] already ingested: %s" % p)
            continue
        try:
            if os.path.basename(p).lower() in ("iocs.csv", "hca-iocs.csv"):
                log("[hub] IOC list, not evidence: %s (use --iocs to apply it)" % p)
                continue
            if is_host_archive(p):
                name, nf, ne, nfi = ingest_host_archive(store, p)
                store.insert("sources", [{"path": p, "kind": "host-archive", "sha256": h, "size": os.path.getsize(p), "ingested": now(), "records": nf + ne + nfi, "note": name}])
                log("[hub] host %s: %d findings, %d events, %d files" % (name, nf, ne, nfi))
            else:
                k, n = ingest_log_file(store, p, kind)
                if k and not n:
                    log("[hub] %s (%s): no usable records" % (p, k))
                    continue
                if not k:
                    log("[hub] unrecognised format, skipped: %s (use --kind to force)" % p)
                    continue
                store.insert("sources", [{"path": p, "kind": k, "sha256": h, "size": os.path.getsize(p), "ingested": now(), "records": n, "note": ""}])
                log("[hub] %s (%s): %d records" % (p, k, n))
        except Exception as ex:
            log("[hub] failed %s: %s" % (p, ex))


def ingest_incremental(store, folder, log=print, settle=20):
    """Ingest live collector output (collected/netflow, collected/syslog, collected/siem) from the last read offset,
    so files that are still growing are read once, line by line, without duplicates."""
    import time
    total = 0
    for root, _, fs in os.walk(folder):
        for f in sorted(fs):
            p = os.path.join(root, f)
            key = "offset:" + os.path.relpath(p, store.case_dir)
            off = int(store.meta(key) or 0)
            size = os.path.getsize(p)
            if size <= off or time.time() - os.path.getmtime(p) < 1:
                continue
            with open(p, "rb") as fh:
                fh.seek(off)
                chunk = fh.read(size - off)
            cut = chunk.rfind(b"\n")
            if cut < 0:
                continue
            chunk = chunk[:cut + 1]
            k, it = parse_text(p, chunk.decode("utf-8", "replace"))
            n = 0
            buckets = {}
            for table, row in it:
                buckets.setdefault(table, []).append(row)
                n += 1
            for t, rows in buckets.items():
                store.insert(t, rows)
            store.meta(key, off + len(chunk))
            if n:
                store.insert("sources", [{"path": p, "kind": "%s (live, bytes %d-%d)" % (k, off, off + len(chunk)), "sha256": hashlib.sha256(chunk).hexdigest(),
                                          "size": len(chunk), "ingested": now(), "records": n, "note": "collector"}])
                log("[hub] %s: +%d records" % (os.path.relpath(p, store.case_dir), n))
            total += n
    return total
