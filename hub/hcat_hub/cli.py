"""hcat-hub command line. Standard library only (python-evtx optional for raw .evtx files)."""
import argparse
import json
import os
import sys
import threading

from . import __version__
from .store import Store


def pipeline_for(case, iocs=None, online=False, internal=None):
    def run(log=print):
        from .ingest import ingest_paths, ingest_incremental
        from .analysis import analyse
        from .report import write_all
        from . import enrich
        s = Store(case)
        ingest_paths(s, [os.path.join(case, "incoming")], log=log)
        ingest_incremental(s, os.path.join(case, "collected"), log=log)
        A = analyse(s, iocs, internal, log=log)
        if online:
            enrich.enrich(s, A, log=log)
            A = analyse(s, iocs, internal, log=log)
        enrich.attach(s, A)
        write_all(A, os.path.join(case, "reports"), online)
        log("[hub] reports written to %s" % os.path.join(case, "reports"))
        return A
    return run


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hcat-hub", description="HCAT Hub v%s: correlate host assessments and network data into one incident picture." % __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def case(p):
        p.add_argument("case", help="case folder (created if missing)")
        return p

    p = case(sub.add_parser("init", help="create a case folder"))
    p.add_argument("--name")
    p.add_argument("--internal", help="comma-separated internal CIDRs (default RFC 1918 + 100.64.0.0/10)")
    p.add_argument("--detected", help="time the incident was detected (UTC), used for dwell time")
    p = case(sub.add_parser("ingest", help="add HCAT host archives, log files or folders"))
    p.add_argument("paths", nargs="+")
    p.add_argument("--kind", help="force a parser: nfdump, zeek, jsonl, winxml, evtx, fortigate, paloalto, asa, pfsense, squid, dnslog, csv")
    p = case(sub.add_parser("analyze", aliases=["analyse"], help="correlate and write reports"))
    p.add_argument("--iocs", help="IOC CSV (type,value,severity,description); default: case/iocs.csv then the toolkit list")
    p.add_argument("--online", action="store_true", help="enrich public IPs and hashes online (off by default)")
    p = case(sub.add_parser("all", help="init + ingest + analyse + report in one step (standalone mode)"))
    p.add_argument("paths", nargs="+")
    p.add_argument("--iocs")
    p.add_argument("--online", action="store_true")
    p = case(sub.add_parser("serve", help="centralised dashboard and upload endpoint"))
    p.add_argument("--listen", default="127.0.0.1:8765")
    p.add_argument("--token")
    p.add_argument("--cert")
    p.add_argument("--key")
    p.add_argument("--iocs")
    p.add_argument("--online", action="store_true")
    p.add_argument("--netflow", help="also run the NetFlow/IPFIX collector, e.g. 0.0.0.0:2055")
    p.add_argument("--syslog", help="also run the syslog receiver, e.g. 0.0.0.0:5514")
    p.add_argument("--interval", type=int, default=300, help="seconds between automatic re-analysis while collectors run")
    pc = sub.add_parser("collect", help="receive network telemetry")
    csub = pc.add_subparsers(dest="what", required=True)
    for w, d in (("netflow", "0.0.0.0:2055"), ("syslog", "0.0.0.0:5514")):
        x = case(csub.add_parser(w))
        x.add_argument("--listen", default=d)
    pp = sub.add_parser("pull", help="pull logs from a SIEM")
    psub = pp.add_subparsers(dest="what", required=True)
    x = case(psub.add_parser("elastic"))
    x.add_argument("--url", required=True)
    x.add_argument("--index", required=True, help="e.g. 'filebeat-*' or 'logs-*'")
    x.add_argument("--since", default="7d")
    x.add_argument("--query", help="Elasticsearch query DSL (JSON) instead of the time filter")
    x.add_argument("--api-key")
    x.add_argument("--user")
    x.add_argument("--password", help="or set HCAT_SIEM_PASSWORD")
    x.add_argument("--insecure", action="store_true", help="skip TLS verification (lab only)")
    x.add_argument("--max-docs", type=int, default=2000000)
    x = case(psub.add_parser("splunk"))
    x.add_argument("--url", required=True, help="management URL, e.g. https://splunk:8089")
    x.add_argument("--search", required=True, help="SPL, e.g. 'search index=netflow OR index=wineventlog'")
    x.add_argument("--since", default="-7d")
    x.add_argument("--token")
    x.add_argument("--user")
    x.add_argument("--password", help="or set HCAT_SIEM_PASSWORD")
    x.add_argument("--insecure", action="store_true")
    p = sub.add_parser("file", help="analyse files or neutralised samples offline and print JSON")
    p.add_argument("paths", nargs="+")
    a = ap.parse_args(argv)

    if a.cmd == "file":
        from .fileanalysis import analyse_bytes, decode_sample
        for path in a.paths:
            with open(path, "rb") as fh:
                d = decode_sample(fh.read(64 << 20))
            r = analyse_bytes(path, d)
            print(json.dumps({k: r.get(k) for k in ("path", "sha256", "ftype", "arch", "compiled", "toolchain", "purpose", "confidence", "reasoning", "capabilities", "indicators")}, indent=1))
        return 0
    s = Store(a.case)
    if a.cmd == "init":
        if a.name:
            s.meta("name", a.name)
        if a.internal:
            s.meta("internal_cidrs", json.dumps([x.strip() for x in a.internal.split(",") if x.strip()]))
        if a.detected:
            s.meta("detected", a.detected)
        print("[hub] case ready: %s" % os.path.abspath(a.case))
        return 0
    if a.cmd == "ingest":
        from .ingest import ingest_paths
        ingest_paths(s, a.paths, a.kind)
        return 0
    if a.cmd in ("analyze", "analyse", "all"):
        if a.cmd == "all":
            from .ingest import ingest_paths
            ingest_paths(s, a.paths)
        A = pipeline_for(a.case, a.iocs, a.online)()
        S = A["summary"]
        print("[hub] %s (score %d): %d compromised, %d suspicious, patient zero %s. Open %s" % (S["level"], S["score"], S["compromised"], S["suspicious"], S["patient_zero"],
                                                                                              os.path.join(a.case, "reports", "case-report.html")))
        return 0
    if a.cmd == "collect":
        from . import collectors
        (collectors.run_netflow if a.what == "netflow" else collectors.run_syslog)(a.case, a.listen)
        return 0
    if a.cmd == "pull":
        from . import collectors
        pw = a.password or os.environ.get("HCAT_SIEM_PASSWORD")
        if a.what == "elastic":
            collectors.pull_elastic(a.case, a.url, a.index, a.since, json.loads(a.query) if a.query else None, a.api_key or os.environ.get("HCAT_ES_API_KEY"), a.user, pw, a.insecure, a.max_docs)
        else:
            collectors.pull_splunk(a.case, a.url, a.search, a.since, a.token or os.environ.get("HCAT_SPLUNK_TOKEN"), a.user, pw, a.insecure)
        print("[hub] pulled into collected/siem; run 'analyse' or keep 'serve' running to ingest it")
        return 0
    if a.cmd == "serve":
        from . import collectors, server
        stop = threading.Event()
        for what, addr in (("netflow", a.netflow), ("syslog", a.syslog)):
            if addr:
                fn = collectors.run_netflow if what == "netflow" else collectors.run_syslog
                threading.Thread(target=fn, args=(a.case, addr, stop), daemon=True).start()
        run = pipeline_for(a.case, a.iocs, a.online)
        hub_ref = {}

        def ticker():
            while not stop.wait(a.interval):
                if hub_ref.get("hub"):
                    hub_ref["hub"].kick()
        if a.netflow or a.syslog:
            threading.Thread(target=ticker, daemon=True).start()
        server.serve(s, run, a.listen, a.token, a.cert, a.key, on_ready=lambda h: hub_ref.update(hub=h))
        stop.set()
        return 0


if __name__ == "__main__":
    sys.exit(main())
