#!/usr/bin/env python3
"""
Merge HCA results from many hosts into one fleet view.

Usage:
    python3 hca-merge.py <folder with HCA_*.zip / HCA_*.tar.gz files> [-o fleet_report]

Produces:
    fleet_report/fleet-findings.csv   every finding with a host column
    fleet_report/fleet-hosts.csv      one row per host with counts and verdict
    fleet_report/fleet-summary.html   hosts ranked by severity, plus findings seen on many hosts

Archives are read in memory only; nothing inside them is executed.
"""
import argparse, csv, html, io, os, re, sys, tarfile, zipfile
from collections import Counter, defaultdict

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def read_findings(path):
    """Return (host, rows) from one HCA archive."""
    host = re.sub(r"^HCA_(.+?)_\d{8}T\d{6}Z.*$", r"\1", os.path.basename(path))
    data = None
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.replace("\\", "/").endswith("/findings.csv") or n == "findings.csv":
                    data = z.read(n)
                    break
    elif path.endswith((".tar.gz", ".tgz")):
        with tarfile.open(path, "r:gz") as t:
            for m in t.getmembers():
                if m.isfile() and m.name.endswith("/findings.csv"):
                    data = t.extractfile(m).read()
                    break
    if data is None:
        return host, None
    text = data.decode("utf-8-sig", errors="replace")
    return host, list(csv.DictReader(io.StringIO(text)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("-o", "--out", default="fleet_report")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    archives = sorted(
        os.path.join(a.folder, f) for f in os.listdir(a.folder)
        if f.startswith("HCA_") and f.endswith((".zip", ".tar.gz", ".tgz"))
    )
    if not archives:
        sys.exit("No HCA_*.zip or HCA_*.tar.gz files found.")

    all_rows, hosts, bad = [], [], []
    for p in archives:
        host, rows = read_findings(p)
        if rows is None:
            bad.append(os.path.basename(p))
            continue
        c = Counter(r.get("severity", "") for r in rows)
        nioc = sum(1 for r in rows if (r.get("check") or "").startswith("Known IOC"))
        verdict = ("Known attacker indicators" if nioc else
                   "Possible compromise" if c["HIGH"] else ("Review" if c["MEDIUM"] else "No strong indicators"))
        hosts.append({"host": host, "archive": os.path.basename(p), "IOC": nioc, "HIGH": c["HIGH"], "MEDIUM": c["MEDIUM"],
                      "LOW": c["LOW"], "INFO": c["INFO"], "verdict": verdict})
        for r in rows:
            r = {k: (v or "") for k, v in r.items()}
            r["host"] = host
            all_rows.append(r)

    hosts.sort(key=lambda h: (-h["IOC"], -h["HIGH"], -h["MEDIUM"], -h["LOW"], h["host"]))
    all_rows.sort(key=lambda r: (SEV_ORDER.get(r["severity"], 9), r["host"], r["category"]))

    fields = ["host", "id", "severity", "basis", "tactic", "technique", "category", "check", "detail", "evidence", "reasoning", "recommendation"]
    with open(os.path.join(a.out, "fleet-findings.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(all_rows)
    with open(os.path.join(a.out, "fleet-hosts.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(hosts[0].keys()) if hosts else ["host"])
        w.writeheader(); w.writerows(hosts)

    # Checks seen on several hosts point to a campaign rather than one-off noise
    spread = defaultdict(set)
    for r in all_rows:
        if r["severity"] in ("HIGH", "MEDIUM"):
            spread[(r["severity"], r["check"])].add(r["host"])
    common = sorted(spread.items(), key=lambda kv: (SEV_ORDER[kv[0][0]], -len(kv[1])))

    e = html.escape
    h = ["<!DOCTYPE html><html><head><meta charset='utf-8'><title>HCA fleet summary</title><style>",
         "body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1f24}table{border-collapse:collapse;width:100%;font-size:13px;margin-bottom:24px}",
         "td,th{border:1px solid #d6dae0;padding:6px;text-align:left;vertical-align:top}th{background:#f3f5f7}",
         ".HIGH{background:#fde2e1}.MEDIUM{background:#fff1d6}.LOW{background:#e7f0ff}</style></head><body>",
         f"<h1>HCA fleet summary</h1><p>{len(hosts)} hosts, {sum(1 for x in hosts if x['HIGH'])} with HIGH findings, "
         f"{sum(1 for x in hosts if not x['HIGH'] and x['MEDIUM'])} needing review.</p>"]
    if bad:
        h.append(f"<p>Archives without findings.csv: {e(', '.join(bad))}</p>")
    h.append("<h2>Hosts</h2><table><tr><th>Host</th><th>IOC matches</th><th>HIGH</th><th>MEDIUM</th><th>LOW</th><th>Verdict</th></tr>")
    for x in hosts:
        cls = "HIGH" if (x["HIGH"] or x["IOC"]) else ("MEDIUM" if x["MEDIUM"] else "")
        h.append(f"<tr class='{cls}'><td>{e(x['host'])}</td><td>{x['IOC']}</td><td>{x['HIGH']}</td><td>{x['MEDIUM']}</td><td>{x['LOW']}</td><td>{e(x['verdict'])}</td></tr>")
    h.append("</table><h2>Findings seen on more than one host</h2><table><tr><th>Severity</th><th>Check</th><th>Hosts</th><th>Host list</th></tr>")
    for (sev, chk), hs in common:
        if len(hs) < 2:
            continue
        h.append(f"<tr class='{sev}'><td>{sev}</td><td>{e(chk)}</td><td>{len(hs)}</td><td>{e(', '.join(sorted(hs)[:40]))}</td></tr>")
    h.append("</table><h2>All HIGH findings</h2><table><tr><th>Host</th><th>Category</th><th>Check</th><th>Detail</th></tr>")
    for r in all_rows:
        if r["severity"] == "HIGH":
            h.append(f"<tr><td>{e(r['host'])}</td><td>{e(r['category'])}</td><td>{e(r['check'])}</td><td>{e(r['detail'])}</td></tr>")
    h.append("</table></body></html>")
    with open(os.path.join(a.out, "fleet-summary.html"), "w", encoding="utf-8") as f:
        f.write("\n".join(h))
    print(f"{len(hosts)} hosts merged into {a.out}/ (fleet-summary.html, fleet-findings.csv, fleet-hosts.csv)")


if __name__ == "__main__":
    main()
