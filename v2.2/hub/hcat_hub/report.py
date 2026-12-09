"""Case reports: interactive HTML (summary and detailed views), PDF, CSV and JSON exports."""
import csv
import datetime
import html
import json
import os

from . import __version__
from .graphs import all_graphs, STATUS, short_ts
from .pdf import PDF

E = lambda s: html.escape(str(s if s is not None else ""))


def hours_between(a, b):
    try:
        d = datetime.datetime.strptime(b[:19], "%Y-%m-%dT%H:%M:%S") - datetime.datetime.strptime(a[:19], "%Y-%m-%dT%H:%M:%S")
        h = d.total_seconds() / 3600
        return "%d minutes" % round(h * 60) if h < 1 else "%.1f hours" % h if h < 48 else "%.1f days" % (h / 24)
    except Exception:
        return None


def narrative(A):
    """Plain-language account of the incident built only from the analysed evidence."""
    S, out = A["summary"], []
    pz = A.get("patient_zero")
    pia = A.get("probable_initial_access")
    tree = {t["host"]: t for t in A["infection"]}
    if not S["compromised"] and not S["suspicious"]:
        return ["The supplied data does not show a compromise. %d host report(s) and %d network record set(s) were examined; absent evidence may reflect missing logs, so check the Forensics tab for gaps." % (S["hosts"], sum(1 for _ in A["forensics"]["collection"]["sources"]))]
    if pz:
        t = tree.get(pz, {})
        s = "The earliest compromised host is %s, with first malicious activity at %s UTC." % (pz, short_ts(t.get("first_bad")) or "an unknown time")
        if pia:
            s += " The most likely way in was %s (%s), rated %s confidence." % (pia["vector"].lower(), pia["what"], pia["confidence"])
        if t.get("parent") and t["parent"] in {a["ip"] for a in A["attackers"]}:
            s += " The first contact came from %s." % t["parent"]
        out.append(s)
    steps = [t for t in sorted(A["infection"], key=lambda t: t["at"] or "9999") if t["parent"] and t["host"] != pz and t["parent"] not in {a["ip"] for a in A["attackers"]}]
    if steps:
        parts = []
        for t in steps[:8]:
            gap = hours_between(tree.get(t["parent"], {}).get("first_bad") or "", t["at"] or "")
            parts.append("%s reached %s by %s at %s%s" % (t["parent"], t["host"], t["via"], short_ts(t["at"]), " (%s after %s was first used)" % (gap, t["parent"]) if gap else ""))
        out.append("The attacker then moved through the network: " + "; ".join(parts) + ".")
    if A["users"]:
        u = A["users"][:5]
        out.append("Accounts used along the way: %s. Treat these as known to the attacker." % ", ".join("%s (%s)" % (x["user"], ", ".join(x["hosts"][:4])) for x in u))
    if A["persistence_types"]:
        out.append("Persistence found: %s." % ", ".join("%s (%d)" % (k.lower(), v) for k, v in list(A["persistence_types"].items())[:6]))
    net = A["network"]
    bits = []
    if net["beacons"]:
        b = net["beacons"][0]
        bits.append("%s checked in with %s every %d seconds" % (b["src"], b["dst"], b["interval_s"]))
    if net["exfil"]:
        x = net["exfil"][0]
        bits.append("%s sent %.1f MB to %s" % (x["src"], (x["bytes"] or 0) / 1048576, x["dst"]))
    if net["tunnels"]:
        bits.append("tunnel traffic was seen from %s" % ", ".join(sorted({t["src"] for t in net["tunnels"]})[:4]))
    if bits:
        out.append("Network evidence: " + "; ".join(bits) + ".")
    if A["root_cause"].get("root_causes"):
        out.append("Root cause: %s." % A["root_cause"]["root_causes"][0]["statement"])
    if S.get("dwell_days"):
        out.append("The attacker was active for about %s days before collection began." % S["dwell_days"])
    return out


# --------------------------------------------------------------------------- CSV
def write_csvs(A, d):
    def w(name, header, rows):
        with open(os.path.join(d, name), "w", newline="", encoding="utf-8-sig") as fh:
            c = csv.writer(fh)
            c.writerow(header)
            for r in rows:
                c.writerow(["; ".join(map(str, v)) if isinstance(v, list) else ("" if v is None else v) for v in r])
    j = lambda x: json.dumps(x, default=str) if isinstance(x, (dict,)) else x
    ag = A.get("agentic") or {"actors": [], "host_indicators": []}
    w("machine-speed-actors.csv", ["source", "score", "label", "events", "peak_per_min", "peak_minute", "median_gap_s", "accounts_tried", "hosts", "first", "last", "why"],
      [[a["actor"], a["score"], a["label"], a["events"], a["peak_per_min"], a["peak_minute"], a["median_gap_s"], a["accounts_tried"], a["hosts"], a["first"], a["last"], a["why"]] for a in ag["actors"]])
    w("hosts.csv", ["host", "status", "why", "risk", "ioc", "high", "medium", "os", "ips", "first_malicious", "host_data"],
      [[h["name"], h["status"], h["why"], h["risk"], h["ioc"], h["high"], h["medium"], h["os"], h["ips"], A["first_bad"].get(h["name"]), h["has_host_data"]] for h in A["hosts"]])
    w("attackers.csv", ["ip", "first", "last", "ioc", "why", "evidence"], [[a["ip"], a["first"], a["last"], a["ioc"], a["why"], a["evidence"]] for a in A["attackers"]])
    w("movement.csv", ["from", "to", "method", "first", "last", "count", "users", "ports", "confidence", "evidence"],
      [[e["src"], e["dst"], e["kind"], e["first"], e["last"], e["count"], e["users"], e["ports"], e["confidence"], e["evidence"]] for e in A["edges"]])
    w("infection_order.csv", ["host", "infected_from", "via", "at", "first_malicious", "confidence", "why", "evidence"],
      [[t["host"], t["parent"], t["via"], t["at"], t["first_bad"], t["confidence"], t["why"], t["evidence"]] for t in A["infection"]])
    w("attack_paths.csv", ["path", "nodes", "steps", "confidence"],
      [[i + 1, " > ".join(p["nodes"]), " | ".join("%s->%s %s %s" % (s["from"], s["to"], s["how"], s["at"]) for s in p["steps"]), p["confidence"]] for i, p in enumerate(A["paths"])])
    w("timeline.csv", ["time_utc", "host", "tactic", "event", "detail", "source", "severity"],
      [[t["ts"], t["host"], t["tactic"], t["event"], t["detail"], t["source"], t["severity"]] for t in A["timeline"]])
    w("users.csv", ["user", "aliases", "hosts", "first", "confidence", "why", "evidence"],
      [[u["user"], u.get("aliases", []), u["hosts"], u["first"], u["confidence"], u["why"], u["evidence"]] for u in A["users"]])
    w("persistence.csv", ["host", "type", "what", "detail", "severity", "reference", "evidence", "removal"],
      [[p["host"], p["type"], p["what"], p["detail"], p["severity"], p["ref"], p["evidence"], p["remove"]] for p in A["persistence"]])
    w("files.csv", ["host", "path", "sha256", "size", "type", "arch", "compiled", "signer", "created", "modified", "first_exec", "last_exec", "exec_count",
                    "exec_evidence", "purpose", "confidence", "assessment", "capabilities", "indicators", "reasoning", "sample"],
      [[f["host"], f["path"], f["sha256"], f["size"], f["ftype"], f["arch"], f["compiled"], f["signer"], f["created"], f["modified"], f["first_exec"], f["last_exec"],
        f["exec_count"], f["exec_evidence"], f["purpose"], f["confidence"], f["flag"], [c["name"] for c in f["capabilities"]], j(f["iocs"]),
        f["info"].get("reasoning") or f["reason"], f["sample"]] for f in A["files"]])
    w("initial_access.csv", ["host", "vector", "technique", "what", "first", "confidence", "patient_zero", "outcome", "evidence"],
      [[i["host"], i["vector"], i["technique"], i["what"], i["first"], i["confidence"], i["patient_zero"], i["outcome"], i["evidence"]] for i in A["initial_access"]])
    n = A["network"]
    w("beacons.csv", ["src", "src_ip", "dst", "dport", "count", "interval_s", "jitter", "score", "first", "last", "attacker", "why"],
      [[b["src"], b["src_ip"], b["dst"], b["dport"], b["count"], b["interval_s"], b["jitter"], b["score"], b["first"], b["last"], b["attacker"], b["why"]] for b in n["beacons"]])
    w("exfiltration.csv", ["src", "dst", "bytes", "flows", "ports", "first", "last", "why"], [[x["src"], x["dst"], x["bytes"], x["flows"], x["ports"], x["first"], x["last"], x["why"]] for x in n["exfil"]])
    w("tunnels.csv", ["src", "dst", "dport", "count", "bytes", "first", "last", "why"], [[x["src"], x["dst"], x["dport"], x["count"], x["bytes"], x["first"], x["last"], x["why"]] for x in n["tunnels"]])
    rc = A["root_cause"]
    w("root_cause.csv", ["kind", "statement", "why", "csf", "fix", "evidence"],
      [["root cause", x["statement"], x["why"], x["csf"], x["fix"], x["evidence"]] for x in rc["root_causes"]] +
      [["contributing", x["statement"], x["why"], x["csf"], x["fix"], x["evidence"]] for x in rc["contributing"]])
    w("response_plan.csv", ["phase", "csf", "step", "action", "why", "targets"],
      [[p["phase"], p["csf"], a["n"], a["action"], a["why"], a["targets"]] for p in A["response"]["phases"] for a in p["actions"]])
    w("sources_chain_of_custody.csv", ["path", "kind", "sha256", "size", "ingested", "records", "note"],
      [[s["path"], s["kind"], s["sha256"], s["size"], s["ingested"], s["records"], s["note"]] for s in A["forensics"]["collection"]["sources"]])


# --------------------------------------------------------------------------- HTML
CSS = """
:root{--ink:#191919;--ink2:#666;--line:#e3e6ea;--bg:#f5f6f8;--card:#fff;--nav:#14213d;--crit:#dc3c3d;--ser:#f18a59;--warn:#fbb315;--good:#0aac23}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg)}
header{background:var(--nav);color:#fff;padding:18px 28px}header h1{margin:0;font-size:21px}header .m{opacity:.85;font-size:12.5px;margin-top:4px}
nav{position:sticky;top:0;z-index:5;background:#fff;border-bottom:1px solid var(--line);padding:0 18px;display:flex;flex-wrap:wrap;gap:2px}
nav button{border:0;background:none;padding:11px 12px;font:inherit;font-size:13px;color:var(--ink2);cursor:pointer;border-bottom:3px solid transparent}
nav button.on{color:var(--ink);border-bottom-color:#257de0;font-weight:600}
main{max-width:1320px;margin:0 auto;padding:18px 24px 60px}.tab{display:none}.tab.on{display:block}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:0 0 16px}
.card h2{margin:0 0 10px;font-size:16px}.card h3{margin:14px 0 6px;font-size:14px}.muted{color:var(--ink2)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.tile{background:#fff;border:1px solid var(--line);border-radius:10px;padding:12px 14px}.tile b{display:block;font-size:24px}.tile span{color:var(--ink2);font-size:12px}
.verdict{border-left:6px solid var(--crit)}.lvl-High{border-left-color:var(--ser)}.lvl-Medium{border-left-color:var(--warn)}.lvl-Low{border-left-color:var(--good)}
table{border-collapse:collapse;width:100%;font-size:12.5px}th{background:#eef1f5;text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);cursor:pointer;white-space:nowrap}
td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}tr:hover td{background:#fafbfc}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11.5px;font-weight:600;white-space:nowrap}
.s-compromised,.c-high,.sev-HIGH{background:#fde4e4;color:#a11d1e}.s-suspicious,.c-medium,.sev-MEDIUM{background:#fdebdc;color:#9a4a16}
.s-touched,.c-low,.sev-LOW{background:#fff3d1;color:#7a5500}.s-no{background:#ddf5e1;color:#0b6b1c}.sev-INFO{background:#eef1f5;color:#444}
.filter{width:100%;max-width:420px;padding:7px 10px;border:1px solid var(--line);border-radius:6px;margin:0 0 10px;font:inherit}
.kj li{margin:0 0 8px}.why{color:var(--ink2);font-size:12.5px}code,.mono{font-family:Consolas,Menlo,monospace;font-size:12px;word-break:break-all}
details{margin:4px 0}summary{cursor:pointer;color:#1b64be}.viz{max-width:100%;height:auto;background:#fff}
.toggle{float:right;font-size:12.5px}.detail-only{display:none}body.detailed .detail-only{display:block}body.detailed tr.detail-only{display:table-row}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.whys li{margin-bottom:6px}.ref{font-size:11.5px;color:var(--ink2)}
@media print{nav,.filter,.toggle{display:none}.tab{display:block!important;page-break-before:always}th{position:static}}
"""

JS = """
function show(id){document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('on',t.id===id));
document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.t===id));history.replaceState(null,'','#'+id)}
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>show(b.dataset.t));
show((location.hash||'#summary').slice(1)||'summary');
document.querySelectorAll('input.filter').forEach(i=>i.oninput=()=>{const q=i.value.toLowerCase();
document.querySelectorAll('#'+i.dataset.t+' tbody tr').forEach(r=>r.style.display=r.textContent.toLowerCase().includes(q)?'':'none')});
document.querySelectorAll('th').forEach(th=>th.onclick=()=>{const tb=th.closest('table').tBodies[0],i=[...th.parentNode.children].indexOf(th),
asc=th.dataset.a!=='1';th.dataset.a=asc?'1':'0';[...tb.rows].sort((a,b)=>{const x=a.cells[i].innerText,y=b.cells[i].innerText,
nx=parseFloat(x),ny=parseFloat(y);return (isNaN(nx)||isNaN(ny)?x.localeCompare(y):nx-ny)*(asc?1:-1)}).forEach(r=>tb.appendChild(r))});
const dt=document.getElementById('detailed');if(dt){dt.onchange=()=>document.body.classList.toggle('detailed',dt.checked)}
"""


def pill(v, cls=None):
    v = "" if v is None else str(v)
    c = cls or ("s-" + v.split()[0] if v in ("compromised", "suspicious", "touched", "no evidence") else "c-" + v if v in ("high", "medium", "low") else "sev-" + v)
    return '<span class="pill %s">%s</span>' % (c, E(v))


def table(tid, header, rows, filt=True):
    o = []
    if filt:
        o.append('<input class="filter" data-t="%s" placeholder="Filter rows...">' % tid)
    o.append('<div style="overflow-x:auto"><table id="%s"><thead><tr>%s</tr></thead><tbody>' % (tid, "".join("<th>%s</th>" % E(h) for h in header)))
    for r in rows:
        o.append("<tr>%s</tr>" % "".join("<td>%s</td>" % c for c in r))
    o.append("</tbody></table></div>")
    if not rows:
        o.append('<p class="muted">Nothing found in the supplied data.</p>')
    return "".join(o)


def lst(v):
    return "<br>".join(E(x) for x in (v or []))


def html_report(A, G, path, online):
    S = A["summary"]
    tabs = [("summary", "Executive summary"), ("path", "Attack path"), ("hosts", "Hosts"), ("lateral", "Lateral movement"), ("timeline", "Timeline"),
            ("users", "Users"), ("persist", "Persistence"), ("files", "Files and binaries"), ("network", "Network"), ("access", "Initial access"),
            ("root", "Root cause"), ("plan", "Response plan"), ("forensics", "Forensics"), ("method", "Method")]
    g = lambda k: G[k].svg() if k in G else ""
    o = ['<!DOCTYPE html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
         "<title>HCAT case report: %s</title><style>%s</style></head><body>" % (E(A["case"]), CSS),
         '<header><h1>Incident analysis report: %s</h1><div class="m">Generated %s UTC by HCAT Hub v%s &middot; %d hosts &middot; enrichment %s &middot; '
         '<label class="toggle"><input type="checkbox" id="detailed"> Detailed view</label></div></header><nav>' % (E(A["case"]), E(short_ts(A["generated"])), __version__, S["hosts"], "on" if online else "off")]
    o += ['<button data-t="%s">%s</button>' % t for t in tabs]
    o.append("</nav><main>")
    # Summary
    o.append('<section class="tab" id="summary"><div class="tiles"><div class="tile verdict lvl-%s"><span>Case severity</span><b>%s</b><span>score %d / 100</span></div>' % (S["level"], S["level"], S["score"]))
    for lab, v in (("Compromised hosts", S["compromised"]), ("Suspicious hosts", S["suspicious"]), ("Contacted, no host data", S["network_only"]),
                   ("Attacker addresses", S["attacker_nodes"]), ("Compromised accounts", S["users"]), ("Movement links", S["lateral_edges"]),
                   ("Persistence items", S["persistence"]), ("Malicious or suspicious files", S["malicious_files"])):
        o.append('<div class="tile"><span>%s</span><b>%s</b></div>' % (lab, v))
    o.append("</div>")
    o.append('<div class="card"><h2>What happened</h2>%s</div>' % "".join("<p>%s</p>" % E(p) for p in narrative(A)))
    o.append('<div class="card"><h2>Key judgements</h2><ol class="kj">%s</ol><p class="muted">Each judgement shows its confidence and the reasoning behind it. Switch on Detailed view for evidence references throughout.</p></div>'
             % "".join("<li>%s %s<div class='why'>Why: %s</div></li>" % (E(k["judgement"]), pill(k["confidence"]), E(k["why"])) for k in S["key_judgements"]))
    o.append('<div class="card"><h2>Window</h2><p>First malicious activity: <b>%s UTC</b> &middot; last: <b>%s UTC</b> &middot; patient zero: <b>%s</b>%s</p>%s</div>'
             % (E(short_ts(S["first_activity"])) or "unknown", E(short_ts(S["last_activity"])) or "unknown", E(S["patient_zero"] or "not determined"),
                " &middot; dwell time about <b>%s days</b>" % S["dwell_days"] if S.get("dwell_days") else "", g("status")))
    o.append('<div class="card"><h2>Attack graph</h2>%s<p class="muted">Hover over nodes and links for times, counts and accounts. The ringed node is patient zero.</p></div>' % g("network"))
    o.append('<div class="card"><h2>Kill chain phases</h2>%s</div></section>' % g("phases"))
    # Attack path
    o.append('<section class="tab" id="path"><div class="card"><h2>Attack paths</h2><p class="muted">Time-ordered chains of correlated movement from attacker infrastructure to compromised hosts.</p>%s</div>' % (g("paths") or "<p class='muted'>No complete path could be built from the supplied data.</p>"))
    o.append('<div class="card"><h2>Infection order (device to device)</h2>%s</div>' % table("t-inf", ["Host", "Infected from", "Via", "At (UTC)", "First malicious", "Confidence", "Why", "Evidence"],
             [[E(t["host"]), E(t["parent"] or "not determined"), E(t["via"] or ""), E(short_ts(t["at"])), E(short_ts(t["first_bad"])), pill(t["confidence"]), '<span class="why">%s</span>' % E(t["why"]), lst(t["evidence"])] for t in A["infection"]]))
    for i, p in enumerate(A["paths"]):
        o.append('<details class="card"><summary>Path %d: %s (%s confidence)</summary><ol>%s</ol></details>' % (i + 1, E(" > ".join(p["nodes"])), p["confidence"],
                 "".join("<li>%s to %s by %s at %s%s<div class='ref'>%s</div></li>" % (E(s["from"]), E(s["to"]), E(s["how"]), E(short_ts(s["at"])), " as " + E(", ".join(s["users"])) if s["users"] else "", lst(s["evidence"])) for s in p["steps"])))
    o.append("</section>")
    # Hosts
    fb = A["first_bad"]
    rows = [[E(h["name"]), pill(h["status"]), E("; ".join(h["why"])), E(h["risk"] if h["risk"] is not None else ""), E(h["ioc"]), E(h["high"]), E(h["medium"]),
             E(short_ts(fb.get(h["name"]))), E(h["os"]), E(", ".join(h["ips"]))] for h in A["hosts"]]
    o.append('<section class="tab" id="hosts"><div class="card"><h2>Hosts</h2>%s</div><div class="card"><h2>Host by tactic</h2>%s</div></section>'
             % (table("t-hosts", ["Host", "Status", "Why", "Risk", "IOC", "High", "Medium", "First malicious", "OS", "Addresses"], rows), g("heatmap")))
    # Lateral
    o.append('<section class="tab" id="lateral"><div class="grid2"><div class="card"><h2>Methods</h2>%s</div><div class="card"><h2>Discovery fan-out</h2>%s</div></div>'
             % (g("edgekinds"), "".join("<p>%s</p>" % E(s["why"]) for s in A["scans"]) or "<p class='muted'>No fan-out pattern found.</p>"))
    ag = A.get("agentic") or {"actors": [], "host_indicators": []}
    o.append('<div class="card"><h2>Machine-speed actors (autonomous or AI-driven behaviour)</h2><p class="muted">Each source is scored on events per minute, gaps between events, password spraying, how soon a found credential was used and how fast it reached further hosts. 50 or more is labelled machine-speed. A high score shows automation, not who is behind it.</p>%s%s</div>'
             % (table("t-agentic", ["Source", "Score", "Label", "Events", "Peak per minute", "Accounts tried", "Hosts reached", "First", "Last", "Why"],
                      [[E(a["actor"]), E(a["score"]), E(a["label"]), E(a["events"]), E("%s at %s" % (a["peak_per_min"], a["peak_minute"])),
                        E(a["accounts_tried"]), E(", ".join(a["hosts"])), E(short_ts(a["first"])), E(short_ts(a["last"])), E(a["why"])] for a in ag["actors"]]) if ag["actors"] else "<p class='muted'>No source acted at machine speed in the supplied logon data.</p>",
                ("<h3>Agentic indicators reported by hosts</h3>" + table("t-agind", ["Host", "Finding", "Severity", "Check", "Detail"],
                      [[E(h["host"]), E(h["fid"]), E(h["severity"]), E(h["check"]), E(h["detail"])] for h in ag["host_indicators"]])) if ag["host_indicators"] else ""))
    o.append('<div class="card"><h2>Movement links</h2>%s</div></section>' % table("t-edges", ["From", "To", "Method", "First", "Last", "Count", "Accounts", "Ports", "Confidence", "Evidence"],
             [[E(e["src"]), E(e["dst"]), E(e["kind"]), E(short_ts(e["first"])), E(short_ts(e["last"])), E(e["count"]), E(", ".join(e["users"])), E(", ".join(map(str, e["ports"]))), pill(e["confidence"]),
               '<span class="ref">%s</span>' % lst(e["evidence"])] for e in A["edges"]]))
    # Timeline
    o.append('<section class="tab" id="timeline"><div class="card"><h2>Timeline by host</h2>%s</div><div class="card"><h2>Activity per day</h2>%s</div>' % (g("swimlanes"), g("days")))
    o.append('<div class="card"><h2>Events</h2><p class="muted">LOW rows come from file system times, which an attacker can alter; they are kept for context only.</p>%s</div></section>'
             % table("t-tl", ["Time (UTC)", "Host", "Tactic", "Event", "Detail", "Source", "Severity"],
                     [[E(short_ts(t["ts"])), E(t["host"]), E(t["tactic"]), E(t["event"]), '<span class="ref">%s</span>' % E(t["detail"]), E(t["source"]), pill(t["severity"])] for t in A["timeline"]]))
    # Users
    o.append('<section class="tab" id="users"><div class="card"><h2>Compromised accounts</h2>%s%s</div></section>' % (g("users"),
             table("t-users", ["Account", "Also seen as", "Hosts", "First use", "Confidence", "Why", "Evidence"],
                   [[E(u["user"]), E(", ".join(u.get("aliases", []))), E(", ".join(u["hosts"])), E(short_ts(u["first"])), pill(u["confidence"]), E("; ".join(u["why"])), '<span class="ref">%s</span>' % lst(u["evidence"])] for u in A["users"]])))
    # Persistence
    o.append('<section class="tab" id="persist"><div class="card"><h2>Persistence mechanisms</h2>%s%s</div></section>' % (g("persistence"),
             table("t-pers", ["Host", "Type", "What", "Detail", "Severity", "Reference", "How to remove"],
                   [[E(p["host"]), E(p["type"]), E(p["what"]), '<span class="ref">%s</span>' % E(p["detail"]), pill(p["severity"]), E(p["ref"]), '<span class="ref">%s</span>' % E(p["remove"])] for p in A["persistence"]])))
    # Files
    frows = []
    for f in A["files"]:
        caps = "".join("<li>%s <span class='ref'>%s: %s</span></li>" % (E(c["name"]), E(c.get("attack", "")), E(", ".join(c.get("evidence", [])[:3]))) for c in f["capabilities"])
        ind = "".join("<li><b>%s</b>: <span class='mono'>%s</span></li>" % (E(k), E(", ".join(v[:8]))) for k, v in (f["iocs"] or {}).items())
        info = f["info"] or {}
        tech = "type %s %s, compiled %s, toolchain %s, signer %s, entropy %s" % (f["ftype"] or "?", f["arch"] or "", f["compiled"] or "n/a", ", ".join(info.get("toolchain") or []) or "n/a",
                                                                                f["signer"] or "none", info.get("entropy", "n/a"))
        det = "<details><summary>Analysis</summary><p class='ref'>%s</p><p><b>Reasoning:</b> %s</p><ul>%s</ul>%s<p class='ref'>Execution evidence: %s</p></details>" % (
            E(tech), E(info.get("reasoning") or f["reason"] or ""), caps, "<ul>%s</ul>" % ind if ind else "", E(", ".join(map(str, f["exec_evidence"] or [])) or "none"))
        frows.append([E(f["host"]), '<span class="mono">%s</span>' % E(f["path"]), pill(f["flag"], "c-high" if f["flag"].startswith("malicious") else "c-medium" if f["flag"] == "suspicious" else "sev-INFO"),
                      "%s %s" % (E(f["purpose"]), pill(f["confidence"] or "low")), E(short_ts(f["first_exec"])), E(short_ts(f["last_exec"])), E(f["exec_count"] or ""),
                      E(short_ts(f["created"])), '<span class="mono">%s</span>' % E((f["sha256"] or "")[:20]) + ("..." if f["sha256"] else ""), det])
    o.append('<section class="tab" id="files"><div class="grid2"><div class="card"><h2>Purposes</h2>%s</div><div class="card"><h2>Same file on several hosts</h2>%s</div></div>'
             % (g("purposes") or "<p class='muted'>No suspicious files analysed.</p>", table("t-spread", ["SHA-256", "Hosts", "Purpose", "Example path"],
                [['<span class="mono">%s...</span>' % E(s["sha256"][:20]), E(s["hs"]), E(s["p"]), '<span class="mono">%s</span>' % E(s["path"])] for s in A["file_spread"]], False)))
    o.append('<div class="card"><h2>Suspicious and modified files</h2><p class="muted">Purpose is inferred from static analysis (headers, imports, strings, entropy). Execution times come from Prefetch, BAM, Sysmon, audit and process evidence where the host supplied them.</p>%s</div></section>'
             % table("t-files", ["Host", "Path", "Assessment", "Purpose", "First run", "Last run", "Runs", "Created", "SHA-256", "Details"], frows))
    # Network
    n = A["network"]
    o.append('<section class="tab" id="network"><div class="card"><h2>Data volume</h2>%s</div>' % table("t-vol", ["Record type", "Records", "From", "To"],
             [[E(k), E(v["n"]), E(short_ts(v["f"])), E(short_ts(v["l"]))] for k, v in n["volume"].items()], False))
    o.append('<div class="grid2"><div class="card"><h2>Beaconing</h2>%s</div><div class="card"><h2>Outbound volume</h2>%s</div></div>' % (g("beacons") or "<p class='muted'>No regular beaconing found.</p>", g("exfil") or "<p class='muted'>No outbound volume outliers.</p>"))
    o.append('<div class="card"><h2>Beacons</h2>%s</div>' % table("t-bea", ["Source", "Destination", "Port", "Connections", "Interval (s)", "Jitter", "Score", "First", "Last", "Why"],
             [[E(b["src"]), E(b["dst"]) + (" " + pill("attacker", "c-high") if b["attacker"] else ""), E(b["dport"]), E(b["count"]), E(b["interval_s"]), E(b["jitter"]), E(b["score"]), E(short_ts(b["first"])), E(short_ts(b["last"])), '<span class="why">%s</span>' % E(b["why"])] for b in n["beacons"]]))
    o.append('<div class="card"><h2>Possible exfiltration</h2>%s</div>' % table("t-ex", ["Source", "Destination", "MB", "Flows", "Ports", "First", "Last", "Why"],
             [[E(x["src"]), E(x["dst"]), E(round((x["bytes"] or 0) / 1048576, 1)), E(x["flows"]), E(x["ports"]), E(short_ts(x["first"])), E(short_ts(x["last"])), E(x["why"])] for x in n["exfil"]]))
    o.append('<div class="card"><h2>Tunnels and relays</h2>%s</div>' % table("t-tun", ["Source", "Destination", "Port", "Count", "Bytes", "First", "Why"],
             [[E(x["src"]), E(x["dst"]), E(x["dport"]), E(x["count"]), E(x["bytes"]), E(short_ts(x["first"])), E(x["why"])] for x in n["tunnels"]]))
    o.append('<div class="card"><h2>DNS</h2>%s</div>' % table("t-dns", ["Client", "Why", "Samples"], [[E(d["client"]), E(d["why"]), '<span class="mono">%s</span>' % lst(d["samples"])] for d in n["dns"]]))
    o.append('<div class="card"><h2>HTTP indicators</h2>%s</div>' % table("t-http", ["Indicator", "Count", "Clients", "Servers", "First", "Samples"],
             [[E(h["indicator"]), E(h["count"]), E(", ".join(h["clients"])), E(", ".join(h["servers"])), E(short_ts(h["first"])), '<span class="mono">%s</span>' % lst(h["samples"])] for h in n["http"]]))
    o.append('<div class="card"><h2>IDS alerts</h2>%s</div>' % table("t-al", ["Signature", "Count", "First", "Last", "Sources", "Destinations"],
             [[E(a["signature"]), E(a["n"]), E(short_ts(a["f"])), E(short_ts(a["l"])), E(a["srcs"]), E(a["dsts"])] for a in n["alerts"]]))
    o.append('<div class="card"><h2>Attacker infrastructure</h2>%s</div>' % table("t-att", ["Address", "First", "Last", "IOC", "Why", "Evidence", "Enrichment"],
             [[E(a["ip"]), E(short_ts(a["first"])), E(short_ts(a["last"])), "yes" if a["ioc"] else "", E("; ".join(a["why"])), '<span class="ref">%s</span>' % lst(a["evidence"]),
               '<span class="ref">%s</span>' % E(json.dumps(a.get("enrich"))[:400] if a.get("enrich") else "")] for a in A["attackers"]]))
    o.append('<div class="card"><h2>IOC hits</h2>%s</div></section>' % table("t-ioc", ["Time", "Type", "Who", "Indicator", "Detail"],
             [[E(short_ts(h["ts"])), E(h["type"]), E(h["who"]), '<span class="mono">%s</span>' % E(h["value"]), E(h["desc"])] for h in n["ioc_hits"]]))
    # Initial access
    p = A["probable_initial_access"]
    o.append('<section class="tab" id="access"><div class="card"><h2>Probable initial access</h2>%s</div>' % (
        "<p><b>%s</b> on <b>%s</b>: %s %s</p><p class='why'>Timed by: %s. Technique %s. Evidence: %s</p>" % (E(p["vector"]), E(p["host"]), E(p["what"]), pill(p["confidence"]), E(p.get("timed_by", "")), E(p["technique"]), E("; ".join(p["evidence"])))
        if p else "<p class='muted'>Not determined from the supplied data.</p>"))
    o.append('<div class="card"><h2>All candidates (ranked)</h2>%s</div></section>' % table("t-ia", ["Host", "Vector", "Technique", "What", "First", "Confidence", "Patient zero", "Outcome", "Evidence"],
             [[E(i["host"]), E(i["vector"]), E(i["technique"]), E(i["what"]), E(short_ts(i["first"])), pill(i["confidence"]), "yes" if i["patient_zero"] else "", E(i["outcome"]), '<span class="ref">%s</span>' % lst(i["evidence"])] for i in A["initial_access"]]))
    # Root cause
    rc = A["root_cause"]
    o.append('<section class="tab" id="root"><div class="card"><h2>Direct cause</h2>%s</div>' % (
        "<p><b>%s</b> %s</p><p class='why'>Why: %s</p>" % (E(rc["direct_cause"]["statement"]), pill(rc["direct_cause"]["confidence"]), E(rc["direct_cause"]["why"])) if rc["direct_cause"] else "<p class='muted'>Not determined.</p>"))
    if rc["five_whys"]:
        o.append('<div class="card"><h2>Five whys</h2><ol class="whys">%s</ol></div>' % "".join("<li>%s</li>" % E(w) for w in rc["five_whys"]))
    for title, key in (("Root causes", "root_causes"), ("Contributing factors", "contributing")):
        o.append('<div class="card"><h2>%s</h2>%s</div>' % (title, table("t-" + key, ["Statement", "Why we conclude this", "CSF 2.0", "Fix", "Evidence"],
                 [[E(x["statement"]), E(x["why"]), E(x["csf"]), E(x["fix"]), '<span class="ref">%s</span>' % lst(x["evidence"])] for x in rc[key]], False)))
    o.append('<div class="card"><h2>Control gaps (NIST CSF 2.0)</h2>%s</div></section>' % table("t-gaps", ["Control", "Function", "Issues"],
             [[E(x["control"]), E(x["function"]), lst(x["issues"])] for x in rc["control_gaps"]], False))
    # Plan
    o.append('<section class="tab" id="plan"><div class="card"><h2>Response plan</h2><p class="muted">%s. Actions are ordered; targets come from the evidence in this case.</p></div>' % E(A["response"]["framework"]))
    for ph in A["response"]["phases"]:
        o.append('<div class="card"><h2>%s <span class="muted">(%s)</span></h2>%s</div>' % (E(ph["phase"]), E(ph["csf"]), table("t-p-" + ph["phase"][:4], ["#", "Action", "Why", "Targets"],
                 [[E(a["n"]), E(a["action"]), '<span class="why">%s</span>' % E(a["why"]), '<span class="mono">%s</span>' % E(", ".join(map(str, a["targets"][:40])) + (" ..." if len(a["targets"]) > 40 else ""))] for a in ph["actions"]], False)))
    o.append("</section>")
    # Forensics
    fx = A["forensics"]
    o.append('<section class="tab" id="forensics"><div class="card"><h2>Forensic process</h2><p>%s</p><h3>Collection and chain of custody</h3><p class="muted">%s</p>%s'
             % (E(fx["standard"]), E(fx["collection"]["note"]), table("t-src", ["Source", "Kind", "SHA-256", "Bytes", "Ingested (UTC)", "Records", "Note"],
                [['<span class="mono">%s</span>' % E(s["path"]), E(s["kind"]), '<span class="mono">%s</span>' % E(s["sha256"]), E(s["size"]), E(s["ingested"]), E(s["records"]), E(s["note"])] for s in fx["collection"]["sources"]])))
    if fx.get("coverage"):
        o.append("<h3>Collection coverage</h3>" + table("t-cov", ["Target", "Address", "OS", "Zone", "Deployment", "Host report", "Note"],
                 [[E(x["target"]), E(x["address"]), E(x["os"]), E(x["zone"]), E(x["deployment"]), E(x["report"]), E(x["message"])] for x in fx["coverage"]], False))
    o.append("<h3>Examination</h3>%s<h3>Analysis methods</h3><ul>%s</ul><h3>Gaps</h3><ul>%s</ul><h3>Limitations</h3><ul>%s</ul></div></section>" % (
        table("t-rec", ["Record type", "Count"], [[E(k), E(v)] for k, v in fx["examination"]["records"].items()], False),
        "".join("<li>%s</li>" % E(m) for m in fx["analysis"]), "".join("<li>%s</li>" % E(m) for m in fx["gaps"]) or "<li>None recorded.</li>", "".join("<li>%s</li>" % E(m) for m in fx["limitations"])))
    # Method
    o.append('''<section class="tab" id="method"><div class="card"><h2>How this report reaches its conclusions</h2><ul>
<li><b>Host status.</b> Compromised: the host script returned a compromised verdict, an IOC match, or three or more HIGH findings. Suspicious: any HIGH finding or three MEDIUM findings. Hosts seen only in network data are listed as contacted.</li>
<li><b>Attacker infrastructure.</b> External addresses from the IOC list, sources of exploitation traffic in host logs, endpoints of high-severity IDS alerts, and addresses resolved from IOC domains.</li>
<li><b>Movement links.</b> Logons recorded by the destination host (Windows 4624/1149, SSH accepted), admin protocol flows between internal hosts that involve a suspicious or compromised node, internal relays to implant URIs, and the same suspicious file hash on several hosts. Flow-only links are rated medium.</li>
<li><b>Infection order.</b> For each host, the earliest high-confidence malicious event. The parent is the earliest inbound link from an attacker or already compromised node that precedes it.</li>
<li><b>Initial access.</b> Candidates from exploitation chains, initial-access findings and inbound attacker links, ranked by patient zero, time of the earliest event naming the vector, and confidence.</li>
<li><b>Beaconing.</b> Eight or more connections from one internal source to one external destination and port with a median interval between 10 seconds and 6 hours and a median absolute deviation under 20%% of the interval.</li>
<li><b>Root cause.</b> Each statement is generated only when its evidence exists in this case and is mapped to NIST CSF 2.0 categories.</li>
<li><b>Case severity score.</b> 20 per compromised host (up to 3), 10 per two movement links (up to 2), 15 for possible exfiltration, 10 for beaconing, 5 for compromised accounts; capped at 100.</li>
<li><b>Online enrichment</b> (only with --online): CISA KEV, Shodan InternetDB, and with API keys AbuseIPDB, ThreatFox and VirusTotal. Results are cached in the case database.</li></ul>
<p class="muted">IOC list: %s. This report is generated from the supplied data only; missing logs mean missing evidence, not proof of absence.</p></div></section>''' % E(A.get("ioc_file") or "none"))
    o.append("</main><script>%s</script></body></html>" % JS)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(o))


# --------------------------------------------------------------------------- PDF
def pdf_report(A, G, path):
    S = A["summary"]
    p = PDF("Incident analysis report: %s" % A["case"])
    p.heading("Incident analysis report: %s" % A["case"], 0)
    p.para("Generated %s UTC by HCAT Hub v%s from %d host report(s) and the network data supplied." % (short_ts(A["generated"]), __version__, S["hosts"]), 9, colour="#666666")
    p.para("Case severity: %s (score %d / 100). Compromised hosts: %d. Suspicious: %d. Contacted without host data: %d. Attacker addresses: %d. Compromised accounts: %d. Movement links: %d. Patient zero: %s. First malicious activity: %s UTC."
           % (S["level"], S["score"], S["compromised"], S["suspicious"], S["network_only"], S["attacker_nodes"], S["users"], S["lateral_edges"], S["patient_zero"] or "not determined", short_ts(S["first_activity"]) or "unknown"), 10.5, True)
    p.heading("What happened", 1)
    for para in narrative(A):
        p.para(para, 10)
    p.heading("Key judgements", 1)
    p.table(["Judgement", "Confidence", "Why"], [[k["judgement"], k["confidence"], k["why"]] for k in S["key_judgements"]], [6, 1.2, 4])
    for k, cap in (("status", "Host status"), ("network", "Attack graph"), ("paths", "Attack paths"), ("phases", "Kill chain phases"), ("swimlanes", "Timeline by host"), ("days", "Activity per day"), ("heatmap", "Host by tactic")):
        if k in G:
            p.canvas(G[k], cap)
    p.heading("Infection order", 1)
    p.table(["Host", "From", "Via", "At (UTC)", "Confidence", "Why"], [[t["host"], t["parent"] or "not determined", t["via"] or "", short_ts(t["at"]), t["confidence"], t["why"]] for t in A["infection"]], [1.4, 1.4, 1.8, 1.3, 1, 4])
    p.heading("Hosts", 1)
    p.table(["Host", "Status", "Why", "Risk", "High", "Medium", "First malicious"], [[h["name"], h["status"], "; ".join(h["why"]), h["risk"], h["high"], h["medium"], short_ts(A["first_bad"].get(h["name"]))] for h in A["hosts"]], [1.5, 1.2, 4, 0.6, 0.6, 0.7, 1.4])
    p.heading("Movement links", 1)
    p.table(["From", "To", "Method", "First", "Count", "Accounts", "Confidence"], [[e["src"], e["dst"], e["kind"], short_ts(e["first"]), e["count"], ", ".join(e["users"]), e["confidence"]] for e in A["edges"]], [1.5, 1.5, 2.4, 1.3, 0.6, 1.5, 0.9])
    p.heading("Compromised accounts", 1)
    p.table(["Account", "Hosts", "First use", "Confidence", "Why"], [[u["user"], ", ".join(u["hosts"]), short_ts(u["first"]), u["confidence"], "; ".join(u["why"])] for u in A["users"]], [1.4, 2, 1.3, 1, 4])
    p.heading("Initial access", 1)
    p.table(["Host", "Vector", "What", "First", "Confidence"], [[i["host"], i["vector"], i["what"], short_ts(i["first"]), i["confidence"]] for i in A["initial_access"][:20]], [1.3, 3, 3, 1.3, 1])
    p.heading("Persistence", 1)
    if "persistence" in G:
        p.canvas(G["persistence"], None, 220)
    p.table(["Host", "Type", "What", "Detail", "Severity"], [[x["host"], x["type"], x["what"], x["detail"], x["severity"]] for x in A["persistence"]], [1.2, 1.6, 2.6, 4, 0.8])
    p.heading("Suspicious files", 1)
    p.table(["Host", "Path", "Assessment", "Purpose", "First run", "Runs", "SHA-256"], [[f["host"], f["path"], f["flag"], "%s (%s)" % (f["purpose"], f["confidence"]), short_ts(f["first_exec"]), f["exec_count"], (f["sha256"] or "")[:16]] for f in A["files"] if f["flag"] != "reviewed"], [1, 3, 1.4, 2.2, 1.3, 0.5, 1.4])
    n = A["network"]
    p.heading("Network findings", 1)
    for k in ("beacons", "exfil"):
        if k in G:
            p.canvas(G[k], None, 230)
    p.table(["Type", "Source", "Destination", "Detail", "First"], [["Beacon", b["src"], "%s:%s" % (b["dst"], b["dport"]), b["why"], short_ts(b["first"])] for b in n["beacons"][:20]] +
            [["Exfiltration", x["src"], x["dst"], "%.1f MB; %s" % ((x["bytes"] or 0) / 1048576, x["why"]), short_ts(x["first"])] for x in n["exfil"][:20]] +
            [["Tunnel", x["src"], "%s:%s" % (x["dst"], x["dport"]), x["why"], short_ts(x["first"])] for x in n["tunnels"][:20]] +
            [["DNS", d["client"], "", d["why"], ""] for d in n["dns"][:20]], [1.1, 1.5, 1.8, 5, 1.3])
    rc = A["root_cause"]
    p.heading("Root cause analysis", 1)
    if rc["direct_cause"]:
        p.para("Direct cause: %s (%s confidence)." % (rc["direct_cause"]["statement"], rc["direct_cause"]["confidence"]), 10, True)
    if rc["five_whys"]:
        p.bullets(rc["five_whys"])
    p.table(["Kind", "Statement", "Why", "CSF 2.0", "Fix"], [["Root cause", x["statement"], x["why"], x["csf"], x["fix"]] for x in rc["root_causes"]] +
            [["Contributing", x["statement"], x["why"], x["csf"], x["fix"]] for x in rc["contributing"]], [1, 3, 2.5, 1.2, 3.5])
    p.heading("Response plan (%s)" % A["response"]["framework"], 1)
    for ph in A["response"]["phases"]:
        p.heading("%s (%s)" % (ph["phase"], ph["csf"]), 2)
        p.table(["#", "Action", "Why", "Targets"], [[a["n"], a["action"], a["why"], ", ".join(map(str, a["targets"][:25])) + (" ..." if len(a["targets"]) > 25 else "")] for a in ph["actions"]], [0.3, 3.5, 3, 3.5])
    fx = A["forensics"]
    p.heading("Forensic record (%s)" % fx["standard"], 1)
    p.para(fx["collection"]["note"], 9)
    p.table(["Source", "Kind", "SHA-256", "Records", "Ingested"], [[s["path"], s["kind"], s["sha256"], s["records"], s["ingested"]] for s in fx["collection"]["sources"]], [3, 1, 4, 0.8, 1.5], 7)
    p.bullets(["Limitation: " + x for x in fx["limitations"]] + ["Gap: " + x for x in fx["gaps"]])
    p.save(path, "HCAT Hub v%s | case %s | generated %s UTC" % (__version__, A["case"], short_ts(A["generated"])))


def write_all(A, out_dir, online=False):
    os.makedirs(out_dir, exist_ok=True)
    G = all_graphs(A)
    html_report(A, G, os.path.join(out_dir, "case-report.html"), online)
    pdf_report(A, G, os.path.join(out_dir, "case-report.pdf"))
    write_csvs(A, out_dir)
    for k, cv in G.items():
        with open(os.path.join(out_dir, "graph-%s.svg" % k), "w", encoding="utf-8") as fh:
            fh.write(cv.svg())
    with open(os.path.join(out_dir, "analysis.json"), "w", encoding="utf-8") as fh:
        json.dump(A, fh, indent=1, default=str)
    return out_dir
