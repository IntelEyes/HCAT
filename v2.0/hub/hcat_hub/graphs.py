"""Vector graphics for HCAT Hub. One Canvas of primitives renders to SVG (HTML report, dashboard)
and to PDF drawing operators (PDF report), so every chart looks the same in both outputs.
Colours follow a validated categorical palette and a separate status palette; every colour is
paired with a text label or legend so meaning never rests on colour alone.
"""
import datetime
import html
import math

# Categorical slots (fixed order) and status palette
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
STATUS = {"compromised": "#dc3c3d", "suspicious": "#f18a59", "touched": "#fbb315", "no evidence": "#0aac23", "attacker": "#191919"}
INK, INK2, GRID, SURF = "#191919", "#666666", "#e7e7e7", "#ffffff"
SEQ = ["#f4f8fd", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]

PHASE_GROUPS = [("Initial access", ["Reconnaissance", "Initial access"]), ("Execution", ["Execution"]),
                ("Persistence and privilege", ["Persistence", "Privilege escalation"]), ("Credentials and discovery", ["Credential access", "Discovery", "Collection"]),
                ("Defence evasion", ["Defense evasion"]), ("Lateral movement", ["Lateral movement"]),
                ("Command and control", ["Command and control"]), ("Exfiltration and impact", ["Exfiltration", "Impact"])]
TACTIC_COLOUR = {t: SERIES[i] for i, (_, ts) in enumerate(PHASE_GROUPS) for t in ts}
TACTIC_GROUP = {t: g for g, ts in PHASE_GROUPS for t in ts}
EDGE_STYLE = {"inbound": (SERIES[7], None, "Inbound from attacker"), "outbound": (SERIES[6], None, "Outbound to attacker (C2 or exfiltration)"),
              "lateral": (SERIES[1], None, "Lateral movement"), "tool": (SERIES[0], "5,4", "Same tool on both hosts")}

# Helvetica advance widths (1/1000 em) for ASCII 32..126
_HW = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
       278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667,
       611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833,
       556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]


def text_width(s, size, bold=False):
    w = sum(_HW[ord(ch) - 32] if 32 <= ord(ch) <= 126 else 556 for ch in s)
    return w * size / 1000.0 * (1.06 if bold else 1.0)


def clip(s, size, maxw, bold=False):
    s = str(s or "")
    if text_width(s, size, bold) <= maxw:
        return s
    while s and text_width(s + "...", size, bold) > maxw:
        s = s[:-1]
    return s + "..."


class Canvas:
    def __init__(self, w, h, title=""):
        self.w, self.h, self.title, self.ops = w, h, title, []

    def rect(self, x, y, w, h, fill=None, stroke=None, sw=1, r=0, tip=None):
        self.ops.append(("rect", x, y, w, h, fill, stroke, sw, r, tip))

    def line(self, x1, y1, x2, y2, stroke=INK2, sw=1, dash=None):
        self.ops.append(("line", x1, y1, x2, y2, stroke, sw, dash))

    def poly(self, pts, fill=None, stroke=None, sw=1, closed=True, dash=None):
        self.ops.append(("poly", pts, fill, stroke, sw, closed, dash))

    def curve(self, p0, c1, c2, p1, stroke=INK2, sw=1.5, dash=None, tip=None):
        self.ops.append(("curve", p0, c1, c2, p1, stroke, sw, dash, tip))

    def circle(self, cx, cy, r, fill=None, stroke=None, sw=1, tip=None):
        self.ops.append(("circle", cx, cy, r, fill, stroke, sw, tip))

    def text(self, x, y, s, size=9, fill=INK, anchor="start", bold=False, maxw=None):
        s = str(s if s is not None else "")
        if maxw:
            s = clip(s, size, maxw, bold)
        self.ops.append(("text", x, y, s, size, fill, anchor, bold))

    def arrow(self, x1, y1, x2, y2, stroke, sw=1.5, size=7):
        a = math.atan2(y2 - y1, x2 - x1)
        p = [(x2, y2), (x2 - size * math.cos(a - 0.4), y2 - size * math.sin(a - 0.4)), (x2 - size * math.cos(a + 0.4), y2 - size * math.sin(a + 0.4))]
        self.poly(p, fill=stroke, stroke=None)

    # ------------------------------------------------------------------ SVG
    def svg(self, cls="viz"):
        e = html.escape
        o = ['<svg class="%s" viewBox="0 0 %d %d" width="100%%" role="img" aria-label="%s" xmlns="http://www.w3.org/2000/svg" font-family="Helvetica,Arial,sans-serif">'
             % (cls, self.w, self.h, e(self.title))]
        if self.title:
            o.append("<title>%s</title>" % e(self.title))
        for op in self.ops:
            k = op[0]
            if k == "rect":
                _, x, y, w, h, f, s, sw, r, tip = op
                o.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%s" fill="%s" stroke="%s" stroke-width="%s">%s</rect>'
                         % (x, y, max(w, 0), max(h, 0), r, f or "none", s or "none", sw, "<title>%s</title>" % e(tip) if tip else ""))
            elif k == "line":
                _, x1, y1, x2, y2, s, sw, d = op
                o.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="%s"%s/>' % (x1, y1, x2, y2, s, sw, ' stroke-dasharray="%s"' % d if d else ""))
            elif k == "poly":
                _, pts, f, s, sw, cl, d = op
                o.append('<%s points="%s" fill="%s" stroke="%s" stroke-width="%s"%s/>' % ("polygon" if cl else "polyline", " ".join("%.1f,%.1f" % p for p in pts),
                                                                                       f or "none", s or "none", sw, ' stroke-dasharray="%s"' % d if d else ""))
            elif k == "curve":
                _, p0, c1, c2, p1, s, sw, d, tip = op
                o.append('<path d="M%.1f,%.1f C%.1f,%.1f %.1f,%.1f %.1f,%.1f" fill="none" stroke="%s" stroke-width="%s"%s>%s</path>'
                         % (p0 + c1 + c2 + p1 + (s, sw, ' stroke-dasharray="%s"' % d if d else "", "<title>%s</title>" % e(tip) if tip else "")))
            elif k == "circle":
                _, cx, cy, r, f, s, sw, tip = op
                o.append('<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s" stroke="%s" stroke-width="%s">%s</circle>' % (cx, cy, r, f or "none", s or "none", sw,
                                                                                                                 "<title>%s</title>" % e(tip) if tip else ""))
            elif k == "text":
                _, x, y, s, size, f, a, b = op
                o.append('<text x="%.1f" y="%.1f" font-size="%s" fill="%s" text-anchor="%s"%s>%s</text>' % (x, y, size, f, a, ' font-weight="bold"' if b else "", e(s)))
        o.append("</svg>")
        return "".join(o)

    # ------------------------------------------------------------------ PDF
    def pdf_ops(self, ox, oy, scale, page_h):
        """PDF content-stream operators placing this canvas with its top-left at (ox, oy) in top-down page points."""
        def P(x, y):
            return ox + x * scale, page_h - (oy + y * scale)

        def col(hexs, op):
            hexs = hexs.lstrip("#")
            r, g, b = (int(hexs[i:i + 2], 16) / 255.0 for i in (0, 2, 4))
            return "%.3f %.3f %.3f %s" % (r, g, b, op)

        out = ["q"]
        for op in self.ops:
            k = op[0]
            if k == "rect":
                _, x, y, w, h, f, s, sw, r, _t = op
                X, Y = P(x, y + h)
                paint = ("B" if f and s else "f" if f else "S")
                if not f and not s:
                    continue
                out.append("%s%s%.2f w %.2f %.2f %.2f %.2f re %s" % (col(f, "rg ") if f else "", col(s, "RG ") if s else "", sw * scale, X, Y, w * scale, h * scale, paint))
            elif k == "line":
                _, x1, y1, x2, y2, s, sw, d = op
                a, b = P(x1, y1)
                c, dd = P(x2, y2)
                out.append("%s%.2f w %s%.2f %.2f m %.2f %.2f l S [] 0 d" % (col(s, "RG "), sw * scale, "[%s] 0 d " % d.replace(",", " ") if d else "", a, b, c, dd))
            elif k == "poly":
                _, pts, f, s, sw, cl, d = op
                if not pts or (not f and not s):
                    continue
                q = [P(*p) for p in pts]
                path = "%.2f %.2f m " % q[0] + " ".join("%.2f %.2f l" % p for p in q[1:])
                paint = "b" if f and s and cl else "f" if f else ("s" if cl else "S")
                out.append("%s%s%.2f w %s%s %s [] 0 d" % (col(f, "rg ") if f else "", col(s, "RG ") if s else "", sw * scale, "[%s] 0 d " % d.replace(",", " ") if d else "", path, paint))
            elif k == "curve":
                _, p0, c1, c2, p1, s, sw, d, _t = op
                a, b, c_, e_ = P(*p0), P(*c1), P(*c2), P(*p1)
                out.append("%s%.2f w %s%.2f %.2f m %.2f %.2f %.2f %.2f %.2f %.2f c S [] 0 d" % (col(s, "RG "), sw * scale, "[%s] 0 d " % d.replace(",", " ") if d else "", a[0], a[1], b[0], b[1], c_[0], c_[1], e_[0], e_[1]))
            elif k == "circle":
                _, cx, cy, r, f, s, sw, _t = op
                X, Y = P(cx, cy)
                R = r * scale
                k_ = 0.5523 * R
                path = "%.2f %.2f m %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c" % (
                    X + R, Y, X + R, Y + k_, X + k_, Y + R, X, Y + R, X - k_, Y + R, X - R, Y + k_, X - R, Y, X - R, Y - k_, X - k_, Y - R, X, Y - R, X + k_, Y - R, X + R, Y - k_, X + R, Y)
                paint = "b" if f and s else "f" if f else "s"
                out.append("%s%s%.2f w %s %s" % (col(f, "rg ") if f else "", col(s, "RG ") if s else "", sw * scale, path, paint))
            elif k == "text":
                _, x, y, s, size, f, a, b = op
                fs = size * scale
                w = text_width(s, fs, b)
                X, Y = P(x, y)
                if a == "middle":
                    X -= w / 2
                elif a == "end":
                    X -= w
                out.append("BT /%s %.2f Tf %s%.2f %.2f Td (%s) Tj ET" % ("F2" if b else "F1", fs, col(f, "rg "), X, Y, pdf_str(s)))
        out.append("Q")
        return "\n".join(out)


def pdf_str(s):
    s = s.encode("cp1252", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def legend(cv, x, y, items, size=9, maxw=None):
    """items: (label, colour, kind) kind in box|dot|line|dash. Returns height used."""
    cx, cy = x, y
    maxw = maxw or cv.w - x - 10
    for label, colr, kind in items:
        w = 16 + text_width(label, size) + 16
        if cx + w > x + maxw and cx > x:
            cx, cy = x, cy + size + 8
        if kind == "dot":
            cv.circle(cx + 5, cy - size / 3, 4.5, fill=colr, stroke=SURF, sw=1.5)
        elif kind in ("line", "dash"):
            cv.line(cx, cy - size / 3, cx + 12, cy - size / 3, colr, 2, "4,3" if kind == "dash" else None)
        else:
            cv.rect(cx, cy - size + 1, 10, 10, fill=colr, r=2)
        cv.text(cx + 16, cy, label, size, INK2)
        cx += w
    return cy - y + size + 6


def short_ts(s):
    return (s or "")[:16].replace("T", " ")


def _edge_cat(kind):
    if kind.startswith("inbound"):
        return "inbound"
    if kind.startswith("outbound"):
        return "outbound"
    if kind.startswith("same tool"):
        return "tool"
    return "lateral"


# --------------------------------------------------------------------------- graphs
def network_graph(A, max_nodes=60):
    """Layered infection graph: attacker infrastructure left, then hosts by infection wave."""
    status = {h["name"]: h for h in A["hosts"]}
    att = {a["ip"]: a for a in A["attackers"]}
    sources_out = {e["src"] for e in A["edges"]}
    sinks = {a for a in att if a not in sources_out}
    depth = {a: 0 for a in att if a not in sinks}
    parent = {t["host"]: t["parent"] for t in A["infection"]}
    for t in sorted(A["infection"], key=lambda t: t["first_bad"] or "9999"):
        p = t["parent"]
        depth[t["host"]] = (depth.get(p, 0) + 1) if p else 1
    for _ in range(5):
        for h, p in parent.items():
            if p in depth:
                depth[h] = max(depth.get(h, 1), depth[p] + 1)
    edges = A["edges"]
    nodes = set(depth)
    for e in edges:
        nodes.add(e["src"])
        nodes.add(e["dst"])
    imp = lambda n: (0 if n in att else 1 if status.get(n, {}).get("status") == "compromised" else 2 if status.get(n, {}).get("status") == "suspicious" else 3)
    nodes = sorted(nodes, key=lambda n: (imp(n), n))[:max_nodes]
    ns = set(nodes)
    maxd = max([d for n, d in depth.items() if n in ns] + [1])
    for n in nodes:
        if n not in depth and n not in sinks:
            depth[n] = maxd + 1
    sink_col = max(depth.values() or [0]) + 1
    for n in nodes:
        if n in sinks:
            depth[n] = sink_col
    layers = {}
    for n in nodes:
        layers.setdefault(depth[n], []).append(n)
    for d in layers:
        layers[d].sort(key=lambda n: (A["first_bad"].get(n) or att.get(n, {}).get("first") or "9999", n))
    ncols = len(layers)
    rows = max(len(v) for v in layers.values()) if layers else 1
    W = max(760, 190 * ncols + 80)
    H = max(280, 70 * rows + 150)
    cv = Canvas(W, H, "Attack graph: attacker infrastructure, compromised hosts and the movement between them")
    colx = {d: 60 + i * ((W - 160) / max(1, ncols - 1)) for i, d in enumerate(sorted(layers))} if ncols > 1 else {d: W / 2 for d in layers}
    pos = {}
    for d, ls in layers.items():
        gap = (H - 150) / max(1, len(ls))
        for i, n in enumerate(ls):
            pos[n] = (colx[d], 70 + gap * i + gap / 2)
    heads = {0: "Attacker infrastructure", 1: "Initial foothold"}
    for d in sorted(layers):
        lab = "C2 and exfiltration endpoints" if d == sink_col and any(n in sinks for n in layers[d]) else heads.get(d, "Wave %d" % d if d <= maxd else "Other contacted hosts")
        cv.text(colx[d], 22, lab, 10, INK2, "middle", True)
    used = set()
    for e in edges:
        if e["src"] not in pos or e["dst"] not in pos:
            continue
        cat = _edge_cat(e["kind"])
        used.add(cat)
        colr, dash, _ = EDGE_STYLE[cat]
        (x1, y1), (x2, y2) = pos[e["src"]], pos[e["dst"]]
        if x2 == x1:
            c1, c2 = (x1 + 70, y1), (x2 + 70, y2)
        else:
            dx = (x2 - x1) * 0.45
            c1, c2 = (x1 + dx, y1), (x2 - dx, y2)
        sx, sy = x1 + (16 if x2 >= x1 else -16), y1
        ex, ey = x2 - (18 if x2 > x1 else -18 if x2 < x1 else -18), y2
        sw = 1.2 + min(2.5, math.log10(1 + e["count"]))
        cv.curve((sx, sy), c1, c2, (ex, ey), colr, sw, dash, "%s -> %s: %s, first %s, x%d%s" % (e["src"], e["dst"], e["kind"], short_ts(e["first"]), e["count"],
                                                                                              ", users " + ", ".join(e["users"][:3]) if e["users"] else ""))
        cv.arrow(c2[0], c2[1], ex, ey, colr)
    for n in nodes:
        x, y = pos[n]
        st = "attacker" if n in att else status.get(n, {}).get("status", "touched")
        fb = A["first_bad"].get(n) or (att.get(n, {}).get("first"))
        tip = "%s: %s%s" % (n, st, ", first malicious activity " + short_ts(fb) if fb else "")
        if n == A.get("patient_zero"):
            cv.circle(x, y, 19, fill=None, stroke=STATUS["compromised"], sw=2)
        if st == "attacker":
            cv.rect(x - 13, y - 13, 26, 26, fill=STATUS["attacker"], stroke=SURF, sw=2, r=4, tip=tip)
        else:
            cv.circle(x, y, 14, fill=STATUS.get(st, STATUS["touched"]), stroke=SURF, sw=2, tip=tip)
        cv.rect(x - text_width(n, 9, True) / 2 - 3, y + 20, text_width(n, 9, True) + 6, 12, fill=SURF, r=2)
        cv.text(x, y + 29, n, 9, INK, "middle", True, 170)
        if fb:
            cv.text(x, y + 41, short_ts(fb), 8, INK2, "middle")
    items = [("Attacker", STATUS["attacker"], "box"), ("Compromised", STATUS["compromised"], "dot"), ("Suspicious", STATUS["suspicious"], "dot"),
             ("Contacted, no host data", STATUS["touched"], "dot"), ("No evidence", STATUS["no evidence"], "dot")]
    items += [(EDGE_STYLE[c][2], EDGE_STYLE[c][0], "dash" if EDGE_STYLE[c][1] else "line") for c in ("inbound", "lateral", "outbound", "tool") if c in used]
    legend(cv, 20, H - 26, items, 9)
    return cv


def path_flow(A, max_paths=6):
    paths = A["paths"][:max_paths]
    if not paths:
        return None
    longest = max(len(p["nodes"]) for p in paths)
    bw, gap = 128, 52
    W = max(760, 30 + longest * (bw + gap))
    H = 40 + len(paths) * 92
    cv = Canvas(W, H, "Attack paths from attacker infrastructure to compromised hosts")
    att = {a["ip"] for a in A["attackers"]}
    st = {h["name"]: h["status"] for h in A["hosts"]}
    for i, p in enumerate(paths):
        y = 30 + i * 92
        cv.text(10, y - 6, "Path %d (%s confidence)" % (i + 1, p["confidence"]), 9, INK2, "start", True)
        for j, n in enumerate(p["nodes"]):
            x = 10 + j * (bw + gap)
            colr = STATUS["attacker"] if n in att else STATUS.get(st.get(n, "touched"), STATUS["touched"])
            cv.rect(x, y, bw, 34, fill=SURF, stroke=colr, sw=2, r=6, tip=n)
            cv.rect(x, y, 6, 34, fill=colr, r=2)
            cv.text(x + 12, y + 21, n, 9, INK, "start", True, bw - 16)
            if j < len(p["steps"]):
                s = p["steps"][j]
                cat = _edge_cat(s["how"])
                colr2 = EDGE_STYLE[cat][0]
                cv.line(x + bw + 2, y + 17, x + bw + gap - 6, y + 17, colr2, 2, EDGE_STYLE[cat][1])
                cv.arrow(x + bw + 2, y + 17, x + bw + gap - 2, y + 17, colr2)
                cv.text(x + bw + gap / 2, y + 50, s["how"], 7.5, INK2, "middle", False, bw + gap - 10)
                cv.text(x + bw + gap / 2, y + 61, short_ts(s["at"]), 7.5, INK2, "middle")
                if s["users"]:
                    cv.text(x + bw + gap / 2, y + 72, "as " + ", ".join(s["users"][:2]), 7.5, INK2, "middle", False, bw + gap - 10)
    return cv


def _time_axis(cv, x0, x1, y, t0, t1, ticks=6):
    cv.line(x0, y, x1, y, GRID, 1)
    span = (t1 - t0).total_seconds() or 1
    for i in range(ticks + 1):
        t = t0 + datetime.timedelta(seconds=span * i / ticks)
        x = x0 + (x1 - x0) * i / ticks
        cv.line(x, y, x, y + 4, INK2, 1)
        cv.text(x, y + 15, t.strftime("%d %b %H:%M") if span < 3 * 86400 else t.strftime("%d %b %Y"), 8, INK2, "middle")


def _p(s):
    try:
        return datetime.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
    except Exception:
        return None


def timeline_swimlanes(A, max_hosts=30):
    ev = [t for t in A["timeline"] if t["severity"] != "LOW" and t["host"] and _p(t["ts"])]
    if not ev:
        return None
    hosts = []
    for t in ev:
        if t["host"] not in hosts:
            hosts.append(t["host"])
    hosts = hosts[:max_hosts]
    t0, t1 = _p(min(t["ts"] for t in ev)), _p(max(t["ts"] for t in ev))
    if t1 <= t0:
        t1 = t0 + datetime.timedelta(hours=1)
    pad = (t1 - t0) * 0.03
    t0, t1 = t0 - pad, t1 + pad
    L, R = 150, 920
    H = 60 + 26 * len(hosts) + 60
    cv = Canvas(960, H, "Attack timeline by host, coloured by ATT&CK phase")
    span = (t1 - t0).total_seconds()
    for i, h in enumerate(hosts):
        y = 40 + i * 26
        cv.rect(L, y - 10, R - L, 20, fill="#f9f9f9" if i % 2 == 0 else SURF)
        cv.text(L - 8, y + 3, h, 9, INK, "end", h == A.get("patient_zero"), L - 14)
    used = []
    for t in ev:
        if t["host"] not in hosts:
            continue
        y = 40 + hosts.index(t["host"]) * 26
        x = L + (R - L) * (_p(t["ts"]) - t0).total_seconds() / span
        colr = TACTIC_COLOUR.get(t["tactic"], SERIES[1])
        g = TACTIC_GROUP.get(t["tactic"], "Execution")
        if g not in used:
            used.append(g)
        cv.circle(x, y, 5 if t["severity"] == "HIGH" else 4, fill=colr, stroke=SURF, sw=1.5, tip="%s %s | %s: %s" % (short_ts(t["ts"]), t["host"], t["tactic"], t["event"]))
    _time_axis(cv, L, R, 40 + len(hosts) * 26 - 4, t0, t1)
    legend(cv, 20, H - 14, [(g, SERIES[i], "dot") for i, (g, _) in enumerate(PHASE_GROUPS) if g in used], 9)
    return cv


def phase_gantt(A):
    ph = [p for p in A["phases"] if _p(p["first"])]
    if not ph:
        return None
    t0 = _p(min(p["first"] for p in ph))
    t1 = _p(max(p["last"] for p in ph))
    if t1 <= t0:
        t1 = t0 + datetime.timedelta(hours=1)
    L, R = 190, 920
    H = 50 + 24 * len(ph) + 30
    cv = Canvas(960, H, "Kill chain phases: first and last observed activity")
    span = (t1 - t0).total_seconds()
    for i, p in enumerate(ph):
        y = 30 + i * 24
        a = L + (R - L) * (_p(p["first"]) - t0).total_seconds() / span
        b = L + (R - L) * (_p(p["last"]) - t0).total_seconds() / span
        colr = TACTIC_COLOUR.get(p["tactic"], SERIES[1])
        cv.text(L - 8, y + 4, p["tactic"], 9, INK, "end")
        cv.rect(a, y - 7, max(6, b - a), 14, fill=colr, r=4, tip="%s: %s to %s, %d events on %d hosts" % (p["tactic"], short_ts(p["first"]), short_ts(p["last"]), p["events"], len(p["hosts"])))
        lab = "%d event%s, %d host%s" % (p["events"], "" if p["events"] == 1 else "s", len(p["hosts"]), "" if len(p["hosts"]) == 1 else "s")
        if b + 8 + text_width(lab, 8) < R + 30:
            cv.text(max(a, b) + 8, y + 3, lab, 8, INK2)
        else:
            cv.text(a - 6, y + 3, lab, 8, INK2, "end")
    _time_axis(cv, L, R, 30 + len(ph) * 24, t0, t1)
    return cv


def day_histogram(A):
    ev = [t for t in A["timeline"] if t["severity"] != "LOW" and _p(t["ts"])]
    if not ev:
        return None
    days = {}
    for t in ev:
        days[t["ts"][:10]] = days.get(t["ts"][:10], 0) + 1
    d0 = datetime.date.fromisoformat(min(days))
    d1 = datetime.date.fromisoformat(max(days))
    n = (d1 - d0).days + 1
    if n > 120:
        d0 = d1 - datetime.timedelta(days=119)
        n = 120
    vals = [(d0 + datetime.timedelta(days=i)).isoformat() for i in range(n)]
    mx = max(days.values())
    L, R, T, B = 50, 930, 20, 170
    cv = Canvas(960, 210, "Attacker activity per day (events of medium or high severity)")
    for k in range(5):
        y = B - (B - T) * k / 4
        cv.line(L, y, R, y, GRID, 1)
        cv.text(L - 6, y + 3, str(round(mx * k / 4)), 8, INK2, "end")
    bw = (R - L) / n
    bar = min(bw - 2, 48)
    for i, d in enumerate(vals):
        v = days.get(d, 0)
        if v:
            h = (B - T) * v / mx
            cv.rect(L + i * bw + (bw - bar) / 2, B - h, max(1.5, bar), h, fill=SERIES[0], r=min(4, bar / 3), tip="%s: %d events" % (d, v))
    step = max(1, n // 10)
    for i in range(0, n, step):
        cv.text(L + i * bw + bw / 2, B + 14, vals[i][5:], 8, INK2, "middle")
    return cv


def heatmap(A, max_hosts=40):
    m = A["matrix"]
    tactics = [t for t in A["tactics"] if any(t in v for v in m.values())]
    hosts = sorted(m, key=lambda h: -sum(m[h].values()))[:max_hosts]
    if not hosts or not tactics:
        return None
    cw, ch, L, T = 62, 22, 160, 96
    W = max(760, L + cw * len(tactics) + 20)
    H = T + ch * len(hosts) + 40
    cv = Canvas(W, H, "Host by ATT&CK tactic: count of findings and events")
    mx = max(max(v.values()) for v in m.values() if v) or 1
    for j, t in enumerate(tactics):
        x = L + j * cw + cw / 2
        words = t.split()
        for k, wd in enumerate(words[:3]):
            cv.text(x, T - 46 + k * 11, wd, 8, INK2, "middle")
    for i, h in enumerate(hosts):
        y = T + i * ch
        cv.text(L - 8, y + ch / 2 + 3, h, 9, INK, "end", False, L - 12)
        for j, t in enumerate(tactics):
            v = m[h].get(t, 0)
            x = L + j * cw
            if v:
                idx = 1 + min(6, int(6 * math.log1p(v) / math.log1p(mx)))
                colr = SEQ[idx]
                cv.rect(x + 1, y + 1, cw - 2, ch - 2, fill=colr, r=3, tip="%s, %s: %d" % (h, t, v))
                cv.text(x + cw / 2, y + ch / 2 + 3, str(v), 8, "#ffffff" if idx >= 4 else INK, "middle")
            else:
                cv.rect(x + 1, y + 1, cw - 2, ch - 2, fill="#f9f9f9", r=3)
    cv.text(L, H - 12, "Darker cells hold more findings and events. Counts are shown in every cell.", 8, INK2)
    return cv


def hbar(title, items, colour=SERIES[0], max_items=14, unit=""):
    items = [(str(k), v) for k, v in items if v][:max_items]
    if not items:
        return None
    L = min(260, 20 + max(text_width(k, 9) for k, _ in items))
    R = 540
    H = 30 + 24 * len(items) + 10
    cv = Canvas(600, H, title)
    mx = max(v for _, v in items) or 1
    for i, (k, v) in enumerate(items):
        y = 20 + i * 24
        cv.text(L - 8, y + 12, k, 9, INK, "end", False, L - 14)
        w = (R - L) * v / mx
        cv.rect(L, y + 3, max(3, w), 14, fill=colour, r=4, tip="%s: %s%s" % (k, v, unit))
        cv.text(L + w + 6, y + 14, "%s%s" % (v, unit), 8, INK2)
    return cv


def status_bar(A):
    c = {}
    for h in A["hosts"]:
        c[h["status"]] = c.get(h["status"], 0) + 1
    order = ["compromised", "suspicious", "touched", "no evidence"]
    names = {"compromised": "Compromised", "suspicious": "Suspicious", "touched": "Contacted, no host data", "no evidence": "No evidence"}
    total = sum(c.values()) or 1
    cv = Canvas(760, 70, "Host status")
    x = 10
    for k in order:
        v = c.get(k, 0)
        if not v:
            continue
        w = 740 * v / total
        cv.rect(x, 10, max(2, w - 2), 22, fill=STATUS[k], r=4, tip="%s: %d" % (names[k], v))
        x += w
    legend(cv, 10, 56, [("%s (%d)" % (names[k], c.get(k, 0)), STATUS[k], "box") for k in order if c.get(k)], 9)
    return cv


def all_graphs(A):
    import collections
    g = collections.OrderedDict()
    g["status"] = status_bar(A)
    g["network"] = network_graph(A)
    g["paths"] = path_flow(A)
    g["swimlanes"] = timeline_swimlanes(A)
    g["phases"] = phase_gantt(A)
    g["days"] = day_histogram(A)
    g["heatmap"] = heatmap(A)
    g["persistence"] = hbar("Persistence mechanisms by type", sorted(A["persistence_types"].items(), key=lambda x: -x[1]), SERIES[2])
    g["purposes"] = hbar("Suspicious files by inferred purpose", sorted(A["file_purposes"].items(), key=lambda x: -x[1]), SERIES[7])
    lat = collections.Counter(e["kind"] for e in A["edges"])
    g["edgekinds"] = hbar("Movement links by method", lat.most_common(), SERIES[1])
    g["users"] = hbar("Compromised accounts: hosts reached", [(u["user"], len(u["hosts"])) for u in A["users"]], SERIES[6], unit=" hosts")
    bea = A["network"]["beacons"][:12]
    g["beacons"] = hbar("Beaconing channels: regularity score (100 = perfectly regular)", [("%s -> %s:%s" % (b["src"], b["dst"], b["dport"]), b["score"]) for b in bea], SERIES[6])
    ex = A["network"]["exfil"][:12]
    g["exfil"] = hbar("Outbound volume to external destinations (MB)", [("%s -> %s" % (x["src"], x["dst"]), round((x["bytes"] or 0) / 1048576, 1)) for x in ex], SERIES[7], unit=" MB")
    return collections.OrderedDict((k, v) for k, v in g.items() if v is not None)
