"""Minimal flowing PDF writer (standard library only): headings, wrapped paragraphs, tables with
repeated headers, vector charts from graphs.Canvas, page numbers. Base-14 fonts, WinAnsi encoding."""
import zlib

from .graphs import text_width, pdf_str

FONTS = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}


def wrap(s, size, maxw, bold=False):
    out = []
    for para in str(s if s is not None else "").split("\n"):
        line = ""
        for word in para.split(" "):
            cand = (line + " " + word) if line else word
            if text_width(cand, size, bold) <= maxw:
                line = cand
                continue
            if line:
                out.append(line)
            while text_width(word, size, bold) > maxw and len(word) > 1:
                k = len(word)
                while k > 1 and text_width(word[:k], size, bold) > maxw:
                    k -= 1
                out.append(word[:k])
                word = word[k:]
            line = word
        out.append(line)
    return out


def hexrgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255.0 for i in (0, 2, 4))


class PDF:
    def __init__(self, title="", landscape=True):
        self.W, self.H = (842, 595) if landscape else (595, 842)
        self.M = 36
        self.pages = []
        self.title = title
        self.new_page()

    def new_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = self.M + 6

    def space(self, h):
        if self.y + h > self.H - self.M - 14:
            self.new_page()

    def _text(self, x, y, s, size, font="F1", colour="#191919"):
        r, g, b = hexrgb(colour)
        self.ops.append("BT /%s %.2f Tf %.3f %.3f %.3f rg %.2f %.2f Td (%s) Tj ET" % (font, size, r, g, b, x, self.H - y, pdf_str(s)))

    def _rect(self, x, y, w, h, fill):
        r, g, b = hexrgb(fill)
        self.ops.append("%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (r, g, b, x, self.H - y - h, w, h))

    def heading(self, s, level=1):
        size = {0: 20, 1: 15, 2: 11.5}[level]
        self.space(size + 30 if level < 2 else size + 20)
        self.y += 6 if level else 0
        self._text(self.M, self.y + size, s, size, "F2", "#14213d" if level < 2 else "#191919")
        self.y += size + (10 if level < 2 else 6)
        if level == 1:
            self.ops.append("0.85 0.87 0.9 RG 0.8 w %.2f %.2f m %.2f %.2f l S" % (self.M, self.H - self.y + 4, self.W - self.M, self.H - self.y + 4))
            self.y += 4

    def para(self, s, size=9.5, bold=False, colour="#191919", indent=0, gap=4):
        lines = wrap(s, size, self.W - 2 * self.M - indent, bold)
        for ln in lines:
            self.space(size + 3)
            self._text(self.M + indent, self.y + size, ln, size, "F2" if bold else "F1", colour)
            self.y += size + 3
        self.y += gap

    def bullets(self, items, size=9.5):
        for it in items:
            lines = wrap(it, size, self.W - 2 * self.M - 14)
            self.space(size + 3)
            self._text(self.M + 2, self.y + size, "-", size)
            for ln in lines:
                self.space(size + 3)
                self._text(self.M + 14, self.y + size, ln, size)
                self.y += size + 3
            self.y += 2
        self.y += 3

    def table(self, header, rows, widths, size=8, max_rows=400):
        total = self.W - 2 * self.M
        ws = [w * total / sum(widths) for w in widths]

        def draw_header():
            hl = [wrap(h, size, w - 6, True) for h, w in zip(header, ws)]
            hh = max(len(x) for x in hl) * (size + 2) + 6
            self.space(hh + size + 8)
            self._rect(self.M, self.y, total, hh, "#14213d")
            x = self.M
            for lines, w in zip(hl, ws):
                for i, ln in enumerate(lines):
                    self._text(x + 3, self.y + 3 + (i + 1) * (size + 2) - 2, ln, size, "F2", "#ffffff")
                x += w
            self.y += hh

        draw_header()
        for n, r in enumerate(rows[:max_rows]):
            cells = [wrap("" if v is None else v, size, w - 6) for v, w in zip(r, ws)]
            cells = [c[:14] + (["..."] if len(c) > 14 else []) for c in cells]
            rh = max(len(c) for c in cells) * (size + 2) + 5
            if self.y + rh > self.H - self.M - 14:
                self.new_page()
                draw_header()
            if n % 2:
                self._rect(self.M, self.y, total, rh, "#f4f6f9")
            x = self.M
            for lines, w in zip(cells, ws):
                for i, ln in enumerate(lines):
                    self._text(x + 3, self.y + 2 + (i + 1) * (size + 2) - 1, ln, size)
                x += w
            self.y += rh
        if len(rows) > max_rows:
            self.para("%d further rows are in the CSV export." % (len(rows) - max_rows), 8, colour="#666666")
        self.y += 8

    def canvas(self, cv, caption=None, max_h=None):
        avail_w = self.W - 2 * self.M
        max_h = max_h or (self.H - 2 * self.M - 40)
        sc = min(avail_w / cv.w, max_h / cv.h, 1.25)
        h = cv.h * sc
        self.space(h + 24)
        if caption:
            self._text(self.M, self.y + 10, caption, 10, "F2")
            self.y += 16
        self.ops.append(cv.pdf_ops(self.M, self.y, sc, self.H))
        self.y += h + 10

    def save(self, path, footer=""):
        objs = []

        def add(b):
            objs.append(b if isinstance(b, bytes) else b.encode("latin-1"))
            return len(objs)

        font_ids = {k: add("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>" % v) for k, v in FONTS.items()}
        fonts = " ".join("/%s %d 0 R" % (k, v) for k, v in font_ids.items())
        pages_id = len(objs) + 1 + 2 * len(self.pages)
        kids = []
        n = len(self.pages)
        for i, ops in enumerate(self.pages):
            foot = "BT /F1 7.5 Tf 0.4 0.4 0.4 rg %.2f %.2f Td (%s) Tj ET\nBT /F1 7.5 Tf 0.4 0.4 0.4 rg %.2f %.2f Td (%s) Tj ET" % (
                self.M, 18, pdf_str(footer), self.W - self.M - 60, 18, "Page %d of %d" % (i + 1, n))
            data = zlib.compress(("\n".join(ops) + "\n" + foot).encode("latin-1", "replace"))
            cid = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream")
            kids.append(add("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R /Resources << /Font << %s >> >> >>" % (pages_id, self.W, self.H, cid, fonts)))
        assert add("<< /Type /Pages /Kids [%s] /Count %d >>" % (" ".join("%d 0 R" % k for k in kids), n)) == pages_id
        info = add("<< /Title (%s) /Producer (HCAT Hub) >>" % pdf_str(self.title))
        root = add("<< /Type /Catalog /Pages %d 0 R >>" % pages_id)
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offs = []
        for i, o in enumerate(objs):
            offs.append(len(out))
            out += b"%d 0 obj\n" % (i + 1) + o + b"\nendobj\n"
        x = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        for o in offs:
            out += b"%010d 00000 n \n" % o
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, root, info, x)
        with open(path, "wb") as fh:
            fh.write(out)
