# HCAT-SOURCE: part of the Host Compromise Assessment Toolkit (not an indicator)
# Offline helper for hca-offline.sh: reads files of a mounted (not running) system without executing anything from it.
#   pve   <config.db> <outdir>         dump the Proxmox cluster file system (pmxcfs) with file times
#   hive  <hive> <key path> [values]   print subkeys or values of a Windows registry hive as JSON
#   sam   <SAM hive>                   local accounts with flags and times as JSON
#   evtx  <file.evtx> <ids> <since>    key events as JSON lines (needs python-evtx on the rescue system)
import json
import os
import sqlite3
import struct
import sys
import datetime


def iso_epoch(t):
    try:
        return (datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=int(t))).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


def ft(v):
    try:
        if not v:
            return ""
        return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v // 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


def pve(db, out):
    con = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
    rows = con.execute("SELECT inode, parent, mtime, type, name, data FROM tree").fetchall()
    by = {r[0]: r for r in rows}

    def path(i):
        parts = []
        while i in by and by[i][0] != by[i][1] and len(parts) < 20:
            parts.append(by[i][4])
            i = by[i][1]
        return "/".join(reversed(parts))
    index = []
    for inode, parent, mtime, typ, name, data in rows:
        p = path(inode)
        if not p or p.startswith("/") or ".." in p.split("/"):
            continue
        index.append({"path": "/etc/pve/" + p, "mtime": iso_epoch(mtime), "type": "dir" if typ == 4 else "file"})
        if typ == 8 and data is not None:
            dest = os.path.join(out, p)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data if isinstance(data, bytes) else str(data).encode())
            os.utime(dest, (mtime, mtime))
    with open(os.path.join(out, "_index.json"), "w") as fh:
        json.dump(index, fh, indent=1)


class Hive:
    def __init__(self, path):
        with open(path, "rb") as fh:
            self.b = fh.read()
        if self.b[:4] != b"regf":
            raise ValueError("not a registry hive")
        self.root = struct.unpack_from("<I", self.b, 36)[0]

    def cell(self, off):
        o = 4096 + off
        size = abs(struct.unpack_from("<i", self.b, o)[0])
        return o + 4, size

    def nk(self, off):
        o, _ = self.cell(off)
        if self.b[o:o + 2] != b"nk":
            return None
        flags, ts = struct.unpack_from("<HQ", self.b, o + 2)
        nsub = struct.unpack_from("<I", self.b, o + 20)[0]
        subl = struct.unpack_from("<I", self.b, o + 28)[0]
        nval = struct.unpack_from("<I", self.b, o + 36)[0]
        vall = struct.unpack_from("<I", self.b, o + 40)[0]
        nlen = struct.unpack_from("<H", self.b, o + 72)[0]
        raw = self.b[o + 76:o + 76 + nlen]
        name = raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16le", "replace")
        return {"off": off, "name": name, "ts": ft(ts), "nsub": nsub, "subl": subl, "nval": nval, "vall": vall}

    def subkeys(self, k):
        out = []

        def walk(lo):
            o, _ = self.cell(lo)
            sig = self.b[o:o + 2]
            n = struct.unpack_from("<H", self.b, o + 2)[0]
            if sig in (b"lf", b"lh"):
                for i in range(n):
                    out.append(self.nk(struct.unpack_from("<I", self.b, o + 4 + 8 * i)[0]))
            elif sig == b"li":
                for i in range(n):
                    out.append(self.nk(struct.unpack_from("<I", self.b, o + 4 + 4 * i)[0]))
            elif sig == b"ri":
                for i in range(n):
                    walk(struct.unpack_from("<I", self.b, o + 4 + 4 * i)[0])
        if k["nsub"] and k["subl"] != 0xFFFFFFFF:
            walk(k["subl"])
        return [x for x in out if x]

    def values(self, k):
        res = {}
        if not k["nval"] or k["vall"] == 0xFFFFFFFF:
            return res
        o, _ = self.cell(k["vall"])
        for i in range(k["nval"]):
            vo, _ = self.cell(struct.unpack_from("<I", self.b, o + 4 * i)[0])
            if self.b[vo:vo + 2] != b"vk":
                continue
            nlen, dlen, doff, typ, flags = struct.unpack_from("<HIIIH", self.b, vo + 2)
            raw = self.b[vo + 20:vo + 20 + nlen]
            name = (raw.decode("latin-1") if flags & 1 else raw.decode("utf-16le", "replace")) or "(default)"
            small = dlen & 0x80000000
            dlen &= 0x7FFFFFFF
            if small:
                data = struct.pack("<I", doff)[:dlen]
            elif dlen > 16344:
                data = b""
            else:
                do, _ = self.cell(doff)
                data = self.b[do:do + dlen]
            if typ in (1, 2, 7):
                v = data.decode("utf-16le", "replace").rstrip("\x00")
                if typ == 7:
                    v = [x for x in v.split("\x00") if x]
            elif typ == 4 and len(data) >= 4:
                v = struct.unpack_from("<I", data)[0]
            elif typ == 11 and len(data) >= 8:
                v = struct.unpack_from("<Q", data)[0]
            else:
                v = data.hex()
            res[name] = {"type": typ, "value": v}
        return res

    def key(self, path):
        k = self.nk(self.root)
        for part in [p for p in path.replace("/", "\\").split("\\") if p]:
            nxt = [s for s in self.subkeys(k) if s["name"].lower() == part.lower()]
            if not nxt:
                return None
            k = nxt[0]
        return k


def hive_cmd(path, keypath, want_values):
    h = Hive(path)
    k = h.key(keypath)
    if not k:
        print("null")
        return
    if want_values:
        print(json.dumps({"key": keypath, "ts": k["ts"], "values": h.values(k)}))
    else:
        print(json.dumps([{"name": s["name"], "ts": s["ts"], "values": h.values(s)} for s in h.subkeys(k)]))


def sam_cmd(path):
    h = Hive(path)
    users = h.key(r"SAM\Domains\Account\Users")
    names = {}
    nk = h.key(r"SAM\Domains\Account\Users\Names")
    for s in (h.subkeys(nk) if nk else []):
        # the RID is stored as the value type of the default value
        o, _ = h.cell(s["vall"]) if s["nval"] else (None, None)
        if o is not None:
            vo, _ = h.cell(struct.unpack_from("<I", h.b, o)[0])
            names[struct.unpack_from("<I", h.b, vo + 12)[0]] = (s["name"], s["ts"])
    out = []
    for s in (h.subkeys(users) if users else []):
        if s["name"].lower() == "names":
            continue
        try:
            rid = int(s["name"], 16)
        except ValueError:
            continue
        v = h.values(s).get("F", {}).get("value")
        rec = {"rid": rid, "name": names.get(rid, ("?", ""))[0], "created_hint": names.get(rid, ("", ""))[1], "key_ts": s["ts"]}
        if isinstance(v, str) and len(v) >= 0x48 * 2:
            b = bytes.fromhex(v)
            rec.update({"last_logon": ft(struct.unpack_from("<Q", b, 8)[0]), "pwd_last_set": ft(struct.unpack_from("<Q", b, 24)[0]),
                        "last_failed": ft(struct.unpack_from("<Q", b, 40)[0]),
                        "disabled": bool(struct.unpack_from("<H", b, 56)[0] & 0x0001), "locked": bool(struct.unpack_from("<H", b, 56)[0] & 0x0400),
                        "failed_count": struct.unpack_from("<H", b, 64)[0], "logon_count": struct.unpack_from("<H", b, 66)[0]})
        out.append(rec)
    print(json.dumps(out))


def evtx_cmd(path, ids, since):
    try:
        import Evtx.Evtx as evtx
    except ImportError:
        sys.stderr.write("python-evtx not installed; event logs copied for HCAT Hub instead\n")
        return
    import re
    want = set(ids.split(","))
    with evtx.Evtx(path) as log:
        for rec in log.records():
            x = rec.xml()
            m = re.search(r"<EventID[^>]*>(\d+)<", x)
            if not m or m.group(1) not in want:
                continue
            t = re.search(r'SystemTime="([^"]+)"', x)
            ts = t.group(1)[:19] + "Z" if t else ""
            if ts < since:
                continue
            data = dict(re.findall(r'<Data Name="([^"]+)">([^<]*)<', x))
            print(json.dumps({"ts": ts, "id": m.group(1), "data": data}))


if __name__ == "__main__":
    c = sys.argv[1]
    if c == "pve":
        pve(sys.argv[2], sys.argv[3])
    elif c == "hive":
        hive_cmd(sys.argv[2], sys.argv[3], len(sys.argv) > 4)
    elif c == "sam":
        sam_cmd(sys.argv[2])
    elif c == "evtx":
        evtx_cmd(sys.argv[2], sys.argv[3], sys.argv[4])
