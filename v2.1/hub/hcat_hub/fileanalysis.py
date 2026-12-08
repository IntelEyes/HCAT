#!/usr/bin/env python3
"""Static file analysis for HCAT: PE, ELF, Mach-O, scripts, JAR/WAR and web shells.

Never executes anything. Produces type, architecture, compile time, sections and entropy,
imports, language/toolchain hints, indicators found in strings, capabilities with evidence,
and a likely purpose with confidence and reasoning.

Standalone use (on a host, metadata mode):
    python3 fileanalysis.py --list paths.txt --out files.jsonl
"""
import datetime
import hashlib
import io
import json
import math
import re
import struct
import sys
import zipfile

MAX_READ = 64 * 1024 * 1024

# --------------------------------------------------------------------------- capability rules
# Each rule: id, name, ATT&CK, regexes searched in strings+imports (case-insensitive), purpose weights.
RULES = [
    ("net_client", "Network client (HTTP/TCP)", "T1071", [r"\bWinHttp(Open|Connect|SendRequest)\b", r"\bInternet(Open|Connect)Url?A?\b", r"\bURLDownloadToFile", r"\bWSAStartup\b", r"\bconnect\b.*\bsocket\b", r"net/http", r"\bhttp\.Client\b", r"reqwest|hyper::client", r"libcurl|curl_easy_perform", r"System\.Net\.(WebClient|Http)"], {"implant": 1, "downloader": 2}),
    ("c2_http", "HTTP C2 beaconing", "T1071.001", [r"/api/v\d/[a-z_/]*(check_?in|beacon|task|result|telemetry)", r"\bUser-Agent\b.*Mozilla", r"\bsleep(Time|_time|Interval|Jitter)\b", r"\bjitter\b", r"\bbeacon\b", r"\btasking\b"], {"implant": 4}),
    ("socks_tunnel", "Tunnel or SOCKS proxy", "T1572 / T1090", [r"\bsocks5?\b", r"SOCKS5 proxy", r"\byamux\b", r"\bchisel\b", r"\bligolo\b", r"\breverse[_ -]?tunnel", r"\bport[_ -]?forward", r"\bfrp(c|s)\b", r"tailscale|tsnet|wireguard|derp", r"\bkcp\b", r"smux"], {"tunnel": 5}),
    ("remote_shell", "Remote shell / command execution", "T1059", [r"/bin/(ba)?sh\b.*-c", r"cmd(\.exe)?\s*/c", r"\bCreateProcess[AW]?\b", r"\bShellExecute(Ex)?[AW]?\b", r"\bexecve\b", r"os/exec", r"std::process::Command", r"Runtime\.getRuntime\(\)\.exec", r"\bpopen\b", r"\bpty\b|forkpty|openpty", r"powershell(\.exe)?\s+-"], {"implant": 3, "webshell": 2, "downloader": 1}),
    ("webshell", "Web shell request handling", "T1505.003", [r"request\.getParameter", r"\$_(POST|GET|REQUEST|COOKIE)\[", r"Request\.(Form|QueryString)\[", r"eval\s*\(\s*(base64_decode|\$_)", r"act=(exec|term)", r"File Manager", r"cmd=|command=", r"BCrypt\.checkpw"], {"webshell": 6}),
    ("cred_access", "Credential access", "T1003 / T1552", [r"\blsass(\.exe)?\b", r"sekurlsa|lsadump|logonpasswords", r"MiniDumpWriteDump", r"SamIConnect|SamrQuery", r"/etc/shadow", r"\bid_rsa\b|authorized_keys", r"\.aws/credentials|\.kube/config", r"Login Data|logins\.json|key[34]\.db", r"pam_get_item|PAM_AUTHTOK", r"vaultcli|CredEnumerate"], {"stealer": 5}),
    ("keylog_screen", "Keylogging or screen capture", "T1056.001 / T1113", [r"GetAsyncKeyState|SetWindowsHookEx", r"BitBlt|GetDC\b|CopyFromScreen", r"import -window root", r"xwd\b|scrot\b|\.png\b.*screen", r"screenshot"], {"stealer": 3, "implant": 2}),
    ("injection", "Process injection", "T1055", [r"VirtualAllocEx", r"WriteProcessMemory", r"CreateRemoteThread", r"NtUnmapViewOfSection|ZwUnmapViewOfSection", r"QueueUserAPC", r"ptrace\(PTRACE_(POKE|ATTACH)", r"process_vm_writev", r"memfd_create"], {"implant": 3, "loader": 4}),
    ("persistence", "Persistence installation", "T1547 / T1053 / T1543", [r"CurrentVersion\\\\?Run", r"schtasks|ITaskService|TaskScheduler", r"CreateService[AW]?|sc(\.exe)?\s+create", r"crontab|/etc/cron", r"systemctl\s+enable|/etc/systemd/system", r"\.bashrc|\.profile|rc\.local", r"ld\.so\.preload", r"authorized_keys", r"WMI.*__EventFilter|EventConsumer"], {"implant": 2, "persistence": 4}),
    ("privesc", "Privilege escalation exploit", "T1068", [r"GCONV_PATH", r"pkexec", r"CVE-\d{4}-\d{4,7}", r"SeDebugPrivilege|AdjustTokenPrivileges", r"setuid\(0\)|setresuid", r"\bexploit\b", r"dirty(pipe|cow)", r"overlayfs", r"/proc/self/mem"], {"exploit": 5}),
    ("discovery", "Network scanning and discovery", "T1046 / T1018", [r"\bport ?scan", r"\bnmap\b|masscan|fscan", r"\bping sweep|icmp", r"\bnetbios|\bsmb(v1|v2)?\b.*(scan|brute)", r"\bbrute(force)?\b", r"\bwordlist\b|passwords?\.txt", r"\bsubnet\b|CIDR", r"\bvuln(erability)? ?scan"], {"scanner": 5}),
    ("lateral", "Lateral movement tooling", "T1021 / T1550", [r"ntlmrelayx|smbexec|wmiexec|psexec|atexec|dcomexec", r"\bpass[-_ ]the[-_ ]hash\b", r"Responder", r"\bkerberos\b.*(ticket|tgt)", r"\bWinRM\b|wsman", r"IPC\$|ADMIN\$"], {"lateral": 5}),
    ("crypto_mining", "Crypto-mining", "T1496", [r"stratum\+(tcp|ssl)://", r"xmrig|randomx|cryptonight", r"\bhashrate\b", r"donate-level"], {"miner": 8}),
    ("ransom", "Ransomware behaviour", "T1486 / T1490", [r"vssadmin(\.exe)? +delete +shadows", r"wbadmin +delete", r"bcdedit.*recoveryenabled", r"\.(locked|encrypted|crypt)\b", r"README.*(DECRYPT|RESTORE)", r"CryptEncrypt|BCryptEncrypt|ChaCha20|Salsa20"], {"ransomware": 6}),
    ("defense_evasion", "Defence evasion", "T1562 / T1070", [r"AmsiScanBuffer|amsi\.dll", r"EtwEventWrite", r"Set-MpPreference|DisableRealtimeMonitoring", r"wevtutil +cl|Clear-EventLog", r"history +-c|HISTFILE=/dev/null|unset +HISTFILE", r"touch +-r|timestomp", r"setenforce +0|iptables +-F", r"CheckRemoteDebuggerPresent|NtQueryInformationProcess.*Debug"], {"implant": 1, "loader": 1}),
    ("downloader", "Download and execute", "T1105", [r"(curl|wget)\s+[^|;]*https?://", r"DownloadString|DownloadFile|Invoke-WebRequest|iwr\s", r"certutil.*-urlcache", r"bitsadmin.*/transfer", r"URLDownloadToFile", r"\|\s*(ba)?sh\b"], {"downloader": 5}),
    ("ai_agent", "AI agent or LLM integration", "T1588.007", [r"api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis", r"ANTHROPIC_API_KEY|OPENAI_API_KEY|ARTEX_", r"mcpServers|modelcontextprotocol", r"\bclaude\b|\bgpt-4|\bllm\b", r"planner|worker.*agent"], {"ai_framework": 4}),
    ("obfuscation", "Packing or obfuscation", "T1027", [r"\bUPX[0-9!]\b", r"MPRESS|Themida|VMProtect|ConfuserEx", r"FromBase64String|base64_decode|b64decode", r"\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}", r"gzinflate|str_rot13"], {"loader": 2}),
]
PURPOSES = {
    "tunnel": "Tunnel / proxy implant (covert access path into the network)",
    "implant": "Remote access implant or C2 agent",
    "webshell": "Web shell (remote control through web requests)",
    "stealer": "Credential or data stealer",
    "loader": "Loader / injector (runs hidden payloads)",
    "downloader": "Downloader / dropper",
    "exploit": "Privilege escalation exploit",
    "scanner": "Scanner / brute-force or reconnaissance tool",
    "lateral": "Lateral movement or credential relay tool",
    "miner": "Crypto-miner",
    "ransomware": "Ransomware or destructive tool",
    "persistence": "Persistence installer",
    "ai_framework": "AI agent or AI-driven attack framework component",
}
_RULES_C = [(i, n, t, [re.compile(p, re.I) for p in pats], w) for i, n, t, pats, w in RULES]

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
IP_RE = re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
DOM_RE = re.compile(rb"\b(?:[a-z0-9-]{1,63}\.)+(?:com|net|org|io|info|biz|xyz|top|ru|cn|bd|ir|kp|in|me|cc|tk|ml|ga|onion|site|online|club|dev|app|cloud|ai|co|us|uk|de|nl)\b", re.I)
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,100}\.[A-Za-z]{2,10}")
REG_RE = re.compile(rb"(?:HKLM|HKCU|HKEY_[A-Z_]+|SOFTWARE\\\\?Microsoft)\\\\?[A-Za-z0-9_ \\\\.-]{4,160}")
PATH_RE = re.compile(rb"(?:/(?:etc|tmp|dev/shm|var|usr|opt|root|home|proc)/[A-Za-z0-9._/-]{2,120}|[A-Z]:\\\\[A-Za-z0-9 ._\\\\-]{3,160})")
CMD_RE = re.compile(rb"(?:cmd(?:\.exe)? /c [^\x00\r\n]{3,160}|powershell[^\x00\r\n]{3,200}|/bin/(?:ba)?sh -c [^\x00\r\n]{3,200}|(?:curl|wget) [^\x00\r\n]{3,200})", re.I)
KEY_RE = re.compile(rb"sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|tskey-[a-z]+-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}")


def entropy(b):
    if not b:
        return 0.0
    c = [0] * 256
    for x in b:
        c[x] += 1
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c if v)


def strings_of(data, minlen=5, limit=200000):
    out = re.findall(rb"[\x20-\x7e]{%d,}" % minlen, data[:MAX_READ])
    out += [s.decode("utf-16le", "ignore").encode() for s in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, data[:MAX_READ])]
    return out[:limit]


def ts_iso(t):
    try:
        if 0 < t < 4102444800:
            return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        pass
    return ""


# --------------------------------------------------------------------------- format parsers
def parse_pe(d):
    r = {"format": "PE"}
    off = struct.unpack_from("<I", d, 0x3C)[0]
    if d[off:off + 4] != b"PE\0\0":
        return r
    mach, nsec, tstamp, _, _, optsz, chars = struct.unpack_from("<HHIIIHH", d, off + 4)
    r["arch"] = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64"}.get(mach, hex(mach))
    r["compiled"] = ts_iso(tstamp)
    r["dll"] = bool(chars & 0x2000)
    o = off + 24
    magic = struct.unpack_from("<H", d, o)[0]
    pe32p = magic == 0x20b
    r["subsystem"] = {1: "native/driver", 2: "GUI", 3: "console"}.get(struct.unpack_from("<H", d, o + 68)[0], "other")
    ddoff = o + (112 if pe32p else 96)
    ndd = struct.unpack_from("<I", d, ddoff - 4)[0]
    dirs = [struct.unpack_from("<II", d, ddoff + 8 * i) for i in range(min(ndd, 16))]
    secs = []
    so = o + optsz
    for i in range(min(nsec, 40)):
        name = d[so:so + 8].rstrip(b"\0").decode("latin-1", "ignore")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", d, so + 8)
        body = d[rptr:rptr + rsz]
        secs.append({"name": name, "va": va, "vsize": vsz, "raw": rptr, "rsize": rsz, "entropy": round(entropy(body), 2)})
        so += 40
    r["sections"] = secs

    def rva2off(rva):
        for s in secs:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return rva - s["va"] + s["raw"]
        return None
    imports = []
    if len(dirs) > 1 and dirs[1][0]:
        p = rva2off(dirs[1][0])
        for _ in range(256):
            if p is None or p + 20 > len(d):
                break
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", d, p)
            if not name_rva:
                break
            no = rva2off(name_rva)
            dll = d[no:d.index(b"\0", no)].decode("latin-1", "ignore") if no else "?"
            t = rva2off(ilt or iat)
            n = 0
            while t and n < 400:
                v = struct.unpack_from("<Q" if pe32p else "<I", d, t)[0]
                if not v:
                    break
                if not (v >> (63 if pe32p else 31)) & 1:
                    hn = rva2off(v & 0x7fffffff)
                    if hn:
                        fn = d[hn + 2:d.index(b"\0", hn + 2)].decode("latin-1", "ignore")
                        imports.append(dll.lower() + "!" + fn)
                t += 8 if pe32p else 4
                n += 1
            p += 20
    r["imports"] = imports
    r["dotnet"] = len(dirs) > 14 and dirs[14][0] != 0
    r["signed_blob"] = len(dirs) > 4 and dirs[4][0] != 0
    r["packed_hint"] = any(s["entropy"] > 7.2 for s in secs) or any(s["name"].upper().startswith("UPX") for s in secs)
    return r


def parse_elf(d):
    r = {"format": "ELF"}
    cls = d[4]
    le = d[5] == 1
    e = "<" if le else ">"
    r["bits"] = 64 if cls == 2 else 32
    etype, mach = struct.unpack_from(e + "HH", d, 16)
    r["elf_type"] = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}.get(etype, str(etype))
    r["arch"] = {3: "x86", 62: "x64", 40: "ARM", 183: "ARM64", 8: "MIPS", 20: "PowerPC", 21: "PPC64", 243: "RISC-V"}.get(mach, str(mach))
    try:
        if cls == 2:
            shoff = struct.unpack_from(e + "Q", d, 0x28)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", d, 0x3A)
        else:
            shoff = struct.unpack_from(e + "I", d, 0x20)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", d, 0x2E)
        secs = []
        if shoff and shnum < 200:
            def sh(i):
                b = shoff + i * shentsize
                if cls == 2:
                    nm, typ, _, _, off, sz = struct.unpack_from(e + "IIQQQQ", d, b)
                else:
                    nm, typ, _, _, off, sz = struct.unpack_from(e + "IIIIII", d, b)
                return nm, typ, off, sz
            _, _, stroff, _ = sh(shstrndx)
            for i in range(shnum):
                nm, typ, off, sz = sh(i)
                name = d[stroff + nm:d.find(b"\0", stroff + nm)].decode("latin-1", "ignore")
                secs.append({"name": name, "size": sz, "entropy": round(entropy(d[off:off + min(sz, 4 << 20)]), 2) if typ != 8 else 0})
        r["sections"] = secs
        names = {s["name"] for s in secs}
        r["stripped"] = ".symtab" not in names
        r["static"] = ".interp" not in names and ".dynamic" not in names
    except Exception:
        pass
    r["packed_hint"] = b"UPX!" in d[:4096] or b"UPX!" in d[-4096:]
    return r


def toolchain(d, s_joined):
    hints = []
    m = re.search(rb"go1\.\d+(\.\d+)?", d)
    if b"\xff Go buildinf:" in d or b"runtime.goexit" in d or m:
        hints.append("Go" + (" " + m.group(0).decode() if m else ""))
        mm = re.search(rb"\bpath\s+([\w./-]{3,120})", d)
        if mm:
            hints.append("Go module " + mm.group(1).decode("latin-1"))
    if b"rustc/" in d or b"/rustc/" in d or b"panicked at" in d:
        hints.append("Rust")
    if b"PyInstaller" in d or b"_MEIPASS" in d:
        hints.append("Python (PyInstaller)")
    if b"Nim" in d and b"nimMain" in d:
        hints.append("Nim")
    if b"mscoree.dll" in d:
        hints.append(".NET")
    if b"Delphi" in d or b"Borland" in d:
        hints.append("Delphi")
    return hints


def detect_type(path, d):
    if d[:2] == b"MZ":
        return "PE"
    if d[:4] == b"\x7fELF":
        return "ELF"
    if d[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O"
    if d[:2] == b"PK":
        return "ZIP/JAR"
    if d[:2] == b"#!":
        return "script:" + d[:80].split(b"\n")[0].decode("latin-1", "ignore")
    low = path.lower()
    for ext, t in ((".ps1", "PowerShell"), (".psm1", "PowerShell"), (".bat", "Batch"), (".cmd", "Batch"), (".vbs", "VBScript"),
                   (".js", "JScript/JavaScript"), (".hta", "HTA"), (".py", "Python"), (".pl", "Perl"), (".sh", "Shell"),
                   (".php", "PHP"), (".jsp", "JSP"), (".jspx", "JSP"), (".aspx", "ASP.NET"), (".ashx", "ASP.NET"), (".asp", "ASP")):
        if low.endswith(ext):
            return "script:" + t
    if d[:5] == b"REDIS":
        return "Redis RDB"
    return "data"


def analyse_bytes(path, d):
    info = {"path": path, "size": len(d), "sha256": hashlib.sha256(d).hexdigest(), "md5": hashlib.md5(d).hexdigest(),
            "entropy": round(entropy(d[:8 << 20]), 2)}
    t = detect_type(path, d)
    info["ftype"] = t
    try:
        if t == "PE":
            info.update(parse_pe(d))
        elif t == "ELF":
            info.update(parse_elf(d))
        elif t == "ZIP/JAR":
            z = zipfile.ZipFile(io.BytesIO(d))
            names = z.namelist()
            info["entries"] = len(names)
            info["notable_entries"] = [n for n in names if re.search(r"\.(jsp|jspx|class|sh|ps1|exe|dll|so)$", n, re.I)][:60]
            extra = b""
            for n in names:
                if re.search(r"\.(jsp|jspx|xml|properties|MF)$", n, re.I) and z.getinfo(n).file_size < 2 << 20:
                    extra += z.read(n) + b"\n"
            d = d + extra
    except Exception as ex:
        info["parse_error"] = str(ex)[:200]
    ss = strings_of(d)
    joined = b"\n".join(ss)
    info["toolchain"] = toolchain(d, joined)
    txt = joined.decode("latin-1", "ignore") + "\n" + "\n".join(info.get("imports", []))
    ind = {}
    for k, rx in (("urls", URL_RE), ("ips", IP_RE), ("domains", DOM_RE), ("emails", EMAIL_RE), ("registry", REG_RE), ("paths", PATH_RE), ("commands", CMD_RE), ("secrets", KEY_RE)):
        vals = []
        for m in rx.findall(joined):
            v = m.decode("latin-1", "ignore")
            if k == "ips" and (v.startswith("0.") or v.endswith(".0.0") or v in ("127.0.0.1", "255.255.255.255")):
                continue
            if k == "secrets":
                v = v[:14] + "..."
            if v not in vals:
                vals.append(v)
            if len(vals) >= 25:
                break
        if vals:
            ind[k] = vals
    info["indicators"] = ind
    caps, scores = [], {}
    for rid, name, tech, pats, weights in _RULES_C:
        hits = []
        for p in pats:
            m = p.search(txt)
            if m:
                hits.append(m.group(0)[:80])
        if hits:
            caps.append({"id": rid, "name": name, "attack": tech, "evidence": hits[:4]})
            for k, w in weights.items():
                scores[k] = scores.get(k, 0) + w * min(len(hits), 3)
    if info.get("packed_hint"):
        caps.append({"id": "packed", "name": "High-entropy or packed sections", "attack": "T1027.002", "evidence": [s["name"] + " entropy " + str(s["entropy"]) for s in info.get("sections", []) if s.get("entropy", 0) > 7.2][:3]})
        scores["loader"] = scores.get("loader", 0) + 2
    info["capabilities"] = caps
    if scores:
        best = sorted(scores.items(), key=lambda kv: -kv[1])
        top, sc = best[0]
        if sc < 5:
            info["purpose"] = "No clear malicious purpose (only generic capabilities)"
            info["purpose_key"] = "generic"
            info["confidence"] = "low"
            info["secondary"] = []
            info["reasoning"] = "Generic capabilities only: " + "; ".join(c["name"] for c in caps[:5])
            return info
        conf = "high" if sc >= 10 else "medium"
        info["purpose"] = PURPOSES[top]
        info["purpose_key"] = top
        info["confidence"] = conf
        info["secondary"] = [PURPOSES[k] for k, v in best[1:3] if v >= 4]
        info["reasoning"] = "; ".join("%s (%s)" % (c["name"], ", ".join(c["evidence"][:2])) for c in caps[:5])
    else:
        info["purpose"] = "No malicious capability recognised"
        info["confidence"] = "low"
        info["reasoning"] = "No capability rule matched; review manually if the file is unexpected."
    return info


def analyse_path(path):
    with open(path, "rb") as fh:
        d = fh.read(MAX_READ)
    return analyse_bytes(path, d)


def decode_sample(blob):
    """Samples collected by host scripts are XOR-encoded with key 0x5A after an 'HCATSMP1' header."""
    if blob[:8] != b"HCATSMP1":
        return blob
    return bytes(b ^ 0x5A for b in blob[8:])


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    with open(a.out, "w") as out:
        for line in open(a.list, encoding="utf-8", errors="replace"):
            p = line.rstrip("\n")
            if not p:
                continue
            try:
                out.write(json.dumps(analyse_path(p)) + "\n")
            except Exception as ex:
                out.write(json.dumps({"path": p, "error": str(ex)[:200]}) + "\n")
