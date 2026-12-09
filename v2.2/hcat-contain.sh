#!/usr/bin/env bash
# =============================================================================
#  HCAT containment for Linux (hcat-contain.sh)                    version 2.2
#
#  Separate from the assessment scripts, which never change a host. This one
#  can, but only when you ask it to:
#
#    sudo bash hcat-contain.sh                 dry run (default): lists what it would do
#    sudo bash hcat-contain.sh --apply         acts, after you type the host name to confirm
#    sudo bash hcat-contain.sh --apply --confirm <hostname>   unattended, same checks
#
#  Options:
#    -i file.csv       extra indicators (type,value,severity,description), as for hca-linux.sh
#    --tailscale-down  also bring down tailscale0 and stop tailscaled when no indicator owns it
#                      (by default the interface is brought down only when an indicator-matched
#                      process holds it, or tailscaled was enrolled with a listed auth key)
#    --block-ips       add firewall DROP rules for the listed attacker IP addresses
#    -o dir            where to write the quarantine (default /root)
#
#  It acts ONLY on high-confidence items: HIGH-severity indicator matches (name,
#  hash, string, account, address) and items this campaign is known for. Before
#  anything is removed it records process details, copies running implant
#  binaries from /proc, hashes every item and archives it, with permissions, to
#  DC_QUARANTINE_<host>_<UTC time>.tar.gz. Items are then moved out of their
#  active paths, never shredded. Files owned by an installed package are left
#  alone unless their hash is a listed indicator. Accounts are locked, not
#  deleted. PAM and sudoers changes are syntax-checked before they take effect.
#
#  Keep a second root session open while this runs. Run hca-linux.sh first, and
#  again afterwards: containment is not eradication, and a host with root-level
#  persistence should be rebuilt.
# =============================================================================
set -u
umask 077
VERSION="2.2"
APPLY=0; CONFIRM=""; TSDOWN=0; BLOCK=0; IOCFILE=""; OUTROOT="/root"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1 ;; --confirm) CONFIRM="${2:-}"; shift ;; --tailscale-down) TSDOWN=1 ;; --block-ips) BLOCK=1 ;;
    -i) IOCFILE="${2:-}"; shift ;; -o) OUTROOT="${2:-}"; shift ;;
    *) sed -n '2,34p' "$0"; exit 0 ;;
  esac; shift
done
[[ $(id -u) -eq 0 ]] || { echo "Run as root."; exit 1; }
HOST="$(hostname 2>/dev/null || uname -n)"; TS="$(date -u +%Y%m%dT%H%M%SZ)"
Q="${OUTROOT%/}/DC_QUARANTINE_${HOST}_${TS}"
mkdir -p "$Q/files" "$Q/proc" || { echo "Cannot write to $OUTROOT"; exit 1; }
LOG="$Q/actions.log"; PLAN="$Q/plan.txt"; MAN="$Q/manifest.csv"
echo '"sha256","path","size","mtime","owner","reason"' > "$MAN"
say() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }
HAVE() { command -v "$1" >/dev/null 2>&1; }
SELF="$(readlink -f "$0")"
mode=$([[ $APPLY -eq 1 ]] && echo APPLY || echo "DRY RUN")
say "HCAT containment $VERSION on $HOST ($mode). Quarantine folder: $Q"

# ---------------------------------------------------------------- indicators
IOCDIR="$Q/.ioc"; mkdir -p "$IOCDIR"
cat > "$IOCDIR/iocs.csv" <<'HCA_IOCS'
type,value,severity,description
cidr,11.125.64.0/24,HIGH,Attacker exploitation block (GeoServer CVE-2024-36401 RCE and web shell operation)
ip,11.125.64.66,HIGH,Primary exploit and C2 operator IP
ip,11.125.64.67,HIGH,Attacker exploitation IP
ip,11.125.64.70,HIGH,Attacker exploitation IP
ip,11.125.64.89,HIGH,Attacker exploitation IP
ip,11.125.64.100,HIGH,Attacker exploitation IP
ip,11.125.64.101,HIGH,Attacker exploitation IP
ip,11.125.64.105,HIGH,Attacker exploitation IP
ip,11.125.64.109,HIGH,Attacker exploitation IP
ip,35.252.138.239,HIGH,Tomcat Manager abuse and JSP web shell operator
ip,85.199.255.94,HIGH,Secondary web shell operator
ip,114.130.118.79,HIGH,External root SSH login attempts
ip,100.77.87.47,HIGH,Attacker Tailscale overlay address used for root SSH
ip,100.85.12.93,HIGH,Attacker Tailscale overlay address used for root SSH
ip,100.96.245.85,HIGH,Attacker Tailscale overlay address used for root SSH
ip,100.114.60.100,HIGH,Attacker Tailscale overlay address used for root SSH
ip,100.112.33.61,HIGH,Attacker Tailscale overlay address used for root SSH
domain,rajshahiboards.com,HIGH,HTTPS C2 server for Go implants (likely compromised third-party site)
sha256,0a6dcb03f506b9f607b647e70d087bedfbfa555fdd135a0e15b250ba5c6f3c00,HIGH,tailsockssh-linux-amd64 (Rust Tailscale + SOCKS5 + SSH implant)
sha256,d6a011cbd970e188ac3955fb43bafa3851a6356ad3d98b66edb36aea285f442c,HIGH,tailsockssh-linux-amd64-glibc212
sha256,411c2c1e9ae5d49c7e624c904d0047afbc4c468050dfcf0d9b420ed4c5fd0446,HIGH,tailsockssh-linux-amd64-musl
sha256,e788362d5b7fbde5bd8918a57de612956bc2095e0b6ecfd3573e3a45798214d4,HIGH,tailsockssh-linux-arm64
sha256,27b2887d979ff03685984d8d8a559fe84002180aad2de48307055d4712d55383,HIGH,tailsockssh-linux-armv7
sha256,6bb048414d921fc995b567f363afd465048c9bf65130d7f88d82de9d63f17fcb,HIGH,tailsockssh-windows-amd64.exe
sha256,06f0d6582d75048ace24663dd172c2f51c66cbc7a770f8a86fa4659a16812d29,HIGH,Go C2 and SOCKS5 implant (seen as /etc/udev/udevd)
sha256,dd43136b3f9623e1b5bf4b3485246c8a49cfc7bdbad63eab921521bca6997795,HIGH,Go C2 and SOCKS5 implant (seen as /etc/maven/mavened)
sha256,6071d30d51c87337e32faa8deaf9552e256907b704d8cd41629d425be0610a16,HIGH,Go C2 and SOCKS5 implant (seen as /dev/shm/mdadm-event)
sha256,de039be54c7a2c280d4de493dadb239a44fce59f9b15f7ebc4345e4828f8e002,HIGH,Rogue nginx reverse proxy run from /tmp
sha256,7581175bac26f2b6367a9783417a276f2199e7cc03c10b88359efe4200b899e1,HIGH,rogue_master.py Python listener
sha256,ae798d0d3e1d0564d2c3fc40b1859a3a7d52395e95b6192ecf681645bc18ab2e,HIGH,Perl SOCKS5 proxy script
name,(^|[/\\])[^/\\]*xstar[^/\\]*$,HIGH,Campaign marker 'xstar' in file name (web shells, sudoers, cron, tasks, loot)
name,tailsockssh,HIGH,tailsockssh tunnel implant or watchdog
name,(^|[/\\])tail_?kit([/\\]|$),HIGH,tailsockssh staging directory
name,pam_tunecheck\.so$,HIGH,Backdoored PAM module
name,(^|[/\\])(pkexp[0-9]*|pwnkit[^/\\]*|pwnfix\.so|\.mkpwn\.sh)$,HIGH,PwnKit (CVE-2021-4034) exploit artefacts
name,(^|[/\\])\.?[a-z0-9]*socks5\.pl$,HIGH,Perl SOCKS5 proxy script
name,(^|[/\\])rogue_master\.py$,HIGH,Python listener used as relay
name,(^|[/\\])mdadm-event$,HIGH,Go implant disguised as mdadm helper
name,^/etc/(udev/udevd|maven/mavened)$,HIGH,Go implant disguised as system daemon inside /etc
name,(^|[/\\])fscan[^/\\]*$,HIGH,fscan internal network scanner
name,(^|[/\\])(ntlmrelayx\.py|Responder\.py|smbexec\.py|wmiexec\.py|secretsdump\.py|atexec\.py|psexec\.py|dcomexec\.py)$,HIGH,Impacket or Responder offensive tooling
name,(^|[/\\])\.winhosts\.txt$,HIGH,Target list for NTLM relay
name,(^|[/\\])(OraProbe\.class|ora_dump|\.ora19)$,HIGH,Database dumping tooling
name,(^|[/\\])\.cs_ss\.png$,HIGH,Implant screenshot capture file
name,(^|[/\\])vantage_info\.sh$,HIGH,Attacker host profiling script
name,(^|[/\\])[a-z0-9]+_poc\.jsp$,HIGH,JSP web shell naming pattern used by operator
name,(^|[/\\])(tailsockssh\.(out|err)|alive\.txt|db1\.txt|dblist[^/\\]*\.bat|sqlh\.bat|sweep2?\.ps1|ports2\.ps1)$,MEDIUM,Windows staging and recon artefacts (check context)
string,tailsockssh,HIGH,Tunnel implant name in file content
string,tailscale-rs,HIGH,Embedded Rust Tailscale client used by implant
string,xstar_seo_ua,HIGH,SEO cloaking map variable
string,xstar-privesc,HIGH,Privilege escalation marker string
string,xstar-2546-planted,HIGH,Attacker SSH key comment
string,AAAAC3NzaC1lZDI1NTE5AAAAIJXfJMVIUMR7nYCFsoKeIrvvzKyACAPI49frKr2/FMtt,HIGH,Attacker SSH public key
string,@xstar.local,HIGH,Rogue application accounts created by operator
string,rajshahiboards.com,HIGH,C2 domain in file content
string,tskey-auth-kbJtFo3rZw11CNTRL,HIGH,Attacker Tailscale auth key
string,tskey-auth-ky5kWX6KLN11CNTRL,HIGH,Attacker Tailscale auth key
string,tskey-auth-kk3ArfnsY211CNTRL,HIGH,Attacker Tailscale auth key
string,destreza.nyk@gmail.com,HIGH,Operator account seen running an AI coding agent on a compromised server
string,ramim121-gmail.com,HIGH,Operator Tailscale identity
string,ctdnewpass-github,HIGH,Operator Tailscale identity
string,$2y$10$enzA1ecdZXZMwqqn.0n94e0.pnbon0dzFucIPInsC9mWGMfAf9Adq,HIGH,Password hash protecting the JSP file-manager web shell
string,Konsol Penyelamatan,HIGH,PHP rescue console backdoor title
string,SOCKS5 proxy started on 127.0.0.1,HIGH,Go implant log string
string,import -window root /tmp/.cs_ss.png,HIGH,Go implant screenshot command
string,/api/v1/mail/check_in,MEDIUM,Go implant C2 URI (also seen relayed through compromised web servers)
string,/api/v1/mail/result,MEDIUM,Go implant C2 URI
string,/xstar_marker.txt,HIGH,Operator verification marker
uri,/api/v1/mail/check_in,HIGH,C2 check-in URI
uri,/api/v1/mail/result,HIGH,C2 result URI
uri,/api/v1/telemetry,MEDIUM,C2 telemetry URI (confirm the application does not use it)
uri,/xstar_marker.txt,HIGH,Operator verification marker
uri,_poc.jsp,HIGH,JSP web shell naming pattern
task,(^|\\)(task_)?xstar[_a-z0-9]*$,HIGH,Campaign scheduled task names
service,^(ibvhjBHGMO|BDWsulcfh2|uLvOXUtycE|TPaWxQOUyZ|NjsnepTF1v|FsnWQZiwRX|bfnXSFQJyV|CXZWjoEWPU|YcMDUSEVHR|YVogebiBlZ|BTOBTO)$,HIGH,Impacket smbexec service names seen in campaign (and smbexec default)
name,(^|[/\\])hexstrike[^/\\]*$,HIGH,HexStrike AI offensive MCP framework (AI agents driving 150+ attack tools)
name,(^|[/\\])pentestgpt[^/\\]*$,HIGH,PentestGPT AI penetration testing agent
name,(^|[/\\])pentagi[^/\\]*$,HIGH,PentAGI autonomous AI penetration testing system
name,(^|[/\\])cai[-_]framework[^/\\]*$,HIGH,CAI cybersecurity AI agent framework
name,(^|[/\\])villager[-_]?(ai|agent|framework)?$,MEDIUM,Villager AI-driven attack framework (confirm context)
name,(^|[/\\])(kali|metasploit|msf|nmap|sqlmap|burp|impacket|ghidra|nuclei|pentest)[-_]?mcp[^/\\]*$,HIGH,MCP server exposing offensive tools to an AI agent
name,(^|[/\\])mcp[-_](server[-_])?(kali|metasploit|nmap|sqlmap|burp|pentest|nuclei)[^/\\]*$,HIGH,MCP server exposing offensive tools to an AI agent
name,(^|[/\\])artex[^/\\]*$,HIGH,ARTEX agentic offensive framework (Go binary, planner and worker agents)
name,(^|[/\\])antifox[^/\\]*$,HIGH,AntiFox attack tool built on ARTEX code
name,(^|[/\\])scopesentry[^/\\]*$,HIGH,ScopeSentry asset scanner linked to ARTEX
name,(^|[/\\])cyberstrike(ai)?[^/\\]*$,HIGH,CyberStrikeAI agentic attack framework
name,(^|[/\\])strix([-_]agent)?$,MEDIUM,Strix AI penetration testing agent (confirm context)
name,(^|[/\\])(hackingbuddygpt|pentestagent|pentest[-_]swarm[-_]ai|pentest[-_]ai[-_]agents|autopentestx?|zen[-_]ai[-_]pentest|deadend[-_]cli|bugtrace[-_]ai|vulnbot|hacksynth|xalgorix|breachweave|redamon|t3mp3st|ai[-_]vapt|boxpwnr|cyber[-_]autoagent|guardian[-_]cli|dark[-_]moon)[^/\\]*$,HIGH,Agentic offensive framework
name,(^|[/\\])(mcp[-_]kali[-_]server|kali[-_]mcp|metasploitmcp|bloodhound[-_]mcp[^/\\]*|mcp[-_]security[-_]hub|pentest[-_]mcp|mcp[-_]shodan)$,HIGH,MCP server exposing offensive tooling to an AI agent
string,artex-enrich/1.0,HIGH,ARTEX enrichment user agent
string,ARTEX_TASK_BUDGET_TOKENS,HIGH,ARTEX configuration variable
string,ARTEX_INTENT_BUDGET,HIGH,ARTEX configuration variable
string,ARTEX_NOISE_PROFILE,HIGH,ARTEX configuration variable
string,ARTEX_LLM_PROVIDER,HIGH,ARTEX configuration variable
string,search_all_worker_traces,HIGH,ARTEX worker tool name
string,tomicdd/artex,HIGH,Backdoored ARTEX Docker image
string,congdonglinux/artex,HIGH,Backdoored ARTEX Docker image
ua,artex,HIGH,ARTEX agent requests (artex-enrich or artex-auth-pentest)
ua,ARTEX,HIGH,ARTEX agent requests
ua,Nuclei - Open-source project,MEDIUM,nuclei scanner (used by ARTEX and other agent frameworks)
ua,Fuzz Faster U Fool,MEDIUM,ffuf fuzzer (used by agent frameworks)
ua,sqlmap/,HIGH,sqlmap SQL injection tool
ua,Hello from Palo Alto Networks,LOW,Internet scanner
ua,zgrab,LOW,Internet scanner
ua,Nmap Scripting Engine,MEDIUM,nmap scripts
ua,python-requests/,LOW,Scripted HTTP client (common in agent tooling)
ua,Go-http-client/,LOW,Go HTTP client (ARTEX and many tools are written in Go)
ua,dalfox,HIGH,dalfox XSS scanner (used by agent frameworks)
ua,katana,MEDIUM,katana crawler (used by agent frameworks)
uri,/api/traffic/ingest,HIGH,ARTEX traffic recording endpoint
ip,216.23.83.149,HIGH,Attacker infrastructure (C2 and mesh overlay operations)
ip,43.205.80.165,HIGH,Attacker infrastructure (C2 and mesh overlay operations)
ip,38.244.50.120,MEDIUM,ARTEX operator host named in FBI FLASH-20261113-001 (cloud address; corroborate before blocking)
domain,xcai.pro,MEDIUM,LLM API reseller named in FBI ARTEX reporting
name,(^|[/\\])tsrs_keys\.json$,HIGH,tailsockssh (tailscale-rs) node key store
name,(^|[/\\])ccd-cli$,MEDIUM,AI coding agent CLI used by the operator as a shell (confirm it is not an approved install)
name,(^|[/\\])(chisel|chisel_[^/\\]*|vshell[^/\\]*|adaptix[^/\\]*)(\.exe)?$,MEDIUM,Tunnelling tool or RAT named in FBI ARTEX reporting (Chisel, vshell, AdaptixC2; confirm context)
string,artex-auth-pentest,HIGH,ARTEX user agent string (FBI FLASH)
string,tailsockssh-watch,HIGH,tailsockssh watchdog script reference
string,pam_tunecheck,HIGH,Backdoored PAM module referenced in configuration
account,^netops$,HIGH,Rogue account created by this campaign (seen with UID 0)
HCA_IOCS
[[ -n "$IOCFILE" && -r "$IOCFILE" ]] && tail -n +2 "$IOCFILE" | tr -d '\r' >> "$IOCDIR/iocs.csv"
hi() { awk -F, -v t="$1" 'NR>1 && $1==t && $3=="HIGH" {print $2}' "$IOCDIR/iocs.csv"; }
hi name > "$IOCDIR/name.re"; hi sha256 | tr 'A-F' 'a-f' | sort -u > "$IOCDIR/sha256.txt"
hi string | awk 'length($0)>=8' | sort -u > "$IOCDIR/string.txt"; hi ip | sort -u > "$IOCDIR/ip.txt"; hi account > "$IOCDIR/account.re"
# Campaign items handled even if the indicator file is edited
cat >> "$IOCDIR/name.re" <<'EOF'
(^|/)tailsockssh[^/]*$
(^|/)tsrs_keys\.json$
(^|/)pam_tunecheck\.so$
(^|/)zz-xstar[^/]*$
EOF
is_toolkit() { # copies of HCAT, its build sources and its output folders are never touched
  local f d i; f=$(readlink -f "$1" 2>/dev/null); [[ -z "$f" ]] && f="$1"
  [[ "$f" == "$SELF" || "$f" == "$Q"* || "$f" =~ /HCA_[^/]+_[0-9]{8}T[0-9]{6}Z ]] && return 0
  d=$(dirname "$f")
  for i in 1 2 3 4 5 6; do
    [[ -f "$d/hca-iocs.csv" || -f "$d/hca-linux.sh" || -f "$d/hca-linux.template.sh" || -f "$d/hcat-hub.py" || ( -f "$d/findings.csv" && -d "$d/raw" ) ]] && return 0
    [[ "$d" == / ]] && break; d=$(dirname "$d")
  done
  head -c 20000000 "$1" 2>/dev/null | grep -qaE 'Host Compromise Assessment|HCAT containment|^type,value,severity,description|HCAT-SOURCE|HCAT Hub'; }
pkg_owned() { if HAVE dpkg; then dpkg -S "$1" >/dev/null 2>&1; elif HAVE rpm; then rpm -qf "$1" >/dev/null 2>&1; else return 1; fi; }
name_match() { grep -qiE -f "$IOCDIR/name.re" <<< "$1"; }
hash_match() { local h; h=$(sha256sum "$1" 2>/dev/null | cut -d' ' -f1); [[ -n "$h" ]] && grep -qx "$h" "$IOCDIR/sha256.txt"; }
is_bad_file() { # prints the reason when a file is a high-confidence item
  local f="$1"; [[ -f "$f" ]] || return 1; is_toolkit "$f" && return 1
  if hash_match "$f"; then echo "hash is a listed indicator"; return 0; fi
  pkg_owned "$f" && return 1
  if name_match "$f"; then echo "name matches a HIGH indicator"; return 0; fi
  # Indicator strings count only in programs, scripts, web shells and job definitions, never in documents or notes
  local runnable=0
  [[ -x "$f" ]] && runnable=1
  case "$f" in *.sh|*.py|*.pl|*.php|*.jsp|*.jspx|*.aspx|*.service|*.timer|*.so) runnable=1 ;; /etc/cron*|/var/spool/cron/*|/etc/sudoers.d/*) runnable=1 ;; esac
  case "$f" in */.claude/*|*/.config/*|*/Documents/*|*/.cache/*|*/.local/share/*) runnable=0 ;; esac
  # in home folders only scripts that a job or login runs are acted on by string; names and hashes still apply
  case "$f" in /root/*|/home/*) case "$f" in */.bashrc|*/.profile|*/.bash_profile|*/.ssh/rc) ;; *) runnable=0 ;; esac ;; esac
  if [[ $runnable -eq 1 && $(stat -c %s "$f" 2>/dev/null || echo 0) -lt 20000000 ]] && grep -qaF -f "$IOCDIR/string.txt" "$f" 2>/dev/null; then
    echo "contains HIGH indicator string: $(grep -aoF -f "$IOCDIR/string.txt" "$f" | sort -u | head -2 | tr '\n' ' ')"; return 0
  fi
  case "$(basename "$f")" in .cache.*) [[ -x "$f" || "$(head -c4 "$f" | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] && { echo "hidden .cache executable in staging folder"; return 0; } ;; esac
  return 1
}

# ---------------------------------------------------------------- 1. find targets
say "1/6 Finding high-confidence items"
: > "$Q/.files"; : > "$Q/.pids"
SCOPE="/dev/shm /tmp /var/tmp /run/shm /opt /usr/local /var/www /usr/share/nginx /srv /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /var/spool/cron /etc/systemd/system /etc/sudoers.d /etc/udev /etc/maven /root /home /lib/security /lib64/security /usr/lib/security /usr/lib64/security /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security /lib/aarch64-linux-gnu/security /usr/lib/aarch64-linux-gnu/security"
# Fast pre-filter (names, hashes of programs, strings in runnable files), then a full check of each candidate
for d in $SCOPE; do [[ -d "$d" ]] && timeout 600 find "$d" -xdev -type f -size -200M 2>/dev/null; done | grep -avE '/\.claude/|/DC_QUARANTINE_' | sort -u > "$Q/.all"
for d in $SCOPE; do [[ -d "$d" ]] && timeout 600 find "$d" -xdev -type f -size -200M \( -perm -u+x -o -name '*.so' \) 2>/dev/null; done | sort -u > "$Q/.exe"
grep -aE '\.(sh|py|pl|php|jsp|jspx|aspx|service|timer)$|^/etc/cron|^/var/spool/cron/|^/etc/sudoers\.d/' "$Q/.all" | cat - "$Q/.exe" | sort -u > "$Q/.run"
{ grep -aiE -f "$IOCDIR/name.re" "$Q/.all"
  grep -aE '/\.cache\.[^/]+$' "$Q/.all"
  [[ -s "$IOCDIR/sha256.txt" ]] && timeout 1200 xargs -a "$Q/.exe" -d '\n' sha256sum 2>/dev/null | grep -iFf "$IOCDIR/sha256.txt" | sed -E 's/^[0-9a-f]{64}  //'
  [[ -s "$IOCDIR/string.txt" ]] && timeout 1200 xargs -a "$Q/.run" -d '\n' grep -laF -f "$IOCDIR/string.txt" 2>/dev/null
} | while read -r f; do readlink -f "$f"; done | sort -u | while read -r f; do
  r=$(is_bad_file "$f") && printf '%s\t%s\n' "$f" "$r" >> "$Q/.files"
done
rm -f "$Q/.all" "$Q/.exe" "$Q/.run"
# Running processes: binary matched, binary deleted from a staging folder, or connected to a listed address
for p in /proc/[0-9]*; do
  pid=${p#/proc/}; [[ "$pid" == "$$" || "$pid" == "$PPID" ]] && continue
  exe=$(readlink "$p/exe" 2>/dev/null) || continue; cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-300)
  [[ "$cmd" == *hcat-contain* || "$cmd" == *hca-linux* ]] && continue
  why=""
  e2="${exe% (deleted)}"
  if hash_match "$p/exe"; then why="binary hash is a listed indicator"
  elif name_match "$e2" || grep -qiE -f "$IOCDIR/name.re" <<< "$(awk '{print $1}' <<< "$cmd")"; then why="binary or command name matches a HIGH indicator"
  elif [[ "$exe" == *" (deleted)" && "$e2" =~ ^/(tmp|var/tmp|dev/shm|run/shm)/ ]]; then why="running from a deleted file in a staging folder"
  elif [[ "$e2" =~ ^/(tmp|var/tmp|dev/shm)/ ]] && grep -qaF -f "$IOCDIR/string.txt" "$p/exe" 2>/dev/null; then why="binary in staging folder contains a HIGH indicator string"
  fi
  if [[ -z "$why" && -s "$IOCDIR/ip.txt" ]] && HAVE ss; then
    ss -tanpH 2>/dev/null | grep -F "pid=$pid," | awk '{print $5}' | sed -E 's/^\[?(::ffff:)?//; s/\]?:[0-9]+$//' | grep -qxF -f "$IOCDIR/ip.txt" && why="connected to a listed attacker address"
  fi
  if [[ -z "$why" ]] && HAVE ss; then
    ss -tlnpH 2>/dev/null | grep -F "pid=$pid," | grep -qE ':19443 ' && [[ ! "$e2" =~ ^/(usr/)?s?bin/ ]] && why="listening on campaign proxy port 19443 from a non-system binary"
  fi
  [[ -n "$why" ]] && printf '%s\t%s\t%s\t%s\n' "$pid" "$e2" "$why" "$cmd" >> "$Q/.pids"
done
# Persistence lines (crontabs, unit files, rc files) that start a listed item
: > "$Q/.lines"
for f in /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/rc.local /etc/profile.d/*.sh /root/.bashrc /root/.profile; do
  [[ -f "$f" ]] || continue; grep -qF "$f" <(cut -f1 "$Q/.files") && continue
  grep -nE -f "$IOCDIR/name.re" "$f" 2>/dev/null | grep -vE '^[0-9]+:\s*#' | while IFS=: read -r ln rest; do printf '%s\t%s\t%s\n' "$f" "$ln" "$rest" >> "$Q/.lines"; done
done
grep -lE -f "$IOCDIR/name.re" /etc/systemd/system/*.service /lib/systemd/system/*.service /usr/lib/systemd/system/*.service 2>/dev/null | while read -r u; do
  pkg_owned "$u" || { grep -qxF "$u" <(cut -f1 "$Q/.files") || printf '%s\t%s\n' "$u" "systemd unit starts a listed item" >> "$Q/.files"; }
done
# PAM: references to rogue modules must go before the module itself
: > "$Q/.pam"
cut -f1 "$Q/.files" | grep -E '/security/[^/]+\.so$' | while read -r so; do grep -lE "(^|[[:space:]/])$(basename "$so" | sed 's/\./\\./g')([[:space:]]|$)" /etc/pam.d/* 2>/dev/null | sed "s|$|\t$(basename "$so")|"; done | sort -u >> "$Q/.pam"
# SSH keys planted by the operator
: > "$Q/.keys"
while IFS=: read -r u _ _ _ _ h _; do for k in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
  [[ -f "$k" ]] && grep -nF -f "$IOCDIR/string.txt" "$k" 2>/dev/null | cut -d: -f1 | sort -un | while read -r ln; do printf '%s\t%s\n' "$k" "$ln" >> "$Q/.keys"; done
done; done < /etc/passwd
sort -u -o "$Q/.keys" "$Q/.keys"
# Accounts
: > "$Q/.accts"
while IFS=: read -r u _ uid _ _ _ shell; do [[ "$u" == root ]] && continue
  if [[ -s "$IOCDIR/account.re" ]] && grep -qiE -f "$IOCDIR/account.re" <<< "$u"; then printf '%s\t%s\t%s\n' "$u" "$uid" "name is a listed attacker account" >> "$Q/.accts"; fi
done < /etc/passwd
# Tailscale
TSACT=""
if ip link show tailscale0 >/dev/null 2>&1 || pgrep -x tailscaled >/dev/null; then
  if cut -f2,4 "$Q/.pids" | grep -qiE 'tailscale|tailsockssh'; then TSACT="indicator-matched process runs the overlay"
  elif grep -hsE 'tskey-' /root/.bash_history /home/*/.bash_history 2>/dev/null | grep -qF -f "$IOCDIR/string.txt"; then TSACT="enrolled with a listed attacker auth key"
  elif [[ $TSDOWN -eq 1 ]]; then TSACT="--tailscale-down given"; fi
fi

# ---------------------------------------------------------------- 2. plan
{
  echo "HCAT containment plan for $HOST at $TS ($mode)"
  echo; echo "== Processes to stop ($(wc -l < "$Q/.pids"))"; awk -F'\t' '{print "  PID "$1" "$2"  ["$3"]  "$4}' "$Q/.pids"
  echo; echo "== Files to archive and remove ($(wc -l < "$Q/.files"))"; awk -F'\t' '{print "  "$1"  ["$2"]"}' "$Q/.files"
  echo; echo "== Persistence lines to comment out ($(wc -l < "$Q/.lines"))"; awk -F'\t' '{print "  "$1":"$2"  "$3}' "$Q/.lines"
  echo; echo "== PAM files to edit before removing modules ($(wc -l < "$Q/.pam"))"; awk -F'\t' '{print "  "$1"  (lines loading "$2")"}' "$Q/.pam"
  echo; echo "== SSH key lines to remove ($(wc -l < "$Q/.keys"))"; awk -F'\t' '{print "  "$1" line "$2}' "$Q/.keys"
  echo; echo "== Accounts to lock, expire and set to nologin ($(wc -l < "$Q/.accts"))"; awk -F'\t' '{print "  "$1" (UID "$2")  ["$3"]"}' "$Q/.accts"
  echo; echo "== Overlay"; if [[ -n "$TSACT" ]]; then echo "  bring down tailscale0 and stop tailscaled: $TSACT"; else ip link show tailscale0 >/dev/null 2>&1 && echo "  tailscale0 present: left up (no indicator owns it; use --tailscale-down if it is not approved)" || echo "  none"; fi
  echo; echo "== Firewall"; if [[ $BLOCK -eq 1 ]]; then echo "  DROP to and from: $(tr '\n' ' ' < "$IOCDIR/ip.txt")"; else echo "  no change (use --block-ips)"; fi
} > "$PLAN"
cat "$PLAN"
total=$(( $(wc -l < "$Q/.pids") + $(wc -l < "$Q/.files") + $(wc -l < "$Q/.lines") + $(wc -l < "$Q/.keys") + $(wc -l < "$Q/.accts") ))
if [[ $APPLY -eq 0 ]]; then rm -rf "$IOCDIR" "$Q"/.files "$Q"/.pids "$Q"/.lines "$Q"/.pam "$Q"/.keys "$Q"/.accts "$Q"/files "$Q"/proc; say "Dry run finished: $total item(s) planned, nothing changed. Plan saved to $PLAN. Re-run with --apply to act."; exit 0; fi
if [[ $total -eq 0 && -z "$TSACT" && $BLOCK -eq 0 ]]; then say "Nothing to contain."; exit 0; fi
if [[ "$CONFIRM" != "$HOST" ]]; then
  [[ -t 0 ]] || { echo "Not a terminal: pass --confirm $HOST to apply unattended."; exit 1; }
  read -r -p "Type the host name ($HOST) to apply this plan: " ans; [[ "$ans" == "$HOST" ]] || { say "Not confirmed; nothing changed."; exit 1; }
fi

# ---------------------------------------------------------------- 3. evidence first
say "2/6 Recording evidence before any change"
{ date -u; ps -eo pid,ppid,user,lstart,args 2>/dev/null; } > "$Q/ps-before.txt"
HAVE ss && ss -tanpuH > "$Q/sockets-before.txt" 2>/dev/null
ip addr > "$Q/ip-addr-before.txt" 2>/dev/null
while IFS=$'\t' read -r pid exe why cmd; do
  d="$Q/proc/$pid"; mkdir -p "$d"
  cp "/proc/$pid/exe" "$d/exe.bin" 2>/dev/null; tr '\0' '\n' < "/proc/$pid/cmdline" > "$d/cmdline.txt" 2>/dev/null
  tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | sed -E 's/^([A-Za-z_]*(KEY|TOKEN|SECRET|PASS)[A-Za-z_]*=).*/\1[masked]/' > "$d/environ.txt"
  cp "/proc/$pid/maps" "$d/maps.txt" 2>/dev/null; ls -l "/proc/$pid/fd" > "$d/fd.txt" 2>/dev/null; readlink "/proc/$pid/cwd" > "$d/cwd.txt" 2>/dev/null
  [[ -f "$d/exe.bin" ]] && echo "\"$(sha256sum "$d/exe.bin" | cut -d' ' -f1)\",\"/proc/$pid/exe ($exe)\",\"$(stat -c %s "$d/exe.bin")\",\"\",\"\",\"$why\"" >> "$MAN"
  chmod 000 "$d/exe.bin" 2>/dev/null
done < "$Q/.pids"
while IFS=$'\t' read -r f why; do
  [[ -f "$f" ]] || continue
  echo "\"$(sha256sum "$f" | cut -d' ' -f1)\",\"$f\",\"$(stat -c %s "$f")\",\"$(date -u -d "@$(stat -c %Y "$f")" +%FT%TZ)\",\"$(stat -c %U:%G "$f")\",\"$why\"" >> "$MAN"
  echo "$f" >> "$Q/.filelist"
done < "$Q/.files"
for f in $(cut -f1 "$Q/.lines" "$Q/.pam" "$Q/.keys" | sort -u) /etc/passwd /etc/group; do [[ -f "$f" ]] && echo "$f" >> "$Q/.filelist"; done
[[ -s "$Q/.filelist" ]] && tar -cpf "$Q/files/originals.tar" --absolute-names -T <(sort -u "$Q/.filelist") 2>>"$LOG"

# ---------------------------------------------------------------- 4. stop processes (freeze all first so watchdogs cannot restart each other)
say "3/6 Stopping processes"
while IFS=$'\t' read -r pid _ _ _; do kill -STOP "$pid" 2>/dev/null && say "   frozen PID $pid"; done < "$Q/.pids"
while IFS=$'\t' read -r pid exe _ _; do kill -KILL "$pid" 2>/dev/null && say "   killed PID $pid ($exe)"; done < "$Q/.pids"
if [[ -n "$TSACT" ]]; then
  say "   overlay: $TSACT"
  HAVE systemctl && { systemctl stop tailscaled 2>/dev/null; systemctl disable tailscaled 2>/dev/null; }
  ip link set tailscale0 down 2>/dev/null && say "   tailscale0 brought down"
fi

# ---------------------------------------------------------------- 5. remove persistence
say "4/6 Removing persistence"
# PAM first: comment out lines loading a rogue module, then check every PAM file still parses before the module goes
while IFS=$'\t' read -r pf mod; do
  cp -p "$pf" "$Q/files/$(echo "$pf" | tr '/' '_').pam-before"
  sed -i -E "/(^|[[:space:]\/])${mod//./\\.}([[:space:]]|$)/ s/^/# HCAT-CONTAIN $TS: /" "$pf" && say "   $pf: lines loading $mod commented out"
done < "$Q/.pam"
while IFS=$'\t' read -r f ln _; do sed -i "${ln}s/^/# HCAT-CONTAIN $TS: /" "$f" && say "   $f line $ln commented out"; done < <(sort -t$'\t' -k1,1 -k2,2nr "$Q/.lines")
while IFS=$'\t' read -r k ln; do sed -i "${ln}d" "$k" && say "   $k: planted key on line $ln removed"; done < <(sort -t$'\t' -k1,1 -k2,2nr "$Q/.keys")
while IFS=$'\t' read -r f why; do
  [[ -e "$f" ]] || continue
  case "$f" in *.service) u=$(basename "$f"); HAVE systemctl && { systemctl stop "$u" 2>/dev/null; systemctl disable "$u" 2>/dev/null; } ;; esac
  dst="$Q/files/removed$(dirname "$f")"; mkdir -p "$dst"
  mv -f "$f" "$dst/" && chmod a-x "$dst/$(basename "$f")" && say "   moved $f to quarantine ($why)"
done < "$Q/.files"
HAVE systemctl && systemctl daemon-reload 2>/dev/null
if HAVE visudo; then visudo -c >> "$LOG" 2>&1 && say "   sudoers syntax check passed" || say "   WARNING: sudoers syntax check failed; fix it now from this root session"; fi
grep -lE "pam_tunecheck|$(cut -f2 "$Q/.pam" | sort -u | tr '\n' '|' | sed 's/|$//; s/\./\\./g')" /etc/pam.d/* 2>/dev/null | xargs -r grep -nvE '^\s*#' | grep -E "$(cut -f2 "$Q/.pam" | sort -u | tr '\n' '|' | sed 's/|$//')" >/dev/null 2>&1 && say "   WARNING: a PAM file still loads a removed module; check /etc/pam.d before logging out"
while IFS=$'\t' read -r u uid why; do
  usermod -L -e 1 -s /usr/sbin/nologin "$u" 2>>"$LOG" && say "   account $u (UID $uid) locked, expired and set to nologin ($why)"
  # End its sessions only when no other account shares the UID (pkill -u works on the UID, so for a UID 0 alias it would hit root)
  if [[ "$uid" != "0" && $(awk -F: -v i="$uid" '$3==i' /etc/passwd | wc -l) -eq 1 ]]; then pkill -KILL -u "$uid" 2>/dev/null && say "   sessions of $u ended"
  else say "   sessions of $u not ended automatically: UID $uid is shared with $(awk -F: -v i="$uid" -v n="$u" '$3==i && $1!=n {printf $1" "}' /etc/passwd). End them by terminal (who -u) after checking."; fi
done < "$Q/.accts"

# ---------------------------------------------------------------- 6. firewall
if [[ $BLOCK -eq 1 && -s "$IOCDIR/ip.txt" ]]; then
  say "5/6 Blocking attacker addresses"
  while read -r ip; do
    if HAVE iptables; then iptables -C INPUT -s "$ip" -j DROP 2>/dev/null || iptables -I INPUT -s "$ip" -j DROP -m comment --comment HCAT-CONTAIN
      iptables -C OUTPUT -d "$ip" -j DROP 2>/dev/null || iptables -I OUTPUT -d "$ip" -j DROP -m comment --comment HCAT-CONTAIN
    elif HAVE nft; then nft list table inet hcat >/dev/null 2>&1 || { nft add table inet hcat; nft add chain inet hcat in '{ type filter hook input priority -10; }'; nft add chain inet hcat out '{ type filter hook output priority -10; }'; }
      nft add rule inet hcat in ip saddr "$ip" drop; nft add rule inet hcat out ip daddr "$ip" drop; fi
  done < "$IOCDIR/ip.txt"
  say "   $(wc -l < "$IOCDIR/ip.txt") addresses blocked (rules are not persistent across reboot)"
fi

# ---------------------------------------------------------------- archive
say "6/6 Writing quarantine archive"
{ ps -eo pid,ppid,user,args 2>/dev/null; } > "$Q/ps-after.txt"; HAVE ss && ss -tanpuH > "$Q/sockets-after.txt" 2>/dev/null
cat > "$Q/RESTORE.txt" <<EOF
Restoring an item (only if it was quarantined in error):
  tar -xpf files/originals.tar --absolute-names <path>     original file as it was before any change
Lines commented out carry the marker "# HCAT-CONTAIN $TS". Locked accounts: usermod -U -e '' -s <shell> <user>.
The archive holds live malware (binaries are stored without execute permission). Handle it on an analysis machine only.
EOF
rm -rf "$IOCDIR" "$Q"/.files "$Q"/.pids "$Q"/.lines "$Q"/.pam "$Q"/.keys "$Q"/.accts "$Q"/.filelist
tar -czpf "$Q.tar.gz" -C "$(dirname "$Q")" "$(basename "$Q")" && chmod 600 "$Q.tar.gz" && rm -rf "$Q"
say "Done. Quarantine: $Q.tar.gz (sha256 $(sha256sum "$Q.tar.gz" | cut -d' ' -f1))" 2>/dev/null
echo "Next: run hca-linux.sh again to confirm, rotate credentials from a clean machine, and plan a rebuild if root-level persistence was found."
