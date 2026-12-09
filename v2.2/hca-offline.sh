#!/usr/bin/env bash
# =============================================================================
#  Host Compromise Assessment (HCA) offline mode (dead-box)        version 2.2
#  HCAT-SOURCE: part of the Host Compromise Assessment Toolkit
#
#  For servers nobody can log in to. Boot the server (or a copy of a VM disk) from
#  rescue media, mount its file systems READ-ONLY, and run this script from the rescue
#  system. It reads the mounted disk only. It never executes anything from the
#  examined system (no chroot), so planted binaries or ld.so.preload cannot interfere.
#
#  Usage:
#    sudo bash hca-offline.sh -R /mnt/target [-d days] [-e end_time] [-n name] [-o output_dir] [-i iocs.csv] [-u hub_url]
#      -R  root of the mounted system: a Linux root (/etc, /var ...) or a Windows volume (\Windows)
#      -d  look-back window in days before the end time (default 30)
#      -e  end of the window, e.g. "2026-12-08 13:00" (default: now). Use the time the server was taken down.
#      -n  label for the host (default: hostname read from the disk)
#      -o  where to write results (default: current folder; use a USB stick or a network share)
#      -i  extra indicator CSV (type,value,severity,description)
#      -u  HCAT Hub upload URL; set the token in HCA_UPLOAD_TOKEN (off by default)
#
#  Results: same report set as the live scripts (PDF, HTML, CSV, threads), ingestible by HCAT Hub.
#  Windows volumes: event logs are copied to raw/evtx for HCAT Hub; registry hives are read with
#  a built-in parser (services, Run keys, local accounts, computer name).
# =============================================================================
set -u
VERSION="2.2-offline"
ROOT=""; DAYS=30; ENDT=""; LABEL=""; OUTROOT="$(pwd)"; IOCFILE=""; UPURL=""; QUICK=0; SAMPLES=0
while getopts "R:d:e:n:o:i:u:h" opt; do
  case $opt in
    R) ROOT="${OPTARG%/}" ;; d) DAYS="$OPTARG" ;; e) ENDT="$OPTARG" ;; n) LABEL="$OPTARG" ;;
    o) OUTROOT="$OPTARG" ;; i) IOCFILE="$OPTARG" ;; u) UPURL="$OPTARG" ;;
    *) sed -n '2,26p' "$0"; exit 0 ;;
  esac
done
[[ -n "$ROOT" && -d "$ROOT" ]] || { echo "Give the mounted root with -R (for example -R /mnt/target)"; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "Run as root on the rescue system (sudo)"; exit 1; }
[[ "$ROOT" == "" || "$ROOT" == "/" ]] && { echo "-R must not be / : this mode examines a mounted disk, not the running system"; exit 1; }
[[ "$DAYS" =~ ^[0-9]+$ ]] || { echo "-d must be a number"; exit 1; }
if findmnt -rn -T "$ROOT" -o OPTIONS 2>/dev/null | grep -qw rw; then
  echo "WARNING: $ROOT is mounted read-write. Remount read-only first (mount -o remount,ro,noload $ROOT) to preserve evidence."
  echo "Continuing in 10 seconds; press Ctrl+C to stop."; sleep 10
fi
if [[ -d "$ROOT/Windows/System32" || -d "$ROOT/WINDOWS/system32" ]]; then OSKIND=windows; else OSKIND=linux; fi
HAVE() { command -v "$1" >/dev/null 2>&1; }
TO() { if HAVE timeout; then timeout "$@"; else shift; "$@"; fi; }
if [[ -z "$LABEL" ]]; then
  if [[ $OSKIND == linux ]]; then LABEL=$(tr -d ' \n\r' < "$ROOT/etc/hostname" 2>/dev/null)
  else LABEL=""; fi
fi
NOW=$(date +%s)
if [[ -n "$ENDT" ]]; then NOW=$(date -d "$ENDT" +%s) || { echo "Cannot read -e time"; exit 1; }; fi
SINCE=$((NOW - DAYS * 86400))
TS="$(date -u +%Y%m%dT%H%M%SZ)"
HOST="${LABEL:-offline}"
OUT="${OUTROOT%/}/HCA_${HOST}_${TS}"
RAW="$OUT/raw"; F="$OUT/findings.csv"
mkdir -p "$RAW" || { echo "Cannot write to $OUTROOT"; exit 1; }
case "$OUT" in "$ROOT"/*) echo "Do not write results onto the examined disk; use -o"; exit 1 ;; esac
exec 3>&1
exec 2>>"$OUT/hca-errors.log"
IS_ROOT=1
say() { echo "[$(date -u +%H:%M:%S)] $*" >&3; }
echo '"severity","category","check","detail","evidence"' > "$F"
csvq() { local s="${1:0:1500}"; s="${s//\"/\"\"}"; s="${s//$'\n'/ | }"; s="${s//$'\r'/}"; printf '"%s"' "$s"; }
finding() { echo "$(csvq "$1"),$(csvq "$2"),$(csvq "$3"),$(csvq "$4"),$(csvq "${5:-}")" >> "$F"; }
rel() { local p="${1#$ROOT}"; echo "${p:-/}"; }
recent() { local m; m=$(stat -c %Y "$1" 2>/dev/null) || return 1; [[ -n "$m" && "$m" -ge "$SINCE" && "$m" -le $((NOW + 86400)) ]]; }
recent_c() { local m; m=$(stat -c %Z "$1" 2>/dev/null) || return 1; [[ -n "$m" && "$m" -ge "$SINCE" ]]; }
mtime_h() { date -d "@$(stat -c %Y "$1" 2>/dev/null)" -u +%FT%TZ 2>/dev/null; }
LOCAL_MOUNTS="$ROOT"
TMPDIRS="$ROOT/tmp $ROOT/var/tmp $ROOT/dev/shm"
TOOL_RE='(tailsockssh|mdadm-event|mavened|rogue_master|socks5\.pl|responder|ntlmrelayx|impacket|smbexec|wmiexec|secretsdump|crackmapexec|netexec|kerbrute|chisel|ligolo|frpc|frps|ngrok|cloudflared|gost|rathole|revsocks|rsocx|sshuttle|earthworm|ew_for|venom|regeorg|suo5|iodine|dnscat|ptunnel|wstunnel|xmrig|xmr-stak|kinsing|kdevtmpfsi|kthreaddi|minerd|cpuminer|ccminer|nbminer|t-rex|lolminer|sliver|havoc|merlin|mythic|meterpreter|msfconsole|pupy|cobalt|beacon|mimipenguin|linpeas|pspy|lazagne|hashcat|hydra|masscan|zmap|fscan|nps\b|npc\b|tsh\b|prism|reptile|diamorphine|azazel|jynx|bdvl|beurk|vlany|kovid|symbiote|orbit|bpfdoor)'
CMD_RE='(bash -i|sh -i|/dev/tcp/|/dev/udp/|nc(at)? .*-e |nc(at)? .*-c |mkfifo|socat .*exec|python[0-9.]* -c .*socket|perl -e .*socket|php -r .*fsockopen|ruby -rsocket|(curl|wget)[^|;]*\| *(ba)?sh|base64 -d[^|]*\| *(ba)?sh|stratum\+tcp|ssh .* -[RDw] |ssh .*-o ProxyCommand|LD_PRELOAD=)'
HIST_RE='(wget |curl |chmod \+x|/dev/shm|/tmp/\.|base64 -d|nc |ncat |socat |history -c|unset HISTFILE|HISTSIZE=0|rm -rf /var/log|> */var/log|shred |iptables -F|ufw disable|setenforce 0|useradd|adduser|usermod -aG|passwd |authorized_keys|ssh -R|crontab -|systemctl enable|nohup |python.* -c|perl -e|chattr \+i|insmod|modprobe|\.onion|pastebin|transfer\.sh|ngrok|xmrig|tailscale +up|tskey-|javap |ntlmrelayx|[Rr]esponder|fscan|ccd-cli|/dev/tcp/|touch -r|xp_cmdshell|GetPropertyValue|tomcat-users)'
SUSP_RE='((curl|wget) [^;|]*https?://|(curl|wget)[^;]*\| *(ba)?sh|base64 +(-d|--decode)|frombase64|/tmp/|/dev/shm|/var/tmp/|(^|[ /;|&(])(nc|ncat|socat|telnet) |bash -i|python[0-9.]* -c|perl -e|\| *(ba)?sh( |$)|chmod \+x|stratum|LD_PRELOAD)'

# -----------------------------------------------------------------------------
# Indicator set: embedded defaults plus optional customer or CIRT file (-i)
IOCDIR="$OUT/.ioc"; mkdir -p "$IOCDIR"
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
if [[ -n "$IOCFILE" ]]; then
  if [[ -r "$IOCFILE" ]]; then tail -n +2 "$IOCFILE" | tr -d '\r' >> "$IOCDIR/iocs.csv"
  else echo "IOC file $IOCFILE not readable" >&3; fi
fi
ioc_list() { awk -F, -v t="$1" 'NR>1 && $1==t {print $2}' "$IOCDIR/iocs.csv"; }
ioc_list ip       | sort -u > "$IOCDIR/ip.txt"
ioc_list cidr     | sort -u > "$IOCDIR/cidr.txt"
ioc_list domain   | sort -u > "$IOCDIR/domain.txt"
ioc_list sha256   | tr 'A-F' 'a-f' | sort -u > "$IOCDIR/sha256.txt"
ioc_list name     > "$IOCDIR/name.re"
ioc_list string   | awk 'length($0)>=6' | sort -u > "$IOCDIR/string.txt"
ioc_list uri      | sort -u > "$IOCDIR/uri.txt"
cat "$IOCDIR/ip.txt" "$IOCDIR/domain.txt" > "$IOCDIR/netfixed.txt"
# ENVIRON keeps backslashes in regex-type indicators intact (awk -v would unescape them)
ioc_desc() { IOCV="$1" awk -F, 'NR>1 && tolower($2)==tolower(ENVIRON["IOCV"]) {s=$4; for(i=5;i<=NF;i++) s=s","$i; print s; exit}' "$IOCDIR/iocs.csv"; }
ioc_sev()  { local v; v=$(IOCV="$1" awk -F, 'NR>1 && tolower($2)==tolower(ENVIRON["IOCV"]) {print $3; exit}' "$IOCDIR/iocs.csv"); echo "${v:-HIGH}"; }
SELF="$(readlink -f "$0" 2>/dev/null)"; SELFIOC="$(readlink -f "$IOCFILE" 2>/dev/null)"
# Copies of this toolkit (downloaded repositories, extracted ZIPs, collection bundles, hub installs, earlier output)
# are excluded from every check. Each excluded tree is listed in raw/excluded-hcat-copies.txt for transparency.
: > "$RAW/excluded-hcat-copies.txt"
hcat_root() { # climb from a toolkit file to the top of its copy (handles repo/vX.Y/... and hub/ layouts)
  local d; d=$(dirname "$1")
  case "$(basename "$d")" in build|docs|hub|hcat_hub|tests) d=$(dirname "$d") ;; esac
  case "$(basename "$d")" in hub) d=$(dirname "$d") ;; esac
  [[ "$(basename "$d")" =~ ^v[0-9]+\.[0-9]+$ ]] && d=$(dirname "$d")
  echo "$d"; }
{
  [[ -n "$SELF" ]] && hcat_root "$SELF"
  TO 120 find /tmp /var/tmp /root /home /opt /srv /usr/local /media /mnt -xdev -maxdepth 7 -type f \
    \( -name 'hca-iocs.csv' -o -name 'hcat-hub.py' -o -name 'hca-linux.sh' -o -name 'hca-windows.ps1' -o -name 'linux_chunk_ttp.sh' \) 2>/dev/null |
    while read -r f; do head -c 8192 "$f" 2>/dev/null | grep -qaE 'Host Compromise Assessment|HCAT|^type,value,severity,description' && hcat_root "$f"; done
  # HCAT Hub case folders and v1 fleet merges
  TO 60 find /tmp /var/tmp /root /home /opt /srv /cases /data -xdev -maxdepth 5 -type f \( -name case.db -o -name fleet-summary.html \) 2>/dev/null |
    while read -r f; do dd=$(dirname "$f"); { [[ -d "$dd/reports" && -d "$dd/incoming" ]] || [[ "$f" == */fleet-summary.html ]]; } && echo "$dd"; done
} | grep -vE '^/(tmp|var/tmp|root|home|opt|srv|usr/local|media|mnt)?/?$' | sort -u > "$RAW/excluded-hcat-copies.txt"
HCA_EXCL_RE='/HCA_[^/]+_[0-9]{8}T[0-9]{6}Z(/|\.tar\.gz$|\.zip$)|/hcat_hub/|/samples/[0-9a-f]{64}\.bin$|/HCAT-collect/|/hcat-[0-9a-f]{8}/'
while read -r d; do HCA_EXCL_RE+="|^$(printf '%s' "$d" | sed 's/[][\.*^$+?(){}|/]/\\&/g')/"; done < "$RAW/excluded-hcat-copies.txt"
HCA_EXCL_RE+="|^$(printf '%s' "$OUT" | sed 's/[][\.*^$+?(){}|/]/\\&/g')"
HCA_OUT_RE="$HCA_EXCL_RE"
noself() { grep -avE "$HCA_EXCL_RE"; }
# True for copies of this tool or indicator lists, so the sweep does not report itself
is_self() { local f; f=$(readlink -f "$1" 2>/dev/null); [[ -z "$f" ]] && f="$1"
  [[ "$f" == "$SELF" || ( -n "$SELFIOC" && "$f" == "$SELFIOC" ) || "$f" == "$OUT"* ]] && return 0
  [[ "$f" =~ $HCA_EXCL_RE ]] && return 0
  head -c 4096 "$1" 2>/dev/null | grep -qaE 'Host Compromise Assessment \(HCA\)|^type,value,severity,description|HCAT Hub|Static file analysis for HCAT|HCAT-SOURCE'; }
ip2int() { local IFS=.; set -- $1; echo $(( ($1<<24) + ($2<<16) + ($3<<8) + $4 )); }
# Prints the matching IOC value if the IP is a listed address or inside a listed range
ioc_ip_match() {
  local ip="$1" c net bits n m
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  grep -qxF "$ip" "$IOCDIR/ip.txt" && { echo "$ip"; return 0; }
  n=$(ip2int "$ip")
  while read -r c; do
    net=${c%/*}; bits=${c#*/}; [[ -z "$bits" || "$bits" == "$c" ]] && continue
    m=$(( (0xFFFFFFFF << (32-bits)) & 0xFFFFFFFF ))
    (( (n & m) == ($(ip2int "$net") & m) )) && { echo "$c"; return 0; }
  done < "$IOCDIR/cidr.txt"
  return 1
}
is_cgnat() { [[ "$1" =~ ^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\. ]]; }
say "   loaded $(($(wc -l < "$IOCDIR/iocs.csv")-1)) indicators"

# Timeline of notable events (UTC where the source gives it)
TLF="$OUT/timeline.csv"; echo '"time","source","event","detail"' > "$TLF"
tl() { echo "$(csvq "$1"),$(csvq "$2"),$(csvq "$3"),$(csvq "${4:-}")" >> "$TLF"; }
ftime() { date -u -d "@$(stat -c %Y "$1" 2>/dev/null)" +%FT%TZ 2>/dev/null; }
ctime_h() { date -u -d "@$(stat -c %Z "$1" 2>/dev/null)" +%FT%TZ 2>/dev/null; }
SVC_ACCTS='^(www-data|apache|nginx|httpd|tomcat[0-9]*|geoserver|postgres|mysql|mariadb|oracle|jenkins|nobody|wwwrun|redis|elasticsearch|kibana|grafana|gitlab-www|git|nexus|solr|zabbix|minio|activemq|rabbitmq|wildfly|jboss|weblogic|daemon)$'

# Copies of HCAT on the examined disk are excluded too
find "$ROOT/tmp" "$ROOT/var/tmp" "$ROOT/root" "$ROOT/home" "$ROOT/opt" "$ROOT/srv" "$ROOT/Users" "$ROOT/Temp" -xdev -maxdepth 7 -type f \
  \( -name hca-iocs.csv -o -name hcat-hub.py -o -name hca-linux.sh -o -name hca-windows.ps1 -o -name case.db \) 2>/dev/null |
  while read -r f; do head -c 8192 "$f" | grep -qaE 'Host Compromise Assessment|HCAT|^type,value,severity,description|SQLite' && hcat_root "$f"; done | sort -u >> "$RAW/excluded-hcat-copies.txt"
while read -r d; do [[ -n "$d" ]] && HCA_EXCL_RE+="|^$(printf '%s' "$d" | sed 's/[][\.*^$+?(){}|/]/\\&/g')/"; done < <(grep "^$ROOT" "$RAW/excluded-hcat-copies.txt")
HCA_OUT_RE="$HCA_EXCL_RE"
PY=$(command -v python3 || command -v python)
cat > "$OUT/.hca_offline.py" <<'HCA_OFFPY'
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

HCA_OFFPY
offpy() { [[ -n "$PY" ]] && "$PY" "$OUT/.hca_offline.py" "$@"; }

# -----------------------------------------------------------------------------
say "HCA offline $VERSION examining $ROOT ($OSKIND), window $DAYS days to $(date -u -d "@$NOW" +%FT%TZ)"
TZNAME=""; TZOFF="+0000"
if [[ $OSKIND == linux ]]; then
  TZNAME=$(cat "$ROOT/etc/timezone" 2>/dev/null || readlink "$ROOT/etc/localtime" 2>/dev/null | sed 's#.*zoneinfo/##')
fi
[[ -n "$TZNAME" ]] && TZOFF=$(TZ="$TZNAME" date -d "@$NOW" +%z 2>/dev/null)
{
  echo "HCA version: $VERSION"; echo "Run (UTC): $TS"; echo "Window days: $DAYS"; echo "Root: 1"; echo "Host: $HOST"
  echo "Mode: offline (dead-box), mounted at $ROOT, window ends $(date -u -d "@$NOW" +%FT%TZ)"
  [[ $OSKIND == linux ]] && cat "$ROOT/etc/os-release" 2>/dev/null
  [[ -n "$TZNAME" ]] && echo "Time zone: $TZNAME (${TZOFF:0:3}, $TZOFF)"
  echo "Kernels on disk: $(ls "$ROOT/lib/modules" 2>/dev/null | tr '\n' ' ')"
  echo; findmnt -R "$ROOT" 2>/dev/null; echo; lsblk -f 2>/dev/null
} > "$RAW/system.txt"
finding "INFO" "Coverage" "Offline examination" "Mounted at $ROOT; running processes, network connections and memory cannot be examined in this mode. Window ends $(date -u -d "@$NOW" +%FT%TZ)." "raw/system.txt"

# =============================================================================
if [[ $OSKIND == linux ]]; then
say "Accounts and lockout"
P=$ROOT
cp "$P/etc/passwd" "$RAW/passwd.txt" 2>/dev/null; cp "$P/etc/group" "$RAW/group.txt" 2>/dev/null
awk -F: '$3==0 && $1!="root"{print $1}' "$P/etc/passwd" 2>/dev/null | while read -r u; do finding "HIGH" "Accounts" "Extra UID 0 account" "Account '$u' has UID 0 (root equivalent)." "/etc/passwd"; done
ADMINS=$( { awk -F: '$3==0{print $1}' "$P/etc/passwd"; awk -F: '$1~/^(sudo|wheel|admin|adm)$/{print $4}' "$P/etc/group" | tr ',' '\n'; } 2>/dev/null | grep -v '^$' | sort -u)
TODAY_D=$((NOW / 86400)); SINCE_D=$((SINCE / 86400))
for u in $ADMINS; do
  pl=$(grep "^$u:" "$P/etc/passwd"); sl=$(grep "^$u:" "$P/etc/shadow" 2>/dev/null)
  shl=$(echo "$pl" | cut -d: -f7); pw=$(echo "$sl" | cut -d: -f2); lastd=$(echo "$sl" | cut -d: -f3); expd=$(echo "$sl" | cut -d: -f8)
  changed=0; [[ "$lastd" =~ ^[0-9]+$ ]] && (( lastd >= SINCE_D )) && changed=1
  when=""; [[ "$lastd" =~ ^[0-9]+$ ]] && when=$(date -u -d "@$((lastd * 86400))" +%F)
  [[ "$pw" == '!'* && "$pw" != '!' && "$pw" != '!*' && "$pw" != '!!' ]] && finding "$([[ $changed -eq 1 ]] && echo HIGH || echo MEDIUM)" "Impact" "Administrator account locked" "Account '$u' has a locked password (shadow changed $when)." "/etc/shadow"
  [[ "$shl" =~ (nologin|/false)$ ]] && finding "$([[ $changed -eq 1 ]] && echo HIGH || echo MEDIUM)" "Impact" "Administrator account has no login shell" "Account '$u' has shell $shl." "/etc/passwd"
  [[ "$expd" =~ ^[0-9]+$ ]] && (( expd <= TODAY_D )) && finding "HIGH" "Impact" "Administrator account expired" "Account '$u' expired on $(date -u -d "@$((expd * 86400))" +%F)." "/etc/shadow"
  [[ $changed -eq 1 ]] && finding "HIGH" "Impact" "Administrator password changed during the incident window" "Password for administrator '$u' last changed $when. If the owner did not change it, the attacker has taken the account and locked its owner out." "/etc/shadow (field 3)"
done
for f in passwd shadow group gshadow sudoers; do [[ -f "$P/etc/$f" ]] && recent "$P/etc/$f" && finding "MEDIUM" "Accounts" "Account database modified" "/etc/$f modified $(mtime_h "$P/etc/$f")" "/etc/$f"; done
awk -F: '($2=="" ){print $1}' "$P/etc/shadow" 2>/dev/null | while read -r u; do finding "HIGH" "Accounts" "Account with empty password" "$u" "/etc/shadow"; done
for f in "$P/etc/sudoers" "$P"/etc/sudoers.d/*; do
  [[ -f $f ]] || continue
  recent "$f" && finding "HIGH" "Privilege escalation" "sudoers changed within window" "$(rel "$f") modified $(mtime_h "$f")" "$(rel "$f")"
  grep -vE '^\s*#' "$f" | grep -E 'NOPASSWD' | while read -r l; do finding "MEDIUM" "Privilege escalation" "Passwordless sudo rule" "$(rel "$f"): $l" "$(rel "$f")"; done
done
[[ -f "$P/etc/nologin" ]] && finding "HIGH" "Impact" "/etc/nologin present: all non-root logins refused" "modified $(mtime_h "$P/etc/nologin"): $(head -c 200 "$P/etc/nologin" | tr '\n' ' ')" "/etc/nologin"
for f in "$P/etc/ssh/sshd_config" "$P"/etc/ssh/sshd_config.d/*.conf; do
  [[ -f $f ]] || continue
  rules=$(grep -iE '^\s*(AllowUsers|AllowGroups|DenyUsers|DenyGroups|PermitRootLogin|AuthorizedKeysFile|AuthorizedKeysCommand|PasswordAuthentication)\b' "$f" | tr '\n' ';')
  cp "$f" "$RAW/$(basename "$f").txt"
  recent "$f" && finding "HIGH" "Impact" "SSH server configuration changed during the window" "$(rel "$f") modified $(mtime_h "$f"). Settings: $rules" "$(rel "$f")"
done
[[ -f "$P/etc/security/access.conf" ]] && recent "$P/etc/security/access.conf" && grep -qE '^\s*-' "$P/etc/security/access.conf" && finding "HIGH" "Impact" "Login denial rules added" "$(grep -E '^\s*-' "$P/etc/security/access.conf" | head -5 | tr '\n' ';')" "/etc/security/access.conf"
for g in getty@tty1.service serial-getty@ttyS0.service console-getty.service; do
  [[ "$(readlink "$P/etc/systemd/system/$g" 2>/dev/null)" == "/dev/null" ]] && finding "HIGH" "Impact" "Console login disabled" "$g is masked" "/etc/systemd/system/$g"
done
for f in "$P/boot/grub/grub.cfg" "$P/boot/grub2/grub.cfg" "$P/etc/grub.d/40_custom" "$P/etc/grub.d/01_users"; do
  [[ -f $f ]] && recent "$f" && grep -qE 'password_pbkdf2|set superusers' "$f" && finding "HIGH" "Impact" "Boot loader password set during the window" "$(rel "$f") modified $(mtime_h "$f")" "$(rel "$f")"
done
for h in "$P/root" "$P"/home/*; do
  for ak in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [[ -f $ak ]] || continue
    { echo "== $(rel "$ak") (mtime $(mtime_h "$ak"))"; cat "$ak"; } >> "$RAW/authorized_keys.txt"
    recent "$ak" && finding "HIGH" "Persistence" "SSH authorized_keys changed within window" "$(rel "$ak") modified $(mtime_h "$ak"), $(grep -cvE '^\s*(#|$)' "$ak") key(s): $(awk '{print $NF}' "$ak" | tr '\n' ' ' | cut -c1-160)" "raw/authorized_keys.txt"
  done
done

say "Persistence"
for f in "$P/etc/crontab" "$P"/etc/cron.d/* "$P"/var/spool/cron/* "$P"/var/spool/cron/crontabs/* "$P"/etc/cron.hourly/* "$P"/etc/cron.daily/* "$P"/etc/anacrontab; do
  [[ -f $f ]] || continue
  { echo "== $(rel "$f") (mtime $(mtime_h "$f"))"; grep -vE '^\s*(#|$)' "$f"; } >> "$RAW/cron.txt"
  recent "$f" && finding "MEDIUM" "Persistence" "Cron file changed within window" "$(rel "$f") modified $(mtime_h "$f")" "raw/cron.txt" && tl "$(mtime_h "$f")" "filesystem" "Cron file changed" "$(rel "$f")"
  grep -vE '^\s*#' "$f" | grep -E '/tmp/|/dev/shm|/var/tmp|curl|wget|base64|/\.[a-z]|nc |bash -i' | while read -r l; do finding "HIGH" "Persistence" "Suspicious cron entry" "$(rel "$f"): $l" "raw/cron.txt"; done
done
for d in "$P/etc/systemd/system" "$P/lib/systemd/system" "$P/usr/lib/systemd/system" "$P/etc/systemd/user"; do
  [[ -d $d ]] || continue
  find "$d" -maxdepth 2 -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) 2>/dev/null | while read -r u; do
    ex=$(grep -hE '^\s*Exec(Start|StartPre|StartPost|Stop)=' "$u" | head -3 | tr '\n' ' ')
    if recent "$u" || recent_c "$u"; then
      finding "MEDIUM" "Persistence" "systemd unit created or changed within window" "$(rel "$u") modified $(mtime_h "$u"): $ex" "$(rel "$u")"
      tl "$(mtime_h "$u")" "filesystem" "systemd unit changed" "$(rel "$u")"
    fi
    echo "$ex" | grep -qE '/tmp/|/dev/shm|/var/tmp|/\.[^/ ]+/|curl|wget|base64|bash -c' && finding "HIGH" "Persistence" "systemd unit runs from temporary or hidden path" "$(rel "$u"): $ex" "$(rel "$u")"
  done
done
[[ -s "$P/etc/ld.so.preload" ]] && finding "HIGH" "Defense evasion" "ld.so.preload in use" "$(cat "$P/etc/ld.so.preload" | tr '\n' ' ') (library preloading hides files and processes)" "/etc/ld.so.preload"
for f in "$P/etc/rc.local" "$P"/etc/profile.d/* "$P/etc/profile" "$P/etc/bash.bashrc" "$P/root/.bashrc" "$P/root/.profile" "$P"/home/*/.bashrc "$P"/etc/update-motd.d/* "$P"/etc/udev/rules.d/*; do
  [[ -f $f ]] || continue
  if recent "$f"; then
    finding "MEDIUM" "Persistence" "Login or MOTD script changed within window" "$(rel "$f") modified $(mtime_h "$f")" "$(rel "$f")"
    grep -aE "$CMD_RE|RUN\+=" "$f" | head -3 | while read -r l; do finding "HIGH" "Persistence" "Suspicious command in login script" "$(rel "$f"): $l" "$(rel "$f")"; done
  fi
done
for f in "$P"/etc/pam.d/*; do
  [[ -f $f ]] || continue
  recent "$f" && finding "MEDIUM" "Persistence" "PAM config changed within window" "$(rel "$f") modified $(mtime_h "$f")" "$(rel "$f")"
  grep -vE '^\s*#' "$f" | grep -E 'pam_exec|auth\s+sufficient\s+pam_permit' | while read -r l; do finding "HIGH" "Persistence" "Risky PAM rule" "$(rel "$f"): $l" "$(rel "$f")"; done
done

say "Package integrity (offline, from dpkg checksums)"
if [[ -d "$P/var/lib/dpkg/info" ]]; then
  : > "$RAW/package-mismatch.txt"
  cat "$P"/var/lib/dpkg/info/*.md5sums 2>/dev/null | awk '$2 ~ /^(usr\/)?(s?bin|lib\/x86_64-linux-gnu\/security|lib\/security|lib\/systemd\/system)\// || $2 ~ /^usr\/lib\/openssh|^usr\/sbin\/sshd/' |
    while read -r sum file; do
      [[ -f "$P/$file" ]] || continue
      [[ "$(md5sum "$P/$file" 2>/dev/null | cut -d' ' -f1)" == "$sum" ]] || echo "/$file" >> "$RAW/package-mismatch.txt"
    done
  # Configuration changes are normal; binaries that differ from their package are not
  grep -vE '^/etc/' "$RAW/package-mismatch.txt" | head -40 | while read -r f; do
    finding "HIGH" "Defense evasion" "System binary differs from its package" "$f (mtime $(mtime_h "$P$f"), sha256 $(sha256sum "$P$f" | cut -d' ' -f1)). Trojaned sshd, sudo, ps or ls are used to hide and to capture passwords." "raw/package-mismatch.txt"
  done
elif HAVE rpm && [[ -d "$P/var/lib/rpm" ]]; then
  TO 900 rpm --root "$P" -Va 2>/dev/null | grep -E '^..5' | grep -vE ' c /' > "$RAW/package-mismatch.txt"
  head -40 "$RAW/package-mismatch.txt" | while read -r l; do finding "HIGH" "Defense evasion" "System binary differs from its package" "$l" "raw/package-mismatch.txt"; done
fi

say "Files"
: > "$RAW/temp-executables.txt"
for d in $TMPDIRS "$P/root" "$P"/home/*; do
  [[ -d $d ]] || continue
  find "$d" -xdev -maxdepth 4 -type f -size -200M 2>/dev/null | noself | head -5000 | while read -r f; do
    magic=$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')
    if [[ "$magic" == "7f454c46" ]]; then
      h=$(sha256sum "$f" | cut -d' ' -f1); echo "ELF|$(rel "$f")|$h|$(mtime_h "$f")" >> "$RAW/temp-executables.txt"
      case "$d" in "$P/root"|"$P"/home/*) sv=MEDIUM ;; *) sv=HIGH ;; esac
      finding "$sv" "Files" "ELF binary in temporary directory" "$(rel "$f") sha256=$h mtime=$(mtime_h "$f")" "raw/temp-executables.txt"
      tl "$(mtime_h "$f")" "filesystem" "ELF in temp folder" "$(rel "$f")"
    elif [[ "$f" =~ \.(sh|py|pl|php|elf|so|bin)$ ]] || [[ -x "$f" ]]; then
      hit=$(head -c 8192 "$f" | grep -aoE "$SUSP_RE|$CMD_RE" | head -3 | tr '\n' ' ' | cut -c1-160)
      if [[ -n "$hit" ]]; then
        recent "$f" && sv=HIGH || sv=MEDIUM
        finding "$sv" "Files" "Suspicious script in temporary directory" "$(rel "$f") (mtime $(mtime_h "$f")) contains: $hit" "raw/temp-executables.txt"
        tl "$(mtime_h "$f")" "filesystem" "Suspicious script" "$(rel "$f")"
      fi
    fi
  done
done
find "$P/etc" "$P/var/www" "$P/srv" "$P/usr/local" -xdev -type f -size -50M 2>/dev/null | noself | head -40000 | while read -r f; do
  [[ "$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] || continue
  case "$(rel "$f")" in /usr/local/*) recent "$f" || recent_c "$f" || continue ;; /etc/alternatives/*|/etc/X11/*) continue ;; esac
  finding "HIGH" "Files" "ELF program stored in configuration or web folder" "$(rel "$f") sha256=$(sha256sum "$f" | cut -d' ' -f1) mtime=$(mtime_h "$f")" ""
  tl "$(mtime_h "$f")" "filesystem" "ELF in /etc, web or /usr/local" "$(rel "$f")"
done
find "$P/etc" "$P/usr" "$P/var" "$P/root" "$P/home" "$P/opt" "$P/tmp" -xdev -type f -name '.*' -perm -u+x 2>/dev/null | noself | grep -vE '/\.git/|/node_modules/|/site-packages/' | head -40 | while read -r f; do
  finding "HIGH" "Files" "Hidden executable file" "$(rel "$f") (mtime $(mtime_h "$f"))" ""; done
# Files changed inside the window in system locations (ctime cannot be set by touch)
find "$P/usr/bin" "$P/usr/sbin" "$P/bin" "$P/sbin" "$P/usr/lib/x86_64-linux-gnu/security" "$P/lib/x86_64-linux-gnu/security" "$P/etc/systemd" "$P/etc/init.d" -xdev -type f -newermt "@$SINCE" 2>/dev/null | head -300 | while read -r f; do echo "$(mtime_h "$f") $(rel "$f")"; done > "$RAW/system-files-changed.txt"

say "Indicator sweeps (names, hashes, strings)"
if [[ -s "$IOCDIR/name.re" ]]; then
  TO 1800 find "$ROOT" -xdev \( -path "$ROOT/proc" -o -path "$ROOT/sys" \) -prune -o -print 2>/dev/null | noself | grep -aiE -f "$IOCDIR/name.re" | sort -u | head -3000 > "$RAW/ioc-name-hits.txt"
  head -300 "$RAW/ioc-name-hits.txt" | while read -r f; do
    is_self "$f" && continue
    pat=""; r=$(rel "$f"); while read -r re; do echo "$r" | grep -qiE "$re" && { pat="$re"; break; }; done < "$IOCDIR/name.re"
    [[ -z "$pat" ]] && continue
    finding "$(ioc_sev "$pat")" "IOC" "Known IOC: suspicious file or path name" "$r (mtime $(mtime_h "$f")) matches: $(ioc_desc "$pat")" "raw/ioc-name-hits.txt"
    tl "$(mtime_h "$f")" "filesystem" "IOC name match" "$r"
  done
fi
if [[ -s "$IOCDIR/sha256.txt" ]]; then
  { find $TMPDIRS "$P/root" "$P/home" "$P/usr/local" "$P/opt" "$P/etc" "$P/var/www" -xdev -type f -size -100M 2>/dev/null | noself |
      while read -r f; do [[ "$(head -c2 "$f" | od -An -c | tr -d ' ')" == "MZ" || "$(head -c4 "$f" | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] && echo "$f"; done; } |
    head -20000 | xargs -r -d '\n' sha256sum 2>/dev/null > "$RAW/hashes.txt"
  grep -Ff "$IOCDIR/sha256.txt" "$RAW/hashes.txt" | while read -r h f; do
    finding "HIGH" "IOC" "Known IOC: malicious file hash" "$(rel "$f") sha256=$h matches: $(ioc_desc "$h")" "raw/hashes.txt"; tl "$(mtime_h "$f")" "filesystem" "Known malicious file (hash match)" "$(rel "$f")"; done
fi
if [[ -s "$IOCDIR/string.txt" ]]; then
  find $TMPDIRS "$P/etc" "$P/root" "$P/home" "$P/usr/local" "$P/opt" "$P/var/www" "$P/srv" "$P/var/spool" -xdev -type f -size -20M 2>/dev/null | noself | head -200000 > "$RAW/.strfiles"
  TO 1800 xargs -a "$RAW/.strfiles" -d '\n' grep -laF -f "$IOCDIR/string.txt" 2>/dev/null | head -500 | while read -r f; do
    is_self "$f" && continue
    m=$(grep -aoF -f "$IOCDIR/string.txt" "$f" | sort -u | head -5 | tr '\n' ' '); first=$(echo "$m" | awk '{print $1}')
    finding "$(ioc_sev "$first")" "IOC" "Known IOC: indicator string in file" "$(rel "$f") contains: $m($(ioc_desc "$first"))" "raw/ioc-string-hits.txt"
    echo "$(rel "$f")|$m" >> "$RAW/ioc-string-hits.txt"
  done
  rm -f "$RAW/.strfiles"
fi

say "Logs"
{
  for f in "$P"/var/log/auth.log* "$P"/var/log/secure*; do
    [[ -f $f ]] || continue
    case "$f" in *.gz) zcat "$f" 2>/dev/null ;; *) cat "$f" ;; esac
  done
  [[ -d "$P/var/log/journal" ]] && HAVE journalctl && TO 600 journalctl -D "$P/var/log/journal" --no-pager -o short-iso --since "@$SINCE" --until "@$NOW" 2>/dev/null |
    grep -aE 'sshd|passwd|usermod|useradd|userdel|chpasswd|chage|sudo|su\[|systemd-logind|pveproxy|pvedaemon'
} > "$RAW/auth-all.log"
grep -aE 'Accepted (password|publickey|keyboard-interactive)' "$RAW/auth-all.log" | sed -E 's/.*Accepted ([a-z-]+) for ([^ ]+) from ([^ ]+).*/\2 \3 \1/' | sort | uniq -c | sort -rn > "$RAW/ssh-accepted.txt"
grep -aE 'Failed password|Invalid user' "$RAW/auth-all.log" | grep -oE 'from [0-9a-f.:]+' | awk '{print $2}' | sort | uniq -c | sort -rn > "$RAW/ssh-failed-by-ip.txt"
awk '$1>=50' "$RAW/ssh-failed-by-ip.txt" | head -15 | while read -r n ip; do finding "MEDIUM" "Credential access" "Repeated failed logons" "$ip: $n failures" "raw/ssh-failed-by-ip.txt"; done
while read -r n u ip m; do
  [[ -n "$ip" ]] && m2=$(ioc_ip_match "$ip") && finding "HIGH" "IOC" "Known IOC: logon activity from attacker address" "$u from $ip ($m) x$n matches $m2" "raw/ssh-accepted.txt"
done < "$RAW/ssh-accepted.txt"
grep -aE 'password changed for|chpasswd|usermod\[|useradd\[|userdel\[|chage\[|COMMAND=.*(passwd|usermod|useradd|userdel|chpasswd|chage|pveum)' "$RAW/auth-all.log" | tail -400 > "$RAW/account-admin-actions.txt"
awk '{ acct="";
  if (match($0, /password changed for [^ ]+/)) { acct=substr($0, RSTART+21, RLENGTH-21) }
  else if (match($0, /(change|add|delete) user .[^ ,]+/)) { a=substr($0, RSTART, RLENGTH); sub(/.* user ./, "", a); gsub(/[^A-Za-z0-9._-]/, "", a); acct=a }
  else if (match($0, /new user: name=[^ ,]+/)) { acct=substr($0, RSTART+15, RLENGTH-15) }
  else if (match($0, /COMMAND=[^ ]+ +[^ ]+/)) { a=substr($0, RSTART, RLENGTH); n=split(a, p, " "); acct=p[n] }
  if (acct == "") acct="(unknown)"; gsub(/[,'"'"']/, "", acct); ts=($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1 " " $2 " " $3; print acct "\t" ts "\t" $0 }' "$RAW/account-admin-actions.txt" > "$RAW/account-changes-by-account.tsv"
cut -f1 "$RAW/account-changes-by-account.tsv" | sort | uniq -c | sort -rn | head -20 | while read -r n acct; do
  first=$(awk -F'\t' -v a="$acct" '$1==a {print $2}' "$RAW/account-changes-by-account.tsv" | sort | head -1)
  last=$(awk -F'\t' -v a="$acct" '$1==a {print $2}' "$RAW/account-changes-by-account.tsv" | sort | tail -1)
  ex=$(awk -F'\t' -v a="$acct" '$1==a {print $3}' "$RAW/account-changes-by-account.tsv" | tail -2 | cut -c1-160 | tr '\n' ';')
  sev="MEDIUM"; echo " $ADMINS " | tr '\n' ' ' | grep -q " $acct " && sev="HIGH"
  finding "$sev" "Impact" "Account changed during the window" "'$acct': $n change(s) between $first and $last, e.g. $ex" "raw/account-changes-by-account.tsv"
  awk -F'\t' -v a="$acct" '$1==a' "$RAW/account-changes-by-account.tsv" | tail -20 | while IFS=$'\t' read -r _ ts line; do tl "$ts" "auth" "Account change: $acct" "$(echo "$line" | cut -c1-180)"; done
done
grep -aE 'Accepted (password|publickey)' "$RAW/auth-all.log" | tail -300 | while read -r l; do tl "$(echo "$l" | awk '{print ($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1" "$2" "$3}')" "auth" "SSH logon" "$(echo "$l" | grep -oE 'Accepted .*' | cut -c1-140)"; done
for w in wtmp btmp; do HAVE last && [[ -f "$P/var/log/$w" ]] && last -Fai -f "$P/var/log/$w" 2>/dev/null | head -500 > "$RAW/last-$w.txt"; done
for hf in "$P"/root/.*_history "$P"/home/*/.*_history; do
  [[ -f $hf ]] || continue
  cp "$hf" "$RAW/history-$(echo "$(rel "$hf")" | tr '/' '_').txt"
  n=$(grep -cE "$HIST_RE" "$hf"); [[ $n -gt 0 ]] && finding "MEDIUM" "Execution" "Suspicious commands in shell history" "$(rel "$hf"): $n matching lines, e.g. $(grep -nE "$HIST_RE" "$hf" | tail -6 | cut -c1-90 | tr '\n' ';')" "raw/history-$(echo "$(rel "$hf")" | tr '/' '_').txt"
  grep -naE 'qemu-nbd|kpartx|guestmount|mount +/dev/(nbd|zd|loop|pve|mapper)|vm-[0-9]+-disk|reg(\.exe)? save|secretsdump|samdump|chntpw|hivex|pypykatz|config/(SAM|SYSTEM|SECURITY)|ntds\.dit' "$hf" | head -8 > "$RAW/.gh"
  [[ -s "$RAW/.gh" ]] && finding "HIGH" "Credential access" "Guest disk or credential extraction commands in shell history" "$(rel "$hf"): $(cut -c1-110 "$RAW/.gh" | tr '\n' ';')" "$(rel "$hf")"
  rm -f "$RAW/.gh"
done
for lf in "$P"/var/log/nginx/access.log* "$P"/var/log/apache2/access.log* "$P"/var/log/httpd/access_log* "$P"/opt/*/logs/localhost_access_log*; do
  [[ -f $lf ]] || continue
  { case "$lf" in *.gz) zcat "$lf" ;; *) cat "$lf" ;; esac; } 2>/dev/null | grep -aFf "$IOCDIR/netfixed.txt" | head -200 > "$RAW/.weblog"
  [[ -s "$RAW/.weblog" ]] && { cp "$RAW/.weblog" "$RAW/ioc-$(basename "$lf").txt"; finding "HIGH" "IOC" "Known IOC: attacker IP or domain in logs" "$(rel "$lf"): $(wc -l < "$RAW/.weblog") lines" "raw/ioc-$(basename "$lf").txt"; }
  rm -f "$RAW/.weblog"
done
[[ -f "$P/etc/hosts" ]] && grep -vE '^\s*(#|$)|localhost|ip6-' "$P/etc/hosts" | while read -r l; do
  ip=$(echo "$l" | awk '{print $1}'); nm=$(echo "$l" | awk '{print $2}')
  { ! [[ "$ip" =~ ^[0-9a-fA-F:.]+$ ]] || [[ -z "$nm" ]]; } && finding "MEDIUM" "Network" "Malformed hosts file line" "'$l' in /etc/hosts is not an address-to-name entry (usually a scripted edit that went wrong)" "/etc/hosts"
done

# Autonomous (agentic) attack behaviour on the offline volume
say "Autonomous (agentic) attack behaviour, cloud and campaign persistence"
epoch_of() { date -u -d "$1" +%s 2>/dev/null; }
logts() { awk '{ if ($1 ~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}T/) print $1; else print $1" "$2" "$3 }'; }
awk -F, 'NR>1 && $1=="account" {d=$4; for(i=5;i<=NF;i++) d=d","$i; print $2"\t"$3"\t"d}' "$IOCDIR/iocs.csv" > "$IOCDIR/account.tsv"
while IFS=: read -r u _ uid _ _ home shell; do
  while IFS=$'\t' read -r re sev desc; do
    [[ -n "$re" ]] && echo "$u" | grep -qiE "$re" || continue
    s="$sev"; extra=""; [[ "$uid" == "0" ]] && { s="HIGH"; extra=" It has UID 0, so it is a second root account."; }
    finding "$s" "Persistence" "Known attacker account name" "Account '$u' (UID $uid, shell $shell, home $home) matches the indicator '$re': $desc.$extra" "/etc/passwd"
    break
  done < "$IOCDIR/account.tsv"
done < "$P/etc/passwd"
grep -aE 'new user: name=' "$RAW/auth-all.log" | while read -r l; do
  t=$(echo "$l" | logts); n=$(echo "$l" | grep -oE 'name=[^, ]+' | head -1 | cut -d= -f2); e=$(epoch_of "$t"); [[ -n "$e" && -n "$n" ]] && echo "$e $n"
done | sort -n | uniq > "$RAW/accounts-created.txt"
awk 'NR>1 { if ($1-p > 120) g++ } {p=$1; print g+0, $1, $2}' "$RAW/accounts-created.txt" |
  awk '{c[$1]++; n[$1]=n[$1]" "$3; if (!($1 in f)) f[$1]=$2; l[$1]=$2} END {for (g in c) if (c[g]>=2) print c[g], f[g], l[g], n[g]}' | sort -rn | while read -r c t1 t2 names; do
  finding "$([[ $c -ge 3 ]] && echo HIGH || echo MEDIUM)" "Persistence" "Accounts created seconds apart" "$c accounts created within $((t2-t1)) seconds ($(date -u -d "@$t1" +%FT%TZ)): $names. People do not create accounts at this pace; scripted or AI-driven operators do." "raw/accounts-created.txt"
  tl "$(date -u -d "@$t1" +%FT%TZ)" "auth" "Burst of account creation ($c accounts)" "$names"
done
grep -aE 'Failed (password|publickey) for|Invalid user ' "$RAW/auth-all.log" | sed -nE 's/.*(Failed [a-z]+ for (invalid user )?|Invalid user )([^ ]+) from ([0-9a-fA-F.:]+).*/\4 \3/p' | sort -u > "$RAW/.spray"
awk '{c[$1]++} END {for (i in c) if (c[i]>=8) print c[i], i}' "$RAW/.spray" | sort -rn | head -20 > "$RAW/password-spraying.txt"
while read -r nu ip; do
  ok=$(awk -v i="$ip" '$3==i {print $2}' "$RAW/ssh-accepted.txt" | sort -u | tr '\n' ' ')
  if [[ -n "$ok" ]]; then finding "HIGH" "Credential access" "Password spraying followed by a successful logon" "$ip tried $nu different accounts and then logged in as $ok" "raw/password-spraying.txt"
  else finding "MEDIUM" "Credential access" "Password spraying" "$ip tried $nu different accounts" "raw/password-spraying.txt"; fi
done < "$RAW/password-spraying.txt"; rm -f "$RAW/.spray"
HISTS=$(ls "$P"/root/.*_history "$P"/home/*/.*_history 2>/dev/null); CRONS=$(ls "$P/etc/crontab" "$P"/etc/cron.d/* "$P"/var/spool/cron/* "$P"/var/spool/cron/crontabs/* 2>/dev/null)
hunt() { { [[ -n "$HISTS" ]] && grep -HnaE "$1" $HISTS; [[ -n "$CRONS" ]] && grep -HnaE "$1" $CRONS; } 2>/dev/null | sed "s|^$P||" | head -60; }
while IFS=$'\t' read -r sev cat name file re why; do
  hunt "$re" > "$RAW/$file"
  [[ -s "$RAW/$file" ]] && finding "$sev" "$cat" "$name" "$(wc -l < "$RAW/$file") lines, e.g. $(head -2 "$RAW/$file" | cut -c1-180 | sed -E 's/(xprv[1-9A-Za-z]{6})[1-9A-Za-z]+/\1.../g; s/(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]+/\1.../g' | tr '\n' ';'). $why" "raw/$file"
done <<'HUNTS'
HIGH	Credential access	Cloud instance metadata queried from a shell or job	cloud-metadata-access.txt	169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|/latest/meta-data|/computeMetadata/v1|/metadata/identity/oauth2	Metadata services hand out the instance's cloud credentials (T1552.005).
HIGH	Credential access	Secret store or cloud identity commands run	secret-store-access.txt	secretsmanager +get-secret-value|vault +(kv +get|read)|az +keyvault +secret|gcloud +secrets +versions +access|kubectl .*get +secrets?|aws +iam +create-access-key	Agentic operators go straight for secret stores once they hold a cloud key.
HIGH	Privilege escalation	Kubernetes service-account token or cluster-admin abuse	kubernetes-abuse.txt	secrets/kubernetes\.io|serviceaccount/token|create +clusterrolebinding|clusterrolebinding .*cluster-admin|kubectl .*(--privileged|hostPID)	
HIGH	Collection	Search for cryptocurrency wallets or seed phrases	wallet-hunting.txt	(grep|rg|find|locate)( .*)?(UTC--[0-9]|wallet\.dat|\.ethereum|keystore/UTC|electrum|metamask|mnemonic|seed.?phrase|xprv|bip39)	Wallet keystores, seed phrases and extended private keys were targets in recent ARTEX-linked intrusions.
HIGH	Exfiltration	Data sent to a throwaway web endpoint	exfil-endpoints.txt	webhook\.site|requestbin|pipedream\.net|interact\.sh|transfer\.sh|api\.telegram\.org/bot|discord(app)?\.com/api/webhooks|trycloudflare\.com	The FBI reports ARTEX operators posting command output to rotating webhook.site addresses.
HIGH	Command and control	LLM API called from a shell or job	llm-api-from-shell.txt	api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|api\.anthropic\.com|api\.openai\.com|openrouter\.ai|xcai\.pro	An agent planning from this host would call these APIs directly.
HUNTS
for h in "$P/root" "$P"/home/*; do
  for c in .aws/credentials .azure/msal_token_cache.json .azure/accessTokens.json .config/gcloud/application_default_credentials.json .kube/config .docker/config.json .oci/config; do [[ -f "$h/$c" ]] && echo "$h/$c"; done
done | while read -r f; do finding "INFO" "Credential access" "Cloud or cluster credential file" "$(rel "$f") (mtime $(mtime_h "$f")). Rotate these credentials: anyone who held this host could read them." "$(rel "$f")"; done
for d in $TMPDIRS "$P/opt" "$P/usr/local" "$P/var/www" "$P/usr/share/nginx" "$P/srv"; do
  [[ -d "$d" ]] && TO 120 find "$d" -xdev -maxdepth 6 -type f -name '.cache.*' 2>/dev/null
done | noself | head -100 | while read -r f; do
  [[ -x "$f" || "$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] || continue
  finding "HIGH" "Defense evasion" "Hidden .cache executable" "$(rel "$f") (sha256 $(sha256sum "$f" | cut -d' ' -f1), mtime $(mtime_h "$f"))" ""
done
for lf in "$P"/var/log/nginx/access.log* "$P"/var/log/apache2/access.log* "$P"/var/log/httpd/access_log*; do
  [[ -f $lf ]] || continue
  n=$({ case "$lf" in *.gz) zcat "$lf" ;; *) cat "$lf" ;; esac; } 2>/dev/null | grep -acE '"[^"]*([Aa]rtex|ARTEX)[^"]*"$')
  [[ ${n:-0} -gt 0 ]] && finding "HIGH" "Reconnaissance" "Attack tool user agent in web logs" "$(rel "$lf"): $n requests with an ARTEX user agent" "$(rel "$lf")"
done

# Proxmox: the cluster configuration lives in an SQLite database when the node is not running
if [[ -f "$P/var/lib/pve-cluster/config.db" ]]; then
  say "Proxmox VE node (offline cluster configuration)"
  mkdir -p "$RAW/pve-config" && offpy pve "$P/var/lib/pve-cluster/config.db" "$RAW/pve-config"
  PC="$RAW/pve-config"
  VMIDS=$(ls "$PC"/nodes/*/qemu-server/ "$PC"/nodes/*/lxc/ 2>/dev/null | grep -oE '^[0-9]+' | sort -un | tr '\n' ' ')
  vmname() { grep -hE '^(name|hostname):' "$PC"/nodes/*/qemu-server/"$1".conf "$PC"/nodes/*/lxc/"$1".conf 2>/dev/null | head -1 | awk '{print $2}'; }
  finding "INFO" "Context" "Host is a Proxmox VE hypervisor" "$(echo "$VMIDS" | wc -w) guest(s) in the cluster configuration: $(for i in $(echo "$VMIDS" | cut -d' ' -f1-15); do printf '%s(%s) ' "$i" "$(vmname "$i")"; done). Root on this host gives full access to these guests, and the cluster shares root SSH keys between nodes." "raw/pve-config"
  for f in priv/authorized_keys priv/known_hosts user.cfg priv/shadow.cfg priv/tfa.cfg priv/token.cfg domains.cfg; do
    [[ -f "$PC/$f" ]] && recent "$PC/$f" && finding "HIGH" "$([[ $f == priv/authorized_keys || $f == priv/known_hosts ]] && echo 'Lateral movement' || echo Impact)" "$([[ $f == priv/authorized_keys || $f == priv/known_hosts ]] && echo 'Proxmox cluster SSH trust changed' || echo 'Proxmox users, passwords, tokens or second factors changed')" "/etc/pve/$f changed $(mtime_h "$PC/$f")" "raw/pve-config/$f"
  done
  grep -E '^user:' "$PC/user.cfg" 2>/dev/null | awk -F: '$3=="0"{print $2}' | while read -r pu; do finding "MEDIUM" "Impact" "Proxmox user disabled" "$pu" "raw/pve-config/user.cfg"; done
  grep -lE '^hookscript:' "$PC"/nodes/*/qemu-server/*.conf "$PC"/nodes/*/lxc/*.conf 2>/dev/null | while read -r f; do finding "HIGH" "Persistence" "Guest hook script configured" "/etc/pve/${f#$PC/}: $(grep -E '^hookscript:' "$f")" "raw/pve-config"; done
  for d in "$P/mnt" "$P/media" "$P/tmp" "$P/var/tmp" "$P/root"; do [[ -d $d ]] && find "$d" -xdev -maxdepth 2 -mindepth 1 -type d 2>/dev/null; done | noself | while read -r p; do
    for n in $(basename "$p" | grep -oE '[0-9]{3,6}'); do
      [[ " $VMIDS " == *" $n "* ]] && { finding "HIGH" "Collection" "Folder named after a guest VM" "$(rel "$p") matches guest $n ($(vmname "$n")); mtime $(mtime_h "$p")" "raw/pve-config"; tl "$(mtime_h "$p")" "filesystem" "Folder named after guest $n" "$(rel "$p")"; }
    done
  done
fi
fi

# =============================================================================
if [[ $OSKIND == windows ]]; then
W="$ROOT/Windows"; [[ -d "$W" ]] || W="$ROOT/WINDOWS"
ci() { find "$1" -maxdepth 1 -iname "$2" 2>/dev/null | head -1; }   # case-insensitive child lookup
CFG=$(ci "$W/System32" config); CFG="${CFG:-$W/System32/config}"
SYSTEM=$(ci "$CFG" SYSTEM); SOFTWARE=$(ci "$CFG" SOFTWARE); SAM=$(ci "$CFG" SAM)
if [[ -n "$PY" && -n "$SYSTEM" ]]; then
  cn=$(offpy hive "$SYSTEM" 'ControlSet001\Control\ComputerName\ComputerName' v | sed -n 's/.*"ComputerName": {"type": [0-9]*, "value": "\([^"]*\)".*/\1/p')
  [[ -n "$cn" && "$HOST" == "offline" ]] && echo "Computer name (registry): $cn" >> "$RAW/system.txt"
fi
say "Windows volume: accounts, autoruns, tasks, files, event logs"
if [[ -n "$PY" && -n "$SAM" ]]; then
  offpy sam "$SAM" > "$RAW/sam-accounts.json"
  "$PY" - "$RAW/sam-accounts.json" "$(date -u -d "@$SINCE" +%FT%TZ)" >> "$F" <<'EOF'
import json, sys, csv
users = json.load(open(sys.argv[1])); since = sys.argv[2]
w = csv.writer(sys.stdout, quoting=csv.QUOTE_ALL)
for u in users:
    admin = u["rid"] == 500
    if u.get("pwd_last_set", "") >= since:
        w.writerow(["HIGH" if admin else "MEDIUM", "Impact", "Administrator password changed during the incident window" if admin else "Account changed during the window",
                    "'%s' (RID %d): password set %s, last logon %s" % (u["name"], u["rid"], u.get("pwd_last_set"), u.get("last_logon")), "raw/sam-accounts.json"])
    if u.get("locked"):
        w.writerow(["HIGH", "Impact", "Administrator account locked" if admin else "Account changed during the window", "'%s' (RID %d) is locked out (%s failed logons, last failure %s)" % (u["name"], u["rid"], u.get("failed_count"), u.get("last_failed")), "raw/sam-accounts.json"])
    if u.get("key_ts", "") >= since and u["rid"] >= 1000:
        w.writerow(["MEDIUM", "Accounts", "User account created", "'%s' (RID %d) account record changed or created %s" % (u["name"], u["rid"], u["key_ts"]), "raw/sam-accounts.json"])
EOF
fi
if [[ -n "$PY" && -n "$SYSTEM" ]]; then
  offpy hive "$SYSTEM" 'ControlSet001\Services' > "$RAW/services.json"
  "$PY" - "$RAW/services.json" "$(date -u -d "@$SINCE" +%FT%TZ)" >> "$F" <<'EOF'
import json, sys, csv, re
svcs = json.load(open(sys.argv[1]) or "[]") or []; since = sys.argv[2]
w = csv.writer(sys.stdout, quoting=csv.QUOTE_ALL)
uw = re.compile(r"(?i)\\(users|programdata|windows\\temp|temp|perflogs|appdata|public)\\|\\\$recycle")
for s in svcs:
    ip = str(s["values"].get("ImagePath", {}).get("value", ""))
    if not ip:
        continue
    if uw.search(ip) or re.search(r"(?i)powershell|cmd(\.exe)? /c|mshta|rundll32 .*,|regsvr32|\\\\[0-9]", ip):
        w.writerow(["HIGH", "Persistence", "Service runs from user-writable path or script host", "%s: %s (key written %s)" % (s["name"], ip, s["ts"]), "raw/services.json"])
    elif s["ts"] >= since and s["values"].get("Start", {}).get("value") in (2, 3):
        w.writerow(["MEDIUM", "Persistence", "Service created or changed within window", "%s: %s (key written %s)" % (s["name"], ip, s["ts"]), "raw/services.json"])
EOF
fi
if [[ -n "$PY" ]]; then
  for hv in "$SOFTWARE" "$ROOT"/Users/*/NTUSER.DAT "$ROOT"/Users/*/ntuser.dat; do
    [[ -f "$hv" ]] || continue
    for k in 'Microsoft\Windows\CurrentVersion\Run' 'Microsoft\Windows\CurrentVersion\RunOnce' 'Software\Microsoft\Windows\CurrentVersion\Run' 'Software\Microsoft\Windows\CurrentVersion\RunOnce' 'Microsoft\Windows NT\CurrentVersion\Winlogon'; do
      offpy hive "$hv" "$k" v 2>/dev/null
    done | grep -v '^null$' | sed "s#^#$(rel "$hv")\t#" >> "$RAW/autoruns.tsv"
  done
  "$PY" - "$RAW/autoruns.tsv" >> "$F" <<'EOF'
import json, sys, csv, re
w = csv.writer(sys.stdout, quoting=csv.QUOTE_ALL)
for line in open(sys.argv[1], errors="replace"):
    hv, _, js = line.rstrip("\n").partition("\t")
    try:
        o = json.loads(js)
    except Exception:
        continue
    for name, v in o["values"].items():
        val = str(v.get("value"))
        if o["key"].endswith("Winlogon"):
            if name in ("Userinit", "Shell") and not re.fullmatch(r"(?i)(C:\\Windows\\system32\\userinit\.exe,?|explorer\.exe)", val.strip()):
                w.writerow(["HIGH", "Persistence", "Winlogon Userinit or Shell modified", "%s %s = %s" % (hv, name, val), "raw/autoruns.tsv"])
            continue
        sev = "HIGH" if re.search(r"(?i)\\(users|programdata|temp|public|appdata)\\|powershell|mshta|rundll32|regsvr32|wscript|cscript|cmd(\.exe)? /c", val) else "LOW"
        masq = re.search(r"(?i)(svchost|lsass|csrss|services|winlogon|explorer|smss|spoolsv|dllhost|conhost|taskhost\w*)\.exe", val)
        if masq and not re.search(r"(?i)^\"?(%systemroot%|%windir%|c:\\windows)(\\system32|\\syswow64)?\\" + masq.group(1) + r"\.exe", val.strip()):
            w.writerow(["HIGH", "Persistence", "Run key starts a program named like a Windows system binary from the wrong folder", "%s %s\\%s = %s (key written %s)" % (hv, o["key"], name, val, o["ts"]), "raw/autoruns.tsv"])
            continue
        w.writerow([sev, "Persistence", "Run key entry" if sev == "LOW" else "Run key runs from user-writable path or script host", "%s %s\\%s = %s (key written %s)" % (hv, o["key"], name, val, o["ts"]), "raw/autoruns.tsv"])
EOF
fi
TASKS=$(ci "$W/System32" Tasks)
if [[ -d "$TASKS" ]]; then
  find "$TASKS" -type f 2>/dev/null | while read -r t; do
    cmd=$(iconv -f UTF-16 -t UTF-8 "$t" 2>/dev/null | grep -oE '<(Command|Arguments)>[^<]*' | sed 's/<[A-Za-z]*>//' | tr '\n' ' ')
    [[ -z "$cmd" ]] && cmd=$(grep -aoE '<(Command|Arguments)>[^<]*' "$t" | sed 's/<[A-Za-z]*>//' | tr '\n' ' ')
    echo "$(mtime_h "$t")|$(rel "$t")|$cmd" >> "$RAW/scheduled-tasks.txt"
    if echo "$cmd" | grep -qiE '\\(users|programdata|temp|public|appdata)\\|powershell.*(-enc|-e |hidden|downloadstring|iex)|mshta|rundll32|regsvr32|certutil|bitsadmin'; then
      finding "HIGH" "Persistence" "Scheduled task runs from user-writable path or script host" "$(rel "$t"): $cmd (file time $(mtime_h "$t"))" "raw/scheduled-tasks.txt"
      tl "$(mtime_h "$t")" "filesystem" "Suspicious scheduled task" "$(rel "$t")"
    elif recent "$t"; then
      finding "MEDIUM" "Persistence" "Scheduled task created or changed within window" "$(rel "$t"): $cmd" "raw/scheduled-tasks.txt"
    fi
  done
fi
for sd in "$ROOT"/ProgramData/Microsoft/Windows/Start\ Menu/Programs/Startup "$ROOT"/Users/*/AppData/Roaming/Microsoft/Windows/Start\ Menu/Programs/Startup; do
  [[ -d "$sd" ]] && find "$sd" -type f ! -iname desktop.ini 2>/dev/null | while read -r s; do finding "MEDIUM" "Persistence" "Startup folder item" "$(rel "$s") (mtime $(mtime_h "$s"))" ""; done
done
: > "$RAW/temp-executables.txt"
for d in "$ROOT/ProgramData" "$ROOT/Users" "$W/Temp" "$ROOT/PerfLogs" "$ROOT/inetpub" "$ROOT/Temp"; do
  [[ -d "$d" ]] || continue
  find "$d" -xdev -type f -size -100M \( -iname '*.exe' -o -iname '*.dll' -o -iname '*.ps1' -o -iname '*.bat' -o -iname '*.cmd' -o -iname '*.vbs' -o -iname '*.js' -o -iname '*.hta' -o -iname '*.scr' -o -iname '*.aspx' -o -iname '*.ashx' -o -iname '*.jsp' -o -iname '*.php' \) -newermt "@$SINCE" 2>/dev/null |
    noself | grep -viE '/(WindowsApps|Microsoft/(Windows Defender|Edge|EdgeUpdate|OneDrive|Teams)|Package Cache|assembly|WinSxS)/' | head -400 | while read -r f; do
    h=$(sha256sum "$f" | cut -d' ' -f1); echo "$(mtime_h "$f")|$(rel "$f")|$h" >> "$RAW/temp-executables.txt"
    finding "MEDIUM" "Files" "Executable or script created in user-writable folder within window" "$(rel "$f") sha256=$h mtime=$(mtime_h "$f")" "raw/temp-executables.txt"
    tl "$(mtime_h "$f")" "filesystem" "New executable or script" "$(rel "$f")"
  done
done
PF=$(ci "$W" Prefetch)
[[ -d "$PF" ]] && ls -l --time-style=+%FT%TZ "$PF" 2>/dev/null > "$RAW/prefetch-list.txt"
if [[ -s "$IOCDIR/name.re" ]]; then
  TO 1800 find "$ROOT" -xdev -print 2>/dev/null | noself | grep -aiE -f "$IOCDIR/name.re" | head -2000 > "$RAW/ioc-name-hits.txt"
  head -300 "$RAW/ioc-name-hits.txt" | while read -r f; do
    is_self "$f" && continue
    pat=""; r=$(rel "$f"); while read -r re; do echo "$r" | grep -qiE "$re" && { pat="$re"; break; }; done < "$IOCDIR/name.re"
    [[ -n "$pat" ]] && finding "$(ioc_sev "$pat")" "IOC" "Known IOC: suspicious file or path name" "$r (mtime $(mtime_h "$f")) matches: $(ioc_desc "$pat")" "raw/ioc-name-hits.txt"
  done
fi
if [[ -s "$IOCDIR/sha256.txt" ]]; then
  cut -d'|' -f3 "$RAW/temp-executables.txt" | grep -Ff "$IOCDIR/sha256.txt" | while read -r h; do
    f=$(grep "|$h$" "$RAW/temp-executables.txt" | head -1 | cut -d'|' -f2)
    finding "HIGH" "IOC" "Known IOC: malicious file hash" "$f sha256=$h matches: $(ioc_desc "$h")" "raw/temp-executables.txt"; done
fi
EVD=$(ci "$W/System32/winevt" Logs)
if [[ -d "$EVD" ]]; then
  mkdir -p "$RAW/evtx"
  for n in Security System 'Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational' 'Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational' \
           'Microsoft-Windows-Sysmon%4Operational' 'Microsoft-Windows-PowerShell%4Operational' 'Windows PowerShell' 'Microsoft-Windows-WinRM%4Operational' \
           'Microsoft-Windows-TaskScheduler%4Operational' 'Microsoft-Windows-Windows Defender%4Operational'; do
    s=$(find "$EVD" -maxdepth 1 -iname "$n.evtx" | head -1); [[ -f "$s" ]] && cp -p "$s" "$RAW/evtx/"
  done
  sz=$(du -sm "$RAW/evtx" | cut -f1)
  finding "INFO" "Coverage" "Event logs copied for HCAT Hub" "$(ls "$RAW/evtx" | wc -l) logs ($sz MB) in raw/evtx. Load the archive into HCAT Hub (with python-evtx) for logons, account changes, services and tasks." "raw/evtx"
  if [[ -n "$PY" ]] && "$PY" -c 'import Evtx' 2>/dev/null; then
    offpy evtx "$RAW/evtx/Security.evtx" 1102,4720,4722,4723,4724,4725,4726,4738,4740,4781,4732,4728,4756 "$(date -u -d "@$SINCE" +%FT%TZ)" > "$RAW/security-key-events.jsonl" 2>/dev/null
    grep -c '"id": "1102"' "$RAW/security-key-events.jsonl" | { read -r n; [[ $n -gt 0 ]] && finding "HIGH" "Defense evasion" "Security log cleared" "$n event(s) 1102" "raw/security-key-events.jsonl"; }
    grep -E '"id": "(4724|4725|4740|4781|4726)"' "$RAW/security-key-events.jsonl" | head -60 | while read -r l; do
      finding "HIGH" "Impact" "Account changed during the window" "$(echo "$l" | cut -c1-260)" "raw/security-key-events.jsonl"; done
  fi
fi
fi

# -----------------------------------------------------------------------------
rm -f "$OUT/.hca_offline.py"
cp "$F" "$RAW/findings-base.csv"
cp "$IOCDIR/iocs.csv" "$RAW/iocs-used.csv" 2>/dev/null
H=$(grep -c '^"HIGH"' "$F"); M=$(grep -c '^"MEDIUM"' "$F"); L=$(grep -c '^"LOW"' "$F"); I=$(grep -c '^"INFO"' "$F")
NIOC=$(grep -c '"Known IOC' "$F")
VERDICT="No strong indicators of compromise found"; [[ $M -gt 0 ]] && VERDICT="Suspicious activity: analyst review required"
[[ $H -gt 0 ]] && VERDICT="Compromise indicators found: treat as an active incident"
[[ $NIOC -gt 0 ]] && VERDICT="Known attacker indicators found: treat as compromised"

PY=$(command -v python3 || command -v python || command -v python2)
cat > "$OUT/.hca_report.py" <<'HCA_PY'
# -*- coding: utf-8 -*-
# HCA report generator: findings + knowledge base -> CSV, HTML, PDF, TXT.
# Pure standard library, Python 2.7 and 3.x. Usage: report.py <output_dir> <version>
from __future__ import print_function, division
import csv, io, json, os, re, sys, datetime

PY2 = sys.version_info[0] == 2
OUT = sys.argv[1]
VERSION = sys.argv[2] if len(sys.argv) > 2 else "2.1"
KB = json.loads(r'''{"checks": {"Known IOC: malicious file hash": {"tactic": "Execution", "technique": "T1204 / T1587.001", "why": "The file's SHA-256 exactly matches a binary recovered from a confirmed intrusion. A hash match is the strongest single indicator in this report: the attacker's own tool is on this host.", "action": "Do not run or delete the file. Isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host. Block the hash in EDR/AV across the estate.", "basis": "IOC match"}, "Known IOC: suspicious file or path name": {"tactic": "Execution", "technique": "T1036 / T1105", "why": "The path matches naming used by the same attacker (campaign marker, implant, staging folder or tool name). Names can collide by chance, so confirm with the file content or hash, but these names were chosen by the operator and are rarely found on clean systems.", "action": "Hash the file and compare with the IOC list, check its timestamps against the timeline, and isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "IOC match"}, "Known IOC: many name matches": {"tactic": "Execution", "technique": "T1105", "why": "A large number of paths match campaign naming, which points to an extensive foothold or a large staging area.", "action": "Review the full list in the evidence file and treat the host as compromised. Preserve the host (do not reboot, wipe or clean it yet), collect memory and disk images if possible, and escalate to the incident response team.", "basis": "IOC match"}, "Known IOC: indicator string in file": {"tactic": "Command and control", "technique": "T1071 / T1098.004", "why": "The file contains a string unique to this attacker: a C2 domain, an implant name, an auth key, an operator identity, an SSH key or a web shell password hash. Configuration files, keys and scripts holding these strings show the attacker's work on this host.", "action": "Preserve the file, identify which program or service uses it, remove access the string grants (for example an SSH key or Tailscale key) only after evidence capture, and assume every credential used on or stored on this host is compromised: reset passwords, keys and tokens from a clean machine.", "basis": "IOC match"}, "Known IOC: connection to attacker infrastructure": {"tactic": "Command and control", "technique": "T1071 / T1572", "why": "A live network connection goes to an address used by the attacker. This means an implant or operator session is active now.", "action": "Isolate the host immediately but keep it running for memory capture. Block the address at the perimeter and search firewall and NetFlow logs for other hosts talking to it.", "basis": "IOC match"}, "Known IOC: attacker IP or domain in logs": {"tactic": "Initial access", "technique": "T1190 / T1078", "why": "Log entries show contact with attacker infrastructure. Depending on the log this is exploitation, logons, C2 traffic or name lookups. The first entry gives an early point on the intrusion timeline.", "action": "Read the matching lines (evidence file) to see what the attacker did, record the first and last times, block the addresses and check the same logs on other servers.", "basis": "IOC match"}, "Known IOC: attacker IP, domain or URI in logs": {"tactic": "Initial access", "technique": "T1190 / T1071", "why": "Web, firewall or HTTP error logs show requests from attacker addresses or to C2 or web shell URIs.", "action": "Review the matching lines, identify the targeted pages and files, and block the addresses. Check whether the requests succeeded (status 200).", "basis": "IOC match"}, "Known IOC: activity from attacker address range": {"tactic": "Initial access", "technique": "T1190", "why": "Requests or logons came from inside a network range the attacker has used. Other addresses in the same block are likely under the same control.", "action": "Block the whole range at the perimeter and review all activity from it.", "basis": "IOC match"}, "Known IOC: C2 or web shell URI in web logs": {"tactic": "Command and control", "technique": "T1071.001 / T1505.003", "why": "Requests hit URIs used by this attacker's implants or web shells. If clients are internal, this server is being used to relay C2 for other infected machines.", "action": "List the client addresses in the evidence file and examine each of them; block the URIs at the web server or WAF after evidence capture.", "basis": "IOC match"}, "Known IOC: attacker domain in name resolution files": {"tactic": "Command and control", "technique": "T1565.001", "why": "The hosts file or resolver configuration references attacker infrastructure.", "action": "Preserve and then correct the file, and look for the process that changed it.", "basis": "IOC match"}, "Known IOC: attacker domain resolved by this host": {"tactic": "Command and control", "technique": "T1071.004", "why": "This host has recently looked up an attacker C2 domain, so something on it tried to reach the C2 server.", "action": "Find the process responsible (EDR, Sysmon event 22 or packet capture) and isolate the host.", "basis": "IOC match"}, "Known IOC: operator account": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent on this host is signed in with an account seen operating against other compromised servers. The attacker has used this host interactively.", "action": "Preserve the agent's session transcripts as evidence, isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host. Report the account misuse to the AI provider.", "basis": "IOC match"}, "Known IOC: logon activity from attacker address": {"tactic": "Initial access", "technique": "T1078 / T1110", "why": "Successful or failed logons came from an attacker address.", "action": "Disable or reset the targeted accounts and review what the session did.", "basis": "IOC match"}, "Known IOC: malicious scheduled task name": {"tactic": "Persistence", "technique": "T1053.005", "why": "A scheduled task uses the attacker's naming. These tasks ran network sweeps and started the tunnel implant as SYSTEM.", "action": "Export the task XML as evidence, then disable it, and review what its target script did.", "basis": "IOC match"}, "Known IOC: malicious service name": {"tactic": "Lateral movement", "technique": "T1569.002 / T1021.002", "why": "A service name matches services created by the attacker's remote execution tool.", "action": "Collect the 7045 events and see what commands ran; reset the credentials used to create them.", "basis": "IOC match"}, "Administrator account locked": {"tactic": "Impact", "technique": "T1531", "why": "A locked password on an administrator account stops its owner logging in. Intruders lock or change administrator accounts to keep responders out.", "action": "From the console or a rescue boot, image the disk first, then unlock the account and reset its password; find who locked it in raw/account-admin-actions.txt.", "basis": "Behaviour"}, "Administrator account has no login shell": {"tactic": "Impact", "technique": "T1531", "why": "Setting an administrator's shell to nologin or false blocks every interactive login for that account.", "action": "Restore the shell from a clean record after evidence capture and find who changed /etc/passwd.", "basis": "Behaviour"}, "Administrator account expired": {"tactic": "Impact", "technique": "T1531", "why": "An expiry date in the past blocks all logins for the account.", "action": "Reset the expiry with chage after evidence capture and find who changed it.", "basis": "Behaviour"}, "Administrator password changed during the incident window": {"tactic": "Impact", "technique": "T1531 / T1098", "why": "An administrator password changed during the incident period, unless its owner did it, means the account has been taken over and its owner locked out.", "action": "Confirm with the owner. If not authorised, treat the account as compromised, reset it from the console after imaging, and reset the same password wherever it was reused.", "basis": "Behaviour"}, "Account changed during the window": {"tactic": "Impact", "technique": "T1531 / T1098", "why": "Password resets, renames, disables, lockouts or group removals during the incident period are how intruders take over accounts and keep administrators out. The logins just before each change show which session made it.", "action": "Check each change with its owner; for unauthorised ones, block the session's source, reset the account from a clean machine and look for the same actor on other hosts.", "basis": "Behaviour"}, "/etc/nologin present: all non-root logins refused": {"tactic": "Impact", "technique": "T1531", "why": "While /etc/nologin exists, PAM refuses every login except root.", "action": "Preserve the file contents and timestamps, then remove it from the console.", "basis": "Behaviour"}, "SSH server configuration changed during the window": {"tactic": "Impact", "technique": "T1531 / T1556", "why": "Changes to sshd configuration, especially AllowUsers, AllowGroups or DenyUsers, can lock administrators out or open a backdoor.", "action": "Compare with the package default or configuration management, preserve the file, then restore it.", "basis": "Behaviour"}, "Login denial rules added": {"tactic": "Impact", "technique": "T1531", "why": "Deny rules in /etc/security/access.conf block named users or sources from logging in.", "action": "Preserve the file and remove rules that were not authorised.", "basis": "Behaviour"}, "Failed-logon lock recorded for administrator": {"tactic": "Impact", "technique": "T1110 / T1531", "why": "pam_faillock counts failures; enough of them lock the account, whether from guessing or deliberate lockout.", "action": "Review the sources of the failures and reset with faillock --reset after evidence capture.", "basis": "Behaviour"}, "Console login disabled": {"tactic": "Impact", "technique": "T1531", "why": "Masking the console getty stops local and out-of-band console logins, which blocks recovery.", "action": "Unmask the unit from a rescue boot after evidence capture.", "basis": "Behaviour"}, "Boot loader password set during the window": {"tactic": "Impact", "technique": "T1531 / T1542", "why": "A new GRUB password stops administrators editing boot entries to recover the system.", "action": "Boot rescue media, image the disk, then restore the boot configuration.", "basis": "Behaviour"}, "Administrator SSH keys changed during the window": {"tactic": "Persistence", "technique": "T1098.004", "why": "New or replaced keys for administrator accounts give the intruder direct logins and can push out the legitimate keys.", "action": "Compare every key with the owners' records; preserve and remove unknown keys after evidence capture.", "basis": "Behaviour"}, "Host is a Proxmox VE hypervisor": {"tactic": "Context", "technique": "", "why": "Root on a hypervisor gives full access to every guest's disks and memory, and Proxmox clusters share root SSH keys between nodes.", "action": "Treat all guests and cluster nodes as in scope.", "basis": "Context"}, "Host is a Hyper-V hypervisor": {"tactic": "Context", "technique": "", "why": "Administrator rights on a Hyper-V host give full access to every guest's disks and memory.", "action": "Treat all guests as in scope.", "basis": "Context"}, "Guest VM disk mounted on the hypervisor": {"tactic": "Credential access", "technique": "T1006 / T1003.002", "why": "Mounting a guest's disk on the host reads its files directly, bypassing the guest's security: attackers take Windows registry hives (SAM, SYSTEM, SECURITY), NTDS.dit or /etc/shadow this way.", "action": "Record the mount, image the mounted volume, unmount only after capture, and treat every credential in that guest as stolen (local accounts, cached domain logons, service accounts; reset krbtgt twice for a domain controller).", "basis": "Behaviour"}, "Guest disk attached as a loop or mapped device": {"tactic": "Credential access", "technique": "T1006", "why": "A guest disk attached as a loop, nbd or device-mapper device on the host is being read outside the guest.", "action": "Capture the mapping and the process holding it, then treat the guest's credentials as stolen.", "basis": "Behaviour"}, "Guest virtual disk mounted on the host": {"tactic": "Credential access", "technique": "T1006 / T1003.002", "why": "A guest's VHD or VHDX attached on the host gives direct access to its registry hives and NTDS.dit.", "action": "Record the attachment, image it, then treat the guest's credentials as stolen.", "basis": "Behaviour"}, "qemu-nbd exporting a disk": {"tactic": "Credential access", "technique": "T1006", "why": "qemu-nbd exposes a guest disk image as a block device so it can be mounted on the host.", "action": "Capture the command line and the device, then treat the guest's credentials as stolen.", "basis": "Behaviour"}, "Folder named after a guest VM": {"tactic": "Collection", "technique": "T1006 / T1074.001", "why": "A folder whose name contains a guest ID is typical of a mount point or staging area for that guest's disk.", "action": "Check whether it is or was a mount point (findmnt, shell history), image its contents and review the guest.", "basis": "Behaviour"}, "Guest disk or credential extraction commands in shell history": {"tactic": "Credential access", "technique": "T1003 / T1006", "why": "The shell history shows guest disks being opened or credential stores (SAM, SYSTEM, NTDS.dit) being copied or parsed.", "action": "Preserve the history; list every guest involved and reset their credentials from a clean machine.", "basis": "Behaviour"}, "Proxmox cluster SSH trust changed": {"tactic": "Lateral movement", "technique": "T1098.004 / T1021.004", "why": "Keys in /etc/pve/priv/authorized_keys give root on every node of the cluster.", "action": "Compare with the node keys, preserve the file, then remove unknown keys and run pvecm updatecerts after containment.", "basis": "Behaviour"}, "Proxmox users, passwords, tokens or second factors changed": {"tactic": "Impact", "technique": "T1531 / T1098", "why": "Changes to Proxmox user, password, token or second-factor files can lock administrators out of the web interface or add attacker access.", "action": "Review the users, tokens and second factors with pveum and the files' history; remove unknown entries after evidence capture.", "basis": "Behaviour"}, "Proxmox user disabled": {"tactic": "Impact", "technique": "T1531", "why": "A disabled Proxmox user cannot log in to the web interface or API.", "action": "Confirm with the owner; re-enable only after the account is secured.", "basis": "Behaviour"}, "Guest hook script configured": {"tactic": "Persistence", "technique": "T1053 / T1543", "why": "A hookscript runs as root on the host every time the guest starts or stops.", "action": "Preserve and review the script; remove it if not authorised.", "basis": "Behaviour"}, "Guest configurations changed during the window": {"tactic": "Persistence", "technique": "T1578", "why": "Guest configuration changes can add disks, change boot media, add hook scripts or expose consoles.", "action": "Compare each changed file with backups or the task log.", "basis": "Behaviour"}, "Guest backups created during the window": {"tactic": "Collection", "technique": "T1005 / T1537", "why": "A full guest backup is an easy way to take a server's entire disk.", "action": "Check each backup against the scheduled jobs; look for copies leaving the network.", "basis": "Behaviour"}, "Administrator account disabled": {"tactic": "Impact", "technique": "T1531", "why": "A disabled administrator account cannot log in.", "action": "Confirm with the owner; check the 4725 event for who disabled it.", "basis": "Behaviour"}, "Administrators denied logon by user rights": {"tactic": "Impact", "technique": "T1531 / T1484", "why": "Deny-logon user rights that include administrators block console or RDP access.", "action": "Find the GPO or local policy that sets it and restore the setting after evidence capture.", "basis": "Behaviour"}, "Deny-logon user right configured": {"tactic": "Context", "technique": "T1531", "why": "A deny-logon right is configured; confirm it is intended.", "action": "Review the listed accounts.", "basis": "Configuration"}, "Run key starts a program named like a Windows system binary from the wrong folder": {"tactic": "Persistence", "technique": "T1547.001 / T1036.005", "why": "Malware names itself svchost.exe, lsass.exe or similar and starts from a Run key in a folder where the real binary never lives.", "action": "Hash and preserve the file, then remove the Run value after evidence capture.", "basis": "Behaviour"}, "Run key runs from user-writable path or script host": {"tactic": "Persistence", "technique": "T1547.001", "why": "A Run key starts a program from a user-writable folder or through a script host, a common persistence method.", "action": "Preserve and examine the target, then remove the value after evidence capture.", "basis": "Behaviour"}, "Run key entry": {"tactic": "Context", "technique": "T1547.001", "why": "Listed for review: programs started at logon.", "action": "Confirm each entry is expected.", "basis": "Context"}, "Service runs from user-writable path or script host": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service starting from a user-writable folder or through a script host is a common persistence and lateral movement method.", "action": "Preserve the target and the service key; disable after evidence capture.", "basis": "Behaviour"}, "Service created or changed within window": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service key was written during the incident window.", "action": "Confirm the service against change records.", "basis": "Behaviour"}, "Scheduled task runs from user-writable path or script host": {"tactic": "Persistence", "technique": "T1053.005", "why": "The task runs a script host or a program from a user-writable folder.", "action": "Export the task file as evidence and review what it runs.", "basis": "Behaviour"}, "Scheduled task created or changed within window": {"tactic": "Persistence", "technique": "T1053.005", "why": "A scheduled task file changed during the incident window.", "action": "Confirm it against change records.", "basis": "Behaviour"}, "Startup folder item": {"tactic": "Persistence", "technique": "T1547.001", "why": "Files in Startup folders run at logon.", "action": "Confirm each item.", "basis": "Behaviour"}, "Executable or script created in user-writable folder within window": {"tactic": "Execution", "technique": "T1105", "why": "New programs and scripts in ProgramData, user profiles or Temp during the window are typical of tools dropped by an intruder.", "action": "Hash each file, check it against the IOC list and HCAT Hub file analysis.", "basis": "Behaviour"}, "Winlogon Userinit or Shell modified": {"tactic": "Persistence", "technique": "T1547.004", "why": "Changing Winlogon Userinit or Shell runs a program at every logon.", "action": "Preserve the hive and restore the default value after evidence capture.", "basis": "Behaviour"}, "Offline examination": {"tactic": "Context", "technique": "", "why": "The system was examined from rescue media, so running processes, network connections and memory are out of scope.", "action": "Combine with network data in HCAT Hub.", "basis": "Context"}, "Event logs copied for HCAT Hub": {"tactic": "Context", "technique": "", "why": "Windows event logs were copied for analysis in HCAT Hub.", "action": "Ingest the archive into HCAT Hub with python-evtx installed.", "basis": "Context"}, "System binary differs from its package": {"tactic": "Defense evasion", "technique": "T1554 / T1014", "why": "A binary in a system folder does not match the checksum its package installed. Trojaned sshd, sudo, ps, ls or PAM modules capture passwords and hide the intruder.", "action": "Preserve the file for analysis and reinstall the package from trusted media when rebuilding.", "basis": "Behaviour"}, "ld.so.preload in use": {"tactic": "Defense evasion", "technique": "T1574.006 / T1014", "why": "Libraries in /etc/ld.so.preload load into every program, which userland rootkits use to hide files, processes and connections.", "action": "Preserve the library; examine the system only from rescue media until it is rebuilt.", "basis": "Behaviour"}, "systemd unit runs from temporary or hidden path": {"tactic": "Persistence", "technique": "T1543.002", "why": "A service that starts a program from /tmp, /dev/shm or a hidden folder is a typical implant launcher.", "action": "Preserve the unit and its target; disable after evidence capture.", "basis": "Behaviour"}, "Malformed hosts file line": {"tactic": "Defense evasion", "technique": "T1565.001", "why": "Lines in /etc/hosts that are not address-to-name entries usually come from a scripted edit that went wrong, which points to automated changes to name resolution.", "action": "Find who edited /etc/hosts and when; compare with a known-good copy.", "basis": "Behaviour"}, "Kernel tainted by unexplained out-of-tree or unsigned module": {"tactic": "Defense evasion", "technique": "T1014 / T1547.006", "why": "An out-of-tree or unsigned module that is not a recognised vendor driver may be a rootkit.", "action": "Identify the module file and its package; if it has none, image memory and disk before unloading anything.", "basis": "Behaviour"}, "Kernel taint explained by installed vendor modules": {"tactic": "Context", "technique": "", "why": "The kernel is tainted only by package-owned vendor modules such as ZFS or NVIDIA drivers, which is normal.", "action": "No action unless other findings point at the kernel.", "basis": "Context"}, "Suspicious script in temporary directory": {"tactic": "Execution", "technique": "T1059.004", "why": "A script in a temp folder contains download, decode or shell patterns.", "action": "Preserve and review the script.", "basis": "Behaviour"}, "Extra UID 0 account": {"tactic": "Persistence", "technique": "T1136.001 / T1078.003", "why": "Any account with UID 0 is root. Attackers add a second root account (often with an innocent name such as 'netops') so they keep root access even if the real root password is changed.", "action": "Record the entry, then remove or lock the account after evidence capture. Rotate root and all local passwords.", "basis": "Behaviour"}, "Duplicate UID": {"tactic": "Persistence", "technique": "T1136.001", "why": "Two names sharing a UID share all permissions; this is a way to hide an extra privileged identity.", "action": "Identify which account was added and when.", "basis": "Behaviour"}, "Account with empty password": {"tactic": "Credential access", "technique": "T1078", "why": "An account that accepts an empty password lets anyone log in.", "action": "Lock the account or set a strong password, then check its logon history.", "basis": "Configuration"}, "Password changed within window": {"tactic": "Persistence", "technique": "T1098", "why": "A password change during the incident period may be the attacker taking over an account.", "action": "Confirm with the account owner or change records.", "basis": "Behaviour"}, "Account database modified": {"tactic": "Persistence", "technique": "T1136", "why": "The account database changed during the window. Combined with other findings this may be the moment an account was added or altered.", "action": "Compare with a backup or known-good copy to see what changed.", "basis": "Behaviour"}, "System account with login shell": {"tactic": "Exposure / posture", "technique": "T1078.003", "why": "Service or system accounts with an interactive shell can be used for logins if their password or key is set.", "action": "Set the shell to nologin unless it is required.", "basis": "Configuration"}, "Members of root-equivalent group*": {"tactic": "Privilege escalation", "technique": "T1078.003", "why": "Members of docker, lxd or disk groups can become root.", "action": "Remove members who do not need it.", "basis": "Configuration"}, "Passwordless sudo rule": {"tactic": "Privilege escalation", "technique": "T1548.003", "why": "Passwordless sudo lets anyone who controls that account become root without a password.", "action": "Limit NOPASSWD rules to specific commands and named administrators.", "basis": "Configuration"}, "sudoers changed within window": {"tactic": "Privilege escalation", "technique": "T1548.003", "why": "sudoers changed during the incident period. Attackers add files such as /etc/sudoers.d/zz-* granting web accounts full root.", "action": "Review the change, remove unauthorised rules after evidence capture.", "basis": "Behaviour"}, "Service account has sudo rights": {"tactic": "Privilege escalation", "technique": "T1548.003", "why": "A web or database account (www-data, tomcat, geoserver, postgres) has sudo. Any web shell running under that account becomes root instantly. This exact backdoor was used in the reference intrusions.", "action": "Remove the rule after evidence capture and review everything that account ran.", "basis": "Behaviour"}, "SSH authorized_keys changed within window": {"tactic": "Persistence", "technique": "T1098.004", "why": "A new or changed SSH key gives the attacker password-less return access even after passwords are reset.", "action": "Compare keys with the owner's known keys; remove unknown keys after capture and search other hosts for the same key.", "basis": "Behaviour"}, "SSH key with forced options": {"tactic": "Persistence", "technique": "T1098.004", "why": "Keys with command= or permitopen= options can hide tunnels or restricted backdoors.", "action": "Review each option and confirm it is intended.", "basis": "Behaviour"}, "root has SSH keys": {"tactic": "Persistence", "technique": "T1098.004", "why": "Direct root SSH keys bypass individual accountability and are a common backdoor location.", "action": "Confirm each key belongs to an approved administrator.", "basis": "Configuration"}, "SSH key on service account": {"tactic": "Persistence", "technique": "T1098.004", "why": "Service accounts rarely need SSH keys. Attackers add keys to postgres, tomcat or www-data homes because defenders seldom look there.", "action": "Remove unknown keys after capture and check SSH logs for logins as that account.", "basis": "Behaviour"}, "Service account with password and login shell": {"tactic": "Persistence", "technique": "T1078.003", "why": "A service account that can log in with a password is an easy foothold for spraying and reuse.", "action": "Lock the password and set a nologin shell.", "basis": "Configuration"}, "SSH allows root password login": {"tactic": "Exposure / posture", "technique": "T1110", "why": "Root password logins are a brute force target.", "action": "Set PermitRootLogin prohibit-password or no.", "basis": "Configuration"}, "Non-default SSH key source": {"tactic": "Persistence", "technique": "T1098.004", "why": "A custom AuthorizedKeysFile or AuthorizedKeysCommand can quietly add keys from another location.", "action": "Confirm the setting is intended and inspect the referenced file or command.", "basis": "Behaviour"}, "SSH server config changed": {"tactic": "Persistence", "technique": "T1098", "why": "The SSH server configuration changed during the incident period.", "action": "Compare with the previous version.", "basis": "Behaviour"}, "sshd binary changed within window": {"tactic": "Credential access", "technique": "T1556 / T1554", "why": "A trojanised sshd records passwords and allows backdoor logins.", "action": "Verify the binary against the package and reinstall from trusted media after evidence capture.", "basis": "Behaviour"}, "Guest account enabled": {"tactic": "Initial access", "technique": "T1078.001", "why": "The Guest account allows anonymous-like access.", "action": "Disable it.", "basis": "Configuration"}, "Local account name ends in $": {"tactic": "Persistence", "technique": "T1136.001 / T1036", "why": "Names ending in $ imitate computer accounts and are hidden from some tools.", "action": "Investigate and disable the account.", "basis": "Behaviour"}, "Enabled account with no password required": {"tactic": "Credential access", "technique": "T1078", "why": "The account may be usable without a password.", "action": "Require a password or disable it.", "basis": "Configuration"}, "Password set within window": {"tactic": "Persistence", "technique": "T1098", "why": "Passwords changed during the incident period may indicate takeover.", "action": "Confirm with owners.", "basis": "Behaviour"}, "Local administrator member": {"tactic": "Context", "technique": "T1078", "why": "Listed for review: local administrators can do anything on the host.", "action": "Confirm each member is expected.", "basis": "Context"}, "AD account created within window": {"tactic": "Persistence", "technique": "T1136.002", "why": "A domain account created during the incident period may be an attacker account.", "action": "Confirm with the identity team.", "basis": "Behaviour"}, "Privileged AD group changed within window": {"tactic": "Privilege escalation", "technique": "T1098", "why": "Changes to Domain Admins or similar groups during an intrusion usually mean domain compromise.", "action": "Review membership changes and the account that made them; reset privileged credentials.", "basis": "Behaviour"}, "AdminSDHolder modified within window": {"tactic": "Persistence", "technique": "T1484 / T1098", "why": "Changing AdminSDHolder gives persistent control over every protected account.", "action": "Restore the default ACL and investigate the account that changed it.", "basis": "Behaviour"}, "User account created": {"tactic": "Persistence", "technique": "T1136", "why": "A local or domain account was created during the window.", "action": "Confirm the account is authorised; disable if not.", "basis": "Behaviour"}, "Member added to group": {"tactic": "Privilege escalation", "technique": "T1098", "why": "Group membership changed; additions to admin or remote access groups give the attacker more reach.", "action": "Review each addition against change records.", "basis": "Behaviour"}, "Password resets by another account": {"tactic": "Persistence", "technique": "T1098", "why": "One account reset another account's password, which attackers do to take over accounts.", "action": "Confirm each reset with the helpdesk or owner.", "basis": "Behaviour"}, "SSH logon from public IP": {"tactic": "Initial access", "technique": "T1078 / T1133", "why": "SSH access directly from the internet is a common entry route after password guessing or key theft.", "action": "Confirm the user and address; restrict SSH to VPN or management networks.", "basis": "Behaviour"}, "Interactive logon from public IP": {"tactic": "Initial access", "technique": "T1078 / T1133", "why": "An interactive login came from an internet address.", "action": "Confirm with the user; restrict remote access.", "basis": "Behaviour"}, "Brute force followed by successful logon": {"tactic": "Credential access", "technique": "T1110", "why": "Many failures followed by a success from the same address means a guessed password.", "action": "Reset the account, review what the session did, block the source.", "basis": "Behaviour"}, "Repeated failed logons": {"tactic": "Credential access", "technique": "T1110", "why": "Password guessing or spraying against this host.", "action": "Block the source and confirm no logon succeeded.", "basis": "Behaviour"}, "Logon from public IP": {"tactic": "Initial access", "technique": "T1078 / T1133", "why": "Windows logons came from internet addresses. RDP (type 10) from the internet is a top ransomware entry point.", "action": "Confirm the user and source; close direct RDP exposure.", "basis": "Behaviour"}, "Account used for NTLM network logons from many sources": {"tactic": "Lateral movement", "technique": "T1550.002", "why": "One account authenticating with NTLM from many machines matches pass-the-hash or relay activity.", "action": "Reset the account and investigate the source machines.", "basis": "Behaviour"}, "RDP logons in window": {"tactic": "Context", "technique": "T1021.001", "why": "Listed for review: who connected over RDP during the window.", "action": "Confirm each session.", "basis": "Context"}, "Interactive or RDP logons at night": {"tactic": "Initial access", "technique": "T1078", "why": "Logons outside working hours may be an attacker using stolen credentials.", "action": "Confirm with the users.", "basis": "Behaviour"}, "RDP connection from public IP": {"tactic": "Initial access", "technique": "T1133", "why": "An RDP connection came from the internet.", "action": "Close RDP exposure and review the session.", "basis": "Behaviour"}, "Logins from overlay VPN (100.64.0.0/10) addresses": {"tactic": "Command and control", "technique": "T1133 / T1572", "why": "Logins came from CGNAT-range addresses used by mesh VPNs such as Tailscale. In the reference intrusions the attacker logged in as root over their own tailnet, bypassing the firewall.", "action": "Identify the VPN software and its account; if not organisational, remove the host from that network after evidence capture and rotate credentials.", "basis": "Behaviour"}, "Logins through Tailscale SSH": {"tactic": "Command and control", "technique": "T1021.004 / T1133", "why": "Tailscale SSH sessions bypass sshd and its normal logs.", "action": "Review the session log, confirm the tailnet owner, disable Tailscale SSH if not approved.", "basis": "Behaviour"}, "Shell history linked to /dev/null": {"tactic": "Defense evasion", "technique": "T1070.003", "why": "Linking history to /dev/null is a deliberate step to avoid leaving a command record.", "action": "Treat the account as used by an attacker; rely on other logs (auditd, journald) for activity.", "basis": "Behaviour"}, "History logging disabled in shell profile": {"tactic": "Defense evasion", "technique": "T1562.003", "why": "Global history suppression hides attacker commands.", "action": "Remove the setting after evidence capture.", "basis": "Behaviour"}, "Login records empty": {"tactic": "Defense evasion", "technique": "T1070.002", "why": "Empty login records on a long-running host suggest they were wiped.", "action": "Recover from backups or central logs.", "basis": "Behaviour"}, "Login record file missing": {"tactic": "Defense evasion", "technique": "T1070.002", "why": "The login record file is missing.", "action": "Check whether logging was removed.", "basis": "Behaviour"}, "Main log file empty": {"tactic": "Defense evasion", "technique": "T1070.002", "why": "A main log file is empty; it may have been truncated.", "action": "Compare with central logging.", "basis": "Behaviour"}, "No logging daemon running": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "No system logger is running, so activity is not being recorded.", "action": "Restore logging and forward logs to a central server.", "basis": "Behaviour"}, "Security log cleared": {"tactic": "Defense evasion", "technique": "T1070.001", "why": "Clearing the Security log is a classic step to hide an intrusion.", "action": "Recover events from SIEM or forwarding; investigate the account that cleared it.", "basis": "Behaviour"}, "Event log cleared": {"tactic": "Defense evasion", "technique": "T1070.001", "why": "An event log was cleared.", "action": "Recover events from central collection.", "basis": "Behaviour"}, "Audit policy changed": {"tactic": "Defense evasion", "technique": "T1562.002", "why": "Audit policy was changed, which can switch off logging of attacker activity.", "action": "Review and restore the policy.", "basis": "Behaviour"}, "Very few Security log records": {"tactic": "Defense evasion", "technique": "T1070.001", "why": "The Security log is almost empty on a host that has been up for days.", "action": "Check whether it was cleared or auditing is off.", "basis": "Behaviour"}, "Small Security log": {"tactic": "Exposure / posture", "technique": "", "why": "A small log rolls over quickly, losing history needed for investigations.", "action": "Increase the size to at least 1 GB on servers or forward to a SIEM.", "basis": "Configuration"}, "auditd installed but not running": {"tactic": "Exposure / posture", "technique": "T1562.001", "why": "auditd is not running, so detailed command auditing is lost.", "action": "Start and enable auditd.", "basis": "Configuration"}, "Fileless process (memfd)": {"tactic": "Defense evasion", "technique": "T1620", "why": "A program running from memory (memfd) leaves no file on disk, which is typical of loaders and implants.", "action": "Capture process memory before anything else, then isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "Behaviour"}, "Process running from deleted file": {"tactic": "Defense evasion", "technique": "T1070.004", "why": "A program still running after its file was deleted is a common way to hide malware.", "action": "Copy the binary from /proc/<pid>/exe and capture memory before stopping it.", "basis": "Behaviour"}, "Process binary replaced on disk": {"tactic": "Context", "technique": "", "why": "Usually a pending restart after a package upgrade.", "action": "Restart the service during maintenance if it is a known package.", "basis": "Context"}, "Process running from temporary location": {"tactic": "Execution", "technique": "T1059 / T1036.005", "why": "Legitimate services do not run from /tmp, /dev/shm or similar. Implants, tunnels and miners do.", "action": "Copy the binary and memory, then isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "Behaviour"}, "Process running from configuration, data or web folder": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "Programs do not normally run from /etc, database data folders or web roots. The reference Go implants ran as /etc/udev/udevd and /etc/maven/mavened.", "action": "Capture the binary and memory, compare the hash with IOCs, and isolate.", "basis": "Behaviour"}, "Web server binary running from unusual path": {"tactic": "Command and control", "technique": "T1090", "why": "A second nginx or httpd running from a non-standard path is used as a hidden proxy or C2 relay.", "action": "Capture the binary and its config, then isolate.", "basis": "Behaviour"}, "User process disguised as kernel thread": {"tactic": "Defense evasion", "technique": "T1036.004", "why": "A user-space program named like a kernel thread ([kworker]) is a common miner and implant disguise.", "action": "Capture and isolate.", "basis": "Behaviour"}, "Known attack, tunnel or miner tool name": {"tactic": "Execution", "technique": "T1588.002", "why": "A process name or command line matches offensive, tunnelling or mining tools.", "action": "Confirm the process; if unauthorised, capture and isolate.", "basis": "Behaviour"}, "Reverse shell or tunnel style command line": {"tactic": "Command and control", "technique": "T1059 / T1572", "why": "The command line matches reverse shells or tunnels (/dev/tcp, nc -e, ssh -R, curl|bash).", "action": "Capture the process and isolate the host.", "basis": "Behaviour"}, "Process started with LD_PRELOAD": {"tactic": "Defense evasion", "technique": "T1574.006", "why": "LD_PRELOAD injects a library into a process; rootkits use it to hide files and processes.", "action": "Capture the library and investigate.", "basis": "Behaviour"}, "Process hidden from ps": {"tactic": "Defense evasion", "technique": "T1014", "why": "A process visible in /proc but not in ps points to a userland rootkit.", "action": "Do not trust tools on this host; take a memory image and investigate offline.", "basis": "Behaviour"}, "Sustained high CPU process": {"tactic": "Impact", "technique": "T1496", "why": "High CPU may be crypto-mining.", "action": "Identify the process and its origin.", "basis": "Behaviour"}, "Known attack, tunnel, remote-access or miner tool running": {"tactic": "Execution", "technique": "T1588.002 / T1219", "why": "A running process matches offensive, tunnelling, remote access or mining tools.", "action": "Confirm it is authorised; otherwise capture and isolate.", "basis": "Behaviour"}, "Suspicious command line": {"tactic": "Execution", "technique": "T1059.001", "why": "Encoded, download or credential-theft command lines are rarely legitimate.", "action": "Investigate the parent process and user.", "basis": "Behaviour"}, "Server or office application spawned a shell": {"tactic": "Execution", "technique": "T1505.003 / T1059", "why": "IIS, SQL Server, Java or Office starting cmd or PowerShell indicates web shell use, xp_cmdshell or a malicious document.", "action": "Capture the process tree and the parent's recent files; isolate the host.", "basis": "Behaviour"}, "Unsigned process running from user-writable folder": {"tactic": "Execution", "technique": "T1204.002", "why": "Unsigned programs in user-writable folders are a common malware location.", "action": "Hash the file and check reputation.", "basis": "Behaviour"}, "Unsigned binary running from System32": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "System32 should contain signed Microsoft binaries.", "action": "Verify the file and its origin.", "basis": "Behaviour"}, "System process name running from wrong folder": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "A system process name running from outside System32 is masquerading malware.", "action": "Capture and isolate.", "basis": "Behaviour"}, "svchost without service group": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "svchost.exe normally runs with -k <group>.", "action": "Inspect the process.", "basis": "Behaviour"}, "More than one lsass.exe": {"tactic": "Credential access", "technique": "T1036.005", "why": "There should be one lsass.exe; a second is likely a fake.", "action": "Capture and isolate.", "basis": "Behaviour"}, "Established external connections": {"tactic": "Context", "technique": "T1071", "why": "Listed for review: connections to internet addresses at collection time.", "action": "Check unfamiliar destinations against threat intelligence.", "basis": "Context"}, "Interpreter or tool with external connection": {"tactic": "Command and control", "technique": "T1059 / T1071", "why": "Shells and script interpreters rarely hold direct internet connections.", "action": "Capture and investigate the process.", "basis": "Behaviour"}, "Connection to port used by miners, C2 or proxies": {"tactic": "Command and control", "technique": "T1571", "why": "The destination port is commonly used by miners, C2 frameworks or SOCKS proxies.", "action": "Check the destination and the process.", "basis": "Behaviour"}, "Suspicious listening socket": {"tactic": "Command and control", "technique": "T1090 / T1571", "why": "A shell, interpreter or tool listening for connections can be a bind shell, SOCKS proxy or relay. The reference intrusions used Perl and Python listeners and a SOCKS5 proxy on port 1080.", "action": "Capture the process and isolate.", "basis": "Behaviour"}, "Interface in promiscuous mode": {"tactic": "Credential access", "technique": "T1040", "why": "Promiscuous mode is used for sniffing traffic.", "action": "Identify the process using it.", "basis": "Behaviour"}, "Custom hosts file entry": {"tactic": "Context", "technique": "T1565.001", "why": "Custom hosts entries can redirect traffic.", "action": "Confirm entries are intended.", "basis": "Context"}, "hosts file changed within window": {"tactic": "Defense evasion", "technique": "T1565.001", "why": "The hosts file changed during the incident period.", "action": "Review the change.", "basis": "Behaviour"}, "NAT redirect or DNAT rules present": {"tactic": "Command and control", "technique": "T1090", "why": "NAT rules can expose hidden services or forward traffic for an attacker.", "action": "Confirm each rule is expected.", "basis": "Behaviour"}, "IP forwarding enabled": {"tactic": "Context", "technique": "T1090", "why": "A host that forwards packets can be used as a pivot.", "action": "Confirm forwarding is needed.", "basis": "Context"}, "Suspicious process with external connection": {"tactic": "Command and control", "technique": "T1071", "why": "A script host, LOLBin or tool holds an internet connection.", "action": "Capture and isolate.", "basis": "Behaviour"}, "Suspicious listening port": {"tactic": "Command and control", "technique": "T1090", "why": "A listener belongs to a suspicious program.", "action": "Capture and isolate.", "basis": "Behaviour"}, "netsh port proxy rules present": {"tactic": "Command and control", "technique": "T1090.001", "why": "netsh port proxies forward traffic through this host; attackers use them to tunnel into internal networks.", "action": "Record and remove after evidence capture.", "basis": "Behaviour"}, "Firewall allow rule for suspicious program": {"tactic": "Defense evasion", "technique": "T1562.004", "why": "A firewall exception for a program in a user folder lets malware receive connections.", "action": "Remove after evidence capture.", "basis": "Behaviour"}, "Windows Firewall profile disabled": {"tactic": "Defense evasion", "technique": "T1562.004", "why": "A disabled firewall profile removes a layer of protection.", "action": "Re-enable the profile.", "basis": "Configuration"}, "RDP enabled without Network Level Authentication": {"tactic": "Exposure / posture", "technique": "T1021.001", "why": "RDP without NLA exposes the logon screen to unauthenticated attacks.", "action": "Enable NLA.", "basis": "Configuration"}, "RDP on non-standard port": {"tactic": "Context", "technique": "T1021.001", "why": "RDP on a non-standard port is sometimes set by attackers to keep access.", "action": "Confirm with administrators.", "basis": "Context"}, "Non-default SMB share": {"tactic": "Context", "technique": "T1039", "why": "Listed for review: shares can expose data.", "action": "Confirm each share is needed.", "basis": "Context"}, "Many outbound connection attempts in progress": {"tactic": "Discovery", "technique": "T1046", "why": "Many half-open outbound connections indicate this host is scanning other systems.", "action": "Identify the scanning process and isolate.", "basis": "Behaviour"}, "IP target list in working folder": {"tactic": "Discovery", "technique": "T1046 / T1018", "why": "Lists of IP addresses in temp folders are scan results or target lists (alive.txt, .winhosts.txt in the reference intrusions).", "action": "Preserve the file; the listed hosts may be next targets.", "basis": "Behaviour"}, "Script interpreter listening on Windows service port": {"tactic": "Credential access", "technique": "T1557.001", "why": "A Python or Perl process listening on SMB, LDAP, Kerberos or HTTP ports is the signature of Responder or ntlmrelayx capturing and relaying Windows credentials.", "action": "Isolate the host and reset credentials of Windows users and services in the same network segments.", "basis": "Behaviour"}, "Suspicious cron entry": {"tactic": "Persistence", "technique": "T1053.003", "why": "Cron entries that download, decode, or run watchdog scripts are a classic way to keep implants alive (for example a per-minute tunnel watchdog).", "action": "Copy the entry and referenced script, then disable it after evidence capture.", "basis": "Behaviour"}, "Cron file changed within window": {"tactic": "Persistence", "technique": "T1053.003", "why": "A cron file changed during the incident period.", "action": "Review the entries and their scripts.", "basis": "Behaviour"}, "at jobs present": {"tactic": "Persistence", "technique": "T1053.002", "why": "at jobs can run attacker commands later.", "action": "Review the jobs.", "basis": "Behaviour"}, "systemd unit runs suspicious command": {"tactic": "Persistence", "technique": "T1543.002", "why": "A systemd unit runs a downloader, interpreter or binary from an unusual location.", "action": "Capture the unit and its binary, then disable after evidence capture.", "basis": "Behaviour"}, "systemd unit created or changed within window": {"tactic": "Persistence", "technique": "T1543.002", "why": "A systemd unit was created or changed during the incident period.", "action": "Confirm it belongs to an approved change.", "basis": "Behaviour"}, "rc.local has commands": {"tactic": "Persistence", "technique": "T1037.004", "why": "rc.local runs at boot and is used for persistence.", "action": "Review the commands.", "basis": "Behaviour"}, "Init script changed within window": {"tactic": "Persistence", "technique": "T1037", "why": "An init script changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "/etc/ld.so.preload is in use": {"tactic": "Defense evasion", "technique": "T1574.006", "why": "ld.so.preload forces a library into every process; it is the standard userland rootkit hook.", "action": "Do not trust tools on this host; capture the library and investigate offline.", "basis": "Behaviour"}, "Library preload set in global environment": {"tactic": "Defense evasion", "technique": "T1574.006", "why": "A global LD_PRELOAD injects code into every program.", "action": "Capture the library and investigate.", "basis": "Behaviour"}, "Suspicious command in login script": {"tactic": "Persistence", "technique": "T1546.004", "why": "Login scripts that download or run hidden programs execute every time someone logs in.", "action": "Review and clean after evidence capture.", "basis": "Behaviour"}, "Login or MOTD script changed within window": {"tactic": "Persistence", "technique": "T1546.004", "why": "Shell profile or MOTD scripts changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "udev rule runs suspicious command": {"tactic": "Persistence", "technique": "T1546", "why": "udev rules can run commands when devices appear.", "action": "Review the rule.", "basis": "Behaviour"}, "udev rule changed within window": {"tactic": "Persistence", "technique": "T1546", "why": "A udev rule changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "PAM module changed within window": {"tactic": "Credential access", "technique": "T1556.003", "why": "A PAM module changed; PAM backdoors capture passwords or accept a magic password.", "action": "Verify against the package and investigate.", "basis": "Behaviour"}, "PAM config changed within window": {"tactic": "Credential access", "technique": "T1556.003", "why": "PAM configuration changed during the window.", "action": "Review which modules were added.", "basis": "Behaviour"}, "Risky PAM rule": {"tactic": "Credential access", "technique": "T1556.003", "why": "pam_exec or a sufficient pam_permit can bypass authentication or log passwords.", "action": "Review and remove if not intended.", "basis": "Behaviour"}, "PAM module not owned by any package": {"tactic": "Credential access", "technique": "T1556.003", "why": "A PAM module loaded by the system does not come from any installed package. The reference intrusion injected pam_tunecheck.so into system-auth to capture or bypass passwords.", "action": "Treat all passwords used on this host as stolen; rebuild the host rather than cleaning it.", "basis": "Behaviour"}, "Root service socket exposed to web account": {"tactic": "Privilege escalation", "technique": "T1543.002 / T1068", "why": "A systemd socket lets the web server account trigger a root service. This was used as a rescue-console backdoor that kept root command execution working even when the main web application was offline.", "action": "Capture the socket and service units and the script they run; disable after evidence capture.", "basis": "Behaviour"}, "Self-healing web shell dropper": {"tactic": "Persistence", "technique": "T1053.003 / T1505.003", "why": "A scheduled script restores web shells from encoded data and back-dates them. Deleting the web shells alone will not remove the attacker.", "action": "Capture the script and its payload source, disable the schedule and remove every restored file at the same time.", "basis": "Behaviour"}, "Scheduled script forges file timestamps": {"tactic": "Defense evasion", "technique": "T1070.006", "why": "touch -r/-d in scheduled scripts back-dates files to hide them.", "action": "Review the script.", "basis": "Behaviour"}, "Suspicious autorun command": {"tactic": "Persistence", "technique": "T1547.001", "why": "A Run key, startup item or Winlogon entry starts an encoded, download or script command.", "action": "Export the entry and remove after evidence capture.", "basis": "Behaviour"}, "Unsigned autorun in user-writable folder": {"tactic": "Persistence", "technique": "T1547.001", "why": "Autostart of unsigned code from user folders is typical malware persistence.", "action": "Hash and investigate the file.", "basis": "Behaviour"}, "Autorun points to missing file": {"tactic": "Context", "technique": "T1547.001", "why": "Stale entries are common; occasionally they show cleaned-up malware.", "action": "Review and remove stale entries.", "basis": "Context"}, "Winlogon Shell modified": {"tactic": "Persistence", "technique": "T1547.004", "why": "A modified Winlogon Shell runs attacker code at logon.", "action": "Restore explorer.exe after evidence capture.", "basis": "Behaviour"}, "Winlogon Userinit modified": {"tactic": "Persistence", "technique": "T1547.004", "why": "A modified Userinit runs attacker code at logon.", "action": "Restore the default after evidence capture.", "basis": "Behaviour"}, "Winlogon Notify package": {"tactic": "Persistence", "technique": "T1547.004", "why": "Winlogon Notify packages load DLLs into winlogon.", "action": "Verify the DLL.", "basis": "Behaviour"}, "Image File Execution Options debugger hijack": {"tactic": "Persistence", "technique": "T1546.012", "why": "An IFEO debugger runs another program whenever the target starts.", "action": "Remove after evidence capture.", "basis": "Behaviour"}, "IFEO silent process exit monitoring": {"tactic": "Persistence", "technique": "T1546.012", "why": "Silent process exit monitoring can launch programs when a process exits.", "action": "Review.", "basis": "Behaviour"}, "SilentProcessExit monitor process": {"tactic": "Persistence", "technique": "T1546.012", "why": "A monitor process runs when the named program exits.", "action": "Remove after evidence capture.", "basis": "Behaviour"}, "AppInit_DLLs active": {"tactic": "Persistence", "technique": "T1546.010", "why": "AppInit_DLLs load into most processes.", "action": "Remove after evidence capture.", "basis": "Behaviour"}, "Winlogon *": {"tactic": "Persistence", "technique": "T1547.004", "why": "A non-default Winlogon value can load attacker code at logon.", "action": "Verify the value and remove if unknown.", "basis": "Behaviour"}, "Unexpected LSA*": {"tactic": "Credential access", "technique": "T1556.002 / T1547.005", "why": "Unknown LSA packages or password filters can capture every password change and logon.", "action": "Verify the DLL against installed security software; remove if unknown.", "basis": "Behaviour"}, "Unknown netsh helper DLL": {"tactic": "Persistence", "technique": "T1546.007", "why": "netsh helper DLLs load when netsh runs.", "action": "Verify the DLL.", "basis": "Behaviour"}, "Accessibility binary replaced (sticky keys backdoor)": {"tactic": "Persistence", "technique": "T1546.008", "why": "A replaced accessibility binary gives a SYSTEM shell from the logon screen.", "action": "Restore from trusted media and investigate.", "basis": "Behaviour"}, "Startup folder item added within window": {"tactic": "Persistence", "technique": "T1547.001", "why": "A startup item was added during the window.", "action": "Review it.", "basis": "Behaviour"}, "Service binary in user-writable folder": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service running from a user-writable folder is typical of malware persistence.", "action": "Capture the binary and isolate.", "basis": "Behaviour"}, "Service runs shell or script command": {"tactic": "Persistence", "technique": "T1543.003 / T1569.002", "why": "A service whose path is a shell or script is typical of remote execution tools and malware.", "action": "Capture and remove after evidence capture.", "basis": "Behaviour"}, "Remote access or attack tool service": {"tactic": "Command and control", "technique": "T1219", "why": "A remote access or attack tool runs as a service.", "action": "Confirm it is approved.", "basis": "Behaviour"}, "Unsigned service binary": {"tactic": "Persistence", "technique": "T1543.003", "why": "Unsigned service binaries deserve a reputation check.", "action": "Hash and check.", "basis": "Behaviour"}, "Unquoted service path": {"tactic": "Exposure / posture", "technique": "T1574.009", "why": "Unquoted service paths can allow privilege escalation.", "action": "Quote the path.", "basis": "Configuration"}, "ServiceDll outside System32": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service DLL outside System32 is unusual.", "action": "Verify the DLL.", "basis": "Behaviour"}, "Service installed": {"tactic": "Persistence", "technique": "T1543.003", "why": "A service was installed during the window; remote execution tools create short-lived services.", "action": "Review the service command.", "basis": "Behaviour"}, "Scheduled task created or updated": {"tactic": "Persistence", "technique": "T1053.005", "why": "A scheduled task was created or changed during the window.", "action": "Review the action.", "basis": "Behaviour"}, "Scheduled task runs suspicious command": {"tactic": "Persistence", "technique": "T1053.005", "why": "A task runs encoded, download or script commands, often from C:\\Windows\\Temp. The reference intrusion used SYSTEM tasks to run network sweeps and start the tunnel implant.", "action": "Export the task XML and target script, then disable after evidence capture.", "basis": "Behaviour"}, "Scheduled task runs from user-writable folder": {"tactic": "Persistence", "technique": "T1053.005", "why": "A task runs a program from a user-writable folder.", "action": "Review the program.", "basis": "Behaviour"}, "Hidden scheduled task": {"tactic": "Defense evasion", "technique": "T1053.005", "why": "Hidden tasks are used to avoid notice.", "action": "Review the task.", "basis": "Behaviour"}, "Scheduled task file created or changed within window": {"tactic": "Persistence", "technique": "T1053.005", "why": "A task definition file was created or changed during the window.", "action": "Review the task.", "basis": "Behaviour"}, "Scheduled task with removed security descriptor": {"tactic": "Defense evasion", "technique": "T1053.005 / T1564", "why": "Removing a task's security descriptor hides it from schtasks and Task Scheduler (Tarrask technique).", "action": "Investigate the task in the registry and remove after evidence capture.", "basis": "Behaviour"}, "WMI event consumer": {"tactic": "Persistence", "technique": "T1546.003", "why": "WMI event consumers run code on system events and survive reboots.", "action": "Export and remove after evidence capture.", "basis": "Behaviour"}, "Permanent WMI event subscription registered": {"tactic": "Persistence", "technique": "T1546.003", "why": "A permanent WMI subscription was registered.", "action": "Export and investigate.", "basis": "Behaviour"}, "BITS job present": {"tactic": "Persistence", "technique": "T1197", "why": "BITS jobs can download and run code.", "action": "Review the job.", "basis": "Behaviour"}, "BITS transfer to unusual URL": {"tactic": "Command and control", "technique": "T1197", "why": "BITS fetched content from an unusual URL.", "action": "Check the URL and the downloaded file.", "basis": "Behaviour"}, "Per-user COM object in user-writable folder": {"tactic": "Persistence", "technique": "T1546.015", "why": "Per-user COM registration of a DLL in a user folder is a hijack technique.", "action": "Verify the DLL.", "basis": "Behaviour"}, "ELF binary in temporary directory": {"tactic": "Execution", "technique": "T1105", "why": "Compiled programs in /tmp or /dev/shm are typical of downloaded implants, exploits (PwnKit) and tunnels.", "action": "Hash and preserve the file; isolate if not explained.", "basis": "Behaviour"}, "Executable scripts in temporary directories": {"tactic": "Context", "technique": "T1059", "why": "Listed for review.", "action": "Review the list.", "basis": "Context"}, "Deceptively named hidden path": {"tactic": "Defense evasion", "technique": "T1564.001", "why": "Names such as '...' or '. ' hide attacker folders from casual listing.", "action": "Inspect the contents.", "basis": "Behaviour"}, "Regular file inside /dev": {"tactic": "Defense evasion", "technique": "T1564.001", "why": "Rootkits hide files in /dev.", "action": "Inspect the file.", "basis": "Behaviour"}, "Unusual hidden directories": {"tactic": "Context", "technique": "T1564.001", "why": "Listed for review.", "action": "Review the list.", "basis": "Context"}, "System files changed with no package activity": {"tactic": "Defense evasion", "technique": "T1554", "why": "System binaries changed without any package activity, which suggests trojanised tools.", "action": "Verify with package checksums and reinstall from trusted media.", "basis": "Behaviour"}, "System files changed within window": {"tactic": "Context", "technique": "", "why": "Changes coincide with package updates.", "action": "Compare with package verification.", "basis": "Context"}, "New or changed files in /usr/local/bin or sbin": {"tactic": "Persistence", "technique": "T1036.005", "why": "Attackers drop tools and watchdog scripts in /usr/local/bin (for example a tunnel watchdog run from cron).", "action": "Confirm each file is expected.", "basis": "Behaviour"}, "Packaged binaries fail checksum verification": {"tactic": "Defense evasion", "technique": "T1554", "why": "Packaged binaries no longer match the vendor checksum; core tools (ssh, sudo, ps, libc, PAM) are trojanised by rootkits.", "action": "Rebuild the host from trusted media.", "basis": "Behaviour"}, "SUID/SGID binary in unusual location": {"tactic": "Privilege escalation", "technique": "T1548.001", "why": "A SUID binary outside system folders is a root backdoor.", "action": "Preserve and remove after evidence capture.", "basis": "Behaviour"}, "SUID/SGID binary changed within window": {"tactic": "Privilege escalation", "technique": "T1548.001", "why": "A SUID file changed during the window.", "action": "Verify against the package.", "basis": "Behaviour"}, "SUID set on shell, interpreter or GTFOBin": {"tactic": "Privilege escalation", "technique": "T1548.001", "why": "A SUID shell or interpreter gives any user root.", "action": "Remove the SUID bit after evidence capture.", "basis": "Behaviour"}, "Dangerous file capability on interpreter": {"tactic": "Privilege escalation", "technique": "T1548", "why": "Capabilities such as cap_setuid on an interpreter give root.", "action": "Remove the capability.", "basis": "Behaviour"}, "Immutable or append-only flag on key file": {"tactic": "Defense evasion", "technique": "T1222.002", "why": "Attackers set immutable flags so their persistence cannot be removed easily.", "action": "Review the file; clear the flag only after evidence capture.", "basis": "Behaviour"}, "Large recent archive or database dump": {"tactic": "Collection", "technique": "T1560 / T1074", "why": "Large recent archives and dumps in unusual places suggest data staged for theft (root config harvests and fleet archives in the reference intrusions).", "action": "Identify the contents and creator; check outbound transfer logs.", "basis": "Behaviour"}, "Executable staged in database data directory": {"tactic": "Execution", "technique": "T1105", "why": "Programs inside database data folders were used to stage the tunnel arsenal for many CPU types.", "action": "Preserve and hash; check database logs for command execution.", "basis": "Behaviour"}, "ELF program stored in configuration or web folder": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "Compiled programs do not belong in /etc or web roots; implants were hidden as /etc/udev/udevd and /etc/maven/mavened.", "action": "Hash, preserve and isolate.", "basis": "Behaviour"}, "New script in shared or system temp folder": {"tactic": "Execution", "technique": "T1059", "why": "Scripts dropped into Windows\\Temp, ProgramData or Public were used for network sweeps and lateral movement.", "action": "Preserve and review the script.", "basis": "Behaviour"}, "New unsigned executable in user-writable folder": {"tactic": "Execution", "technique": "T1105", "why": "A new unsigned program in a user-writable folder, a common implant location.", "action": "Hash and check; isolate if unexplained.", "basis": "Behaviour"}, "Attack or remote-access tool file": {"tactic": "Execution", "technique": "T1588.002", "why": "A file named like an attack or remote access tool.", "action": "Confirm it is authorised.", "basis": "Behaviour"}, "New unsigned binary in System32": {"tactic": "Defense evasion", "technique": "T1036.005", "why": "New unsigned binaries in System32 are suspicious.", "action": "Verify the file.", "basis": "Behaviour"}, "Driver added within window": {"tactic": "Defense evasion", "technique": "T1014 / T1068", "why": "New drivers can be rootkits or vulnerable drivers used to kill security tools.", "action": "Verify the signer and purpose.", "basis": "Behaviour"}, "Large recent archive, dump or backup": {"tactic": "Collection", "technique": "T1560 / T1003", "why": "Large archives or memory dumps may be staged data or credential dumps.", "action": "Check the contents.", "basis": "Behaviour"}, "Credential dump or hive copy on disk": {"tactic": "Credential access", "technique": "T1003", "why": "Copies of lsass dumps, SAM/SYSTEM hives or NTDS.dit mean credentials were stolen.", "action": "Reset all affected credentials, including the krbtgt account if NTDS.dit was copied.", "basis": "Behaviour"}, "Dual-use or attack tool executed (Prefetch)": {"tactic": "Execution", "technique": "T1588.002", "why": "Prefetch shows the tool ran recently.", "action": "Investigate who ran it.", "basis": "Behaviour"}, "Suspicious commands in PowerShell history": {"tactic": "Execution", "technique": "T1059.001", "why": "PowerShell history contains attacker-style commands.", "action": "Review the history file.", "basis": "Behaviour"}, "Suspicious commands in shell history": {"tactic": "Execution", "technique": "T1059.004", "why": "Shell history contains attacker-style commands (downloads, tunnels, Tailscale enrolment, decompiling, relay tools).", "action": "Review the full history; it often lists attacker steps in order.", "basis": "Behaviour"}, "Suspicious sudo commands": {"tactic": "Execution", "technique": "T1548.003", "why": "sudo was used for attacker-style commands.", "action": "Review who ran them.", "basis": "Behaviour"}, "Account changes in logs": {"tactic": "Persistence", "technique": "T1136 / T1098", "why": "Accounts were created or changed during the window.", "action": "Confirm each change.", "basis": "Behaviour"}, "Web shell pattern": {"tactic": "Persistence", "technique": "T1505.003", "why": "The file contains code that runs operating system commands from web requests, or a known web shell family marker.", "action": "Preserve the file and access logs, find how it was uploaded, then remove all shells at once and patch the entry point.", "basis": "Behaviour"}, "Script file inside upload or media folder": {"tactic": "Persistence", "technique": "T1505.003", "why": "Executable scripts in upload folders are almost always web shells.", "action": "Preserve and remove after evidence capture.", "basis": "Behaviour"}, "Script file in upload or media folder": {"tactic": "Persistence", "technique": "T1505.003", "why": "Executable scripts in upload folders are almost always web shells.", "action": "Preserve and remove after evidence capture.", "basis": "Behaviour"}, "Code hidden in image file": {"tactic": "Defense evasion", "technique": "T1027.003", "why": "PHP or eval code inside an image file is a hidden web shell.", "action": "Preserve and remove after evidence capture.", "basis": "Behaviour"}, "Malicious .htaccess directive": {"tactic": "Persistence", "technique": "T1505.003", "why": ".htaccess rules that make images executable or prepend files are web shell loaders.", "action": "Preserve and clean.", "basis": "Behaviour"}, "Heavily obfuscated web script": {"tactic": "Defense evasion", "technique": "T1027", "why": "Very long encoded lines in web scripts are typical of obfuscated shells.", "action": "Review the file.", "basis": "Behaviour"}, "Web files changed within window": {"tactic": "Context", "technique": "T1505.003", "why": "Listed for review against deployments.", "action": "Compare with release records.", "basis": "Context"}, "Attack patterns in web access logs": {"tactic": "Initial access", "technique": "T1190", "why": "Requests match exploitation patterns; 2xx responses may mean success.", "action": "Review successful requests and the targeted files.", "basis": "Behaviour"}, "Rarely used scripts receiving successful POSTs": {"tactic": "Persistence", "technique": "T1505.003", "why": "Scripts that are almost never used yet receive successful POST requests are typical web shell traffic.", "action": "Inspect each listed script.", "basis": "Behaviour"}, "Web server account running shell or recon command": {"tactic": "Execution", "technique": "T1505.003 / T1059", "why": "The web server account running shells or recon commands means a web shell is being used now.", "action": "Capture the process tree and isolate.", "basis": "Behaviour"}, "Web server config changed within window": {"tactic": "Persistence", "technique": "T1505", "why": "Web server configuration changed during the window.", "action": "Compare with the previous version.", "basis": "Behaviour"}, "Apache module changed within window": {"tactic": "Persistence", "technique": "T1505.004", "why": "Malicious Apache modules intercept requests and act as backdoors.", "action": "Verify against the package.", "basis": "Behaviour"}, "Search-engine cloaking rule in web server config": {"tactic": "Impact", "technique": "T1491.002 / T1565", "why": "The web server serves different content to search crawlers, the signature of SEO spam injection. It damages the organisation's reputation and search ranking and shows the attacker had root.", "action": "Preserve the config, restore a clean version and reload; check all virtual hosts and other servers.", "basis": "Behaviour"}, "Crawler user-agent condition in web server config": {"tactic": "Context", "technique": "", "why": "Crawler-specific rules are sometimes legitimate.", "action": "Confirm intent.", "basis": "Context"}, "Web server config backup created within window": {"tactic": "Defense evasion", "technique": "T1505", "why": "Attackers back up configs before injecting rules (for example *.bak-<marker>-seo-*).", "action": "Diff the backup and live file.", "basis": "Behaviour"}, "Web server routes requests to unusual path": {"tactic": "Persistence", "technique": "T1505.003", "why": "Web config routing to /opt, /tmp or home folders can expose a hidden console.", "action": "Review the target files.", "basis": "Behaviour"}, "PHP script outside normal web roots": {"tactic": "Persistence", "technique": "T1505.003", "why": "PHP files outside the document root, reachable through custom routing, were used as a hidden root rescue console.", "action": "Inspect the file and the web config that references it.", "basis": "Behaviour"}, "Encoded server-side code hidden in web content file": {"tactic": "Persistence", "technique": "T1027 / T1505.003", "why": "A template or text file carries a Base64 web shell that a scheduled script restores.", "action": "Preserve, then remove together with the restoring script.", "basis": "Behaviour"}, "Web files with back-dated timestamps": {"tactic": "Defense evasion", "technique": "T1070.006", "why": "Script files whose change time is recent but whose modification time is old were probably back-dated to look original.", "action": "Inspect each listed file.", "basis": "Behaviour"}, "Server relaying C2 traffic for internal hosts": {"tactic": "Command and control", "technique": "T1090.002", "why": "Internal hosts post implant check-ins to this server, so it acts as a C2 redirector and the clients are infected.", "action": "Isolate this server and investigate every listed client.", "basis": "Behaviour"}, "Unusual IIS native module": {"tactic": "Persistence", "technique": "T1505.004", "why": "IIS native modules outside inetsrv or unsigned can capture requests and credentials.", "action": "Verify and remove if unknown.", "basis": "Behaviour"}, "IIS configuration changed within window": {"tactic": "Persistence", "technique": "T1505", "why": "IIS configuration changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "Web scripts created or changed within window": {"tactic": "Context", "technique": "T1505.003", "why": "Listed for review.", "action": "Compare with deployments.", "basis": "Context"}, "Web server process spawned shell (live web shell use)": {"tactic": "Execution", "technique": "T1505.003", "why": "w3wp, Java or PHP running cmd/PowerShell means a web shell is in use.", "action": "Capture and isolate.", "basis": "Behaviour"}, "GeoServer remote code execution attempts (CVE-2024-36401)": {"tactic": "Initial access", "technique": "T1190", "why": "Requests match the GeoServer OGC filter RCE (GetPropertyValue with valueReference=exec(...)), the initial access used in the reference intrusions.", "action": "Patch GeoServer, restrict /geoserver/wfs and /rest, and look for files and processes created at the request times.", "basis": "Behaviour"}, "GeoServer REST resource upload or download": {"tactic": "Exfiltration", "technique": "T1567 / T1105", "why": "The GeoServer REST resource store was used to upload or download files; attackers used it to exfiltrate /etc/shadow, keys and history files.", "action": "Inspect the data directory and rotate the GeoServer admin password.", "basis": "Behaviour"}, "Tomcat Manager deployment requests": {"tactic": "Initial access", "technique": "T1190 / T1078", "why": "Requests to deploy applications through Tomcat Manager; with weak credentials this deploys web shells.", "action": "Review deployed apps and remove Manager from production.", "basis": "Behaviour"}, "JSP or PHP web shell command parameters": {"tactic": "Execution", "technique": "T1505.003", "why": "Requests carry command parameters typical of web shells (act=exec, cmd=whoami).", "action": "Identify the target scripts and remove them after capture.", "basis": "Behaviour"}, "Out-of-band shell payload in request": {"tactic": "Exfiltration", "technique": "T1048 / T1059.004", "why": "Requests carry /dev/tcp or encoded shell payloads; command output was smuggled out over raw TCP.", "action": "Find the receiving host and investigate it.", "basis": "Behaviour"}, "Implant C2 URIs requested on this server": {"tactic": "Command and control", "technique": "T1071.001", "why": "Implant check-in URIs were requested on this server.", "action": "Investigate the source addresses.", "basis": "Behaviour"}, "Search-engine crawler test requests": {"tactic": "Context", "technique": "", "why": "Crawler user agents, sometimes used by attackers to test cloaking.", "action": "Review together with cloaking findings.", "basis": "Context"}, "Weak Tomcat Manager credentials": {"tactic": "Initial access", "technique": "T1078 / T1110.001", "why": "Tomcat Manager with a guessable password lets anyone deploy a JSP web shell. This was the initial access in one of the reference intrusions.", "action": "Change the password, remove Manager from production, and review deployed applications.", "basis": "Behaviour"}, "Tomcat Manager account enabled": {"tactic": "Exposure / posture", "technique": "T1078", "why": "Manager access on a production server is a high-value target.", "action": "Restrict to a management network or remove.", "basis": "Configuration"}, "Tomcat Manager application deployed": {"tactic": "Exposure / posture", "technique": "T1190", "why": "The Manager application is an attack surface on production.", "action": "Remove or restrict it.", "basis": "Configuration"}, "Web application deployed or changed within window": {"tactic": "Persistence", "technique": "T1505.003", "why": "A web application changed during the window; rogue WARs were deployed in the reference intrusion.", "action": "Confirm with release records.", "basis": "Behaviour"}, "Tomcat users file changed within window": {"tactic": "Persistence", "technique": "T1098", "why": "Tomcat user accounts changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "Tomcat deployments logged within window": {"tactic": "Context", "technique": "T1505.003", "why": "Deployments in the window.", "action": "Compare with release records.", "basis": "Context"}, "GeoServer vulnerable to CVE-2024-36401": {"tactic": "Exposure / posture", "technique": "T1190", "why": "This GeoServer version allows unauthenticated remote code execution and was the root cause of the reference Linux intrusion.", "action": "Upgrade immediately and review the host for compromise.", "basis": "Configuration"}, "GeoServer present": {"tactic": "Exposure / posture", "technique": "T1190", "why": "GeoServer admin and REST interfaces were abused even on patched versions using stolen admin credentials.", "action": "Rotate the admin password and restrict /geoserver/rest and /web.", "basis": "Configuration"}, "Suspicious file in GeoServer data directory": {"tactic": "Exfiltration", "technique": "T1567 / T1074", "why": "Scripts, password files or keys in the GeoServer data directory show it was used as a drop box.", "action": "Preserve the files and rotate exposed credentials.", "basis": "Behaviour"}, "Command execution or file access through the database": {"tactic": "Execution", "technique": "T1059 / T1505.001", "why": "Database logs show OS command execution or server file access (COPY FROM PROGRAM, lo_export, C functions).", "action": "Review the database account used, rotate its password and restrict superuser rights.", "basis": "Behaviour"}, "Tailscale mesh VPN on server": {"tactic": "Command and control", "technique": "T1133 / T1572", "why": "A mesh VPN gives a private path into the server that bypasses perimeter firewalls. The attacker enrolled compromised servers into their own tailnet and logged in as root through it.", "action": "Confirm the tailnet belongs to the organisation; if not, preserve state files, remove the node and rotate credentials.", "basis": "Behaviour"}, "Tailscale file transfers received": {"tactic": "Command and control", "technique": "T1105", "why": "Taildrop folders show files were pushed to this host over Tailscale; folder names reveal the sending identities.", "action": "Preserve the folder and identify the identities.", "basis": "Behaviour"}, "Tailscale enrolled with auth key from command line": {"tactic": "Command and control", "technique": "T1133", "why": "'tailscale up --authkey' in history or logs shows non-interactive enrolment, typical of an attacker using a pre-generated key.", "action": "Compare the key prefix with the IOC list and revoke the node.", "basis": "Behaviour"}, "VPN or tunnel interface present": {"tactic": "Command and control", "technique": "T1572", "why": "A VPN or tunnel interface exists.", "action": "Confirm it is approved.", "basis": "Behaviour"}, "Tunnelling or overlay software running": {"tactic": "Command and control", "technique": "T1572", "why": "Tunnelling or overlay software is running.", "action": "Confirm it is approved.", "basis": "Behaviour"}, "Web server instance started from temporary folder": {"tactic": "Command and control", "technique": "T1090", "why": "A private nginx started from /tmp acted as a hidden reverse proxy in the reference intrusion.", "action": "Capture its config and binary, then isolate.", "basis": "Behaviour"}, "Mesh VPN or tunnel service on host": {"tactic": "Command and control", "technique": "T1133 / T1572", "why": "A mesh VPN or tunnel service on a server can give the attacker a private way in.", "action": "Confirm it is organisational; otherwise remove after evidence capture.", "basis": "Behaviour"}, "Connection over overlay VPN (100.64.0.0/10) address": {"tactic": "Command and control", "technique": "T1572", "why": "A connection uses a CGNAT/mesh VPN address.", "action": "Identify the VPN and its owner.", "basis": "Behaviour"}, "Tunnel implant output log in staging folder": {"tactic": "Command and control", "technique": "T1572", "why": "Output logs from a tunnel implant (Tailscale, SOCKS5, SSH, connection errors) sit in a staging folder.", "action": "Preserve the logs; they show C2 attempts and timing.", "basis": "Behaviour"}, "AI coding agent running on server": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent is running on the server. In one reference intrusion the operator ran an AI agent as root to inventory web shells, decompile application classes and extract database and payment API secrets. On servers this is rarely legitimate.", "action": "Preserve the session transcripts and the signed-in account details; confirm with the server owner whether it is approved; report misuse to the AI provider.", "basis": "Behaviour"}, "AI coding agent running on host": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent is running. On servers this is rarely legitimate and has been used by intruders to speed up post-exploitation.", "action": "Confirm with the owner; preserve session transcripts.", "basis": "Behaviour"}, "AI coding agent profile on server": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent has been used on this server. Its session transcripts record every command and file it handled, which is valuable evidence if it was used by an intruder.", "action": "Review the copied transcripts; confirm the signed-in account is a known administrator; report misuse to the AI provider.", "basis": "Behaviour"}, "AI coding agent profile on host": {"tactic": "Execution", "technique": "T1059", "why": "An AI coding agent has been used on this host. On servers, confirm it was an administrator, not an intruder.", "action": "Review transcripts and the signed-in account.", "basis": "Behaviour"}, "pkexec vulnerable to PwnKit (CVE-2021-4034)": {"tactic": "Privilege escalation", "technique": "T1068", "why": "Any local user, including a web shell, can become root through PwnKit; it was used in a reference intrusion.", "action": "Patch polkit or remove the SUID bit from pkexec.", "basis": "Configuration"}, "PwnKit exploitation artefact": {"tactic": "Privilege escalation", "technique": "T1068", "why": "Files used by PwnKit exploits (GCONV_PATH directories, pwnkit libraries) were found.", "action": "Assume root compromise; preserve and rebuild.", "basis": "Behaviour"}, "PwnKit exploitation attempt in logs": {"tactic": "Privilege escalation", "technique": "T1068", "why": "Log messages typical of PwnKit exploitation.", "action": "Assume root compromise.", "basis": "Behaviour"}, "SQL Server brute force or password spraying": {"tactic": "Credential access", "technique": "T1110", "why": "Many failed SQL logins for sa or administrator accounts came from one source; this preceded xp_cmdshell abuse in the reference intrusion.", "action": "Block the source, check for a following successful login, disable sa.", "basis": "Behaviour"}, "SQL Server command execution feature enabled": {"tactic": "Execution", "technique": "T1505.001 / T1059.003", "why": "xp_cmdshell, OLE Automation or CLR was switched on; attackers enable these to run OS commands through SQL Server.", "action": "Disable the option, review SQL logins and audit logs around the change.", "basis": "Behaviour"}, "SQL Server OS command execution currently enabled": {"tactic": "Execution", "technique": "T1505.001", "why": "xp_cmdshell or similar is enabled now, so anyone with sysadmin rights can run OS commands.", "action": "Disable it unless formally required.", "basis": "Behaviour"}, "SQL sysadmin login created or changed within window": {"tactic": "Persistence", "technique": "T1136 / T1098", "why": "A sysadmin SQL login was created or changed during the window.", "action": "Confirm with the DBA team.", "basis": "Behaviour"}, "SQL sa login enabled": {"tactic": "Exposure / posture", "technique": "T1110", "why": "The sa login is the main brute force target.", "action": "Disable or rename sa.", "basis": "Configuration"}, "SQL Agent job runs OS commands": {"tactic": "Persistence", "technique": "T1053", "why": "SQL Agent jobs with CmdExec or PowerShell steps can run attacker commands on a schedule.", "action": "Review the job steps.", "basis": "Behaviour"}, "Impacket or PsExec style remote execution service": {"tactic": "Lateral movement", "technique": "T1021.002 / T1569.002", "why": "The service command matches Impacket smbexec/wmiexec or PsExec. The attacker used valid admin credentials over SMB to run commands as SYSTEM.", "action": "Identify the source host and account from the 4624/4697 events, reset that account, and check the source host.", "basis": "Behaviour"}, "Impacket command output file on disk": {"tactic": "Lateral movement", "technique": "T1021.002", "why": "Impacket writes command output to C:\\__output or ADMIN$ files.", "action": "Preserve the file and find the source of the remote execution.", "basis": "Behaviour"}, "LLMNR enabled": {"tactic": "Exposure / posture", "technique": "T1557.001", "why": "LLMNR lets Responder capture NTLM hashes on the local network; the attacker ran Responder and ntlmrelayx against Windows servers.", "action": "Disable LLMNR by Group Policy.", "basis": "Configuration"}, "NetBIOS over TCP/IP enabled": {"tactic": "Exposure / posture", "technique": "T1557.001", "why": "NBT-NS can be poisoned to capture credentials.", "action": "Disable NetBIOS over TCP/IP where not needed.", "basis": "Configuration"}, "SMB signing not required": {"tactic": "Exposure / posture", "technique": "T1557.001", "why": "Without required SMB signing, captured authentication can be relayed to this server.", "action": "Require SMB signing.", "basis": "Configuration"}, "WPAD auto-proxy service running on server": {"tactic": "Exposure / posture", "technique": "T1557", "why": "WPAD lookups can be poisoned.", "action": "Disable WPAD where not needed.", "basis": "Configuration"}, "WDigest cleartext credential caching enabled": {"tactic": "Credential access", "technique": "T1003.001", "why": "Attackers enable WDigest so passwords are kept in clear text in memory.", "action": "Set UseLogonCredential to 0 and reset passwords of users who logged on since.", "basis": "Behaviour"}, "RDP Restricted Admin enabled": {"tactic": "Exposure / posture", "technique": "T1550.002", "why": "Restricted Admin allows pass-the-hash over RDP.", "action": "Disable unless required.", "basis": "Configuration"}, "LSA protection (RunAsPPL) not enabled": {"tactic": "Exposure / posture", "technique": "T1003.001", "why": "Without LSA protection, credential dumping from lsass is easier.", "action": "Enable RunAsPPL.", "basis": "Configuration"}, "Kernel tainted by out-of-tree or unsigned module": {"tactic": "Defense evasion", "technique": "T1014", "why": "An unsigned or out-of-tree module is loaded; rootkits load this way, as do some vendor drivers.", "action": "Identify the module.", "basis": "Behaviour"}, "Kernel taint flag set": {"tactic": "Context", "technique": "", "why": "The kernel taint flag is set.", "action": "Review.", "basis": "Context"}, "Loaded module with no file on disk": {"tactic": "Defense evasion", "technique": "T1014", "why": "A loaded kernel module with no file is a strong rootkit sign.", "action": "Take a memory image and rebuild the host.", "basis": "Behaviour"}, "Kernel module file changed within window": {"tactic": "Defense evasion", "technique": "T1547.006", "why": "A kernel module file changed during the window.", "action": "Verify against the package.", "basis": "Behaviour"}, "Known rootkit module name loaded": {"tactic": "Defense evasion", "technique": "T1014", "why": "A loaded module has a known rootkit name.", "action": "Take a memory image and rebuild.", "basis": "Behaviour"}, "Crypto-miner configuration": {"tactic": "Impact", "technique": "T1496", "why": "Miner configuration files were found.", "action": "Remove after evidence capture and look for the entry point.", "basis": "Behaviour"}, "File hidden in system temp socket folder": {"tactic": "Defense evasion", "technique": "T1564.001", "why": "Files hidden in X11 or ICE socket folders are a common malware location.", "action": "Inspect the file.", "basis": "Behaviour"}, "YARA match:*": {"tactic": "Execution", "technique": "T1587.001", "why": "A YARA rule matched the file.", "action": "Review the rule and the file.", "basis": "Behaviour"}, "Container with host-level access": {"tactic": "Privilege escalation", "technique": "T1611", "why": "A privileged container or one with host mounts can take over the host.", "action": "Confirm it is required.", "basis": "Behaviour"}, "Container from suspicious image": {"tactic": "Execution", "technique": "T1610", "why": "A container image name matches attack or mining tools.", "action": "Inspect the container.", "basis": "Behaviour"}, "Defender detection": {"tactic": "Execution", "technique": "T1204", "why": "Microsoft Defender detected malware.", "action": "Review the detection and whether it was cleaned; look for related files.", "basis": "Behaviour"}, "Defender protection disabled": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Defender protection was switched off.", "action": "Re-enable and find who disabled it.", "basis": "Behaviour"}, "Defender configuration weakened": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Exclusions or disabled features weaken Defender; attackers exclude their staging folders.", "action": "Review and remove unexpected exclusions.", "basis": "Behaviour"}, "Defender real-time protection off": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Real-time protection is off.", "action": "Re-enable it.", "basis": "Behaviour"}, "Broad or risky Defender exclusion": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Exclusions for temp folders, whole drives or script hosts hide malware from scanning.", "action": "Remove the exclusion.", "basis": "Behaviour"}, "Defender antivirus disabled": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "Defender antivirus is disabled; this may be expected if another AV is used.", "action": "Confirm another AV is active.", "basis": "Configuration"}, "Defender signatures out of date": {"tactic": "Exposure / posture", "technique": "", "why": "Old signatures miss recent malware.", "action": "Update signatures.", "basis": "Configuration"}, "Defender tamper protection off": {"tactic": "Exposure / posture", "technique": "T1562.001", "why": "Without tamper protection, malware can switch Defender off.", "action": "Enable tamper protection.", "basis": "Configuration"}, "Security agent service not running": {"tactic": "Defense evasion", "technique": "T1562.001", "why": "A security agent is stopped; attackers stop EDR before acting.", "action": "Restart it and investigate.", "basis": "Behaviour"}, "Sysmon not installed": {"tactic": "Exposure / posture", "technique": "", "why": "Without Sysmon or EDR, process and network history is limited.", "action": "Deploy Sysmon or an EDR.", "basis": "Configuration"}, "PowerShell script block logging not enforced by policy": {"tactic": "Exposure / posture", "technique": "", "why": "Script block logging records PowerShell code, which recovered the attacker's sweep script in a reference case.", "action": "Enable it by Group Policy.", "basis": "Configuration"}, "SMBv1 server enabled": {"tactic": "Exposure / posture", "technique": "T1210", "why": "SMBv1 is outdated and exploitable.", "action": "Disable SMBv1.", "basis": "Configuration"}, "SELinux not enforcing": {"tactic": "Exposure / posture", "technique": "", "why": "SELinux is not enforcing.", "action": "Enable enforcing mode where supported.", "basis": "Configuration"}, "Remote access or dual-use tool installed": {"tactic": "Command and control", "technique": "T1219", "why": "Remote access tools are used by attackers for persistence.", "action": "Confirm it is approved.", "basis": "Behaviour"}, "Software installed within window": {"tactic": "Context", "technique": "", "why": "Software installed during the window.", "action": "Confirm with change records.", "basis": "Context"}, "Suspicious PowerShell script blocks": {"tactic": "Execution", "technique": "T1059.001", "why": "Logged PowerShell code matches attacker techniques; in the reference case it recovered a Base64-dropped network sweep script.", "action": "Review the blocks in the evidence file.", "basis": "Behaviour"}, "Suspicious process creation (4688)": {"tactic": "Execution", "technique": "T1059", "why": "Process creation events show attacker-style commands.", "action": "Review the events.", "basis": "Behaviour"}, "Suspicious process (Sysmon)": {"tactic": "Execution", "technique": "T1059", "why": "Sysmon recorded attacker-style processes.", "action": "Review the events.", "basis": "Behaviour"}, "Process holding AI provider credentials": {"tactic": "Execution", "technique": "T1059 / T1588.007", "why": "A running process has AI provider keys or endpoints in its environment. On a compromised server this is how an operator runs an AI agent or AI-driven framework from the host.", "action": "Identify the program and its owner; if not approved, capture memory and the binary, then revoke the key with the provider.", "basis": "Behaviour"}, "AI provider API key stored on server": {"tactic": "Command and control", "technique": "T1588.007 / T1552.001", "why": "An AI provider API key is stored on the server. Where it sits in attacker working folders, it identifies the account the operator used and can be reported for suspension.", "action": "Record the masked key and file, report the key to the provider for revocation, and remove it after evidence capture.", "basis": "Behaviour"}, "AI provider credentials in environment variables": {"tactic": "Execution", "technique": "T1588.007", "why": "AI provider keys are set in persistent environment variables, so agents can run unattended on this host.", "action": "Confirm the owner and purpose; remove and revoke if not approved.", "basis": "Behaviour"}, "Offensive MCP server configured for AI agent": {"tactic": "Execution", "technique": "T1059 / T1588.002", "why": "An AI agent is connected through MCP to offensive tooling (for example HexStrike, Kali, Metasploit, sqlmap, shell servers). This lets the model run scans and exploits by itself at machine speed.", "action": "Preserve the configuration and the agent transcripts; treat the host as an attack platform and isolate it.", "basis": "Behaviour"}, "AI agent configured to run without approval": {"tactic": "Execution", "technique": "T1059", "why": "The agent's permission prompts are disabled (bypassPermissions, --dangerously-skip-permissions, never-approve), so it can run any command without a human confirming it.", "action": "Preserve the settings file; remove the setting after evidence capture.", "basis": "Behaviour"}, "Offensive AI framework present": {"tactic": "Execution", "technique": "T1588.002", "why": "An AI-driven offensive framework (HexStrike AI, PentAGI, PentestGPT, CAI, Villager or offensive MCP servers) is installed. Attackers use these to automate reconnaissance, exploitation and lateral movement.", "action": "Preserve the folder and its logs, establish who installed it and when, and isolate the host if it was not an authorised test.", "basis": "Behaviour"}, "Offensive AI framework running": {"tactic": "Execution", "technique": "T1588.002", "why": "An AI-driven offensive framework is running now.", "action": "Capture memory and the process tree, then isolate the host.", "basis": "Behaviour"}, "Local AI model runtime on server": {"tactic": "Execution", "technique": "T1588.007", "why": "A local model runtime (Ollama, llama.cpp, vLLM and similar) is running on a server. Attackers run local models to avoid provider monitoring and account bans.", "action": "Confirm it is an approved workload.", "basis": "Behaviour"}, "Local AI model API listening": {"tactic": "Execution", "technique": "T1588.007", "why": "A local AI model API is listening on this host.", "action": "Confirm it is approved and not exposed.", "basis": "Behaviour"}, "AI agent run unattended or with approvals disabled": {"tactic": "Execution", "technique": "T1059", "why": "Shell history, scheduled tasks or processes show an AI agent run in non-interactive mode or with safety prompts switched off. This is how operators let an agent work through a target on its own.", "action": "Review the commands and transcripts; preserve them as evidence.", "basis": "Behaviour"}, "AI agent session worked inside server or web folders": {"tactic": "Execution", "technique": "T1059 / T1505.003", "why": "An AI agent session ran inside web roots, application servers or system folders, the pattern seen when an operator used an agent to inventory web shells and extract secrets.", "action": "Read the transcript to see exactly which files and secrets it touched; rotate those secrets.", "basis": "Behaviour"}, "Server contacted AI provider services": {"tactic": "Command and control", "technique": "T1071.001", "why": "The server reached AI provider APIs. Unless an approved application does this, it suggests an agent or AI framework was run from the host.", "action": "Identify the process and user that made the calls.", "basis": "Behaviour"}, "Operator proof, marker or loot files": {"tactic": "Collection", "technique": "T1074.001", "why": "Files named as proof, markers, probes or loot record each step of an intrusion. Automated and AI-driven operators commonly write them to verify success.", "action": "Preserve them; their timestamps give a precise timeline of the attacker's steps.", "basis": "Behaviour"}, "Vulnerable software: *": {"tactic": "Exposure / posture", "technique": "T1190 / T1068", "why": "The installed version or configuration matches a known exploited weakness. On its own this is exposure, not proof of attack; the correlated assessment section shows whether exploitation attempts or follow-on activity were also found.", "action": "Patch or mitigate as a priority; if exploitation attempts are also reported, investigate the host as compromised before patching removes evidence.", "basis": "Configuration"}, "Exploitation attempts: *": {"tactic": "Initial access", "technique": "T1190 / T1068", "why": "Logs or artefacts show attempts to exploit this specific weakness. Responses with 2xx or 5xx status, or follow-on persistence, suggest the attempt worked.", "action": "Review the matching requests and their times, compare with file creation and process activity at the same time, and block the sources.", "basis": "Behaviour"}, "ARTEX console or recording proxy port listening": {"tactic": "Command and control", "technique": "T1588.002 / T1090", "why": "Ports 8787 and 8788 are the defaults for the ARTEX agentic attack framework's console and traffic-recording proxy. A listener here suggests the host is being used to run AI-driven attacks.", "action": "Identify the process, preserve its database and logs, and isolate the host.", "basis": "Behaviour"}, "Offensive AI framework container": {"tactic": "Execution", "technique": "T1610 / T1588.002", "why": "A container runs an AI-driven offensive framework. Some public ARTEX images were themselves backdoored.", "action": "Preserve the container (docker export) and its volumes, then isolate the host.", "basis": "Behaviour"}, "Attack tool user agent in web logs": {"tactic": "Reconnaissance", "technique": "T1595.002", "why": "Requests carry the user agent of a scanner or attack tool that agentic frameworks drive (nuclei, ffuf, sqlmap, dalfox, katana, artex-enrich).", "action": "Review what the source requested and whether any request succeeded; block the source.", "basis": "Behaviour"}, "Machine-speed request bursts in web logs": {"tactic": "Reconnaissance", "technique": "T1595 / T1190", "why": "Hundreds of requests or errors per minute from one source is the pace of automated and AI-driven tooling. Agentic frameworks are fast and noisy, which makes this a useful early signal.", "action": "Correlate the burst window with exploitation attempts and file changes; rate-limit or block the source.", "basis": "Behaviour"}, "Hidden executable file": {"tactic": "Persistence", "technique": "T1564.001", "why": "An executable or script with a hidden name or attribute sits in a system, staging or web folder.", "action": "Hash and inspect the file; find what launches it.", "basis": "Behaviour"}, "Package manager hook runs custom command": {"tactic": "Persistence", "technique": "T1546", "why": "An apt hook runs a custom command on every package operation, a quiet persistence method.", "action": "Review and remove after evidence capture.", "basis": "Behaviour"}, "Package manager plugin changed within window": {"tactic": "Persistence", "technique": "T1546", "why": "A yum/dnf plugin changed during the window.", "action": "Review the change.", "basis": "Behaviour"}, "Custom systemd generator": {"tactic": "Persistence", "technique": "T1543.002", "why": "Systemd generators run at every boot before normal services, and are rarely checked.", "action": "Inspect the generator.", "basis": "Behaviour"}, "Library injection configured system-wide": {"tactic": "Defense evasion", "technique": "T1574.006", "why": "LD_AUDIT or LD_PRELOAD set system-wide injects code into every process.", "action": "Capture the library and investigate.", "basis": "Behaviour"}, "inetd/xinetd service spawns a shell": {"tactic": "Persistence", "technique": "T1543", "why": "An inetd service hands a shell to anyone connecting to its port.", "action": "Disable after evidence capture.", "basis": "Behaviour"}, "Shell function overrides a system command": {"tactic": "Defense evasion", "technique": "T1574 / T1056", "why": "A shell function replaces sudo, ssh, ls or ps to capture passwords or hide attacker files and processes.", "action": "Remove after evidence capture and treat typed passwords as stolen.", "basis": "Behaviour"}, "Process holding a raw packet socket": {"tactic": "Command and control", "technique": "T1205.002", "why": "A process outside the usual networking tools holds a raw packet socket. Passive backdoors (BPFDoor) wait for a magic packet instead of opening a port, so port scans miss them.", "action": "Capture the process memory and binary; isolate the host.", "basis": "Behaviour"}, "BPF programs loaded": {"tactic": "Defense evasion", "technique": "T1014", "why": "eBPF programs can be used by rootkits and passive backdoors, as well as by legitimate monitoring tools.", "action": "Confirm each program belongs to known software.", "basis": "Behaviour"}, "Hidden alternate data stream": {"tactic": "Defense evasion", "technique": "T1564.004", "why": "Data is hidden in an NTFS alternate data stream behind an innocent file, a known way to store payloads.", "action": "Extract the stream (Get-Content -Stream) and analyse it.", "basis": "Behaviour"}, "Fileless payload stored in registry": {"tactic": "Defense evasion", "technique": "T1027.011 / T1112", "why": "A large encoded script or PE file is stored in a registry value, a fileless persistence technique that file scanners miss.", "action": "Export the value as evidence, find what reads it (tasks, Run keys, WMI), then remove it.", "basis": "Behaviour"}, "IIS handler mapped to unusual binary": {"tactic": "Persistence", "technique": "T1505.004", "why": "An IIS handler points to a binary outside Windows or known products, which can be a request-handling backdoor.", "action": "Verify the binary and remove if unknown.", "basis": "Behaviour"}, "Scheduled task loads payload from registry or hidden stream": {"tactic": "Persistence", "technique": "T1053.005 / T1027.011", "why": "A task reads code from the registry or a hidden stream and runs it, a fileless persistence pattern.", "action": "Export the task and the payload source.", "basis": "Behaviour"}, "Not run as root": {"tactic": "Context", "technique": "", "why": "Checks were limited by permissions.", "action": "Re-run as root.", "basis": "Context"}, "Not run as administrator": {"tactic": "Context", "technique": "", "why": "Checks were limited by permissions.", "action": "Re-run elevated.", "basis": "Context"}, "Known attacker account name": {"tactic": "Persistence", "technique": "T1136.001 / T1078.003", "why": "An account on this host has a name the attacker created on other compromised servers. A rogue account with UID 0 is a second root login that survives password resets of the real root account.", "action": "Record the account (passwd and shadow lines, home folder, keys, last logons), then lock it with an expiry and nologin shell rather than deleting it, so evidence stays. Assume every credential used on or stored on this host is compromised: reset passwords, keys and tokens from a clean machine.", "basis": "Behaviour"}, "Accounts created seconds apart": {"tactic": "Persistence", "technique": "T1136", "why": "Several accounts were created within a minute or two of each other. The FBI describes this as a mark of AI-driven intrusions: an agent creates accounts at a pace and with a naming regularity that people do not.", "action": "Confirm with the system owner whether any of these accounts were requested. Lock unrequested accounts, check what each did, and search other hosts for the same names.", "basis": "Behaviour"}, "Password spraying followed by a successful logon": {"tactic": "Credential access", "technique": "T1110.003 / T1078", "why": "One source tried many different accounts and then logged in. Spraying followed straight away by use of the credential is typical of automated and agentic operators, which test every credential they find at once.", "action": "Reset the account that succeeded from a clean machine, review the session it opened, and block the source. Check other hosts for logons from the same source.", "basis": "Behaviour"}, "Password spraying": {"tactic": "Credential access", "technique": "T1110.003", "why": "One source tried many different account names. This is password spraying, usually automated.", "action": "Block the source, enforce lockout or rate limits, and check whether any of the tried accounts logged in elsewhere.", "basis": "Behaviour"}, "One source logged in to many accounts": {"tactic": "Lateral movement", "technique": "T1078", "why": "A single address logged in successfully as several accounts. Operators who harvest credentials on one host replay them quickly against the next.", "action": "Confirm whether the address is an approved jump host or automation server. If not, reset the accounts and examine the source host.", "basis": "Behaviour"}, "Machine-speed command or logon bursts": {"tactic": "Execution", "technique": "T1059", "why": "Twenty or more privileged commands or logons in one minute is faster than a person types. It points to a script or an AI agent driving the session.", "action": "Read the commands in the burst window, identify the session and the source, and treat the account used as compromised.", "basis": "Behaviour"}, "Machine-speed logon bursts": {"tactic": "Execution", "technique": "T1078", "why": "Twenty or more logons in one minute from one source point to a script or an AI agent.", "action": "Identify the source and the accounts used, and treat them as compromised if the source is not an approved system.", "basis": "Behaviour"}, "Remote logins to many hosts from this server": {"tactic": "Lateral movement", "technique": "T1021.004", "why": "Shell history, cron or running commands show SSH or copy sessions to many different hosts. This is how the campaign spreads from server to server.", "action": "List the target hosts from the evidence file, assess each of them, and block server-to-server SSH that is not needed.", "basis": "Behaviour"}, "Open admin sessions to many hosts": {"tactic": "Lateral movement", "technique": "T1021", "why": "This host holds open admin protocol sessions (SSH, SMB, RDP, WinRM, Proxmox) to many hosts at once, which is unusual for anything but a management server.", "action": "Confirm the host's role. If it is not a management server, isolate it and assess every target listed.", "basis": "Behaviour"}, "Rogue proxy port 19443 listening": {"tactic": "Command and control", "technique": "T1090", "why": "A process listens on port 19443, which this campaign uses for its proxies.", "action": "Record the process, its binary and connections, then isolate the host. Block port 19443 between segments.", "basis": "Behaviour"}, "Connection to a port 19443 proxy": {"tactic": "Command and control", "technique": "T1090", "why": "The host is connected to a port 19443 proxy used by this campaign.", "action": "Identify the process and the remote host, and assess the remote host as compromised.", "basis": "Behaviour"}, "Live sessions with overlay VPN (100.64.0.0/10) peers": {"tactic": "Command and control", "technique": "T1572 / T1133", "why": "Established sessions use mesh VPN addresses (Tailscale and similar use 100.64.0.0/10). The attacker enrols servers in its own tailnet to reach them without passing the firewall.", "action": "Identify the overlay software and its tailnet, remove unapproved enrolments after evidence capture, and block Tailscale control servers if the organisation does not use it.", "basis": "Behaviour"}, "Host holds an overlay VPN address": {"tactic": "Command and control", "technique": "T1133", "why": "An interface has a 100.64.0.0/10 address, so the host is in a mesh VPN.", "action": "Confirm the mesh is an approved organisational one; otherwise treat it as attacker access.", "basis": "Behaviour"}, "Hidden .cache executable": {"tactic": "Defense evasion", "technique": "T1564.001", "why": "A hidden file named .cache.* is executable. Implants in this campaign are staged under such names to look like cache files.", "action": "Hash the file and compare with the IOC list; isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "Behaviour"}, "Cloud instance metadata queried from a shell or job": {"tactic": "Credential access", "technique": "T1552.005", "why": "Commands reached the cloud metadata service, which hands out the instance's credentials. Agentic operators query it straight after landing on a cloud host.", "action": "Rotate the instance role credentials, review cloud audit logs (CloudTrail, Azure Activity, GCP Audit) for use of them, and require IMDSv2 or the equivalent.", "basis": "Behaviour"}, "Secret store or cloud identity commands run": {"tactic": "Credential access", "technique": "T1555 / T1552", "why": "Commands read secret stores or cloud identities. In the Barracuda intrusion the operator went from one exposed key to secret stores in many cloud accounts within hours.", "action": "Rotate every secret the commands could reach and review the secret store's audit log for the same period.", "basis": "Behaviour"}, "Kubernetes service-account token or cluster-admin abuse": {"tactic": "Privilege escalation", "technique": "T1528 / T1098", "why": "Commands read Kubernetes service-account tokens or created bindings, tokens or privileged workloads. A service-account token with broad rights gives control of the cluster.", "action": "Rotate service-account tokens, review RBAC bindings and audit logs, and remove workloads and bindings nobody can account for.", "basis": "Behaviour"}, "Kubernetes object created during the window": {"tactic": "Persistence", "technique": "T1098 / T1610", "why": "A cluster-admin binding, DaemonSet, CronJob or admission webhook was created during the window. The Barracuda operator left a Kubernetes backdoor of this kind.", "action": "Check each object against change records; delete unrecognised ones after exporting their YAML as evidence.", "basis": "Behaviour"}, "Kubernetes static pod manifest changed": {"tactic": "Persistence", "technique": "T1610", "why": "A static pod manifest changed. Static pods run on the node outside the API server's control.", "action": "Compare the manifest with the cluster build and restore it if it was not an approved change.", "basis": "Behaviour"}, "Search for cryptocurrency wallets or seed phrases": {"tactic": "Collection", "technique": "T1005 / T1552.001", "why": "Commands searched for wallet keystores, seed phrases or extended private keys. Recent ARTEX-linked intrusions hunted for these on servers.", "action": "Move any wallet material off the host and to new keys, and treat the host as compromised.", "basis": "Behaviour"}, "Data sent to a throwaway web endpoint": {"tactic": "Exfiltration", "technique": "T1567", "why": "Commands sent data to request-capture or tunnel services such as webhook.site. The FBI reports ARTEX operators posting command output to rotating webhook.site addresses.", "action": "Block these services at the proxy, work out what data was sent from the command lines, and treat the host as compromised.", "basis": "Behaviour"}, "LLM API called from a shell, job or process": {"tactic": "Command and control", "technique": "T1071.001", "why": "A shell, job or process called an LLM API directly. Agentic frameworks call DeepSeek, GLM, Grok and other models to plan each step; a server doing this outside an approved application is likely running the agent.", "action": "Identify the process and its working folder, preserve its files and logs, and report the API account to the provider.", "basis": "Behaviour"}, "LLM API called from a shell or job": {"tactic": "Command and control", "technique": "T1071.001", "why": "A shell or job called an LLM API directly, which an agent planning from this host would do.", "action": "Preserve the history and the files it touched, and report the API account to the provider.", "basis": "Behaviour"}, "Cloud or cluster credential file": {"tactic": "Credential access", "technique": "T1552.001", "why": "Cloud or cluster credentials are stored on this host. Anyone who controls the host can use them; an exposed cloud key was the entry point into Barracuda's cloud estate.", "action": "Rotate the credentials from a clean machine and review cloud audit logs for their use during the window.", "basis": "Configuration"}, "Cloud access key exposed in web content": {"tactic": "Initial access", "technique": "T1552.001", "why": "A cloud access key or service-account credential sits under the web root where anyone may fetch it. This is the kind of exposure that opened the Barracuda intrusion.", "action": "Remove the file from the web root, rotate the key at once, and review cloud audit logs for its use.", "basis": "Behaviour"}, "Network summary": {"tactic": "Discovery", "technique": "", "why": "A one-page view of listeners, remote peers, scanning, overlay sessions, campaign ports and attacker addresses at collection time.", "action": "Read it alongside the findings; unexpected listeners and peers are worth a second look.", "basis": "Context"}}, "categories": {"_default": {"tactic": "Context", "technique": "", "why": "This item is listed for analyst review.", "action": "Review against change records.", "basis": "Context"}, "IOC": {"tactic": "Execution", "technique": "T1036 / T1105", "why": "The path matches naming used by the same attacker (campaign marker, implant, staging folder or tool name). Names can collide by chance, so confirm with the file content or hash, but these names were chosen by the operator and are rarely found on clean systems.", "action": "Hash the file and compare with the IOC list, check its timestamps against the timeline, and isolate the host from the network while keeping it powered on, preserve evidence, then hunt for the same indicator on every other host.", "basis": "IOC match"}, "Accounts": {"tactic": "Persistence", "technique": "T1098", "why": "Account changes or settings that can give an attacker access.", "action": "Confirm with the owner.", "basis": "Behaviour"}, "Logons": {"tactic": "Initial access", "technique": "T1078", "why": "Logon activity worth review.", "action": "Confirm with the user.", "basis": "Behaviour"}, "Logs": {"tactic": "Defense evasion", "technique": "T1070", "why": "Logging is reduced or tampered.", "action": "Restore logging.", "basis": "Behaviour"}, "Processes": {"tactic": "Execution", "technique": "T1059", "why": "Process behaviour worth review.", "action": "Investigate the process.", "basis": "Behaviour"}, "Network": {"tactic": "Command and control", "technique": "T1071", "why": "Network activity worth review.", "action": "Investigate the connection.", "basis": "Behaviour"}, "Persistence": {"tactic": "Persistence", "technique": "T1547", "why": "A mechanism that can restart attacker code.", "action": "Review and remove after evidence capture.", "basis": "Behaviour"}, "Files": {"tactic": "Execution", "technique": "T1105", "why": "File system item worth review.", "action": "Inspect the file.", "basis": "Behaviour"}, "Web": {"tactic": "Persistence", "technique": "T1505.003", "why": "Web server item worth review.", "action": "Inspect the file or request.", "basis": "Behaviour"}, "Malware": {"tactic": "Execution", "technique": "T1204", "why": "Malware indicator.", "action": "Investigate.", "basis": "Behaviour"}, "Kernel": {"tactic": "Defense evasion", "technique": "T1014", "why": "Kernel-level item worth review.", "action": "Investigate.", "basis": "Behaviour"}, "Containers": {"tactic": "Execution", "technique": "T1610", "why": "Container item worth review.", "action": "Investigate.", "basis": "Behaviour"}, "Users": {"tactic": "Execution", "technique": "T1059", "why": "User activity worth review.", "action": "Review.", "basis": "Behaviour"}, "Posture": {"tactic": "Exposure / posture", "technique": "", "why": "A configuration weakness that makes attacks easier.", "action": "Fix during hardening.", "basis": "Configuration"}, "Exposure / posture": {"tactic": "Exposure / posture", "technique": "", "why": "A configuration weakness that makes attacks easier.", "action": "Fix during hardening.", "basis": "Configuration"}, "Application": {"tactic": "Exposure / posture", "technique": "T1190", "why": "Application server item worth review.", "action": "Review.", "basis": "Behaviour"}, "Command and control": {"tactic": "Command and control", "technique": "T1071", "why": "Possible C2 or tunnel.", "action": "Investigate.", "basis": "Behaviour"}, "Privilege escalation": {"tactic": "Privilege escalation", "technique": "T1068", "why": "Privilege escalation risk or artefact.", "action": "Investigate.", "basis": "Behaviour"}, "Credential access": {"tactic": "Credential access", "technique": "T1003", "why": "Credential theft risk or artefact.", "action": "Investigate.", "basis": "Behaviour"}, "Credentials": {"tactic": "Credential access", "technique": "T1003", "why": "Credential theft risk or artefact.", "action": "Investigate.", "basis": "Behaviour"}, "Discovery": {"tactic": "Discovery", "technique": "T1046", "why": "Network discovery activity.", "action": "Investigate.", "basis": "Behaviour"}, "Lateral movement": {"tactic": "Lateral movement", "technique": "T1021", "why": "Lateral movement activity.", "action": "Investigate.", "basis": "Behaviour"}, "Exfiltration": {"tactic": "Exfiltration", "technique": "T1041", "why": "Data leaving the host.", "action": "Investigate.", "basis": "Behaviour"}, "Initial access": {"tactic": "Initial access", "technique": "T1190", "why": "Ways an attacker could get in or did get in.", "action": "Investigate.", "basis": "Behaviour"}, "Defense evasion": {"tactic": "Defense evasion", "technique": "T1070", "why": "Anti-forensic activity.", "action": "Investigate.", "basis": "Behaviour"}, "Execution": {"tactic": "Execution", "technique": "T1059", "why": "Execution activity.", "action": "Investigate.", "basis": "Behaviour"}, "Software": {"tactic": "Context", "technique": "", "why": "Installed software listed for review.", "action": "Confirm.", "basis": "Context"}, "Vulnerability": {"tactic": "Exposure / posture", "technique": "T1190", "why": "A known weakness on this host.", "action": "Patch or mitigate.", "basis": "Configuration"}, "Reconnaissance": {"tactic": "Reconnaissance", "technique": "T1595", "why": "Scanning or probing activity.", "action": "Review the sources.", "basis": "Behaviour"}, "Collection": {"tactic": "Collection", "technique": "T1074", "why": "Staged data or loot.", "action": "Review.", "basis": "Behaviour"}, "Coverage": {"tactic": "Context", "technique": "", "why": "Collection coverage note.", "action": "Re-run with full rights.", "basis": "Context"}}, "next_steps": {"HIGH": ["Treat the host as compromised. Keep it powered on, isolate it from the network (EDR containment or switch port), and capture memory and disk images before any cleaning.", "Send this report and the evidence archive to the incident response team and agree who leads the response.", "Run this assessment on every host in the same network segments and on hosts that share credentials with this one; merge the results to see the spread.", "Plan credential resets from a clean machine for every account used on this host, plus service, database and API secrets stored on it. Do them together with eradication so the attacker cannot re-enter.", "Block the attacker addresses and domains listed in the IOC matches at the perimeter, DNS and proxy, and search firewall/NetFlow logs for other hosts contacting them.", "Where AI tools were used by the attacker, preserve agent transcripts and masked API keys, and report the accounts to the AI provider (for Claude: Anthropic's content reporting form or usersafety@anthropic.com) so they can be suspended.", "Rebuild rather than clean hosts with root-level persistence (PAM modules, rootkits, UID 0 accounts, implants in /etc), then patch the entry point before reconnecting."], "MEDIUM": ["Review each MEDIUM finding against change records with the system owner within 24 hours.", "Where a finding cannot be explained, escalate to incident response and preserve the host.", "Fix the configuration weaknesses listed to reduce exposure."], "INFO": ["No strong indicators were found. Keep the archive as a baseline and re-run after any alert.", "Address the posture findings during normal hardening."]}, "method": "The assessment ran locally, read-only, with no network connections. It reviewed accounts, logons and authentication logs, processes and their binaries, network connections and listeners, persistence locations, file system changes, package integrity, web servers and their logs, application servers (Tomcat, GeoServer, SQL Server, PostgreSQL), overlay VPNs and tunnels, AI-assisted intrusion tooling (AI agents, offensive AI frameworks, MCP servers, AI API keys, local models, agent transcripts), autonomous attack behaviour (accounts created seconds apart, spraying followed by immediate logon, machine-speed bursts, fast fan-out, cloud metadata, secret store and Kubernetes abuse, wallet hunting, LLM API calls), and security posture. All findings were also compared with a set of indicators of compromise (hashes, file names, strings, addresses, domains, URIs, task and service names) taken from confirmed intrusions. Limits: tools running on a compromised host can be deceived by kernel rootkits; findings are indicators that need analyst confirmation; a clean result does not prove the host is clean."}''')

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
SEV_RGB = {"HIGH": (0.75, 0.13, 0.11), "MEDIUM": (0.82, 0.50, 0.02), "LOW": (0.20, 0.40, 0.75), "INFO": (0.45, 0.48, 0.52)}
TACTICS = ["Reconnaissance", "Initial access", "Execution", "Persistence", "Privilege escalation", "Defense evasion",
           "Credential access", "Discovery", "Lateral movement", "Collection", "Command and control", "Exfiltration",
           "Impact", "Exposure / posture", "Context"]


def u(s):
    if s is None:
        return u""
    if PY2 and isinstance(s, str):
        return s.decode("utf-8", "replace")
    return s if not PY2 else unicode(s)  # noqa: F821


def read_csv(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with io.open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read().lstrip(u"\ufeff")
    if PY2:
        data = text.encode("utf-8").splitlines()
        rdr = csv.reader(data)
        rows = [[c.decode("utf-8", "replace") for c in r] for r in rdr]
    else:
        rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return []
    hdr = rows[0]
    return [dict(zip(hdr, r)) for r in rows[1:] if r]


def write_csv(path, header, rows):
    if PY2:
        with open(path, "wb") as fh:
            fh.write(b"\xef\xbb\xbf")
            w = csv.writer(fh)
            w.writerow([h.encode("utf-8") for h in header])
            for r in rows:
                w.writerow([u(r.get(h, "")).encode("utf-8") for h in header])
    else:
        with io.open(path, "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            for r in rows:
                w.writerow([r.get(h, "") for h in header])


def kb_for(check, category):
    k = KB["checks"].get(check)
    if not k:
        for key, v in KB["checks"].items():
            if key.endswith("*") and check.startswith(key[:-1]):
                k = v
                break
    if not k:
        k = KB["categories"].get(category, KB["categories"]["_default"])
    return k


# ---------------------------------------------------------------- load data
base = read_csv(os.path.join(OUT, "findings.csv"))
timeline = read_csv(os.path.join(OUT, "timeline.csv"))
sysinfo = u""
for name in ("system.txt",):
    p = os.path.join(OUT, "raw", name)
    if os.path.exists(p):
        with io.open(p, "r", encoding="utf-8", errors="replace") as fh:
            sysinfo = fh.read()[:6000]


def sysval(label):
    m = re.search(r"^" + re.escape(label) + r":\s*(.+)$", sysinfo, re.M)
    return m.group(1).strip() if m else u""


host = sysval("Host").split()[0] if sysval("Host") else os.path.basename(OUT)
osname = sysval("OS") or u""
if not osname:
    m = re.search(r'PRETTY_NAME="([^"]+)"', sysinfo)
    osname = m.group(1) if m else u""
run_utc = sysval("Run (UTC)")
window = sysval("Window days")
admin = sysval("Root") or sysval("Admin")

findings = []
seen = set()
for r in base:
    sev = (r.get("severity") or "INFO").upper()
    key = (sev, r.get("check", ""), r.get("detail", ""))
    if key in seen:
        continue
    seen.add(key)
    k = kb_for(r.get("check", ""), r.get("category", ""))
    findings.append({
        "severity": sev, "category": r.get("category", ""), "check": r.get("check", ""),
        "detail": r.get("detail", ""), "evidence": r.get("evidence", ""),
        "tactic": k.get("tactic", "Context"), "technique": k.get("technique", ""),
        "basis": "IOC match" if r.get("check", "").startswith("Known IOC") else k.get("basis", "Behaviour"),
        "reasoning": k.get("why", ""), "recommendation": k.get("action", ""),
    })
findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), 0 if f["basis"] == "IOC match" else 1,
                             TACTICS.index(f["tactic"]) if f["tactic"] in TACTICS else 99, f["check"]))
for i, f in enumerate(findings, 1):
    f["id"] = "F-%03d" % i

cnt = dict((s, sum(1 for f in findings if f["severity"] == s)) for s in SEV_ORDER)
ioc_hits = [f for f in findings if f["basis"] == "IOC match"]
if ioc_hits or cnt["HIGH"]:
    verdict = u"Compromise indicators found: treat as an active incident"
    if ioc_hits:
        verdict = u"Known attacker indicators found: treat as compromised"
    vsev = "HIGH"
elif cnt["MEDIUM"]:
    verdict, vsev = u"Suspicious activity: analyst review required", "MEDIUM"
else:
    verdict, vsev = u"No strong indicators of compromise found", "INFO"

by_tactic = {}
for f in findings:
    if f["severity"] in ("HIGH", "MEDIUM"):
        by_tactic.setdefault(f["tactic"], []).append(f)

# key themes: distinct HIGH checks with counts
themes = []
tmp = {}
for f in findings:
    if f["severity"] == "HIGH":
        tmp.setdefault(f["check"], []).append(f)
for chk, lst in sorted(tmp.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    themes.append((chk, len(lst), lst[0]))

# recommended actions, de-duplicated, in severity order
actions = []
for f in findings:
    if f["severity"] in ("HIGH", "MEDIUM") and f["recommendation"] and f["recommendation"] not in actions:
        actions.append(f["recommendation"])
general = KB.get("next_steps", {}).get(vsev, [])


MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
def norm_time(s):
    """Return an ISO 8601 UTC string where the input format and offset are known, else the input trimmed."""
    s = (s or u"").strip()
    m = re.match(r"(\d{1,2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2})(?::(\d{2}))?(?: ([+-])(\d{2})(\d{2}))?", s)
    if m and m.group(2) in MONTHS:
        d = datetime.datetime(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6) or 0))
        if m.group(7):
            off = datetime.timedelta(hours=int(m.group(8)), minutes=int(m.group(9)))
            d = d - off if m.group(7) == "+" else d + off
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?", s)
    if m:
        d = datetime.datetime(*[int(m.group(i)) for i in range(1, 7)])
        z = m.group(7)
        if z and z != "Z":
            sign = 1 if z[0] == "+" else -1
            hh, mm = int(z[1:3]), int(z[-2:])
            d = d - sign * datetime.timedelta(hours=hh, minutes=mm)
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    return s
for t in timeline:
    t["time"] = norm_time(t.get("time", ""))
tl_rows = []
for t in timeline:
    tm = t.get("time", "")
    if tm:
        tl_rows.append(t)
tl_rows.sort(key=lambda t: t.get("time", ""))
tl_rows = tl_rows[:400]


# ---------------------------------------------------------------- correlation engine
ID_RE = re.compile(r"(CVE-\d{4}-\d{4,7}|Tomcat-Manager|Redis-write|ProxyShell-ProxyNotShell)")
ALIAS = {  # check -> (id, role)
    "GeoServer vulnerable to CVE-2024-36401": ("CVE-2024-36401", "vuln"),
    "GeoServer remote code execution attempts (CVE-2024-36401)": ("CVE-2024-36401", "exploit"),
    "Weak Tomcat Manager credentials": ("Tomcat-Manager", "vuln"),
    "Tomcat Manager account enabled": ("Tomcat-Manager", "vuln"),
    "Tomcat Manager deployment requests": ("Tomcat-Manager", "exploit"),
    "pkexec vulnerable to PwnKit (CVE-2021-4034)": ("CVE-2021-4034", "vuln"),
    "PwnKit exploitation artefact": ("CVE-2021-4034", "exploit"),
    "PwnKit exploitation attempt in logs": ("CVE-2021-4034", "exploit"),
    "SQL sa login enabled": ("MSSQL-abuse", "vuln"),
    "SQL Server OS command execution currently enabled": ("MSSQL-abuse", "vuln"),
    "SQL Server brute force or password spraying": ("MSSQL-abuse", "exploit"),
    "SQL Server command execution feature enabled": ("MSSQL-abuse", "exploit"),
    "Weak Tomcat Manager credentials ": ("Tomcat-Manager", "vuln"),
}
POST_TACTICS = ("Persistence", "Execution", "Privilege escalation", "Command and control", "Credential access", "Lateral movement", "Collection", "Exfiltration", "Impact", "Defense evasion")
chains = {}
for f in findings:
    role, ids = None, []
    if f["check"] in ALIAS:
        i, role = ALIAS[f["check"]]
        ids = [i]
    elif f["check"].startswith("Vulnerable software"):
        role, ids = "vuln", ID_RE.findall(f["check"]) or [f["check"].split("(")[-1].rstrip(")")]
    elif f["check"].startswith("Exploitation attempts"):
        role, ids = "exploit", ID_RE.findall(f["check"]) or [f["check"].split("(")[-1].rstrip(")")]
    for i in ids:
        c = chains.setdefault(i, {"id": i, "product": "", "vuln": [], "exploit": []})
        c[role].append(f)
        if not c["product"]:
            m = re.match(r"(?:Vulnerable software|Exploitation attempts): (.+?) \(", f["check"])
            c["product"] = m.group(1) if m else f["check"]
post = [f for f in findings if f["severity"] == "HIGH" and f["tactic"] in POST_TACTICS]
webshell = [f for f in findings if f["severity"] == "HIGH" and re.search(r"web shell|Web shell|Script file (inside|in) upload|spawned shell|webshell", f["check"])]
def success(fs):
    for f in fs:
        m = re.search(r"\((\d+) answered 2xx/5xx\)", f["detail"])
        if m and int(m.group(1)) > 0:
            return True
        if "artefact" in f["check"] or "Redis RDB header" in f["detail"] or "feature enabled" in f["check"]:
            return True
    return False
for c in chains.values():
    if c["exploit"] and (ioc_hits or webshell) and (c["vuln"] or success(c["exploit"])):
        c["outcome"], c["conf"] = "Exploited: attempts plus follow-on compromise evidence", "High"
    elif c["exploit"] and c["vuln"] and success(c["exploit"]):
        c["outcome"], c["conf"] = "Likely exploited: vulnerable and attempts received success responses", "Medium-High"
    elif c["exploit"] and c["vuln"]:
        c["outcome"], c["conf"] = "Attempted against a vulnerable component", "Medium"
    elif c["exploit"]:
        c["outcome"], c["conf"] = "Attempted; host not detected as vulnerable (verify version)", "Low-Medium"
    else:
        c["outcome"], c["conf"] = "Exposed; no attempt seen in available logs", "Exposure"
chain_list = sorted(chains.values(), key=lambda c: ({"High": 0, "Medium-High": 1, "Medium": 2, "Low-Medium": 3}.get(c["conf"], 4), c["id"]))

def tl_first(keyword_re):
    best = None
    for t in timeline:
        if re.search(keyword_re, t.get("event", "") + " " + t.get("detail", ""), re.I) and t.get("time"):
            if best is None or t["time"] < best["time"]:
                best = t
    return best
ia = []
for c in chain_list:
    if c["exploit"]:
        t = tl_first(re.escape(c["id"]) + "|" + re.escape(c["product"][:20]))
        ia.append((t["time"] if t else "zzzz", "Exploitation of %s (%s)" % (c["product"], c["id"]), c["conf"]))
for chk in ("Brute force followed by successful logon", "SSH logon from public IP", "Logon from public IP", "RDP connection from public IP", "Logins from overlay VPN (100.64.0.0/10) addresses", "Weak Tomcat Manager credentials", "Machine-speed request bursts in web logs", "Known IOC: attacker IP or domain in logs", "Known IOC: attacker IP, domain or URI in logs"):
    if any(f["check"] == chk for f in findings):
        rx = {"Machine-speed request bursts in web logs": r"machine-speed burst", "Known IOC: attacker IP or domain in logs": r"attacker-infrastructure",
              "Known IOC: attacker IP, domain or URI in logs": r"indicator line", "Weak Tomcat Manager credentials": r"Tomcat-Manager|Tomcat Manager"}.get(chk)
        t = tl_first(rx) if rx else None
        ia.append((t["time"] if t else "zzzz", chk, "Medium"))
ia.sort(key=lambda x: x[0])
logged = [t for t in tl_rows if t.get("source") not in ("filesystem", "process") and re.match(r"\d{4}-", t.get("time", ""))]
first_evt = logged[0] if logged else None

narr = []
for t in TACTICS:
    lst = [f for f in findings if f["tactic"] == t and f["severity"] in ("HIGH", "MEDIUM")]
    if not lst:
        continue
    names = []
    for f in sorted(lst, key=lambda f: SEV_ORDER[f["severity"]]):
        if f["check"] not in names:
            names.append(f["check"])
    narr.append((t, len(lst), names[:3], any(f["severity"] == "HIGH" for f in lst)))

def inv(pred):
    out, seen2 = [], set()
    for f in findings:
        if f["severity"] in ("HIGH", "MEDIUM") and pred(f) and f["detail"] not in seen2:
            seen2.add(f["detail"]); out.append(f)
    return out
inv_persist = inv(lambda f: f["tactic"] == "Persistence" or re.search(r"backdoor|Hidden|hidden|web shell|Web shell|dropper|socket", f["check"]))
inv_ai = inv(lambda f: re.search(r"AI |ARTEX|MCP|Offensive AI|agent|Machine-speed|tool user agent|Operator proof", f["check"]))
inv_creds = inv(lambda f: f["tactic"] == "Credential access" or re.search(r"API key|credentials|shadow|Credential", f["check"] + f["detail"]))

score = 0
score += 50 if ioc_hits else 0
score += min(30, 3 * cnt["HIGH"])
score += min(10, cnt["MEDIUM"])
score += min(20, 10 * sum(1 for c in chain_list if c["conf"] in ("High", "Medium-High")))
score = min(100, score)
level = "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 30 else "Low"
corr_rows = [{"id": c["id"], "product": c["product"], "vulnerable": "yes" if c["vuln"] else "not detected",
              "attempts": str(len(c["exploit"])), "outcome": c["outcome"], "confidence": c["conf"],
              "evidence": "; ".join(sorted(set(f["evidence"] for f in c["vuln"] + c["exploit"] if f["evidence"])))[:300]} for c in chain_list]

# ---------------------------------------------------------------- incident threads (entity correlation)
# Findings that concern the same artefact, campaign marker, account or address are joined into one thread, so one
# implant reported by six checks appears once, with the checks as corroboration. Threads are then placed in time.
TEMP_ROOTS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/mnt/", "/media/", "/root/", "/srv/", "/opt/")
PATH_RE = re.compile(r"(?<![\w.])(/(?:[\w.@+~-]+/)*[\w.@+~-]+)")
GENERIC_PATHS = re.compile(r"^/(etc/(passwd|shadow|group|gshadow)|proc|sys|dev/null)$")
SYSTEM_PATHS = re.compile(r"^/(usr/)?(s?bin|lib(32|64|exec)?)/|^/etc/(resolv\.conf|pam\.d)$|^/(bin|usr)$")
def entity_keys(f):
    keys = set()
    d = f["detail"]
    for host_ in re.findall(r"[a-z][a-z0-9+.-]*://([^/\s:]+)", d):
        keys.add("url:" + host_.lower())
    d = re.sub(r"[a-z][a-z0-9+.-]*://\S+", " ", d)
    d = re.split(r" contains: ", d)[0]
    d = re.sub(r"\b(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|PROPFIND) +/\S*", " ", d)
    for p in PATH_RE.findall(d):
        if p.startswith(("/proc/", "/sys/", "/dev/null")) or len(p) < 4 or p.count("/") == 1 and p in ("/etc", "/var", "/tmp", "/usr", "/opt", "/srv", "/home", "/root", "/mnt", "/media", "/dev", "/run", "/boot", "/lib", "/bin", "/sbin"):
            continue
        if GENERIC_PATHS.match(p):
            keys.add("accounts")
            continue
        if SYSTEM_PATHS.match(p) and not re.search(r"^Known IOC|differs from its package|binary changed|ELF program|Hidden executable", f["check"]):
            continue
        parts = p.strip("/").split("/")
        root = "/" + parts[0] + "/"
        if root in TEMP_ROOTS or p.startswith(("/var/tmp/", "/run/shm/")):
            depth = 3 if p.startswith(("/var/tmp/", "/run/shm/")) else 2
            keys.add("path:" + "/" + "/".join(parts[:depth]) if len(parts) > depth else "path:" + p)
        else:
            keys.add("path:" + p)
    for h in re.findall(r"\b[0-9a-f]{64}\b", d):
        keys.add("sha:" + h)
    for pid in re.findall(r"\b(?:PID|pid=?)\s*(\d{2,7})\b", d):
        keys.add("pid:" + pid)
    for m in re.findall(r"Campaign marker '([^']+)'", d):
        keys.add("marker:" + m.lower())
    if f["category"] == "Impact" or re.search(r"^Account (database|changed)|^Administrator|^Password changed|UID 0|no login shell|account (locked|expired)|nologin|Proxmox users", f["check"]):
        keys.add("accounts")
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", d):
        if not ip.startswith(("127.", "0.")) and f["check"] not in ("Custom hosts file entry", "IP target list in working folder"):
            keys.add("ip:" + ip)
    return keys

parent = {}
def find(x):
    while parent.setdefault(x, x) != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x
def union(a, b):
    ra, rb = find(a), find(b)
    if ra != rb:
        parent[rb] = ra
fkeys = {}
for f in findings:
    if f["severity"] == "INFO" or f["tactic"] == "Context":
        continue
    ks = entity_keys(f)
    fkeys[f["id"]] = ks
    union("f:" + f["id"], "f:" + f["id"])
    for k in ks:
        union("f:" + f["id"], k)
# A folder and the files inside it belong together
pkeys = sorted(set(k for ks in fkeys.values() for k in ks if k.startswith("path:")))
for i, a in enumerate(pkeys):
    for b in pkeys[i + 1:]:
        if b.startswith(a + "/") and a.count("/") >= 2:
            union(a, b)
groups = {}
for f in findings:
    if f["id"] in fkeys:
        groups.setdefault(find("f:" + f["id"]), []).append(f)

def tl_times(paths):
    ts = []
    for t in tl_rows:
        tt = norm_time(t.get("time", "")) if t.get("time") else ""
        if not re.match(r"\d{4}-", tt or ""):
            continue
        txt = t.get("event", "") + " " + t.get("detail", "")
        if any(p in txt for p in paths):
            ts.append(tt)
    return ts

threads = []
for root, fs in groups.items():
    keys = set()
    for f in fs:
        keys |= fkeys[f["id"]]
    paths = sorted(k[5:] for k in keys if k.startswith("path:"))
    markers = sorted(k[7:] for k in keys if k.startswith("marker:"))
    checks = []
    for f in sorted(fs, key=lambda f: SEV_ORDER[f["severity"]]):
        if f["check"] not in checks:
            checks.append(f["check"])
    bases = set(f["basis"] for f in fs)
    sev = min((f["severity"] for f in fs), key=lambda s: SEV_ORDER[s])
    running = any(re.search(r"[Pp]rocess|running", f["check"]) for f in fs)
    if ("IOC match" in bases and len(checks) >= 2) or (sev == "HIGH" and len(checks) >= 3):
        conf = "High"
    elif len(checks) >= 2 or "IOC match" in bases:
        conf = "Medium"
    else:
        conf = "Low (one check only)"
    if markers:
        title = u"Campaign marker '%s' (%d path(s))" % ("', '".join(markers), len(paths))
    elif "accounts" in keys and not paths:
        title = u"Account changes and administrator lockout"
    elif "accounts" in keys:
        title = u"Account changes and related files"
    elif paths:
        common = os.path.commonprefix(paths)
        common = common if common in paths else common.rsplit("/", 1)[0]
        if len(paths) == 1:
            title = u"Artefact %s" % paths[0]
        elif common.count("/") >= 2:
            title = u"Artefact %s/ (%d paths)" % (common.rstrip("/"), len(paths))
        else:
            title = u"Artefacts %s and %d related path(s)" % (paths[0], len(paths) - 1)
    else:
        ips = sorted(k[3:] for k in keys if k.startswith("ip:"))
        title = u"Activity involving %s" % (", ".join(ips[:3]) if ips else checks[0])
    ts = tl_times(paths) if paths else []
    for f in fs:
        for m in re.findall(r"(?:mtime[ =]|modified |changed )(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?)", f["detail"]):
            ts.append(norm_time(m))
    ts = sorted(t for t in ts if t)
    threads.append({"title": title, "severity": sev, "confidence": conf, "findings": fs, "checks": checks, "paths": paths,
                    "running": running, "first": ts[0] if ts else "", "last": ts[-1] if ts else "",
                    "ids": [f["id"] for f in fs], "ioc": "IOC match" in bases})
CONF_ORDER = {"High": 0, "Medium": 1}
threads.sort(key=lambda t: (CONF_ORDER.get(t["confidence"], 2), SEV_ORDER[t["severity"]], t["first"] or "9999"))
for i, t in enumerate(threads, 1):
    t["tid"] = "T-%02d" % i
    for f in t["findings"]:
        f["thread"] = t["tid"]
strong = [t for t in threads if t["confidence"] != "Low (one check only)"]
weak = [t for t in threads if t["confidence"] == "Low (one check only)"]

def thread_text(t):
    s = u"%d finding(s) from %d independent check(s): %s." % (len(t["findings"]), len(t["checks"]), u"; ".join(t["checks"][:6]))
    if t["running"]:
        s += u" A process from this artefact was running at collection time."
    if t["first"]:
        s += u" Observed %s%s." % (t["first"], (u" to " + t["last"]) if t["last"] and t["last"] != t["first"] else u"")
    if t.get("backdated"):
        s += u" Some file times predate the look-back window: back-dated (timestomped) or copied with original times."
    return s

# Local time for the story (the time zone recorded by the host script)
m = re.search(r"Time zone: [^(]*\(([+-]\d{2}), ([+-]\d{2})(\d{2})\)", sysinfo)
TZOFF = (int(m.group(2)) * 60 + (1 if m.group(2)[0] != "-" else -1) * int(m.group(3))) if m else 0
def local(ts):
    try:
        import datetime as _dt
        d = _dt.datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S") + _dt.timedelta(minutes=TZOFF)
        return d.strftime("%Y-%m-%d %H:%M") + (u" (UTC%+03d:%02d)" % (TZOFF // 60, abs(TZOFF) % 60) if TZOFF else u" UTC")
    except Exception:
        return ts
episodes = []
import datetime as _dt2
def _p(ts):
    try:
        return _dt2.datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")
    except Exception:
        return None
# Place each thread at the start of its activity inside the look-back window. Times before the window are usually
# copied or back-dated file times (timestomping) and would stretch an episode over years, so they are not used here.
try:
    _r = re.sub(r"[^0-9]", "", run_utc or "")[:14]
    _since = _dt2.datetime.strptime(_r, "%Y%m%d%H%M%S") - _dt2.timedelta(days=int(window or 30))
except Exception:
    _since = None
for t in threads:
    inw = [x for x in ([t["first"], t["last"]] + []) if _p(x) and (_since is None or _p(x) >= _since)]
    t["anchor"] = min(inw) if inw else ""
    t["anchor_end"] = max(inw) if inw else ""
    t["backdated"] = bool(t["first"] and _since and _p(t["first"]) and _p(t["first"]) < _since)
for t in sorted([t for t in strong if t["anchor"]], key=lambda t: t["anchor"]):
    if episodes and (_p(t["anchor"]) - _p(episodes[-1]["last"])).total_seconds() <= 6 * 3600:
        episodes[-1]["threads"].append(t)
        episodes[-1]["last"] = max(episodes[-1]["last"], t["anchor_end"])
    else:
        episodes.append({"first": t["anchor"], "last": t["anchor_end"], "threads": [t]})
hyper = [f for f in base if f.get("check") == "Host is a Proxmox VE hypervisor"]

# ---------------------------------------------------------------- CSV
hdr = ["id", "severity", "basis", "tactic", "technique", "category", "check", "detail", "evidence", "reasoning", "recommendation", "thread"]
write_csv(os.path.join(OUT, "findings.csv"), hdr, findings)
write_csv(os.path.join(OUT, "timeline.csv"), ["time", "source", "event", "detail"], tl_rows)
write_csv(os.path.join(OUT, "threads.csv"), ["thread", "title", "severity", "confidence", "first", "last", "findings", "checks", "paths"],
          [{"thread": t["tid"], "title": t["title"], "severity": t["severity"], "confidence": t["confidence"], "first": t["first"], "last": t["last"],
            "findings": " ".join(t["ids"]), "checks": "; ".join(t["checks"]), "paths": "; ".join(t["paths"][:30])} for t in threads])
write_csv(os.path.join(OUT, "correlation.csv"), ["id", "product", "vulnerable", "attempts", "outcome", "confidence", "evidence"], corr_rows)

# ---------------------------------------------------------------- TXT
L = []
L.append(u"HOST COMPROMISE ASSESSMENT REPORT  (HCA v%s)" % VERSION)
L.append(u"Host: %s   OS: %s" % (host, osname))
L.append(u"Collected (UTC): %s   Look-back window: %s days   Privileged run: %s" % (run_utc, window, admin))
L.append(u"VERDICT: %s" % verdict)
L.append(u"Findings: HIGH %d  MEDIUM %d  LOW %d  INFO %d   (IOC matches: %d)" % (cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["INFO"], len(ioc_hits)))
L.append(u"Risk score: %d/100 (%s)" % (score, level))
L.append(u"")
L.append(u"CORRELATED ASSESSMENT")
for t, n, names, hot in narr:
    L.append(u"  %s (%d): %s" % (t, n, u"; ".join(names)))
if ia:
    L.append(u"  Probable initial access: " + u" | ".join(u"%s [%s]" % (x[1], x[2]) for x in ia[:3]))
for c in corr_rows:
    L.append(u"  %s %s: vulnerable=%s attempts=%s -> %s" % (c["id"], c["product"], c["vulnerable"], c["attempts"], c["outcome"]))
L.append(u"")
for f in findings:
    L.append(u"%s [%s] %s  (%s; %s %s)" % (f["id"], f["severity"], f["check"], f["basis"], f["tactic"], f["technique"]))
    L.append(u"   Detail:   " + f["detail"])
    L.append(u"   Evidence: " + f["evidence"])
    L.append(u"   Why:      " + f["reasoning"])
    L.append(u"   Action:   " + f["recommendation"])
    L.append(u"")
with io.open(os.path.join(OUT, "report.txt"), "w", encoding="utf-8") as fh:
    fh.write(u"\n".join(L))

# ---------------------------------------------------------------- HTML
def esc(s):
    s = u(s)
    return s.replace(u"&", u"&amp;").replace(u"<", u"&lt;").replace(u">", u"&gt;").replace(u'"', u"&quot;")


H = []
H.append(u"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HCA report: %s</title><style>
:root{--hi:#b8211c;--me:#c77d05;--lo:#3366bf;--in:#6b7078;--bd:#d9dde3;--bg:#f6f7f9;--tx:#1b1f24}
*{box-sizing:border-box}body{font-family:"Segoe UI",Roboto,Arial,sans-serif;margin:0;color:var(--tx);background:#fff;font-size:14px;line-height:1.45}
header{background:#14213d;color:#fff;padding:22px 32px}header h1{margin:0 0 6px;font-size:22px}header .meta{opacity:.85;font-size:13px}
main{padding:20px 32px;max-width:1400px}h2{font-size:18px;margin:28px 0 10px;border-bottom:2px solid var(--bd);padding-bottom:4px}
.verdict{display:inline-block;padding:10px 16px;border-radius:6px;font-weight:700;font-size:16px;margin:4px 0 12px}
.v-HIGH{background:#fde2e1;color:var(--hi)}.v-MEDIUM{background:#fff1d6;color:#8a5600}.v-INFO{background:#e9f6ec;color:#1d6b33}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid var(--bd);border-radius:8px;padding:10px 16px;min-width:120px;background:var(--bg)}
.card b{display:block;font-size:24px}.c-HIGH b{color:var(--hi)}.c-MEDIUM b{color:var(--me)}.c-LOW b{color:var(--lo)}.c-INFO b{color:var(--in)}
table{border-collapse:collapse;width:100%%;font-size:13px}th,td{border:1px solid var(--bd);padding:6px 8px;text-align:left;vertical-align:top}th{background:var(--bg)}
.sev{font-weight:700;color:#fff;border-radius:4px;padding:1px 7px;font-size:12px;white-space:nowrap}.s-HIGH{background:var(--hi)}.s-MEDIUM{background:var(--me)}.s-LOW{background:var(--lo)}.s-INFO{background:var(--in)}
.basis{font-size:11px;border:1px solid var(--bd);border-radius:4px;padding:1px 6px;margin-left:6px}.ioc{background:#14213d;color:#fff;border-color:#14213d}
.f{border:1px solid var(--bd);border-left:6px solid var(--in);border-radius:6px;margin:10px 0;padding:10px 14px}.f.HIGH{border-left-color:var(--hi)}.f.MEDIUM{border-left-color:var(--me)}.f.LOW{border-left-color:var(--lo)}
.f h3{margin:0 0 6px;font-size:15px}.f dl{display:grid;grid-template-columns:150px 1fr;gap:4px 12px;margin:6px 0 0}.f dt{color:#555;font-weight:600}.f dd{margin:0;word-break:break-word}
.mono{font-family:Consolas,Menlo,monospace;font-size:12px}.toolbar{position:sticky;top:0;background:#fff;padding:8px 0;border-bottom:1px solid var(--bd);z-index:2}
.toolbar button{border:1px solid var(--bd);background:var(--bg);border-radius:4px;padding:4px 10px;margin-right:4px;cursor:pointer}.toolbar button.on{background:#14213d;color:#fff}
.toolbar input{padding:5px 8px;border:1px solid var(--bd);border-radius:4px;width:280px}
.chain{display:flex;flex-wrap:wrap;gap:8px}.step{border:1px solid var(--bd);border-radius:6px;padding:8px 10px;min-width:170px;max-width:260px;background:var(--bg)}.step.hot{border-color:var(--hi);background:#fff5f4}
.step b{display:block;font-size:13px}.step small{color:#555}footer{color:#666;font-size:12px;padding:20px 32px}
@media print{.toolbar{display:none}.f{break-inside:avoid}}
</style></head><body>""" % esc(host))
H.append(u"<header><h1>Host Compromise Assessment Report</h1><div class='meta'>Host <b>%s</b> &middot; %s &middot; collected %s UTC &middot; window %s days &middot; privileged run: %s &middot; HCA v%s</div></header><main>"
         % (esc(host), esc(osname), esc(run_utc), esc(window), esc(admin), esc(VERSION)))
H.append(u"<h2>1. Verdict</h2><div class='verdict v-%s'>%s</div>" % (vsev, esc(verdict)))
H.append(u"<div class='cards'>")
for s in ("HIGH", "MEDIUM", "LOW", "INFO"):
    H.append(u"<div class='card c-%s'><b>%d</b>%s</div>" % (s, cnt[s], s.title()))
H.append(u"<div class='card'><b>%d</b>IOC matches</div><div class='card'><b>%d</b>Timeline events</div></div>" % (len(ioc_hits), len(tl_rows)))
if hyper:
    H.append(u"<p><b>Hypervisor.</b> %s</p>" % esc(hyper[0].get("detail", "")))
if episodes:
    H.append(u"<h2>What happened, in order</h2><p>Threads with corroborating evidence, grouped into episodes of activity (a gap of more than six hours starts a new episode). Times are host local time.</p><ol>")
    for e in episodes:
        H.append(u"<li><b>%s to %s</b><ul>" % (esc(local(e["first"])), esc(local(e["last"]))))
        for t in e["threads"]:
            H.append(u"<li><span class='sev s-%s'>%s</span> <b>%s</b> %s: %s</li>" % (t["severity"], t["severity"], t["tid"], esc(t["title"]), esc(u"; ".join(t["checks"][:4]))))
        H.append(u"</ul></li>")
    H.append(u"</ol>")
H.append(u"<h2>Incident threads (correlated findings)</h2><p>Findings about the same file, folder, process, campaign marker, account or address are joined into one thread. Confidence rises with the number of independent checks that agree. Single-check threads are listed separately below as unconfirmed observations.</p>")
H.append(u"<table><tr><th>Thread</th><th>What</th><th>Severity</th><th>Confidence</th><th>Corroborating evidence</th><th>Findings</th></tr>")
for t in strong:
    H.append(u"<tr><td>%s</td><td><b>%s</b>%s</td><td><span class='sev s-%s'>%s</span></td><td>%s</td><td>%s</td><td class='mono'>%s</td></tr>" % (
        t["tid"], esc(t["title"]), (u"<br><span class='mono'>%s</span>" % esc(u", ".join(t["paths"][:6]))) if t["paths"] else u"",
        t["severity"], t["severity"], esc(t["confidence"]), esc(thread_text(t)), esc(u" ".join(t["ids"]))))
H.append(u"</table>")
if weak:
    H.append(u"<h3>Unconfirmed observations (%d, one check each)</h3><p>Each rests on a single check with no other evidence pointing at the same artefact. Review them, but do not treat them as proof.</p><ul>" % len(weak))
    for t in weak[:80]:
        f = t["findings"][0]
        H.append(u"<li><span class='sev s-%s'>%s</span> %s %s: <span class='mono'>%s</span></li>" % (f["severity"], f["severity"], f["id"], esc(f["check"]), esc(f["detail"][:200])))
    H.append(u"</ul>")
H.append(u"<h2>Correlated assessment</h2><div class='cards'><div class='card c-HIGH'><b>%d/100</b>Risk score: %s</div>" % (score, esc(level)))
if first_evt:
    H.append(u"<div class='card'><b style='font-size:14px'>%s</b>Earliest logged attacker activity</div>" % esc(first_evt.get("time")))
H.append(u"</div><h3>How the intrusion fits together</h3><table><tr><th>Stage (ATT&amp;CK tactic)</th><th>Findings</th><th>Main evidence</th></tr>")
for t, n, names, hot in narr:
    H.append(u"<tr><td>%s%s</td><td>%d</td><td>%s</td></tr>" % (u"<span class='sev s-HIGH'>HIGH</span> " if hot else u"", esc(t), n, esc(u"; ".join(names))))
H.append(u"</table>")
if ia:
    H.append(u"<h3>Probable initial access</h3><ol>")
    for x in ia[:4]:
        H.append(u"<li>%s <small>(confidence: %s%s)</small></li>" % (esc(x[1]), esc(x[2]), (u", first seen " + esc(x[0])) if x[0] != "zzzz" else u""))
    H.append(u"</ol>")
if corr_rows:
    H.append(u"<h3>Vulnerabilities and exploitation</h3><table><tr><th>Weakness</th><th>Component</th><th>Vulnerable</th><th>Attempts</th><th>Assessment</th><th>Confidence</th></tr>")
    for c in corr_rows:
        H.append(u"<tr><td class='mono'>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % tuple(esc(c[k]) for k in ("id", "product", "vulnerable", "attempts", "outcome", "confidence")))
    H.append(u"</table>")
for title, lst in ((u"Persistence and backdoor inventory", inv_persist), (u"AI-assisted attack indicators", inv_ai), (u"Credentials and secrets at risk", inv_creds)):
    if lst:
        H.append(u"<h3>%s (%d)</h3><ul>" % (title, len(lst)))
        for f in lst[:40]:
            H.append(u"<li><span class='sev s-%s'>%s</span> %s: <span class='mono'>%s</span></li>" % (f["severity"], f["severity"], esc(f["check"]), esc(f["detail"][:220])))
        H.append(u"</ul>")

if themes:
    H.append(u"<h2>2. Key findings</h2><table><tr><th>Finding</th><th>Count</th><th>ATT&amp;CK</th><th>Why it matters</th></tr>")
    for chk, n, f in themes[:25]:
        H.append(u"<tr><td><span class='sev s-HIGH'>HIGH</span> %s</td><td>%d</td><td>%s<br><span class='mono'>%s</span></td><td>%s</td></tr>" % (esc(chk), n, esc(f["tactic"]), esc(f["technique"]), esc(f["reasoning"])))
    H.append(u"</table>")
H.append(u"<h2>3. Attack chain view (HIGH and MEDIUM findings by ATT&amp;CK tactic)</h2><div class='chain'>")
for t in TACTICS:
    lst = by_tactic.get(t, [])
    if not lst:
        continue
    hot = any(x["severity"] == "HIGH" for x in lst)
    names = sorted(set(x["check"] for x in lst))
    H.append(u"<div class='step %s'><b>%s</b><small>%d finding(s)</small><br>%s</div>" % ("hot" if hot else "", esc(t), len(lst), u"<br>".join(u"&bull; " + esc(n) for n in names[:6])))
H.append(u"</div>")
if ioc_hits:
    H.append(u"<h2>4. Indicator (IOC) matches</h2><table><tr><th>ID</th><th>Match type</th><th>Detail</th><th>Evidence</th></tr>")
    for f in ioc_hits:
        H.append(u"<tr><td>%s</td><td>%s</td><td class='mono'>%s</td><td class='mono'>%s</td></tr>" % (f["id"], esc(f["check"].replace("Known IOC: ", "")), esc(f["detail"]), esc(f["evidence"])))
    H.append(u"</table>")
H.append(u"<h2>5. Detailed findings</h2><div class='toolbar'>")
for s in ("ALL", "HIGH", "MEDIUM", "LOW", "INFO"):
    H.append(u"<button data-s='%s' class='%s'>%s</button>" % (s, "on" if s == "ALL" else "", s.title()))
H.append(u"<input id='q' placeholder='Search findings (path, IP, technique...)'></div><div id='fl'>")
for f in findings:
    H.append(u"<div class='f %s' data-s='%s'><h3><span class='sev s-%s'>%s</span> %s &nbsp;%s<span class='basis %s'>%s</span></h3><dl>"
             % (f["severity"], f["severity"], f["severity"], f["severity"], f["id"], esc(f["check"]), "ioc" if f["basis"] == "IOC match" else "", esc(f["basis"])))
    H.append(u"<dt>ATT&amp;CK</dt><dd>%s &middot; <span class='mono'>%s</span></dd>" % (esc(f["tactic"]), esc(f["technique"])))
    if f.get("thread"):
        H.append(u"<dt>Thread</dt><dd>%s</dd>" % esc(f["thread"]))
    H.append(u"<dt>What was found</dt><dd class='mono'>%s</dd>" % esc(f["detail"]))
    H.append(u"<dt>Evidence</dt><dd class='mono'>%s</dd>" % esc(f["evidence"]))
    H.append(u"<dt>Why it matters</dt><dd>%s</dd>" % esc(f["reasoning"]))
    H.append(u"<dt>Recommended action</dt><dd>%s</dd></dl></div>" % esc(f["recommendation"]))
H.append(u"</div>")
if tl_rows:
    H.append(u"<h2>6. Timeline of notable events</h2><table><tr><th>Time</th><th>Source</th><th>Event</th><th>Detail</th></tr>")
    for t in tl_rows:
        H.append(u"<tr><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td class='mono'>%s</td></tr>" % (esc(t.get("time")), esc(t.get("source")), esc(t.get("event")), esc(t.get("detail"))))
    H.append(u"</table>")
H.append(u"<h2>7. Recommended next steps</h2><ol>")
for a in general + actions[:30]:
    H.append(u"<li>%s</li>" % esc(a))
H.append(u"</ol><h2>8. Scope, method and limits</h2><p>%s</p><pre class='mono' style='white-space:pre-wrap;background:#f6f7f9;padding:10px;border:1px solid #d9dde3'>%s</pre></main>"
         % (esc(KB.get("method", "")), esc(sysinfo[:3000])))
H.append(u"<footer>Generated by Host Compromise Assessment v%s. A finding is an indicator for review; a clean result cannot rule out kernel or firmware-level implants.</footer>" % esc(VERSION))
H.append(u"""<script>
var bs=document.querySelectorAll('.toolbar button'),q=document.getElementById('q'),cur='ALL';
function ap(){var t=q.value.toLowerCase();document.querySelectorAll('#fl .f').forEach(function(e){var ok=(cur=='ALL'||e.dataset.s==cur)&&(!t||e.textContent.toLowerCase().indexOf(t)>=0);e.style.display=ok?'':'none';});}
bs.forEach(function(b){b.onclick=function(){bs.forEach(function(x){x.classList.remove('on')});b.classList.add('on');cur=b.dataset.s;ap();};});q.oninput=ap;
</script></body></html>""")
with io.open(os.path.join(OUT, "report.html"), "w", encoding="utf-8") as fh:
    fh.write(u"\n".join(H))

# ---------------------------------------------------------------- PDF (minimal writer, base-14 fonts)
HW = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + \
     [278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
      778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556,
      556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]


def tw(s, font, size):
    if font == "F3":
        return len(s) * 0.6 * size
    k = 1.06 if font == "F2" else 1.0
    tot = 0
    for ch in s:
        o = ord(ch)
        tot += HW[o - 32] if 32 <= o <= 126 else 556
    return tot * size / 1000.0 * k


def pdfsafe(s):
    s = u(s)
    rep = {u"\u2018": u"'", u"\u2019": u"'", u"\u201c": u'"', u"\u201d": u'"', u"\u2013": u"-", u"\u2014": u"-", u"\u2026": u"...", u"\u00a0": u" ", u"\t": u"    "}
    for a, b in rep.items():
        s = s.replace(a, b)
    out = []
    for ch in s:
        o = ord(ch)
        out.append(ch if (32 <= o <= 126) else (u"?" if o > 255 or o < 32 else ch))
    return u"".join(out)


def wrap(s, font, size, width):
    lines = []
    for para in pdfsafe(s).split(u"\n"):
        words = para.split(u" ")
        line = u""
        for w in words:
            cand = (line + u" " + w) if line else w
            if tw(cand, font, size) <= width:
                line = cand
                continue
            if line:
                lines.append(line)
            while tw(w, font, size) > width:
                cut = max(1, int(len(w) * width / max(tw(w, font, size), 1)))
                while cut > 1 and tw(w[:cut], font, size) > width:
                    cut -= 1
                lines.append(w[:cut])
                w = w[cut:]
            line = w
        lines.append(line)
    return lines


class PDF(object):
    W, H, M = 595.0, 842.0, 42.0

    def __init__(self):
        self.pages = []
        self.cur = None
        self.y = 0

    def esc(self, s):
        return pdfsafe(s).replace(u"\\", u"\\\\").replace(u"(", u"\\(").replace(u")", u"\\)")

    def new_page(self):
        self.cur = []
        self.pages.append(self.cur)
        self.y = self.H - self.M

    def need(self, h):
        if self.cur is None or self.y - h < self.M + 20:
            self.new_page()

    def rect(self, x, y, w, h, rgb):
        self.cur.append(u"%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (rgb[0], rgb[1], rgb[2], x, y, w, h))

    def line(self, x1, y1, x2, y2, rgb=(0.8, 0.8, 0.8), w=0.6):
        self.cur.append(u"%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (rgb[0], rgb[1], rgb[2], w, x1, y1, x2, y2))

    def text(self, x, y, s, font="F1", size=10, rgb=(0.1, 0.12, 0.14)):
        self.cur.append(u"BT %.3f %.3f %.3f rg /%s %.1f Tf %.2f %.2f Td (%s) Tj ET" % (rgb[0], rgb[1], rgb[2], font, size, x, y, self.esc(s)))

    def para(self, s, font="F1", size=9.5, indent=0, rgb=(0.1, 0.12, 0.14), gap=2, width=None):
        width = width or (self.W - 2 * self.M - indent)
        for ln in wrap(s, font, size, width):
            self.need(size + gap)
            self.y -= size + gap
            self.text(self.M + indent, self.y, ln, font, size, rgb)

    def heading(self, s, size=14):
        self.need(size + 22)
        self.y -= size + 12
        self.text(self.M, self.y, s, "F2", size, (0.08, 0.13, 0.24))
        self.y -= 5
        self.line(self.M, self.y, self.W - self.M, self.y, (0.08, 0.13, 0.24), 1)
        self.y -= 4

    def field(self, label, value, mono=False):
        lab_w = 92
        font = "F3" if mono else "F1"
        size = 8.2 if mono else 9
        lines = wrap(value or u"-", font, size, self.W - 2 * self.M - lab_w - 8)
        first = True
        for ln in lines:
            self.need(size + 3)
            self.y -= size + 3
            if first:
                self.text(self.M + 8, self.y, label, "F2", 8.5, (0.3, 0.32, 0.35))
                first = False
            self.text(self.M + 8 + lab_w, self.y, ln, font, size)

    def save(self, path):
        objs = []
        objs.append(u"<< /Type /Catalog /Pages 2 0 R >>")
        n = len(self.pages)
        kids = u" ".join(u"%d 0 R" % (6 + 2 * i) for i in range(n))
        objs.append(u"<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, n))
        objs.append(u"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objs.append(u"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objs.append(u"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        for i, pg in enumerate(self.pages):
            foot = u"BT 0.45 0.45 0.45 rg /F1 7.5 Tf %.2f 22 Td (%s) Tj ET" % (self.M, self.esc(u"HCA v%s  |  %s  |  page %d of %d  |  CONFIDENTIAL: incident response use only" % (VERSION, host, i + 1, n)))
            stream = u"\n".join(pg + [foot])
            data = stream.encode("latin-1", "replace")
            objs.append(u"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>" % (int(self.W), int(self.H), 7 + 2 * i))
            objs.append((u"<< /Length %d >>\nstream\n" % len(data), data, u"\nendstream"))
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offs = []
        for i, o in enumerate(objs):
            offs.append(len(out))
            out += (u"%d 0 obj\n" % (i + 1)).encode("latin-1")
            if isinstance(o, tuple):
                out += o[0].encode("latin-1") + o[1] + o[2].encode("latin-1")
            else:
                out += o.encode("latin-1", "replace")
            out += b"\nendobj\n"
        xref = len(out)
        out += (u"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)).encode("latin-1")
        for o in offs:
            out += (u"%010d 00000 n \n" % o).encode("latin-1")
        out += (u"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)).encode("latin-1")
        with open(path, "wb") as fh:
            fh.write(bytes(out))


pdf = PDF()
pdf.new_page()
pdf.rect(0, pdf.H - 110, pdf.W, 110, (0.08, 0.13, 0.24))
pdf.text(pdf.M, pdf.H - 52, u"Host Compromise Assessment Report", "F2", 20, (1, 1, 1))
pdf.text(pdf.M, pdf.H - 74, u"%s   |   %s" % (host, osname[:70]), "F1", 10.5, (0.9, 0.92, 0.95))
pdf.text(pdf.M, pdf.H - 92, u"Collected %s UTC  |  look-back %s days  |  privileged run: %s  |  HCA v%s" % (run_utc, window, admin, VERSION), "F1", 9, (0.85, 0.87, 0.9))
pdf.y = pdf.H - 130
vr = {"HIGH": (0.99, 0.89, 0.88), "MEDIUM": (1, 0.95, 0.84), "INFO": (0.91, 0.96, 0.92)}[vsev]
pdf.rect(pdf.M, pdf.y - 34, pdf.W - 2 * pdf.M, 34, vr)
pdf.text(pdf.M + 12, pdf.y - 22, u"VERDICT: " + verdict, "F2", 12.5, SEV_RGB.get(vsev, (0.1, 0.4, 0.2)) if vsev != "INFO" else (0.11, 0.42, 0.2))
pdf.y -= 50
x = pdf.M
for s in ("HIGH", "MEDIUM", "LOW", "INFO"):
    pdf.rect(x, pdf.y - 40, 96, 40, SEV_RGB[s])
    pdf.text(x + 10, pdf.y - 22, u"%d" % cnt[s], "F2", 16, (1, 1, 1))
    pdf.text(x + 10, pdf.y - 34, s.title(), "F1", 8.5, (1, 1, 1))
    x += 104
pdf.rect(x, pdf.y - 40, 96, 40, (0.08, 0.13, 0.24))
pdf.text(x + 10, pdf.y - 22, u"%d" % len(ioc_hits), "F2", 16, (1, 1, 1))
pdf.text(x + 10, pdf.y - 34, u"IOC matches", "F1", 8.5, (1, 1, 1))
pdf.y -= 52

pdf.heading(u"1. Summary")
summ = (u"This report covers %d findings from a read-only assessment of %s. " % (len(findings), host))
if ioc_hits:
    summ += u"%d findings match known attacker indicators (file hashes, names, strings, addresses or URIs), which is strong evidence that this host is part of a known intrusion. " % len(ioc_hits)
if cnt["HIGH"]:
    summ += u"%d HIGH findings describe behaviour that is rarely legitimate. " % cnt["HIGH"]
if cnt["MEDIUM"]:
    summ += u"%d MEDIUM findings need checking against change records. " % cnt["MEDIUM"]
summ += u"Each finding below states what was found, the evidence file, why it matters and what to do."
pdf.para(summ, size=9.5)
if hyper:
    pdf.para(u"Hypervisor. " + hyper[0].get("detail", ""), "F1", 9)
if episodes:
    pdf.heading(u"What happened, in order")
    pdf.para(u"Corroborated threads grouped into episodes of activity (a gap of more than six hours starts a new episode). Host local time.", "F1", 8.8, rgb=(0.3, 0.32, 0.35))
    for n, e in enumerate(episodes, 1):
        pdf.para(u"Episode %d: %s to %s" % (n, local(e["first"]), local(e["last"])), "F2", 9.5)
        for t in e["threads"]:
            pdf.para(u"- %s [%s] %s: %s" % (t["tid"], t["severity"], t["title"], u"; ".join(t["checks"][:4])), "F1", 8.8, indent=10, rgb=SEV_RGB.get(t["severity"]) if t["severity"] == "HIGH" else (0.2, 0.22, 0.25))
pdf.heading(u"Incident threads (correlated findings)")
pdf.para(u"Findings about the same file, folder, process, campaign marker, account or address are joined into one thread; confidence rises with the number of independent checks that agree.", "F1", 8.8, rgb=(0.3, 0.32, 0.35))
for t in strong:
    pdf.para(u"%s  [%s, confidence %s]  %s" % (t["tid"], t["severity"], t["confidence"], t["title"]), "F2", 9.3, rgb=SEV_RGB.get(t["severity"]) if t["severity"] != "INFO" else (0.2, 0.2, 0.2))
    if t["paths"]:
        pdf.para(u", ".join(t["paths"][:6]), "F3", 7.8, indent=12)
    pdf.para(thread_text(t) + u" Findings: " + u" ".join(t["ids"]), "F1", 8.6, indent=12)
if weak:
    pdf.para(u"Unconfirmed observations (%d, one check each; review, but not proof):" % len(weak), "F2", 9.3)
    for t in weak[:60]:
        f = t["findings"][0]
        pdf.para(u"- %s [%s] %s: %s" % (f["id"], f["severity"], f["check"], f["detail"][:180]), "F1", 8.4, indent=10)
pdf.heading(u"Correlated assessment")
pdf.para(u"Risk score: %d/100 (%s)%s" % (score, level, (u".  Earliest logged attacker activity: " + first_evt.get("time", "")) if first_evt else u""), "F2", 10.5, rgb=SEV_RGB["HIGH"] if score >= 60 else SEV_RGB["MEDIUM"])
pdf.para(u"How the intrusion fits together, by ATT&CK stage:", "F2", 9.5)
for t, n, names, hot in narr:
    pdf.para(u"%s (%d): %s" % (t, n, u"; ".join(names)), "F1", 8.8, indent=10, rgb=SEV_RGB["HIGH"] if hot else (0.2, 0.22, 0.25))
if ia:
    pdf.para(u"Probable initial access:", "F2", 9.5)
    for x in ia[:4]:
        pdf.para(u"- %s (confidence %s%s)" % (x[1], x[2], (u", first seen " + x[0]) if x[0] != "zzzz" else u""), "F1", 8.8, indent=10)
if corr_rows:
    pdf.para(u"Vulnerabilities and exploitation:", "F2", 9.5)
    for c in corr_rows:
        pdf.para(u"- %s  %s: vulnerable %s, attempts %s -> %s [%s]" % (c["id"], c["product"], c["vulnerable"], c["attempts"], c["outcome"], c["confidence"]), "F1", 8.6, indent=10)
for title, lst in ((u"Persistence and backdoor inventory", inv_persist), (u"AI-assisted attack indicators", inv_ai), (u"Credentials and secrets at risk", inv_creds)):
    if lst:
        pdf.para(u"%s (%d):" % (title, len(lst)), "F2", 9.5)
        for f in lst[:25]:
            pdf.para(u"- [%s] %s: %s" % (f["severity"], f["check"], f["detail"][:200]), "F1", 8.4, indent=10)

if themes:
    pdf.heading(u"2. Key findings")
    for chk, n, f in themes[:20]:
        pdf.para(u"- %s (%d)  [%s, %s]" % (chk, n, f["tactic"], f["technique"]), "F2", 9)
        pdf.para(f["reasoning"], "F1", 8.6, indent=12, rgb=(0.25, 0.27, 0.3))
pdf.heading(u"3. Attack chain view")
for t in TACTICS:
    lst = by_tactic.get(t, [])
    if not lst:
        continue
    hot = any(xx["severity"] == "HIGH" for xx in lst)
    pdf.para(u"%s  (%d)" % (t, len(lst)), "F2", 9.5, rgb=SEV_RGB["HIGH"] if hot else SEV_RGB["MEDIUM"])
    pdf.para(u"; ".join(sorted(set(xx["check"] for xx in lst))[:8]), "F1", 8.6, indent=12)
if ioc_hits:
    pdf.heading(u"4. Indicator (IOC) matches")
    for f in ioc_hits[:120]:
        pdf.para(u"%s  %s" % (f["id"], f["check"].replace(u"Known IOC: ", u"")), "F2", 8.8)
        pdf.para(f["detail"], "F3", 7.8, indent=12)
pdf.heading(u"5. Detailed findings")
for f in findings:
    pdf.need(60)
    pdf.y -= 6
    pdf.rect(pdf.M, pdf.y - 16, pdf.W - 2 * pdf.M, 16, (0.95, 0.96, 0.97))
    pdf.rect(pdf.M, pdf.y - 16, 4, 16, SEV_RGB.get(f["severity"], SEV_RGB["INFO"]))
    title = u"%s  [%s]  %s" % (f["id"], f["severity"], f["check"])
    tl1 = wrap(title, "F2", 9.5, pdf.W - 2 * pdf.M - 20)[0]
    pdf.text(pdf.M + 10, pdf.y - 12, tl1, "F2", 9.5, SEV_RGB.get(f["severity"]) if f["severity"] != "INFO" else (0.2, 0.2, 0.2))
    pdf.y -= 18
    pdf.field(u"Basis", f["basis"])
    pdf.field(u"ATT&CK", u"%s  %s" % (f["tactic"], f["technique"]))
    if f.get("thread"):
        pdf.field(u"Thread", f["thread"])
    pdf.field(u"What was found", f["detail"], mono=True)
    pdf.field(u"Evidence", f["evidence"], mono=True)
    pdf.field(u"Why it matters", f["reasoning"])
    pdf.field(u"Action", f["recommendation"])
if tl_rows:
    pdf.heading(u"6. Timeline of notable events")
    for t in tl_rows[:250]:
        pdf.para(u"%s  %s  %s" % (t.get("time", ""), t.get("event", ""), t.get("detail", "")), "F3", 7.6)
pdf.heading(u"7. Recommended next steps")
for i, a in enumerate(general + actions[:25], 1):
    pdf.para(u"%d. %s" % (i, a), "F1", 9)
pdf.heading(u"8. Scope, method and limits")
pdf.para(KB.get("method", ""), "F1", 9)
pdf.y -= 6
for ln in sysinfo.splitlines()[:40]:
    pdf.para(ln, "F3", 7.6)
pdf.save(os.path.join(OUT, "report.pdf"))
print("reports written: report.pdf, report.html, findings.csv, timeline.csv, report.txt")

HCA_PY
if [[ -n "$PY" ]] && "$PY" "$OUT/.hca_report.py" "$OUT" "$VERSION" >/dev/null 2>>"$OUT/hca-errors.log"; then
  say "   report.pdf, report.html, findings.csv and timeline.csv written"
else
  # Fallback without Python: plain text and HTML only
  say "   Python not available: writing HTML and text reports only (no PDF)"
  {
    echo "HOST COMPROMISE ASSESSMENT  v$VERSION"; echo "Host: $HOST   Run (UTC): $TS   Window: $DAYS days   Root: $IS_ROOT"
    echo "Verdict: $VERDICT"; echo "Findings: HIGH $H  MEDIUM $M  LOW $L  INFO $I  (IOC matches $NIOC)"; echo
    for s in HIGH MEDIUM LOW INFO; do grep "^\"$s\"" "$F"; done
  } > "$OUT/report.txt"
  {
    echo "<!DOCTYPE html><html><head><meta charset='utf-8'><title>HCA $HOST</title><style>body{font-family:Arial;margin:24px}td,th{border:1px solid #ccc;padding:5px;vertical-align:top}table{border-collapse:collapse;width:100%;font-size:13px}</style></head><body>"
    echo "<h1>Host Compromise Assessment: $HOST</h1><p>$TS UTC, window $DAYS days</p><h2>$VERDICT</h2><p>HIGH $H, MEDIUM $M, LOW $L, INFO $I</p><table><tr><th>Severity</th><th>Category</th><th>Check</th><th>Detail</th><th>Evidence</th></tr>"
    for s in HIGH MEDIUM LOW INFO; do grep "^\"$s\"" "$F" | sed -e 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' -e 's/^"//; s/"$//; s/","/<\/td><td>/g; s/^/<tr><td>/; s/$/<\/td><\/tr>/'; done
    echo "</table></body></html>"
  } > "$OUT/report.html"
fi
rm -f "$OUT/.hca_report.py"; rm -rf "$IOCDIR"
( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | xargs -0 sha256sum > SHA256SUMS ) 2>/dev/null
tar -czf "$OUT.tar.gz" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null

say "Done. Verdict: $VERDICT (HIGH $H, MEDIUM $M, LOW $L)"
say "Report: $OUT/report.pdf and $OUT/report.html"
say "Archive: $OUT.tar.gz  (sha256 $(sha256sum "$OUT.tar.gz" 2>/dev/null | cut -d' ' -f1))"
if [[ -n "$UPURL" ]] && [[ -n "${HCA_UPLOAD_TOKEN:-}" ]] && HAVE curl; then
  printf 'header = "Authorization: Bearer %s"\n' "$HCA_UPLOAD_TOKEN" | curl -sS --fail -K - -o /dev/null --data-binary @"$OUT.tar.gz" "$UPURL?name=$(basename "$OUT").tar.gz" 2>&3 && say "   uploaded to HCAT Hub" || say "   upload failed: copy the archive by hand"
fi
