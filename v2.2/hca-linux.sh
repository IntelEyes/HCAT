#!/usr/bin/env bash
# =============================================================================
#  Host Compromise Assessment (HCA) for Linux and Unix            version 2.2
#
#  Read-only triage: users, logons, processes, network, persistence, file
#  system integrity, logs, web servers, containers and malware artefacts.
#  It changes nothing on the host and runs at low CPU and disk priority. It
#  makes no network connections unless you ask it to upload with -u.
#
#  Usage (as root):
#    sudo bash hca-linux.sh [-d days] [-o output_dir] [-w extra_web_root] [-y yara_rules_dir] [-i ioc_file.csv] [-q] [-s] [-u hub_url -t token]
#      -d  look-back window in days (default 14)
#      -o  where to write results (default: current directory; a USB or
#          network share is better on a suspected host)
#      -w  extra web root to scan (repeatable)
#      -y  directory of YARA rules, used only if 'yara' is installed
#      -i  extra indicator file (CSV: type,value,severity,description) added to
#          the built-in indicators. Types: ip cidr domain sha256 name string uri
#      -q  quick mode: skip package verification and whole-disk sweeps
#      -s  also collect neutralised copies of suspicious files (XOR-encoded,
#          max 20 MB each and 200 MB in total; credential files are never copied)
#      -u  HCAT Hub upload URL, e.g. https://hub:8765/api/upload (off by default)
#      -t  HCAT Hub token for -u (better: set HCA_UPLOAD_TOKEN, or put HUB_URL and
#          HUB_TOKEN in hcat-hub.conf next to the script; the hub's collection
#          bundle includes one)
#
#  Output: HCA_<host>_<UTC time>.tar.gz with report.pdf, report.html,
#  findings.csv (with reasoning and ATT&CK mapping), timeline.csv, report.txt
#  and raw/ evidence. Return the archive to your incident handler.
# =============================================================================
set -u
umask 077
VERSION="2.2"
DAYS=14; OUTROOT="$(pwd)"; QUICK=0; YARA_RULES=""; EXTRA_WEB=(); IOCFILE=""; SAMPLES=0; UPURL=""; UPTOKEN=""
while getopts "d:o:w:y:i:qsu:t:h" opt; do
  case $opt in
    d) DAYS="$OPTARG" ;; o) OUTROOT="$OPTARG" ;; w) EXTRA_WEB+=("$OPTARG") ;;
    y) YARA_RULES="$OPTARG" ;; i) IOCFILE="$OPTARG" ;; q) QUICK=1 ;;
    s) SAMPLES=1 ;; u) UPURL="$OPTARG" ;; t) UPTOKEN="$OPTARG" ;;
    *) sed -n '2,32p' "$0"; exit 0 ;;
  esac
done
[[ "$DAYS" =~ ^[0-9]+$ ]] || { echo "-d must be a number"; exit 1; }
# HCAT Hub settings: -u/-t, then environment (set by run-hca.sh or the hub), then hcat-hub.conf next to the script.
# The conf file is parsed as KEY=VALUE text, never executed. Prefer the environment for the token: -t shows in 'ps'.
HUBCONF="$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")/hcat-hub.conf"
confval() { [[ -f "$HUBCONF" ]] && sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$HUBCONF" | tr -d '\r"' | head -1; }
[[ -z "$UPURL" ]] && UPURL="${HCA_HUB_URL:-$(confval HUB_URL)}"
[[ -z "$UPTOKEN" ]] && UPTOKEN="${HCA_UPLOAD_TOKEN:-$(confval HUB_TOKEN)}"
UPINSECURE="${HCA_HUB_INSECURE:-$(confval HUB_INSECURE)}"
[[ "$SAMPLES" -eq 0 && "$(confval COLLECT_SAMPLES)" == "1" ]] && SAMPLES=1

HOST="$(hostname 2>/dev/null || uname -n)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${OUTROOT%/}/HCA_${HOST}_${TS}"
RAW="$OUT/raw"
F="$OUT/findings.csv"
mkdir -p "$RAW" || { echo "Cannot write to $OUTROOT"; exit 1; }
exec 3>&1
exec 2>>"$OUT/hca-errors.log"

# Low impact
renice -n 19 -p $$ >/dev/null 2>&1
command -v ionice >/dev/null && ionice -c3 -p $$ >/dev/null 2>&1

IS_ROOT=0; [[ $(id -u) -eq 0 ]] && IS_ROOT=1
HAVE() { command -v "$1" >/dev/null 2>&1; }
TO() { if HAVE timeout; then timeout "$@"; else shift; "$@"; fi; }   # TO <secs> cmd...
say() { echo "[$(date -u +%H:%M:%S)] $*" >&3; }
NOW=$(date +%s); SINCE=$((NOW - DAYS*86400))

echo '"severity","category","check","detail","evidence"' > "$F"
csvq() { local s="${1:0:1500}"; s="${s//\"/\"\"}"; s="${s//$'\n'/ | }"; s="${s//$'\r'/}"; printf '"%s"' "$s"; }
finding() { echo "$(csvq "$1"),$(csvq "$2"),$(csvq "$3"),$(csvq "$4"),$(csvq "${5:-}")" >> "$F"; }
raw() { local name="$1"; shift; { "$@"; } > "$RAW/$name" 2>&1; }

is_private() {
  [[ "$1" =~ ^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::1$|::$|fe80:|fc|fd|\*) ]] || [[ -z "$1" ]]
}
recent() { local m; m=$(stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null) || return 1; [[ -n "$m" && "$m" -ge "$SINCE" ]]; }
recent_c() { local m; m=$(stat -c %Z "$1" 2>/dev/null || stat -f %c "$1" 2>/dev/null) || return 1; [[ -n "$m" && "$m" -ge "$SINCE" ]]; }
mtime_h() { date -d "@$(stat -c %Y "$1" 2>/dev/null)" -u +%FT%TZ 2>/dev/null || stat -f %Sm "$1" 2>/dev/null; }

# Local, non-network mount points for whole-disk sweeps
LOCAL_MOUNTS="/"
if HAVE findmnt; then
  LOCAL_MOUNTS=$(findmnt -rn -o TARGET,FSTYPE | awk '$2 ~ /^(ext[234]|xfs|btrfs|zfs|jfs|reiserfs|f2fs)$/ {print $1}' | sort -u | tr '\n' ' ')
fi

# Shared indicator patterns
TOOL_RE='(tailsockssh|mdadm-event|mavened|rogue_master|socks5\.pl|responder|ntlmrelayx|impacket|smbexec|wmiexec|secretsdump|crackmapexec|netexec|kerbrute|chisel|ligolo|frpc|frps|ngrok|cloudflared|gost|rathole|revsocks|rsocx|sshuttle|earthworm|ew_for|venom|regeorg|suo5|iodine|dnscat|ptunnel|wstunnel|xmrig|xmr-stak|kinsing|kdevtmpfsi|kthreaddi|minerd|cpuminer|ccminer|nbminer|t-rex|lolminer|sliver|havoc|merlin|mythic|meterpreter|msfconsole|pupy|cobalt|beacon|mimipenguin|linpeas|pspy|lazagne|hashcat|hydra|masscan|zmap|fscan|nps\b|npc\b|tsh\b|prism|reptile|diamorphine|azazel|jynx|bdvl|beurk|vlany|kovid|symbiote|orbit|bpfdoor)'
CMD_RE='(bash -i|sh -i|/dev/tcp/|/dev/udp/|nc(at)? .*-e |nc(at)? .*-c |mkfifo|socat .*exec|python[0-9.]* -c .*socket|perl -e .*socket|php -r .*fsockopen|ruby -rsocket|(curl|wget)[^|;]*\| *(ba)?sh|base64 -d[^|]*\| *(ba)?sh|stratum\+tcp|ssh .* -[RDw] |ssh .*-o ProxyCommand|LD_PRELOAD=)'
HIST_RE='(wget |curl |chmod \+x|/dev/shm|/tmp/\.|base64 -d|nc |ncat |socat |history -c|unset HISTFILE|HISTSIZE=0|rm -rf /var/log|> */var/log|shred |iptables -F|ufw disable|setenforce 0|useradd|adduser|usermod -aG|passwd |authorized_keys|ssh -R|crontab -|systemctl enable|nohup |python.* -c|perl -e|chattr \+i|insmod|modprobe|\.onion|pastebin|transfer\.sh|ngrok|xmrig|tailscale +up|tskey-|javap |ntlmrelayx|[Rr]esponder|fscan|ccd-cli|/dev/tcp/|touch -r|xp_cmdshell|GetPropertyValue|tomcat-users)'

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


say "HCA $VERSION starting on $HOST, window ${DAYS} days, output $OUT"
[[ $IS_ROOT -eq 0 ]] && finding "INFO" "Coverage" "Not run as root" "Many checks need root; results are partial. Re-run with sudo." ""

# -----------------------------------------------------------------------------
say "1/16 System context"
{
  echo "HCA version: $VERSION"; echo "Run (UTC): $TS"; echo "Window days: $DAYS"; echo "Root: $IS_ROOT"
  echo "Host: $HOST"; uname -a; cat /etc/os-release 2>/dev/null; echo; uptime
  echo "Boot: $(who -b 2>/dev/null)"; date; echo "TZ: $(date +%Z)"
  HAVE timedatectl && timedatectl 2>/dev/null
  echo; HAVE ip && ip -br addr || ifconfig -a
} > "$RAW/system.txt" 2>&1
raw mounts.txt mount
raw disk.txt df -hP
HAVE lsblk && raw lsblk.txt lsblk -f

if [[ -r /proc/sys/kernel/tainted ]]; then
  t=$(cat /proc/sys/kernel/tainted)
  if [[ "$t" != "0" ]]; then
    # Name the modules behind the taint (flags in /proc/modules: P proprietary, O out-of-tree, E unsigned)
    # and explain the usual legitimate ones (ZFS on Proxmox/Ubuntu, NVIDIA, VirtualBox, vendor storage and NIC drivers).
    tm=$(grep -E '\([A-Z]*[POE][A-Z]*\)' /proc/modules 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')
    known='^(zfs|spl|icp|zcommon|znvpair|zavl|zlua|zunicode|zzstd|nvidia[a-z_-]*|vboxdrv|vboxnetflt|vboxnetadp|vboxpci|kvdo|uds|veeamsnap|veeamblksnap|falcon_lsm[a-z_]*|wireguard|mlnx[a-z_]*|mlx_compat|hpsa|megaraid[a-z_]*|mpt3sas|ib_[a-z_]*|vmw_[a-z_]*|ena|bnxt_en|i40e|ixgbe|ice|r8125|r8168|dkms[a-z_]*)$'
    unexplained=""; owned=""
    for m in $tm; do
      fn=$(modinfo -F filename "$m" 2>/dev/null)
      if [[ "$m" =~ $known ]] && [[ -n "$fn" && "$fn" != "(builtin)" ]] && { dpkg -S "$fn" >/dev/null 2>&1 || rpm -qf "$fn" >/dev/null 2>&1 || [[ "$fn" == /lib/modules/*/updates/dkms/* || "$fn" == /lib/modules/*/zfs/* ]]; }; then owned+="$m "
      else unexplained+="$m${fn:+ ($fn)} "; fi
    done
    echo "tainted=$t modules=[$tm] explained=[$owned] unexplained=[$unexplained]" > "$RAW/kernel-taint.txt"
    if [[ -n "$unexplained" ]]; then
      finding "MEDIUM" "Kernel" "Kernel tainted by unexplained out-of-tree or unsigned module" "tainted=$t; modules not recognised as common vendor drivers: $unexplained. Rootkits load as unsigned modules." "raw/kernel-taint.txt"
    elif [[ -n "$owned" ]]; then
      finding "INFO" "Kernel" "Kernel taint explained by installed vendor modules" "tainted=$t from $owned(package-owned; normal for ZFS, NVIDIA and similar drivers)" "raw/kernel-taint.txt"
    else
      finding "LOW" "Kernel" "Kernel taint flag set" "tainted=$t (no module carries a P/O/E flag; may be from a past warning or forced load)" "raw/kernel-taint.txt"
    fi
  fi
fi

# -----------------------------------------------------------------------------
say "2/16 Accounts and privileges"
cp /etc/passwd "$RAW/passwd.txt" 2>/dev/null
cp /etc/group "$RAW/group.txt" 2>/dev/null
awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd 2>/dev/null | while read -r u; do
  finding "HIGH" "Accounts" "Extra UID 0 account" "Account '$u' has UID 0 (root equivalent)." "/etc/passwd"; tl "$(ftime /etc/passwd)" "filesystem" "passwd last modified (extra UID 0 present)" "$u"
done
awk -F: '{print $3}' /etc/passwd | sort | uniq -d | while read -r uid; do
  finding "MEDIUM" "Accounts" "Duplicate UID" "UID $uid is shared by: $(awk -F: -v u="$uid" '$3==u{printf $1" "}' /etc/passwd)" "/etc/passwd"
done
awk -F: '$3>0 && $3<1000 && $7 ~ /(sh|bash|zsh|ksh|csh|dash|fish)$/ && $1 !~ /^(sync|shutdown|halt|postgres|oracle|mysql|git|news|uucp|operator|ftp)$/ {print $1" ("$7")"}' /etc/passwd |
while read -r l; do finding "LOW" "Accounts" "System account with login shell" "$l. Review whether it should allow interactive logins." "/etc/passwd"; done

if [[ -r /etc/shadow ]]; then
  awk -F: '($2=="" ) {print $1}' /etc/shadow | while read -r u; do
    finding "HIGH" "Accounts" "Account with empty password" "'$u' can log in without a password." "/etc/shadow"; done
  today=$((NOW/86400))
  awk -F: -v t="$today" -v d="$DAYS" '$3!="" && $3 ~ /^[0-9]+$/ && (t-$3)<=d && $2 !~ /^[!*]/ {print $1}' /etc/shadow |
  while read -r u; do finding "MEDIUM" "Accounts" "Password changed within window" "Password for '$u' changed in the last $DAYS days. Confirm it was authorised." "/etc/shadow (field 3)"; done
fi
for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do
  [[ -e $f ]] && recent "$f" && finding "MEDIUM" "Accounts" "Account database modified" "$f modified $(mtime_h "$f")" "$f"
done
for g in root sudo wheel admin adm docker lxd disk shadow; do
  m=$(awk -F: -v g="$g" '$1==g {print $4}' /etc/group 2>/dev/null)
  [[ -n "$m" ]] && echo "$g: $m"
done > "$RAW/privileged-groups.txt"
for g in docker lxd disk; do
  m=$(awk -F: -v g="$g" '$1==g {print $4}' /etc/group 2>/dev/null)
  [[ -n "$m" ]] && finding "LOW" "Accounts" "Members of root-equivalent group '$g'" "$m" "raw/privileged-groups.txt"
done

# sudoers
{ cat /etc/sudoers; for f in /etc/sudoers.d/*; do echo "== $f"; cat "$f"; done; } > "$RAW/sudoers.txt" 2>/dev/null
grep -hE '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | while read -r l; do
  finding "MEDIUM" "Accounts" "Passwordless sudo rule" "$l" "raw/sudoers.txt"; done
for f in /etc/sudoers /etc/sudoers.d/*; do
  [[ -f $f ]] && recent "$f" && finding "HIGH" "Accounts" "sudoers changed within window" "$f modified $(mtime_h "$f")" "raw/sudoers.txt"
done

# SSH keys and config
: > "$RAW/authorized_keys.txt"
while IFS=: read -r u _ uid _ _ home _; do
  for k in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [[ -f "$k" ]] || continue
    n=$(grep -cvE '^\s*(#|$)' "$k" 2>/dev/null)
    { echo "== $k (user $u, keys $n, mtime $(mtime_h "$k"))"; cat "$k"; } >> "$RAW/authorized_keys.txt"
    recent "$k" && tl "$(ftime "$k")" "filesystem" "authorized_keys changed" "$k"
    recent "$k" && finding "HIGH" "Accounts" "SSH authorized_keys changed within window" "$k ($n keys) modified $(mtime_h "$k"). New keys are a common backdoor." "raw/authorized_keys.txt"
    grep -qE '^(command|from|environment|tunnel|permitopen)=' "$k" && finding "MEDIUM" "Accounts" "SSH key with forced options" "$k has keys with command=/environment=/permitopen= options" "raw/authorized_keys.txt"
    [[ "$uid" == "0" ]] && finding "LOW" "Accounts" "root has SSH keys" "$k ($n keys)" "raw/authorized_keys.txt"
  done
done < /etc/passwd
if [[ -f /etc/ssh/sshd_config ]]; then
  { cat /etc/ssh/sshd_config; cat /etc/ssh/sshd_config.d/*.conf 2>/dev/null; } > "$RAW/sshd_config.txt"
  HAVE sshd && sshd -T > "$RAW/sshd-effective.txt" 2>/dev/null
  E="$RAW/sshd-effective.txt"; [[ -s "$E" ]] || E="$RAW/sshd_config.txt"
  grep -qiE '^\s*permitrootlogin\s+yes' "$E" && finding "LOW" "Accounts" "SSH allows root password login" "PermitRootLogin yes" "raw/sshd_config.txt"
  grep -iE '^\s*(authorizedkeyscommand|authorizedkeysfile)\s' "$E" | grep -viE 'none|\.ssh/authorized_keys( |$)|\.ssh/authorized_keys2' | while read -r l; do
    finding "MEDIUM" "Accounts" "Non-default SSH key source" "$l" "raw/sshd_config.txt"; done
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*; do [[ -f $f ]] && recent "$f" && finding "MEDIUM" "Accounts" "SSH server config changed" "$f modified $(mtime_h "$f")" "$f"; done
  HAVE sshd && for b in $(command -v sshd) /usr/sbin/sshd; do [[ -f $b ]] && recent_c "$b" && finding "HIGH" "Accounts" "sshd binary changed within window" "$b ctime within window; trojanised sshd is a common credential stealer" "$b"; break; done
fi

# Shell histories
: > "$RAW/history-hits.txt"
while IFS=: read -r u _ uid _ _ home shell; do
  for h in "$home/.bash_history" "$home/.zsh_history" "$home/.sh_history" "$home/.ash_history" "$home/.history" "$home/.python_history" "$home/.mysql_history"; do
    if [[ -L "$h" ]]; then
      tgt=$(readlink "$h"); [[ "$tgt" == "/dev/null" ]] && finding "HIGH" "Logs" "Shell history linked to /dev/null" "$h -> /dev/null (anti-forensics)" "$h"
      continue
    fi
    [[ -f "$h" ]] || continue
    hits=$(grep -nE "$HIST_RE" "$h" 2>/dev/null | head -200)
    if [[ -n "$hits" ]]; then
      { echo "== $h (user $u)"; echo "$hits"; } >> "$RAW/history-hits.txt"
      c=$(echo "$hits" | wc -l)
      finding "MEDIUM" "Users" "Suspicious commands in shell history" "$h: $c matching lines, e.g. $(echo "$hits" | head -3 | cut -c1-200 | tr '\n' ';')" "raw/history-hits.txt"
    fi
  done
done < /etc/passwd
grep -lsE 'HISTFILE=/dev/null|unset HISTFILE|HISTSIZE=0|HISTFILESIZE=0' /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /root/.bashrc /home/*/.bashrc /root/.profile /home/*/.profile 2>/dev/null |
while read -r f; do finding "HIGH" "Logs" "History logging disabled in shell profile" "$f disables shell history" "$f"; done

# -----------------------------------------------------------------------------
say "3/16 Logons and authentication logs"
HAVE last && raw last.txt last -Faiw -n 500
HAVE lastb && raw lastb-top.txt bash -c "lastb -i 2>/dev/null | awk '{print \$3}' | sort | uniq -c | sort -rn | head -50"
HAVE lastlog && raw lastlog.txt lastlog
raw who.txt w
up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
for wf in /var/log/wtmp /var/log/btmp /var/log/lastlog; do
  if [[ ! -e $wf ]]; then [[ $wf == /var/log/wtmp ]] && finding "MEDIUM" "Logs" "Login record file missing" "$wf does not exist" ""
  elif [[ ! -s $wf && $up -gt 86400 && $wf == /var/log/wtmp ]]; then finding "HIGH" "Logs" "Login records empty" "$wf is empty although the host has been up $((up/86400)) days (possible log wiping)" "$wf"; fi
done
if HAVE last; then
  last -Faiw 2>/dev/null | awk '$1 !~ /^(wtmp|btmp|reboot|shutdown)$/ && NF>=4 && $NF ~ /^[0-9a-f.:]+$/ && $NF ~ /[.:]/ {print $1, $NF}' | sort -u | while read -r u ip; do
    is_private "$ip" || finding "MEDIUM" "Logons" "Interactive logon from public IP" "user $u from $ip (wtmp)" "raw/last.txt"
  done
fi

AUTHLOGS=$(ls /var/log/auth.log* /var/log/secure* /var/log/messages* 2>/dev/null)
{
  for l in $AUTHLOGS; do
    [[ $(stat -c %Y "$l" 2>/dev/null || echo 0) -ge $SINCE ]] || continue
    case "$l" in *.gz) zcat "$l" ;; *.bz2) bzcat "$l" ;; *.xz) xzcat "$l" ;; *) cat "$l" ;; esac
  done
  if [[ -z "$AUTHLOGS" ]] && HAVE journalctl; then journalctl --no-pager --since "-${DAYS} days" -t sshd -t sudo -t su -t useradd -t usermod -t passwd -t groupadd 2>/dev/null; fi
} > "$RAW/auth-window.log" 2>/dev/null
AW="$RAW/auth-window.log"
if [[ -s "$AW" ]]; then
  grep -E 'Accepted (password|publickey|keyboard-interactive)' "$AW" | sed -E 's/.*Accepted ([a-z-]+) for (invalid user )?([^ ]+) from ([^ ]+).*/\3 \4 \1/' | sort | uniq -c | sort -rn > "$RAW/ssh-accepted.txt"
  while read -r c u ip m; do
    if is_cgnat "$ip"; then :; elif ! is_private "$ip"; then finding "MEDIUM" "Logons" "SSH logon from public IP" "$u from $ip by $m ($c times)" "raw/ssh-accepted.txt"; fi
  done < "$RAW/ssh-accepted.txt"
  grep -E 'Failed password|Invalid user|authentication failure' "$AW" | grep -oE 'from [0-9a-fA-F.:]+' | awk '{print $2}' | sort | uniq -c | sort -rn > "$RAW/ssh-failed-by-ip.txt"
  awk '$1>=50 {print}' "$RAW/ssh-failed-by-ip.txt" | head -10 | while read -r c ip; do
    ok=$(awk -v i="$ip" '$3==i' "$RAW/ssh-accepted.txt" | head -1)
    if [[ -n "$ok" ]]; then finding "HIGH" "Logons" "Brute force followed by successful logon" "$ip: $c failures and a successful logon ($ok)" "raw/ssh-failed-by-ip.txt"
    else finding "LOW" "Logons" "Repeated failed logons" "$ip: $c failures" "raw/ssh-failed-by-ip.txt"; fi
  done
  grep -E 'useradd|new user|new group|usermod|groupadd|password changed|chpasswd' "$AW" > "$RAW/account-changes.log"
  [[ -s "$RAW/account-changes.log" ]] && finding "MEDIUM" "Accounts" "Account changes in logs" "$(wc -l < "$RAW/account-changes.log") account create/modify events in window, e.g. $(head -2 "$RAW/account-changes.log" | cut -c1-200 | tr '\n' ';')" "raw/account-changes.log"
  grep -E 'sudo: .*COMMAND=' "$AW" | grep -E "$HIST_RE" > "$RAW/sudo-suspicious.log"
  [[ -s "$RAW/sudo-suspicious.log" ]] && finding "MEDIUM" "Users" "Suspicious sudo commands" "$(wc -l < "$RAW/sudo-suspicious.log") lines, e.g. $(head -2 "$RAW/sudo-suspicious.log" | cut -c1-220 | tr '\n' ';')" "raw/sudo-suspicious.log"
fi
for l in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages; do
  [[ -e $l && ! -s $l && $up -gt 86400 ]] && finding "MEDIUM" "Logs" "Main log file empty" "$l is empty (rotation just ran, or logs were cleared)" "$l"
done
if HAVE journalctl; then
  journalctl --no-pager --list-boots 2>/dev/null | tail -20 > "$RAW/journal-boots.txt"
  journalctl --no-pager --since "-${DAYS} days" -p warning 2>/dev/null | tail -5000 > "$RAW/journal-warnings.txt"
fi
(pgrep -x rsyslogd || pgrep -x syslog-ng || pgrep -x syslogd || pgrep -x systemd-journald) >/dev/null 2>&1 || finding "HIGH" "Logs" "No logging daemon running" "rsyslogd, syslog-ng and journald are all absent" ""
if HAVE auditctl; then raw audit-rules.txt auditctl -l; pgrep -x auditd >/dev/null || finding "LOW" "Logs" "auditd installed but not running" "" ""; fi

# -----------------------------------------------------------------------------
say "4/16 Processes"
ps -eo pid,ppid,user,lstart,etimes,pcpu,pmem,stat,args --sort=-pcpu > "$RAW/processes.txt" 2>/dev/null || ps aux > "$RAW/processes.txt"
if [[ -d /proc/1 ]]; then
  : > "$RAW/process-exe.txt"
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-400)
    [[ "$pid" == "$$" || "$cmd" == *hca-linux* ]] && continue
    comm=$(cat "$p/comm" 2>/dev/null)
    user=$(stat -c %U "$p" 2>/dev/null)
    echo "$pid|$user|$comm|$exe|$cmd" >> "$RAW/process-exe.txt"
    if [[ "$exe" == *" (deleted)" ]]; then
      case "$exe" in
        */memfd:*) finding "HIGH" "Processes" "Fileless process (memfd)" "PID $pid ($comm) runs from $exe; cmd: $cmd" "raw/process-exe.txt" ;;
        /usr/*|/bin/*|/sbin/*|/lib*/*|/opt/*) finding "LOW" "Processes" "Process binary replaced on disk" "PID $pid $exe (often a pending package upgrade restart)" "raw/process-exe.txt" ;;
        *) finding "HIGH" "Processes" "Process running from deleted file" "PID $pid ($comm) exe=$exe cmd=$cmd" "raw/process-exe.txt" ;;
      esac
    fi
    case "$exe" in /tmp/*|/var/tmp/*|/dev/shm/*|/run/user/*|*/.cache/*|/dev/*)
      finding "HIGH" "Processes" "Process running from temporary location" "PID $pid user=$user exe=$exe cmd=$cmd" "raw/process-exe.txt"; tl "$(date -u -d "@$(stat -c %Y "$p" 2>/dev/null)" +%FT%TZ 2>/dev/null)" "process" "Process started from temp location" "PID $pid $exe" ;;
      /etc/*|/var/lib/postgresql/*|/var/lib/pgsql/*|/var/lib/mysql/*|/var/www/*|/srv/*)
      finding "HIGH" "Processes" "Process running from configuration, data or web folder" "PID $pid user=$user exe=$exe cmd=$cmd. Implants hide in /etc or data folders under daemon-like names." "raw/process-exe.txt" ;; esac
    if [[ "$comm" =~ ^(nginx|httpd|apache2)$ && -n "$exe" && ! "$exe" =~ ^/(usr/sbin|usr/bin|usr/local/nginx|usr/local/openresty|usr/local/apache2|opt/[^/]+/(sbin|bin))/ ]]; then
      finding "HIGH" "Processes" "Web server binary running from unusual path" "PID $pid $comm runs $exe ($cmd)" "raw/process-exe.txt"
    fi
    if [[ "$comm" =~ ^\[?k(worker|thread|softirq|swapd) || "$cmd" =~ ^\[ ]] && [[ -n "$exe" ]]; then
      finding "HIGH" "Processes" "User process disguised as kernel thread" "PID $pid shows as '$cmd' but executes $exe" "raw/process-exe.txt"
    fi
    if echo "$comm $exe $cmd" | grep -qiE "$TOOL_RE"; then
      finding "HIGH" "Processes" "Known attack, tunnel or miner tool name" "PID $pid user=$user exe=$exe cmd=$cmd" "raw/process-exe.txt"
    elif echo "$cmd" | grep -qE "$CMD_RE"; then
      finding "HIGH" "Processes" "Reverse shell or tunnel style command line" "PID $pid user=$user exe=$exe cmd=$cmd" "raw/process-exe.txt"
    fi
    if grep -qa 'LD_PRELOAD=' "$p/environ" 2>/dev/null; then
      finding "HIGH" "Processes" "Process started with LD_PRELOAD" "PID $pid ($comm): $(tr '\0' '\n' < "$p/environ" | grep LD_PRELOAD | head -1)" "/proc/$pid/environ"
    fi
  done
  # Processes visible in /proc but hidden from ps (userland rootkit)
  ls -1 /proc | grep -E '^[0-9]+$' | sort > "$RAW/.proc-pids"
  ps -eLo lwp= 2>/dev/null | awk '{print $1}' | sort -u > "$RAW/.ps-pids"
  sleep 1
  comm -23 "$RAW/.proc-pids" "$RAW/.ps-pids" | while read -r pid; do
    [[ -d /proc/$pid ]] && ! ps -p "$pid" >/dev/null 2>&1 && [[ -r /proc/$pid/comm ]] &&
      finding "HIGH" "Processes" "Process hidden from ps" "PID $pid ($(cat /proc/$pid/comm 2>/dev/null)) exists in /proc but ps does not list it" "/proc/$pid"
  done
  rm -f "$RAW/.proc-pids" "$RAW/.ps-pids"
fi
ps -eo pid,pcpu,comm --sort=-pcpu 2>/dev/null | awk 'NR>1 && $2>=85 {print}' | while read -r pid cpu comm; do
  exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
  # Short-lived system tools and hypervisor workers often show high CPU; only unexplained binaries are reported
  if [[ "$comm" =~ ^(lvs|vgs|pvs|lvm|kvm|qemu-system.*|qemu-img|vzdump|zfs|zpool|txg_sync|z_wr_.*|ceph-.*|pvestatd|pveproxy|pvedaemon|rsync|gzip|zstd|pigz|xz|tar|apt|dpkg|yum|dnf|rpm|updatedb|mandb|find|java|mysqld|postgres|kworker.*|ksoftirqd.*|sshd|hca.*|bash|python3?)$ ]] && { [[ -z "$exe" ]] || dpkg -S "$exe" >/dev/null 2>&1 || rpm -qf "$exe" >/dev/null 2>&1; }; then continue; fi
  finding "LOW" "Processes" "Sustained high CPU process" "PID $pid $comm ($exe) at ${cpu}% (check for crypto-mining)" "raw/processes.txt"
done

# -----------------------------------------------------------------------------
say "5/16 Network"
if HAVE ss; then
  raw listen-tcp.txt ss -tlnpH; raw listen-udp.txt ss -ulnpH; raw connections.txt ss -tanpH
  ss -tanpH state established 2>/dev/null | awk '{o=($1 ~ /^[A-Z]/)?1:0; print $(3+o)"|"$(4+o)"|"$(5+o)}' > "$RAW/.est"
else
  HAVE netstat && { raw listen.txt netstat -tulpn; raw connections.txt netstat -tanp; netstat -tanp 2>/dev/null | awk '$6=="ESTABLISHED" {print $4"|"$5"|"$7}' > "$RAW/.est"; }
fi
if [[ -s "$RAW/.est" ]]; then
  : > "$RAW/external-connections.txt"
  while IFS='|' read -r l r p; do
    rip="${r%:*}"; rip="${rip#[}"; rip="${rip%]}"; rip="${rip#::ffff:}"; rport="${r##*:}"
    is_private "$rip" && continue
    echo "$l -> $r $p" >> "$RAW/external-connections.txt"
    if echo "$p" | grep -qiE "$TOOL_RE|\"(bash|sh|dash|python[0-9.]*|perl|php|nc|ncat|socat|ruby|lua|java)\""; then
      finding "HIGH" "Network" "Interpreter or tool with external connection" "$l -> $r by $p" "raw/external-connections.txt"
    fi
    [[ "$rport" =~ ^(3333|4444|5555|6666|7777|8888|9999|14433|14444|45700|1080|8443)$ ]] &&
      finding "MEDIUM" "Network" "Connection to port used by miners, C2 or proxies" "$l -> $r by $p" "raw/external-connections.txt"
  done < "$RAW/.est"
  n=$(wc -l < "$RAW/external-connections.txt")
  [[ $n -gt 0 ]] && finding "INFO" "Network" "Established external connections" "$n connections to public addresses; review the list" "raw/external-connections.txt"
fi
rm -f "$RAW/.est"
for lf in "$RAW"/listen-*.txt "$RAW/listen.txt"; do
  [[ -f $lf ]] || continue
  grep -iE "$TOOL_RE|\"(bash|sh|python[0-9.]*|perl|nc|ncat|socat|php)\"|/tmp/|/dev/shm" "$lf" | while read -r l; do
    finding "HIGH" "Network" "Suspicious listening socket" "$l" "raw/$(basename "$lf")"; done
done
HAVE ip && { raw routes.txt ip route; raw neighbours.txt ip neigh; ip link 2>/dev/null | grep -q PROMISC && finding "MEDIUM" "Network" "Interface in promiscuous mode" "$(ip link | grep PROMISC | cut -c1-200)" "raw/system.txt"; }
cp /etc/hosts "$RAW/hosts.txt" 2>/dev/null; cp /etc/resolv.conf "$RAW/resolv.conf.txt" 2>/dev/null
MYIPS=" $(hostname -I 2>/dev/null) "; MYNAMES=" $(hostname 2>/dev/null) $(hostname -f 2>/dev/null) "
grep -vE '^\s*(#|$)|localhost|ip6-|^\s*(127\.|::1|fe00|ff0)' /etc/hosts 2>/dev/null | head -40 | while read -r l; do
  ip=$(echo "$l" | awk '{print $1}'); nm=$(echo "$l" | awk '{print $2}')
  if ! [[ "$ip" =~ ^[0-9a-fA-F:.]+$ ]] || [[ -z "$nm" ]]; then
    finding "MEDIUM" "Network" "Malformed hosts file line" "'$l' in /etc/hosts is not an address-to-name entry. This usually comes from a scripted edit that went wrong (for example a sed or ed insert); check who edited /etc/hosts and when." "raw/hosts.txt"
  elif [[ "$MYIPS" == *" $ip "* || "$MYNAMES" == *" $nm "* ]]; then continue
  else finding "LOW" "Network" "Custom hosts file entry" "$l" "raw/hosts.txt"; fi
done
recent /etc/hosts && finding "MEDIUM" "Network" "hosts file changed within window" "/etc/hosts modified $(mtime_h /etc/hosts)" "raw/hosts.txt"
HAVE iptables && raw iptables.txt iptables-save
HAVE nft && raw nftables.txt nft list ruleset
grep -qE 'REDIRECT|DNAT' "$RAW/iptables.txt" "$RAW/nftables.txt" 2>/dev/null && finding "MEDIUM" "Network" "NAT redirect or DNAT rules present" "Port redirection can hide backdoors or tunnels; confirm they are expected" "raw/iptables.txt"
[[ -r /proc/sys/net/ipv4/ip_forward && $(cat /proc/sys/net/ipv4/ip_forward) == 1 ]] && finding "LOW" "Network" "IP forwarding enabled" "Expected on routers and container hosts; unusual on ordinary servers" "/proc/sys/net/ipv4/ip_forward"

# -----------------------------------------------------------------------------
say "6/16 Persistence"
SUSP_RE='((curl|wget) [^;|]*https?://|(curl|wget)[^;]*\| *(ba)?sh|base64 +(-d|--decode)|frombase64|/tmp/|/dev/shm|/var/tmp/|(^|[ /;|&(])(nc|ncat|socat|telnet) |bash -i|python[0-9.]* -c|perl -e|\| *(ba)?sh( |$)|chmod \+x|stratum|LD_PRELOAD)'
: > "$RAW/cron.txt"
for c in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/anacrontab; do
  [[ -f "$c" ]] || continue
  { echo "== $c (mtime $(mtime_h "$c"))"; cat "$c"; } >> "$RAW/cron.txt"
  grep -vE '^\s*#' "$c" | grep -E "$SUSP_RE|tailsockssh|xstar|-heal|\.sh *>/dev/null 2>&1" | while read -r l; do finding "HIGH" "Persistence" "Suspicious cron entry" "$c: $l" "raw/cron.txt"; tl "$(ftime "$c")" "filesystem" "Cron file with suspicious entry" "$c"; done
  recent "$c" && finding "MEDIUM" "Persistence" "Cron file changed within window" "$c modified $(mtime_h "$c")" "raw/cron.txt"
done
HAVE atq && raw at-jobs.txt atq
ls /var/spool/at* /var/spool/cron/atjobs 2>/dev/null | grep -vE '^\s*$|:$|\.SEQ|spool' | head -1 | grep -q . && finding "LOW" "Persistence" "at jobs present" "Review raw/at-jobs.txt" "raw/at-jobs.txt"

: > "$RAW/systemd-units.txt"
for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /run/systemd/system /etc/systemd/user /usr/lib/systemd/user /root/.config/systemd/user /home/*/.config/systemd/user; do
  [[ -d $d ]] || continue
  find "$d" -maxdepth 2 -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' \) 2>/dev/null | while read -r u; do
    ex=$(grep -hE '^\s*Exec(Start|StartPre|StartPost|Stop|Reload)=' "$u" | head -5 | tr '\n' ' ')
    echo "$(mtime_h "$u")|$u|$ex" >> "$RAW/systemd-units.txt"
    echo "$ex" | grep -qE "$SUSP_RE|=/home/|=/root/|=-?/opt/[^ ]*/\.|=/usr/local/bin/\." &&
      finding "HIGH" "Persistence" "systemd unit runs suspicious command" "$u: $ex" "raw/systemd-units.txt"
    recent "$u" && finding "MEDIUM" "Persistence" "systemd unit created or changed within window" "$u modified $(mtime_h "$u"): $ex" "raw/systemd-units.txt"
  done
done
HAVE systemctl && { raw systemd-running.txt systemctl list-units --type=service --state=running --no-pager; raw systemd-timers.txt systemctl list-timers --all --no-pager; }

for f in /etc/rc.local /etc/rc.d/rc.local; do
  [[ -f $f ]] && grep -vE '^\s*(#|$|exit 0)' "$f" | grep -q . && finding "MEDIUM" "Persistence" "rc.local has commands" "$(grep -vE '^\s*(#|$|exit 0)' "$f" | head -3 | tr '\n' ';')" "$f"
done
for f in /etc/init.d/*; do [[ -f $f ]] && recent "$f" && finding "MEDIUM" "Persistence" "Init script changed within window" "$f modified $(mtime_h "$f")" "$f"; done

if [[ -s /etc/ld.so.preload ]]; then
  cp /etc/ld.so.preload "$RAW/ld.so.preload.txt"
  finding "HIGH" "Persistence" "/etc/ld.so.preload is in use" "Contents: $(tr '\n' ' ' < /etc/ld.so.preload). Classic userland rootkit hook." "raw/ld.so.preload.txt"
fi
grep -sE 'LD_PRELOAD|LD_LIBRARY_PATH' /etc/environment /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc | while read -r l; do
  finding "HIGH" "Persistence" "Library preload set in global environment" "$l" ""; done
for f in /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /etc/zsh/zshrc /etc/environment /root/.bashrc /root/.profile /root/.bash_profile /root/.bash_logout /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_logout /etc/update-motd.d/* /etc/xdg/autostart/* /home/*/.config/autostart/*; do
  [[ -f $f ]] || continue
  grep -vE '^\s*#' "$f" | grep -E "$SUSP_RE|alias (sudo|ssh|su|ls|ps|netstat|ss|top|lsof|passwd)=.*(/tmp|/dev/shm|/var/tmp|curl|wget|python|perl|\.sh|/\.)" | head -3 | while read -r l; do
    finding "HIGH" "Persistence" "Suspicious command in login script" "$f: $l" "$f"; done
  recent "$f" && finding "MEDIUM" "Persistence" "Login or MOTD script changed within window" "$f modified $(mtime_h "$f")" "$f"
done
for f in /etc/udev/rules.d/*; do
  [[ -f $f ]] || continue
  grep -E 'RUN\+?=' "$f" | grep -E "$SUSP_RE" | while read -r l; do finding "HIGH" "Persistence" "udev rule runs suspicious command" "$f: $l" "$f"; done
  recent "$f" && finding "MEDIUM" "Persistence" "udev rule changed within window" "$f" "$f"
done

# PAM
for so in $(for d in /lib/security /lib64/security /usr/lib/security /usr/lib64/security /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security; do [[ -d $d ]] && for x in "$d"/*.so; do [[ -f $x ]] && readlink -f "$x"; done; done | sort -u); do
  recent_c "$so" && finding "HIGH" "Persistence" "PAM module changed within window" "$so ctime within window (PAM backdoors capture or bypass passwords)" "$so"
done
for f in /etc/pam.d/*; do
  [[ -f $f ]] || continue
  recent "$f" && finding "MEDIUM" "Persistence" "PAM config changed within window" "$f modified $(mtime_h "$f")" "$f"
  grep -E 'pam_exec|pam_permit\.so' "$f" | grep -vE '^\s*#' | grep -E 'auth\s+sufficient\s+pam_permit|pam_exec' | while read -r l; do
    finding "HIGH" "Persistence" "Risky PAM rule" "$f: $l" "$f"; done
done

# Kernel modules
if [[ -r /proc/modules ]]; then
  cp /proc/modules "$RAW/kernel-modules.txt"
  if HAVE modinfo; then
    awk '{print $1}' /proc/modules | while read -r m; do
      fn=$(modinfo -F filename "$m" 2>/dev/null)
      if [[ -z "$fn" ]]; then finding "HIGH" "Kernel" "Loaded module with no file on disk" "Module '$m' is loaded but modinfo finds no file (possible rootkit)" "raw/kernel-modules.txt"
      elif [[ "$fn" != "(builtin)" && -f "$fn" ]] && recent_c "$fn"; then finding "MEDIUM" "Kernel" "Kernel module file changed within window" "$m: $fn" "raw/kernel-modules.txt"; fi
    done
  fi
  grep -qE '^(diamorphine|reptile|kovid|rootkit|suterusu|adore|knark|nuk3gh0st)' /proc/modules && finding "HIGH" "Kernel" "Known rootkit module name loaded" "$(grep -E '^(diamorphine|reptile|kovid|rootkit|suterusu|adore)' /proc/modules | cut -d' ' -f1)" "raw/kernel-modules.txt"
fi

# -----------------------------------------------------------------------------
say "7/16 File system"
TMPDIRS="/tmp /var/tmp /dev/shm /run/shm /run/lock"
: > "$RAW/temp-executables.txt"
for d in $TMPDIRS; do
  [[ -d $d ]] || continue
  find "$d" -xdev -type f -size -200M 2>/dev/null | noself | head -5000 | while read -r f; do
    magic=$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')
    if [[ "$magic" == "7f454c46" ]]; then
      h=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
      echo "ELF|$f|$h|$(mtime_h "$f")" >> "$RAW/temp-executables.txt"
      finding "HIGH" "Files" "ELF binary in temporary directory" "$f sha256=$h mtime=$(mtime_h "$f")" "raw/temp-executables.txt"
      tl "$(ftime "$f")" "filesystem" "ELF in temp folder" "$f"
    elif [[ -x "$f" ]] || [[ "$f" =~ \.(sh|py|pl|php|elf|so|bin)$ ]]; then
      echo "SCRIPT|$f|$(mtime_h "$f")" >> "$RAW/temp-executables.txt"
      hit=$(head -c 8192 "$f" 2>/dev/null | grep -aoE "$SUSP_RE|$CMD_RE" | head -3 | tr '\n' ' ' | cut -c1-160)
      if [[ -n "$hit" ]]; then
        if recent "$f"; then sv="HIGH"; else sv="MEDIUM"; fi
        finding "$sv" "Files" "Suspicious script in temporary directory" "$f (mtime $(mtime_h "$f")) contains: $hit" "raw/temp-executables.txt"
        tl "$(ftime "$f")" "filesystem" "Suspicious script in temp folder" "$f"
      fi
    fi
  done
done
n=$(grep -c '^SCRIPT' "$RAW/temp-executables.txt" 2>/dev/null); [[ ${n:-0} -gt 0 ]] && finding "LOW" "Files" "Executable scripts in temporary directories" "$n files; review list" "raw/temp-executables.txt"

# Odd hidden names
for m in $LOCAL_MOUNTS; do
  TO 300 find "$m" -xdev \( -name '...' -o -name '.. ' -o -name '. ' -o -name ' ' -o -name '.  ' -o -name '..%' \) 2>/dev/null
done | head -50 | while read -r f; do finding "HIGH" "Files" "Deceptively named hidden path" "'$f'" ""; done
find /dev -type f 2>/dev/null | grep -vE '^/dev/(shm|mqueue|hugepages|\.lxc|\.lxd-mounts|pts)/|^/dev/\.udev/|MAKEDEV|^/dev/core$' | head -20 | while read -r f; do
  finding "MEDIUM" "Files" "Regular file inside /dev" "$f (rootkits hide files here)" ""; done
find /usr/bin /usr/sbin /bin /sbin /usr/lib /lib /etc /var /root /home /opt -xdev -type d -name '.*' 2>/dev/null |
  grep -vE '/\.(cache|config|local|ssh|gnupg|npm|git|svn|mozilla|java|m2|gradle|vscode|vscode-server|docker|kube|ansible|pki|well-known|bundle|composer|cpan|pip|conda|nv|dbus|pulse|terraform|aws|azure|gcloud|ipython|jupyter|pyenv|nvm|rustup|cargo|subversion|wp-cli|oracle_jre_usage|sudo_as_admin_successful|landscape|rpmdb|build-id|dotnet|nuget|templateengine|ansible_async|ICE-unix|X11-unix|XIM-unix|font-unix|Test-unix|java_pid|hplip|thumbnails|selected_editor|lesshst|links|byobu|tmux|w3m|zcompdump|oh-my-zsh|vim|emacs.d|matplotlib|keras|wine|steam|var|lock|updated|placeholder|keep|sources|kde|gconf|nano|wget-hsts|pki|cmake|pylint.d|mono|sqlite_history|pm2|yarn|node-gyp|bash_sessions)$' |
  grep -vE '^/var/lib/|^/usr/lib/(python|node_modules|jvm)|/node_modules/|/site-packages/|^/etc/skel|^/etc/sv/[^/]+/\.meta$' | noself | head -100 > "$RAW/hidden-dirs.txt"
[[ -s "$RAW/hidden-dirs.txt" ]] && finding "LOW" "Files" "Unusual hidden directories" "$(wc -l < "$RAW/hidden-dirs.txt") found, e.g. $(head -5 "$RAW/hidden-dirs.txt" | tr '\n' ' ')" "raw/hidden-dirs.txt"

# Recently changed system binaries and libraries (ctime is harder to fake than mtime)
PKGLOG=0
for pl in /var/log/dpkg.log /var/log/yum.log /var/log/dnf.rpm.log /var/log/zypp/history /var/log/apt/history.log; do
  [[ -f $pl ]] && recent "$pl" && PKGLOG=1
done
TO 600 find /bin /sbin /usr/bin /usr/sbin /lib /lib64 /usr/lib /usr/lib64 /usr/libexec /boot -xdev -type f -ctime -"$DAYS" 2>/dev/null |
  grep -vE '\.pyc$|/__pycache__/|/usr/lib/python[0-9.]+/|/udev/hwdb\.bin|/modules\.(dep|alias|symbols|devname|softdep|builtin)|/ld\.so\.cache|/initrd|/initramfs|/grub/|/icon-theme\.cache|/gconv-modules\.cache|/mime/|/fonts/|/locale/|/node_modules/' |
  head -2000 > "$RAW/recent-system-files.txt"
n=$(wc -l < "$RAW/recent-system-files.txt")
if [[ $n -gt 0 ]]; then
  if [[ $PKGLOG -eq 1 ]]; then finding "LOW" "Files" "System files changed within window" "$n files; package updates also ran in the window. Compare with package verification results." "raw/recent-system-files.txt"
  else finding "HIGH" "Files" "System files changed with no package activity" "$n system binaries or libraries changed in the window but no package manager activity was logged, e.g. $(head -5 "$RAW/recent-system-files.txt" | tr '\n' ' ')" "raw/recent-system-files.txt"; fi
fi
TO 300 find /usr/local/bin /usr/local/sbin -xdev -type f -ctime -"$DAYS" 2>/dev/null | head -500 > "$RAW/recent-usr-local.txt"
n=$(wc -l < "$RAW/recent-usr-local.txt")
[[ $n -gt 0 ]] && finding "MEDIUM" "Files" "New or changed files in /usr/local/bin or sbin" "$n files (pip, npm or manual installs, or attacker tools), e.g. $(head -5 "$RAW/recent-usr-local.txt" | tr '\n' ' ')" "raw/recent-usr-local.txt"
for pl in /var/log/dpkg.log /var/log/apt/history.log /var/log/yum.log /var/log/dnf.rpm.log /var/log/zypp/history; do [[ -f $pl ]] && tail -500 "$pl"; done > "$RAW/package-activity.txt" 2>/dev/null

# Package integrity
if [[ $QUICK -eq 0 && $IS_ROOT -eq 1 ]]; then
  say "   verifying installed packages (can take several minutes)"
  if HAVE dpkg; then
    TO 1200 dpkg --verify 2>/dev/null > "$RAW/package-verify.txt"
    grep -E '^..5' "$RAW/package-verify.txt" | grep -vE ' c /' | awk '{print $NF}' |
      grep -E '^/(bin|sbin|usr/bin|usr/sbin|lib|lib64|usr/lib|usr/lib64|usr/libexec)/' > "$RAW/package-verify-binaries.txt"
  elif HAVE rpm; then
    TO 1800 rpm -Va --nomtime 2>/dev/null > "$RAW/package-verify.txt"
    grep -E '^..5' "$RAW/package-verify.txt" | grep -vE ' c /' | awk '{print $NF}' |
      grep -E '^/(bin|sbin|usr/bin|usr/sbin|lib|lib64|usr/lib|usr/lib64|usr/libexec)/' > "$RAW/package-verify-binaries.txt"
  fi
  if [[ -s "$RAW/package-verify-binaries.txt" ]]; then
    n=$(wc -l < "$RAW/package-verify-binaries.txt")
    sev="MEDIUM"; grep -qE '/(ssh|sshd|sudo|su|login|passwd|ps|ls|netstat|ss|top|lsof|find|bash|sh|crond?|systemd|libc|libpam|pam_unix|libkeyutils|libaudit)' "$RAW/package-verify-binaries.txt" && sev="HIGH"
    finding "$sev" "Files" "Packaged binaries fail checksum verification" "$n binaries differ from the package database, e.g. $(head -8 "$RAW/package-verify-binaries.txt" | tr '\n' ' ')" "raw/package-verify-binaries.txt"
  fi
fi

# SUID/SGID
if [[ $QUICK -eq 0 ]]; then
  for m in $LOCAL_MOUNTS; do TO 600 find "$m" -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null; done | sort -u > "$RAW/suid-sgid.txt"
  while read -r f; do
    case "$f" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*|/var/www/*|/srv/*|/opt/*/.*) finding "HIGH" "Files" "SUID/SGID binary in unusual location" "$f" "raw/suid-sgid.txt" ;;
    esac
    recent_c "$f" && finding "HIGH" "Files" "SUID/SGID binary changed within window" "$f" "raw/suid-sgid.txt"
    b=$(basename "$f"); [[ "$b" =~ ^(bash|sh|dash|zsh|python[0-9.]*|perl|find|vim?|nano|less|more|cp|mv|nmap|awk|gawk|env|tee|socat|nc|tar|zip|docker|php|ruby|node)$ ]] &&
      finding "HIGH" "Files" "SUID set on shell, interpreter or GTFOBin" "$f gives root to any user" "raw/suid-sgid.txt"
  done < "$RAW/suid-sgid.txt"
fi
if HAVE getcap; then TO 300 getcap -r /usr /bin /sbin /opt 2>/dev/null > "$RAW/capabilities.txt"
  grep -E 'cap_setuid|cap_sys_admin|cap_dac_override|cap_sys_ptrace' "$RAW/capabilities.txt" | grep -E '(python|perl|ruby|node|php|bash|sh|vim|tar|gdb)' | while read -r l; do
    finding "HIGH" "Files" "Dangerous file capability on interpreter" "$l" "raw/capabilities.txt"; done
fi

# Immutable flags on key files
if HAVE lsattr; then
  for f in /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/crontab /etc/ld.so.preload /etc/hosts /etc/resolv.conf /root/.ssh /root/.ssh/authorized_keys /etc/cron.d /var/spool/cron /etc/rc.local /usr/bin/ps /usr/bin/ls /bin/ps /bin/ls; do
    [[ -e $f ]] || continue
    a=$(lsattr -d "$f" 2>/dev/null | awk '{print $1}')
    [[ "$a" == *i* || "$a" == *a* ]] && finding "MEDIUM" "Files" "Immutable or append-only flag on key file" "$f has attributes $a (attackers lock their persistence this way)" "$f"
  done
fi

# Staged archives
find /tmp /var/tmp /dev/shm /root /home /var/www /srv /opt -xdev -type f -size +50M -mtime -"$DAYS" \( -iname '*.zip' -o -iname '*.tar' -o -iname '*.gz' -o -iname '*.tgz' -o -iname '*.7z' -o -iname '*.rar' -o -iname '*.sql' -o -iname '*.dump' -o -iname '*.bak' -o -iname '*.xz' \) 2>/dev/null | head -30 |
while read -r f; do finding "MEDIUM" "Files" "Large recent archive or database dump" "$f ($(du -h "$f" | cut -f1), $(mtime_h "$f")); possible data staging for exfiltration" ""; done

# -----------------------------------------------------------------------------
say "8/16 Web servers"
WEBROOTS=()
for d in /var/www /srv/www /srv/http /usr/share/nginx/html /opt/lampp/htdocs /var/lib/tomcat*/webapps /opt/tomcat*/webapps /usr/local/apache-tomcat*/webapps /usr/local/tomcat*/webapps /opt/apache-tomcat*/webapps /opt/*/apache-tomcat/webapps /opt/geoserver*/webapps /usr/share/tomcat*/webapps /opt/*/webapps /home/*/public_html /home/*/www /home/*/htdocs "${EXTRA_WEB[@]}"; do
  [[ -d $d ]] && WEBROOTS+=("$d")
done
for c in /etc/nginx /etc/apache2 /etc/httpd /usr/local/nginx/conf /usr/local/apache2/conf /etc/lighttpd; do
  [[ -d $c ]] || continue
  tar -czf "$RAW/webconfig-$(basename "$c").tgz" -C / "${c#/}" 2>/dev/null
  while read -r r; do [[ -d "$r" ]] && WEBROOTS+=("$r"); done < <(grep -rhoE '^\s*(root|DocumentRoot|Alias\s+\S+)\s+"?[^";]+' "$c" 2>/dev/null | awk '{print $NF}' | tr -d '"' | sort -u)
  find "$c" -type f -mtime -"$DAYS" 2>/dev/null | while read -r f; do finding "MEDIUM" "Web" "Web server config changed within window" "$f modified $(mtime_h "$f")" "raw/webconfig-$(basename "$c").tgz"; done
done
if [[ -d /etc/apache2/mods-enabled || -d /etc/httpd/modules ]]; then
  for so in /usr/lib/apache2/modules/*.so /etc/httpd/modules/*.so /usr/lib64/httpd/modules/*.so; do
    [[ -f $so ]] && recent_c "$so" && finding "HIGH" "Web" "Apache module changed within window" "$so (malicious Apache modules are used as backdoors)" "$so"
  done
fi
mapfile -t WEBROOTS < <(printf '%s\n' "${WEBROOTS[@]}" | awk 'NF' | sort -u)
printf '%s\n' "${WEBROOTS[@]}" > "$RAW/web-roots.txt"

WS_RE='(eval|assert|create_function|call_user_func(_array)?)\s*\(\s*(@?\$_(POST|GET|REQUEST|COOKIE|SERVER)|base64_decode|gzinflate|gzuncompress|str_rot13|stripslashes\(\$_)|(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*@?\$_(GET|POST|REQUEST|COOKIE)|\$_(POST|GET|REQUEST|COOKIE)\s*\[[^]]{1,40}\]\s*\(|preg_replace\s*\(\s*["'"'"'].{1,40}/e["'"'"']|move_uploaded_file\s*\(\s*\$_FILES.{0,80}\$_(GET|POST)|Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter|new\s+ProcessBuilder.{0,80}request\.getParameter|defineClass\s*\(.{0,120}(base64|decodeBuffer)|Process\.Start\s*\(.{0,120}Request|eval\s*\(\s*Request|Assembly\.Load\s*\(.{0,80}Convert\.FromBase64|@error_reporting\(0\);\s*session_start\(\);\s*\$key=|c99shell|r57shell|WSO\s?[0-9]|b374k|IndoXploit|AlfaShell|FilesMan|Behinder|Godzilla|antSword|china ?chopper|getRuntime\(\)\.exec\([^)]{0,80}getParameter|"(exec|term)"\.equals\([^)]{0,40}getParameter|act=(exec|term)|File Manager v[0-9]|BCrypt\.checkpw\(|stream_socket_client\(.unix://|Konsol Penyelamatan'
: > "$RAW/webshell-hits.txt"; : > "$RAW/web-recent-files.txt"
for r in "${WEBROOTS[@]}"; do
  find "$r" -xdev -type f -size -3M \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.inc' -o -iname '*.jsp*' -o -iname '*.jspx' -o -iname '*.asp' -o -iname '*.aspx' -o -iname '*.ashx' -o -iname '*.asmx' -o -iname '*.cgi' -o -iname '*.pl' -o -iname '*.py' -o -iname '*.sh' -o -iname '.htaccess' -o -iname '*.war' -o -iname '*.ico' -o -iname '*.jpg' -o -iname '*.png' -o -iname '*.gif' \) 2>/dev/null | head -200000 |
  while read -r f; do
    case "${f,,}" in
      *.ico|*.jpg|*.png|*.gif)
        head -c 65536 "$f" 2>/dev/null | grep -qaE '<\?php|eval\(|base64_decode\(' && { finding "HIGH" "Web" "Code hidden in image file" "$f contains PHP or eval code" "raw/webshell-hits.txt"; echo "IMG|$f" >> "$RAW/webshell-hits.txt"; }
        continue ;;
      *.htaccess)
        grep -qiE 'AddType\s+application/x-httpd-php\s+\.(jpg|png|gif|ico|txt)|auto_prepend_file|auto_append_file|SetHandler\s+application/x-httpd-php' "$f" && finding "HIGH" "Web" "Malicious .htaccess directive" "$f: $(grep -iE 'AddType|auto_(pre|ap)pend|SetHandler' "$f" | head -2 | tr '\n' ';')" "$f"
        continue ;;
    esac
    recent "$f" && echo "$(mtime_h "$f")|$f" >> "$RAW/web-recent-files.txt"
    m=$(grep -aoiE "$WS_RE" "$f" 2>/dev/null | head -1 | cut -c1-120)
    if [[ -n "$m" ]]; then
      h=$(sha256sum "$f" | cut -d' ' -f1)
      echo "$f|$h|$(mtime_h "$f")|$m" >> "$RAW/webshell-hits.txt"
      finding "HIGH" "Web" "Web shell pattern" "$f matched '$m' (sha256 $h, mtime $(mtime_h "$f"), ctime $(ctime_h "$f"))" "raw/webshell-hits.txt"
      tl "$(ctime_h "$f")" "filesystem" "Web shell written/changed (ctime)" "$f"
    elif [[ "${f,,}" =~ /(uploads?|files|images?|media|tmp|temp|cache|attachments?)/ && "${f,,}" =~ \.(php[0-9]?|phtml|jsp|jspx|aspx?|ashx)$ ]]; then
      finding "HIGH" "Web" "Script file inside upload or media folder" "$f (mtime $(mtime_h "$f"))" "raw/web-recent-files.txt"
    elif [[ $(head -c 200000 "$f" 2>/dev/null | awk '{ if (length($0) > 5000) {print "long"; exit} }') == long ]] && grep -qaE 'base64_decode|gzinflate|eval|\\x[0-9a-f]{2}\\x' "$f"; then
      finding "MEDIUM" "Web" "Heavily obfuscated web script" "$f has very long encoded lines" "$f"
    fi
  done
done
n=$(wc -l < "$RAW/web-recent-files.txt"); [[ $n -gt 0 ]] && finding "INFO" "Web" "Web files changed within window" "$n files; compare against deployments" "raw/web-recent-files.txt"

# Access logs
ACC=$(ls /var/log/nginx/*access* /var/log/apache2/*access* /var/log/httpd/*access* /var/log/httpd/*_log /usr/local/apache2/logs/*access* /var/log/lighttpd/*access* /var/log/tomcat*/localhost_access* /opt/tomcat*/logs/localhost_access* /usr/share/tomcat*/logs/localhost_access* 2>/dev/null)
if [[ -n "$ACC" ]]; then
  ATK_RE='(GetPropertyValue|valueReference=|java\.lang\.Runtime|/geoserver/rest/resource|/manager/(html/upload|text/deploy)|_poc\.jsp|act=(exec|term|up|dl)|/dev/tcp|xstar|\$\{jndi:|\$%7Bjndi|union(\+|%20|\s)+(all(\+|%20|\s)+)?select|(\.\./){3,}|(%2e%2e%2f){2,}|/etc/passwd|/proc/self/environ|(cmd|exec|command|execute|shell|c)=(id|whoami|uname|ls|cat|wget|curl|bash|sh|powershell|cmd)|(wget|curl)(\+|%20)|base64_decode|eval-stdin\.php|/cgi-bin/.*(%2e|\.\.)|\.(env|git/config)|wp-file-manager|/actuator/(env|heapdump|gateway)|/manager/html|/HNAP1|/boaform|/vendor/phpunit|xmlrpc\.php|/\.well-known/.*\.php|\\x[0-9a-f]{2}\\x|<\?php|nslookup|/dev/tcp)'
  for l in $ACC; do
    [[ $(stat -c %Y "$l" 2>/dev/null || echo 0) -ge $SINCE ]] || continue
    case "$l" in *.gz) zcat "$l" ;; *) cat "$l" ;; esac
  done 2>/dev/null > "$RAW/.acc"
  grep -aiE "$ATK_RE" "$RAW/.acc" | tail -20000 > "$RAW/web-attack-requests.log"
  if [[ -s "$RAW/web-attack-requests.log" ]]; then
    awk '{print $1}' "$RAW/web-attack-requests.log" | sort | uniq -c | sort -rn | head -30 > "$RAW/web-attack-top-ips.txt"
    ok=$(awk '$9 ~ /^2/' "$RAW/web-attack-requests.log" | wc -l)
    finding "$( [[ $ok -gt 0 ]] && echo MEDIUM || echo LOW )" "Web" "Attack patterns in web access logs" "$(wc -l < "$RAW/web-attack-requests.log") requests, $ok with 2xx status. Top sources: $(head -3 "$RAW/web-attack-top-ips.txt" | awk '{printf $2"("$1") "}')" "raw/web-attack-requests.log"
  fi
  # Named exploitation patterns with source addresses and first/last time
  while IFS='|' read -r nm sev re; do
    grep -aiE "$re" "$RAW/.acc" > "$RAW/.pat" 2>/dev/null
    [[ -s "$RAW/.pat" ]] || continue
    n=$(wc -l < "$RAW/.pat"); src=$(awk '{print $1}' "$RAW/.pat" | sort | uniq -c | sort -rn | head -5 | awk '{printf $2"("$1") "}')
    t1=$(head -1 "$RAW/.pat" | grep -oE '\[[^]]+\]' | head -1 | tr -d '[]'); t2=$(tail -1 "$RAW/.pat" | grep -oE '\[[^]]+\]' | head -1 | tr -d '[]')
    cp "$RAW/.pat" "$RAW/web-pattern-$(echo "$nm" | tr ' /' '__' | tr -cd 'A-Za-z0-9_').log"
    finding "$sev" "Web" "$nm" "$n requests from $src first $t1, last $t2" "raw/web-pattern-$(echo "$nm" | tr ' /' '__' | tr -cd 'A-Za-z0-9_').log"
    tl "$t1" "web access log" "$nm (first)" "$(head -1 "$RAW/.pat" | cut -c1-250)"
  done <<'PATS'
GeoServer remote code execution attempts (CVE-2024-36401)|HIGH|GetPropertyValue.*valueReference|valueReference=[^& ]*(exec|Runtime|getRuntime|ProcessBuilder)
GeoServer REST resource upload or download|HIGH|(PUT|DELETE) /geoserver/rest/|/geoserver/rest/resource/[^ ]*\.(sh|txt|py|jsp|php)
Tomcat Manager deployment requests|HIGH|/manager/(html/upload|text/deploy|html/deploy)
JSP or PHP web shell command parameters|HIGH|\.(jsp|jspx|php)[^ ]*[?&](act|cmd|exec|command)=(exec|term|whoami|id|uname|ls|cat|up|dl)
Out-of-band shell payload in request|HIGH|/dev/tcp/|bash(%20|\+| )-c|base64(%20|\+| )-d
Implant C2 URIs requested on this server|HIGH|/api/v1/(mail/check_in|mail/result)
Search-engine crawler test requests|LOW|Googlebot|bingbot
PATS
  rm -f "$RAW/.pat"
  # Rare scripts receiving successful POSTs: typical web shell use
  awk '$6 ~ /POST/ && $9 ~ /^2/ {print $7}' "$RAW/.acc" | sed 's/?.*//' | grep -iE '\.(php[0-9]?|phtml|jsp|jspx|aspx?|ashx)$' | sort | uniq -c | sort -n > "$RAW/web-post-targets.txt"
  awk '$1<=20' "$RAW/web-post-targets.txt" | head -50 > "$RAW/web-rare-post-targets.txt"
  [[ -s "$RAW/web-rare-post-targets.txt" ]] && finding "MEDIUM" "Web" "Rarely used scripts receiving successful POSTs" "$(wc -l < "$RAW/web-rare-post-targets.txt") scripts, e.g. $(head -5 "$RAW/web-rare-post-targets.txt" | awk '{printf $2" "}'). Check these paths for web shells." "raw/web-rare-post-targets.txt"
  rm -f "$RAW/.acc"
fi
# Web server user spawning shells
for wu in www-data apache nginx httpd tomcat tomcat8 tomcat9 tomcat10 nobody wwwrun; do
  ps -u "$wu" -o pid=,args= 2>/dev/null | grep -E '(^| |/)(sh|bash|dash|python[0-9.]*|perl|nc|ncat|socat|wget|curl|whoami|id|uname)( |$)' | grep -v 'php-fpm\|httpd\|nginx' | while read -r l; do
    finding "HIGH" "Web" "Web server account running shell or recon command" "user $wu: $l" "raw/processes.txt"; done
done

# -----------------------------------------------------------------------------
say "9/16 Containers"
if HAVE docker && docker info >/dev/null 2>&1; then
  raw docker-ps.txt docker ps -a --no-trunc
  raw docker-images.txt docker images --no-trunc
  docker ps -q 2>/dev/null | while read -r c; do
    info=$(docker inspect -f '{{.Name}} priv={{.HostConfig.Privileged}} pid={{.HostConfig.PidMode}} net={{.HostConfig.NetworkMode}} binds={{.HostConfig.Binds}} image={{.Config.Image}} created={{.Created}}' "$c" 2>/dev/null)
    echo "$info" >> "$RAW/docker-inspect.txt"
    echo "$info" | grep -qE 'priv=true|pid=host|binds=\[[^]]*(/:/|/etc|/root|docker\.sock)' && finding "MEDIUM" "Containers" "Container with host-level access" "$info" "raw/docker-inspect.txt"
    echo "$info" | grep -qiE "$TOOL_RE" && finding "HIGH" "Containers" "Container from suspicious image" "$info" "raw/docker-inspect.txt"
  done
fi
HAVE crictl && raw crictl-ps.txt crictl ps -a
HAVE kubectl && raw k8s-pods.txt kubectl get pods -A -o wide

# -----------------------------------------------------------------------------
say "10/16 Malware artefacts"
for f in /etc/*.conf /root/.*rc /tmp/*.json /var/tmp/*.json /root/.config/* /opt/*/config.json; do
  [[ -f $f ]] && grep -qaE 'stratum\+(tcp|ssl)://|"pool"\s*:|donate-level|randomx' "$f" 2>/dev/null && finding "HIGH" "Malware" "Crypto-miner configuration" "$f" "$f"
done
for p in /tmp/.X11-unix/*.* /tmp/.ICE-unix/*.* /tmp/.font-unix/* /var/tmp/.* /dev/shm/.*; do
  [[ -f $p ]] && finding "MEDIUM" "Malware" "File hidden in system temp socket folder" "$p" ""
done
if [[ -n "$YARA_RULES" ]] && HAVE yara; then
  say "   YARA scan with $YARA_RULES"
  RULES=$(find "$YARA_RULES" -type f \( -name '*.yar' -o -name '*.yara' \) | head -2000)
  for d in $TMPDIRS /root /home /opt /var/www /srv /usr/local/bin "${WEBROOTS[@]}"; do
    [[ -d $d ]] || continue
    for r in $RULES; do TO 600 yara -r -f -w "$r" "$d" 2>/dev/null; done
  done | sort -u > "$RAW/yara-hits.txt"
  [[ -s "$RAW/yara-hits.txt" ]] && while read -r rule file; do finding "HIGH" "Malware" "YARA match: $rule" "$file" "raw/yara-hits.txt"; done < <(head -200 "$RAW/yara-hits.txt")
fi
# Hash executables in suspect locations for threat intelligence lookups
for d in $TMPDIRS /root /home /usr/local/bin /usr/local/sbin /opt; do
  [[ -d $d ]] && find "$d" -xdev -type f -perm -u+x -size -100M -mtime -"$DAYS" 2>/dev/null | head -2000
done | while read -r f; do sha256sum "$f" 2>/dev/null; done > "$RAW/recent-executables-sha256.txt"

# -----------------------------------------------------------------------------

# -----------------------------------------------------------------------------
say "11/16 Application servers: Tomcat, GeoServer, databases"
TOMCATS=$(ls -d /usr/local/apache-tomcat* /usr/local/tomcat* /opt/tomcat* /opt/apache-tomcat* /opt/*/apache-tomcat /var/lib/tomcat* /usr/share/tomcat* /etc/tomcat* 2>/dev/null | sort -u)
: > "$RAW/tomcat-users.txt"
for t in $TOMCATS; do
  for u in "$t/conf/tomcat-users.xml" "$t/tomcat-users.xml"; do
    [[ -f "$u" ]] || continue
    echo "== $u (mtime $(mtime_h "$u"))" >> "$RAW/tomcat-users.txt"
    # Strip XML comments, then read each <user .../> element
    sed -e ':a;N;$!ba;s/<!--[^>]*-->//g' "$u" 2>/dev/null | grep -oE '<user[[:space:]][^>]*>' | while read -r el; do
      un=$(echo "$el" | grep -oE 'username="[^"]*"' | cut -d'"' -f2)
      pw=$(echo "$el" | grep -oE 'password="[^"]*"' | cut -d'"' -f2)
      ro=$(echo "$el" | grep -oE 'roles="[^"]*"' | cut -d'"' -f2)
      echo "user=$un roles=$ro password_length=${#pw}" >> "$RAW/tomcat-users.txt"
      if [[ "$ro" =~ manager|admin ]]; then
        lp=$(echo "$pw" | tr 'A-Z' 'a-z')
        if [[ ${#pw} -lt 10 || "$lp" == "$(echo "$un" | tr 'A-Z' 'a-z')" || "$lp" =~ ^(tomcat|admin|manager|password|passw0rd|s3cret|secret|changeme|changeit|root|123456|12345678|qwerty|tomcat[0-9]*|admin[0-9]*)$ ]]; then
          finding "HIGH" "Application" "Weak Tomcat Manager credentials" "$u: user '$un' with roles '$ro' has a weak or guessable password (length ${#pw}). Tomcat Manager lets anyone with these credentials deploy a web shell." "raw/tomcat-users.txt"
        else
          finding "MEDIUM" "Application" "Tomcat Manager account enabled" "$u: user '$un' has roles '$ro'. Manager access on a production server is a common initial access path." "raw/tomcat-users.txt"
        fi
      fi
    done
    recent "$u" && finding "MEDIUM" "Application" "Tomcat users file changed within window" "$u modified $(mtime_h "$u")" "raw/tomcat-users.txt"
  done
  for m in "$t/webapps/manager" "$t/webapps/host-manager"; do
    [[ -d "$m" ]] && finding "LOW" "Application" "Tomcat Manager application deployed" "$m is present. Remove it from production or restrict it to a management network." ""
  done
  for w in "$t"/webapps/*; do
    [[ -e "$w" ]] || continue
    recent_c "$w" && { finding "MEDIUM" "Application" "Web application deployed or changed within window" "$w changed $(ctime_h "$w"). Confirm it matches an approved release." "raw/web-recent-files.txt"; tl "$(ctime_h "$w")" "filesystem" "Tomcat webapp changed" "$w"; }
  done
  for lg in "$t"/logs/catalina.out "$t"/logs/catalina.*.log "$t"/logs/localhost.*.log; do
    [[ -f "$lg" ]] && recent "$lg" && grep -hE 'Deploying web application (archive|directory)|Deployment of web application' "$lg" 2>/dev/null
  done >> "$RAW/tomcat-deployments.log"
done
[[ -s "$RAW/tomcat-deployments.log" ]] && finding "INFO" "Application" "Tomcat deployments logged within window" "$(wc -l < "$RAW/tomcat-deployments.log") deployment lines; compare with release records" "raw/tomcat-deployments.log"

# GeoServer
: > "$RAW/geoserver.txt"
for m in $LOCAL_MOUNTS; do TO 300 find "$m" -xdev -type f -name 'gs-main-*.jar' 2>/dev/null; done | sort -u | while read -r j; do
  v=$(basename "$j" | sed -E 's/^gs-main-([0-9][0-9.]*)[^0-9]?.*\.jar$/\1/')
  echo "$j version $v" >> "$RAW/geoserver.txt"
  IFS=. read -r a b c <<< "$v"; c=${c:-0}
  vuln=0
  if [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]]; then
    if (( a == 2 && b < 23 )) || (( a == 2 && b == 23 && c < 6 )) || (( a == 2 && b == 24 && c < 4 )) || (( a == 2 && b == 25 && c < 2 )); then vuln=1; fi
  fi
  if [[ $vuln -eq 1 ]]; then finding "HIGH" "Application" "GeoServer vulnerable to CVE-2024-36401" "$j is version $v. Unauthenticated remote code execution through OGC filter evaluation is being exploited." "raw/geoserver.txt"
  else finding "LOW" "Application" "GeoServer present" "$j version $v. Not in the CVE-2024-36401 range, but admin REST credentials and exposure of /geoserver/rest and /geoserver/web still need review." "raw/geoserver.txt"; fi
done
for dd in $(ls -d /var/lib/geoserver* /opt/geoserver*/data_dir /usr/share/geoserver*/data_dir /opt/*/geoserver/data_dir /var/geoserver* /srv/geoserver* /data/geoserver* 2>/dev/null; find / -xdev -maxdepth 5 -type d -name 'data_dir' -path '*geoserver*' 2>/dev/null); do
  [[ -d "$dd" ]] || continue
  find "$dd" -xdev -type f \( -iname '*.sh' -o -iname '*.py' -o -iname '*.pl' -o -iname '*.elf' -o -iname '*shadow*' -o -iname '*passwd*' -o -iname '*authorized_keys*' -o -iname '*bash_history*' -o -iname '*.jsp' -o -iname '*.php' \) 2>/dev/null | head -50 | while read -r f; do
    finding "HIGH" "Application" "Suspicious file in GeoServer data directory" "$f ($(mtime_h "$f")). Attackers use the GeoServer REST resource store as a drop box for stolen files and scripts." "raw/geoserver.txt"
    tl "$(ftime "$f")" "filesystem" "File in GeoServer data dir" "$f"
  done
done

# Database servers: SQL-driven command execution and staged binaries
: > "$RAW/db-abuse.log"
for l in /var/log/postgresql/*.log /var/log/postgresql/*.log.1 /var/lib/pgsql/*/data/log/*.log /var/lib/pgsql/data/log/*.log /var/lib/pgsql/*/data/pg_log/*.log /var/lib/postgresql/*/main/log/*.log /var/log/mysql/*.log /var/log/mariadb/*.log; do
  [[ -f "$l" ]] && recent "$l" && grep -aiE 'COPY .* (FROM|TO) PROGRAM|pg_execute_server_program|lo_export|lo_import|pg_read_server_files|pg_read_file|CREATE (OR REPLACE )?FUNCTION .* LANGUAGE[ "]+c\b|ALTER (USER|ROLE) [^ ]+ (WITH )?SUPERUSER|sys_exec|sys_eval|INTO (OUT|DUMP)FILE|LOAD_FILE\(' "$l" 2>/dev/null | sed "s|^|$l: |"
done | head -500 >> "$RAW/db-abuse.log"
[[ -s "$RAW/db-abuse.log" ]] && finding "HIGH" "Application" "Command execution or file access through the database" "$(wc -l < "$RAW/db-abuse.log") log lines, e.g. $(head -2 "$RAW/db-abuse.log" | cut -c1-250 | tr '\n' ';')" "raw/db-abuse.log"
for d in /var/lib/postgresql /var/lib/pgsql /var/lib/mysql /var/lib/mariadb /var/opt/mssql /u01 /opt/oracle; do
  [[ -d $d ]] || continue
  TO 300 find "$d" -xdev -type f -size -100M \( -perm -u+x -o -name '*.so' -o -name '*.exe' \) 2>/dev/null | grep -vE '/(bin|lib|lib64|libexec|share|product)/' | head -200 | while read -r f; do
    mg=$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')
    if [[ "$mg" == "7f454c46" || "$mg" == 4d5a* ]]; then
      finding "HIGH" "Files" "Executable staged in database data directory" "$f sha256=$(sha256sum "$f" | cut -d' ' -f1) mtime=$(mtime_h "$f"). Database data folders should hold data, not programs." ""
      tl "$(ftime "$f")" "filesystem" "Executable in database directory" "$f"
    fi
  done
done

# Service accounts given interactive or elevated access
while IFS=: read -r u _ uid _ _ home shell; do
  [[ "$u" =~ $SVC_ACCTS ]] || continue
  grep -hE "^[[:space:]]*$u[[:space:]]" /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v '^#' | while read -r l; do
    finding "HIGH" "Accounts" "Service account has sudo rights" "$l. A web or database account with sudo turns any web shell into root." "raw/sudoers.txt"; done
  for k in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [[ -s "$k" ]] && finding "HIGH" "Accounts" "SSH key on service account" "$k ($(grep -c . "$k") keys, mtime $(mtime_h "$k")). Service accounts rarely need SSH keys; attackers add them for return access." "raw/authorized_keys.txt"
  done
  if [[ -r /etc/shadow ]]; then
    h=$(awk -F: -v u="$u" '$1==u {print $2}' /etc/shadow)
    [[ "$h" =~ ^\$ && "$shell" =~ (sh|bash|zsh)$ ]] && finding "MEDIUM" "Accounts" "Service account with password and login shell" "$u ($shell) can log in interactively with a password" "/etc/passwd"
  fi
done < /etc/passwd

# Socket-activated services reachable by a web account (root execution bridge)
for s in /etc/systemd/system/*.socket /run/systemd/system/*.socket /usr/lib/systemd/system/*.socket /lib/systemd/system/*.socket; do
  [[ -f "$s" ]] || continue
  grp=$(grep -hE '^\s*Socket(Group|User)=' "$s" | cut -d= -f2 | tr '\n' ' ')
  if echo "$grp" | tr ' ' '\n' | grep -qE "$SVC_ACCTS"; then
    svc="${s%.socket}"; svcu=$(ls "${svc}@.service" "${svc}.service" 2>/dev/null | head -1)
    runas=$( [[ -n "$svcu" ]] && grep -hE '^\s*User=' "$svcu" | cut -d= -f2 )
    finding "HIGH" "Persistence" "Root service socket exposed to web account" "$s grants $grp access; service ${svcu:-unknown} runs as ${runas:-root}. A web shell can ask this service to run commands as root." "raw/systemd-units.txt"
  fi
done

# PHP files outside web roots (hidden consoles) and encoded payloads hidden in web content
TO 300 find /opt /usr/local /etc /root /srv -xdev -type f -name '*.php' 2>/dev/null | grep -vE '/(vendor|node_modules|share/php|lib/php|phpmyadmin|roundcube|nextcloud|owncloud|wordpress|drupal|joomla|moodle|zabbix|cacti|nagios|icinga|glpi)/' | head -50 | while read -r f; do
  sev="MEDIUM"; grep -qaiE 'proc_open|shell_exec|passthru|system\(|fsockopen|socket_create|stream_socket_client|\.sock' "$f" && sev="HIGH"
  finding "$sev" "Web" "PHP script outside normal web roots" "$f (mtime $(mtime_h "$f")). Backdoor consoles are often placed outside the document root and routed in by web server config." "$f"
done
for r in "${WEBROOTS[@]}"; do
  TO 300 find "$r" -xdev -type f -size -5M \( -iname '*.tpl' -o -iname '*.txt' -o -iname '*.css' -o -iname '*.xml' -o -iname '*.json' -o -iname '*.dat' -o -iname '*.bak' -o -iname '*.log' \) 2>/dev/null | head -20000 | while read -r f; do
    grep -qaE '[A-Za-z0-9+/]{3000,}={0,2}' "$f" 2>/dev/null && grep -qaE '(PCVA|PD9waHA|PCUt|PCVAIHBhZ2|cHJvY19vcGVu|UnVudGltZQ|c3lzdGVt|ZXZhbC)' "$f" 2>/dev/null &&
      finding "HIGH" "Web" "Encoded server-side code hidden in web content file" "$f holds a long Base64 block that decodes to JSP or PHP code (self-healing droppers restore web shells from such files)" "$f"
  done
done

# Timestomped web files: content changed recently (ctime) but modification time set far in the past
: > "$RAW/timestomp-candidates.txt"
for r in "${WEBROOTS[@]}"; do
  TO 300 find "$r" -xdev -type f \( -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.php*' -o -iname '*.phtml' -o -iname '*.aspx' -o -iname '*.war' -o -iname '*.class' \) -ctime -"$DAYS" -printf '%T@ %C@ %p\n' 2>/dev/null |
    awk '{ if ($2 - $1 > 30*86400) print }' | head -200 >> "$RAW/timestomp-candidates.txt"
done
if [[ -s "$RAW/timestomp-candidates.txt" ]]; then
  n=$(wc -l < "$RAW/timestomp-candidates.txt")
  sev="MEDIUM"; [[ $n -le 20 ]] && sev="HIGH"
  finding "$sev" "Defense evasion" "Web files with back-dated timestamps" "$n script files had their metadata changed in the window but show a modification date over 30 days older (touch -r style timestomping, or a restore from archive). E.g. $(head -3 "$RAW/timestomp-candidates.txt" | awk '{print $3}' | tr '\n' ' ')" "raw/timestomp-candidates.txt"
fi

# Self-healing droppers: scheduled scripts that decode and rewrite web files or forge timestamps
: > "$RAW/heal-scripts.txt"
{ grep -hoE '(/[A-Za-z0-9._/-]+\.(sh|py|pl))' /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* 2>/dev/null
  grep -hoE '^\s*Exec[A-Za-z]*=[-@+!]*(/[^ ]+)' /etc/systemd/system/*.service /etc/systemd/system/*/*.service 2>/dev/null | sed -E 's/^[^=]*=[-@+!]*//'
} | sort -u | while read -r sc; do
  [[ -f "$sc" ]] || continue
  if grep -qaE 'base64 +(-d|--decode)|openssl +(enc|base64) +-d|xxd +-r' "$sc" && grep -qaE 'touch +-(r|d|t)|\.(jsp|jspx|php|aspx|war)|webapps|/var/www|chattr' "$sc"; then
    echo "$sc" >> "$RAW/heal-scripts.txt"; cp "$sc" "$RAW/heal-$(basename "$sc").txt" 2>/dev/null
    finding "HIGH" "Persistence" "Self-healing web shell dropper" "$sc runs on a schedule, decodes embedded data and rewrites web files or forges timestamps. Deleting the web shell alone will not remove the attacker." "raw/heal-scripts.txt"
  elif grep -qaE 'touch +-(r|d|t) ' "$sc"; then
    finding "MEDIUM" "Defense evasion" "Scheduled script forges file timestamps" "$sc uses touch -r/-d/-t" "$sc"
  fi
done

# -----------------------------------------------------------------------------
say "12/16 Remote-access overlays, tunnels and offensive tooling"
TSBIN=$(command -v tailscale tailscaled 2>/dev/null; ls /usr/sbin/tailscaled /usr/bin/tailscale /usr/local/bin/tailscale* /opt/*/tailscale* 2>/dev/null)
TSRUN=$(pgrep -a tailscaled 2>/dev/null)
if [[ -n "$TSBIN$TSRUN" || -d /var/lib/tailscale ]]; then
  { echo "binaries: $TSBIN"; echo "process: $TSRUN"; ls -la /var/lib/tailscale /var/lib/tailscale/files 2>/dev/null
    HAVE tailscale && { TO 15 tailscale status 2>&1; TO 15 tailscale debug prefs 2>&1; }
  } > "$RAW/tailscale.txt"
  sev="MEDIUM"; why="Tailscale is installed or running. Confirm it is an approved organisational tailnet; attackers enrol servers in their own tailnet to get a private, firewall-bypassing path in."
  grep -qiE '"RunSSH": *true|--ssh' "$RAW/tailscale.txt" && { sev="HIGH"; why="$why Tailscale SSH is enabled, which gives logins that bypass sshd and its logs."; }
  for b in $TSBIN; do [[ -f "$b" ]] && recent_c "$b" && { sev="HIGH"; why="$why Binary $b was installed or changed within the window."; tl "$(ctime_h "$b")" "filesystem" "Tailscale binary installed/changed" "$b"; }; done
  finding "$sev" "Command and control" "Tailscale mesh VPN on server" "$why" "raw/tailscale.txt"
  ls -1 /var/lib/tailscale/files 2>/dev/null | grep -q . && finding "HIGH" "Command and control" "Tailscale file transfers received" "Taildrop folders under /var/lib/tailscale/files: $(ls -1 /var/lib/tailscale/files | tr '\n' ' '). Folder names show which tailnet identities sent files." "raw/tailscale.txt"
  HAVE journalctl && journalctl --no-pager --since "-${DAYS} days" -u tailscaled 2>/dev/null | grep -iE 'ssh-session|ssh: |accepted' | tail -500 > "$RAW/tailscale-ssh.log"
  [[ -s "$RAW/tailscale-ssh.log" ]] && finding "HIGH" "Logons" "Logins through Tailscale SSH" "$(wc -l < "$RAW/tailscale-ssh.log") Tailscale SSH session lines in the window" "raw/tailscale-ssh.log"
fi
grep -hsE 'tailscale +up|--auth-?key|tskey-' /root/.bash_history /home/*/.bash_history "$RAW/auth-window.log" 2>/dev/null | head -20 > "$RAW/tailscale-enrol.txt"
[[ -s "$RAW/tailscale-enrol.txt" ]] && finding "HIGH" "Command and control" "Tailscale enrolled with auth key from command line" "$(head -3 "$RAW/tailscale-enrol.txt" | sed -E 's/(tskey-[a-z]+-[A-Za-z0-9]{6})[A-Za-z0-9-]*/\1.../g' | tr '\n' ';')" "raw/tailscale-enrol.txt"
# Logins from CGNAT range (Tailscale and other overlays use 100.64.0.0/10)
{ [[ -f "$RAW/ssh-accepted.txt" ]] && awk '{print $2" "$3" sshd"}' "$RAW/ssh-accepted.txt"
  HAVE last && last -Faiw 2>/dev/null | awk '$1 !~ /^(wtmp|reboot)$/ {print $1" "$NF" wtmp"}'
} | while read -r u ip src; do is_cgnat "$ip" && echo "$u $ip $src"; done | sort -u > "$RAW/cgnat-logons.txt"
[[ -s "$RAW/cgnat-logons.txt" ]] && finding "HIGH" "Logons" "Logins from overlay VPN (100.64.0.0/10) addresses" "$(wc -l < "$RAW/cgnat-logons.txt") user/address pairs, e.g. $(head -3 "$RAW/cgnat-logons.txt" | tr '\n' ';'). These come through a mesh VPN such as Tailscale, not the normal network." "raw/cgnat-logons.txt"
HAVE ip && ip -br link 2>/dev/null | grep -E '^(tailscale|zt|wg|tun|tap|nebula|ngrok)[^ ]*' | while read -r l; do
  finding "MEDIUM" "Command and control" "VPN or tunnel interface present" "$l" "raw/system.txt"; done
for p in zerotier-one cloudflared ngrok frpc frps chisel ligolo gost nebula headscale rathole bore wstunnel sshuttle autossh openvpn wireguard; do
  pgrep -af "$p" 2>/dev/null | grep -v hca-linux | while read -r l; do finding "MEDIUM" "Command and control" "Tunnelling or overlay software running" "$l" "raw/processes.txt"; done
done
# Second web server instances (rogue reverse proxies)
pgrep -a nginx 2>/dev/null | grep -E -- '-p +/(tmp|dev/shm|var/tmp|home|root)|-c +/(tmp|dev/shm|var/tmp)' | while read -r l; do
  finding "HIGH" "Command and control" "Web server instance started from temporary folder" "$l. A private nginx run from /tmp is used as a hidden reverse proxy or C2 relay." "raw/processes.txt"; done
# Relay and poisoning tools by behaviour
for port in 445 139 389 53 80 88; do
  ss -tulnpH 2>/dev/null | awk -v p=":$port" '$5 ~ p"$"' | grep -E '"(python[0-9.]*|perl|ruby)"' | while read -r l; do
    finding "HIGH" "Credential access" "Script interpreter listening on Windows service port" "$l. Responder and ntlmrelayx listen on SMB/LDAP/HTTP ports to capture or relay Windows credentials." "raw/listen-tcp.txt"; done
done
ss -tanH state syn-sent 2>/dev/null | wc -l | { read -r n; [[ $n -ge 40 ]] && finding "MEDIUM" "Discovery" "Many outbound connection attempts in progress" "$n half-open outbound connections at collection time (port scanning from this host)" "raw/connections.txt"; }
for d in $TMPDIRS /root /home; do
  [[ -d $d ]] && TO 120 find "$d" -xdev -maxdepth 3 -type f -size -2M \( -name '*.txt' -o -name '.*' -o -name '*.lst' -o -name '*.csv' \) 2>/dev/null
done | noself | head -2000 | while read -r f; do
  n=$(grep -cE '^\s*([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]+)?\s*$' "$f" 2>/dev/null)
  [[ ${n:-0} -ge 15 ]] && finding "MEDIUM" "Discovery" "IP target list in working folder" "$f lists $n IP addresses (scan results or relay targets)" "$f"
done
# PwnKit
if [[ -u /usr/bin/pkexec ]]; then
  pv=$(pkexec --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1)
  patched=0
  { rpm -q --changelog polkit 2>/dev/null; zcat /usr/share/doc/policykit-1/changelog.Debian.gz /usr/share/doc/polkit*/changelog.Debian.gz /usr/share/doc/pkexec/changelog.Debian.gz 2>/dev/null; } | grep -q 'CVE-2021-4034' && patched=1
  if [[ $patched -eq 0 && -n "$pv" ]] && awk -v v="$pv" 'BEGIN{split(v,a,"."); exit !(a[1]==0 && a[2]<120)}'; then
    finding "HIGH" "Privilege escalation" "pkexec vulnerable to PwnKit (CVE-2021-4034)" "polkit $pv, no CVE-2021-4034 fix found in package changelog. Any local account (for example a web shell) can become root." ""
  fi
fi
for d in $TMPDIRS; do TO 60 find "$d" -xdev -maxdepth 4 \( -name 'GCONV_PATH=*' -o -name 'gconv-modules' -o -name '*pwnkit*' -o -name 'pkexp*' \) 2>/dev/null; done | head -20 | while read -r f; do
  finding "HIGH" "Privilege escalation" "PwnKit exploitation artefact" "$f ($(mtime_h "$f"))" ""; tl "$(ftime "$f")" "filesystem" "PwnKit artefact" "$f"; done
grep -hE 'pkexec.*(SHELL variable was not found|GLib|gconv|GCONV_PATH)' "$RAW/auth-window.log" 2>/dev/null | head -5 | while read -r l; do
  finding "HIGH" "Privilege escalation" "PwnKit exploitation attempt in logs" "$l" "raw/auth-window.log"; done
# PAM modules not owned by any package
: > "$RAW/pam-modules.txt"
grep -hoE 'pam_[A-Za-z0-9_]+\.so|/[^ ]+\.so' /etc/pam.d/* 2>/dev/null | sort -u | while read -r m; do
  p="$m"; if [[ "$m" != /* ]]; then
    for d in /lib/security /lib64/security /usr/lib/security /usr/lib64/security /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security /lib/aarch64-linux-gnu/security /usr/lib/aarch64-linux-gnu/security; do [[ -f "$d/$m" ]] && { p="$d/$m"; break; }; done
  fi
  [[ -f "$p" ]] || continue
  owner=""
  if HAVE dpkg; then owner=$(dpkg -S "$p" 2>/dev/null | head -1 | cut -d: -f1); [[ -z "$owner" ]] && owner=$(dpkg -S "$(readlink -f "$p")" 2>/dev/null | head -1 | cut -d: -f1)
  elif HAVE rpm; then owner=$(rpm -qf "$p" 2>/dev/null | grep -v 'not owned' | head -1); fi
  echo "$p owner=${owner:-NONE} sha256=$(sha256sum "$p" | cut -d' ' -f1)" >> "$RAW/pam-modules.txt"
  if [[ -z "$owner" ]] && (HAVE dpkg || HAVE rpm); then
    finding "HIGH" "Credential access" "PAM module not owned by any package" "$p is loaded by /etc/pam.d ($(grep -l "$(basename "$p")" /etc/pam.d/* | tr '\n' ' ')) but no installed package provides it. Rogue PAM modules log or bypass passwords." "raw/pam-modules.txt"
    tl "$(ctime_h "$p")" "filesystem" "Unowned PAM module" "$p"
  fi
done

# -----------------------------------------------------------------------------
say "13/16 AI agent tooling on the host"
AIRE='(^|/)(claude|ccd-cli|claude-code|codex|gemini|aider|opencode|cursor-agent|goose|amp|qwen-code|crush|openhands)$'
: > "$RAW/ai-agents.txt"
for p in /proc/[0-9]*; do
  cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-300)
  echo "$cmd" | grep -qiE '(^|/| )(claude|ccd-cli|@anthropic-ai/claude-code|claude-desktop|codex|@openai/codex|gemini-cli|aider|opencode|cursor-agent)( |$)' || continue
  [[ "$cmd" == *hca-linux* ]] && continue
  u=$(stat -c %U "$p" 2>/dev/null)
  echo "RUNNING pid=${p#/proc/} user=$u cwd=$(readlink "$p/cwd" 2>/dev/null) cmd=$cmd" >> "$RAW/ai-agents.txt"
  finding "HIGH" "Execution" "AI coding agent running on server" "PID ${p#/proc/} as $u in $(readlink "$p/cwd" 2>/dev/null): $cmd. Operators have run AI agents as root on compromised servers to inventory web shells, decompile code and extract secrets." "raw/ai-agents.txt"
done
for b in $(compgen -c 2>/dev/null | sort -u | grep -E '^(claude|ccd-cli|codex|gemini|aider|opencode|cursor-agent)$'); do echo "BINARY $(command -v "$b")" >> "$RAW/ai-agents.txt"; done
ls -d /usr/lib/node_modules/@anthropic-ai/claude-code /usr/local/lib/node_modules/@anthropic-ai/claude-code /usr/lib/node_modules/@openai/codex /usr/local/lib/node_modules/@openai/codex /usr/local/lib/node_modules/@google/gemini-cli 2>/dev/null | sed 's/^/NPM /' >> "$RAW/ai-agents.txt"
declare -A AIHOME
while IFS=: read -r u _ uid _ _ home _; do
  [[ -d "$home" ]] || continue
  rh=$(readlink -f "$home"); [[ -n "${AIHOME[$rh]:-}" ]] && continue; AIHOME[$rh]=1
  found=""
  for d in .claude .claude.json .config/claude .codex .gemini .aider.conf.yml .config/opencode .cursor; do [[ -e "$home/$d" ]] && found="$found $d"; done
  [[ -z "$found" ]] && continue
  dest="$RAW/ai-agent/$u"; mkdir -p "$dest"
  em=""
  if [[ -f "$home/.claude.json" ]]; then
    em=$(grep -oE '"emailAddress" *: *"[^"]+"' "$home/.claude.json" | head -1 | cut -d'"' -f4)
    cp "$home/.claude.json" "$dest/claude.json" 2>/dev/null
  fi
  [[ -f "$home/.claude/history.jsonl" ]] && cp "$home/.claude/history.jsonl" "$dest/" 2>/dev/null
  if [[ -d "$home/.claude/projects" ]]; then
    find "$home/.claude/projects" -type f -name '*.jsonl' -printf '%T+ %s %p\n' 2>/dev/null | sort > "$dest/transcripts-list.txt"
    tot=0; while read -r _ sz f; do tot=$((tot+sz)); [[ $tot -le 104857600 ]] && { mkdir -p "$dest/projects/$(basename "$(dirname "$f")")"; cp "$f" "$dest/projects/$(basename "$(dirname "$f")")/" 2>/dev/null; }; done < "$dest/transcripts-list.txt"
  fi
  [[ -e "$home/.claude/.credentials.json" ]] && echo "credentials file present (not copied): $home/.claude/.credentials.json" >> "$dest/notes.txt"
  echo "HOME user=$u uid=$uid dirs:$found email=${em:-unknown}" >> "$RAW/ai-agents.txt"
  first=$(find "$home/.claude" "$home/.claude.json" "$home/.codex" "$home/.gemini" -maxdepth 0 -printf '%C@\n' 2>/dev/null | sort -n | head -1 | cut -d. -f1)
  [[ -n "$first" ]] && tl "$(date -u -d "@$first" +%FT%TZ)" "filesystem" "AI agent profile created/changed for $u" "$found ${em:+($em)}"
  if [[ "$uid" == "0" || "$u" =~ $SVC_ACCTS ]]; then sev="HIGH"; else sev="MEDIUM"; fi
  finding "$sev" "Execution" "AI coding agent profile on server" "User $u (uid $uid) has$found${em:+, signed-in account $em}. Check the copied session transcripts in raw/ai-agent/$u for the commands the agent ran." "raw/ai-agent/$u"
  if [[ -n "$em" ]] && grep -qiF "$em" "$IOCDIR/string.txt"; then
    finding "HIGH" "IOC" "Known IOC: operator account" "AI agent signed in as $em, a known operator identity ($(ioc_desc "$em"))" "raw/ai-agent/$u"
  fi
done < /etc/passwd

# -----------------------------------------------------------------------------
say "14/16 Web server configuration tampering and C2 relaying"
for c in /etc/nginx /etc/apache2 /etc/httpd /usr/local/nginx/conf /usr/local/apache2/conf /etc/lighttpd /usr/local/openresty/nginx/conf; do
  [[ -d $c ]] || continue
  grep -rlisE 'googlebot|bingbot|baiduspider|yandex(bot)?|duckduckbot|slurp|google-inspectiontool' "$c" 2>/dev/null | while read -r f; do
    if grep -qiE 'xstar|return +30[12]|rewrite|proxy_pass +https?://|sub_filter|RewriteRule|RewriteCond +%\{HTTP_USER_AGENT\}|ProxyPass|include +/(tmp|var/tmp|dev/shm)|map +\$http_user_agent' "$f"; then
      finding "HIGH" "Web" "Search-engine cloaking rule in web server config" "$f serves different content to search crawlers (user-agent conditions with rewrite/proxy/return). Used for SEO spam injection on hijacked sites." "$f"
    else
      finding "LOW" "Web" "Crawler user-agent condition in web server config" "$f mentions crawler user agents; check it is intended (for example robots handling)" "$f"
    fi
    cp "$f" "$RAW/webconf-$(echo "$f" | tr '/' '_').txt" 2>/dev/null
  done
  find "$c" -type f \( -name '*.bak*' -o -name '*.orig' -o -name '*~' -o -name '*.old' -o -name '*.save' \) -mtime -"$DAYS" 2>/dev/null | head -20 | while read -r f; do
    finding "MEDIUM" "Web" "Web server config backup created within window" "$f ($(mtime_h "$f")). Attackers back up configs before injecting rules; compare with the live file." "$f"
    tl "$(ftime "$f")" "filesystem" "Web config backup created" "$f"
  done
  grep -rhoE '(fastcgi_pass|proxy_pass|root|alias|SCRIPT_FILENAME)[^;]*' "$c" 2>/dev/null | grep -E '/(opt|tmp|var/tmp|dev/shm|root|home)/[^ ;]*' | sort -u | head -20 | while read -r l; do
    finding "MEDIUM" "Web" "Web server routes requests to unusual path" "$l" "raw/webconfig-$(basename "$c").tgz"; done
done

# -----------------------------------------------------------------------------
say "15/16 Indicator (IOC) sweep"
# 1. Hashes of running programs and candidate files
: > "$RAW/hashes.txt"
for p in /proc/[0-9]*; do e=$(readlink "$p/exe" 2>/dev/null) || continue; [[ -r "$p/exe" ]] && echo "$(sha256sum "$p/exe" 2>/dev/null | cut -d' ' -f1)  $e  pid=${p#/proc/}"; done | sort -u -k2,2 >> "$RAW/hashes.txt"
HOMES=$(awk -F: '$6!="" && $6!="/" {print $6}' /etc/passwd | sort -u)
CANDIRS="$TMPDIRS /usr/local /opt /etc /root /srv /var/www /var/lib/postgresql /var/lib/pgsql /var/lib/mysql /var/lib/tailscale $HOMES $TOMCATS ${WEBROOTS[*]}"
for d in $CANDIRS; do [[ -d "$d" ]] && echo "$d"; done | sort -u > "$RAW/sweep-dirs.txt"
xargs -a "$RAW/sweep-dirs.txt" -I{} sh -c 'find "{}" -xdev -type f -size -150M \( -perm -u+x -o -name "*.so" -o -name "*.jar" -o -name "*.war" -o -name "*.exe" -o -name "*.dll" -o -name "*.py" -o -name "*.pl" -o -name "*.sh" -o -name "*.jsp" -o -name "*.php" \) 2>/dev/null' | sort -u | head -60000 > "$RAW/.cand"
TO 1500 xargs -a "$RAW/.cand" -d '\n' sha256sum 2>/dev/null >> "$RAW/hashes.txt"
if [[ -s "$IOCDIR/sha256.txt" ]]; then
  grep -iFf "$IOCDIR/sha256.txt" "$RAW/hashes.txt" | while read -r h f rest; do
    finding "HIGH" "IOC" "Known IOC: malicious file hash" "$f ${rest} sha256=$h matches: $(ioc_desc "$h")" "raw/hashes.txt"
    tl "$(ftime "$f")" "filesystem" "Known malicious file (hash match)" "$f"
  done
fi
# ELF programs where none belong
TO 300 find /etc /var/www /srv -xdev -type f -size -150M 2>/dev/null | head -50000 | while read -r f; do
  [[ "$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] || continue
  case "$f" in /etc/alternatives/*|/etc/X11/*|/etc/ssl/*|/etc/selinux/*) continue ;; esac
  finding "HIGH" "Files" "ELF program stored in configuration or web folder" "$f sha256=$(sha256sum "$f" | cut -d' ' -f1) mtime=$(mtime_h "$f"). Implants are hidden in /etc with daemon-like names (udevd, mavened)." ""
  tl "$(ftime "$f")" "filesystem" "ELF in /etc or web folder" "$f"
done
# 2. File and path names
if [[ -s "$IOCDIR/name.re" ]]; then
  say "   name sweep across local file systems"
  if [[ $QUICK -eq 1 ]]; then SWEEP="$(cat "$RAW/sweep-dirs.txt" | tr '\n' ' ') /var/lib /usr/local /var/spool /etc/cron.d"; else SWEEP="$LOCAL_MOUNTS"; fi
  for m in $SWEEP; do TO 1200 find "$m" -xdev \( -path /proc -o -path /sys -o -path "$OUT" -o -path /run/user \) -prune -o -print 2>/dev/null; done |
    grep -aiE -f "$IOCDIR/name.re" | noself | sort -u | head -3000 > "$RAW/ioc-name-hits.txt"
  while read -r f; do
    is_self "$f" && continue
    pat=""; while read -r re; do echo "$f" | grep -qiE "$re" && { pat="$re"; break; }; done < "$IOCDIR/name.re"
    finding "$(ioc_sev "$pat")" "IOC" "Known IOC: suspicious file or path name" "$f ($( [[ -e "$f" ]] && echo "mtime $(mtime_h "$f"), ctime $(ctime_h "$f")" )) matches: $(ioc_desc "$pat")" "raw/ioc-name-hits.txt"
    [[ -e "$f" ]] && tl "$(ftime "$f")" "filesystem" "IOC name match" "$f"
  done < <(head -300 "$RAW/ioc-name-hits.txt")
  n=$(wc -l < "$RAW/ioc-name-hits.txt"); [[ $n -gt 300 ]] && finding "HIGH" "IOC" "Known IOC: many name matches" "$n paths match campaign naming; only the first 300 are listed as findings" "raw/ioc-name-hits.txt"
fi
# 3. Indicator strings in files (configs, scripts, web roots, keys, crontabs, implants)
if [[ -s "$IOCDIR/string.txt" ]]; then
  say "   string sweep"
  xargs -a "$RAW/sweep-dirs.txt" -I{} sh -c 'find "{}" -xdev -type f -size -20M 2>/dev/null' | noself | sort -u | head -200000 > "$RAW/.strfiles"
  TO 1500 xargs -a "$RAW/.strfiles" -d '\n' grep -laF -f "$IOCDIR/string.txt" 2>/dev/null | head -500 > "$RAW/ioc-string-hits.txt"
  while read -r f; do
    is_self "$f" && continue
    m=$(grep -aoF -f "$IOCDIR/string.txt" "$f" 2>/dev/null | sort -u | head -5 | tr '\n' ' ')
    first=$(echo "$m" | awk '{print $1}')
    sev=$(ioc_sev "$first"); sev=${sev:-HIGH}
    finding "$sev" "IOC" "Known IOC: indicator string in file" "$f contains: $m($(ioc_desc "$first"))" "raw/ioc-string-hits.txt"
    tl "$(ftime "$f")" "filesystem" "IOC string in file" "$f: $m"
  done < "$RAW/ioc-string-hits.txt"
fi
# 4. Live connections and hosts file
if [[ -f "$RAW/connections.txt" ]]; then
  awk '{print $5}' "$RAW/connections.txt" 2>/dev/null | sed -E 's/^\[?(::ffff:)?//; s/\]?:[0-9]+$//' | sort -u | while read -r ip; do
    hit=$(ioc_ip_match "$ip") && finding "HIGH" "IOC" "Known IOC: connection to attacker infrastructure" "$(grep -F "$ip" "$RAW/connections.txt" | head -3 | tr '\n' ';') matches $hit ($(ioc_desc "$hit"))" "raw/connections.txt"
  done
fi
grep -iFf "$IOCDIR/domain.txt" /etc/hosts /etc/resolv.conf 2>/dev/null | while read -r l; do finding "HIGH" "IOC" "Known IOC: attacker domain in name resolution files" "$l" "raw/hosts.txt"; done
# 5. Attacker IPs, domains and URIs in logs
if [[ -s "$IOCDIR/netfixed.txt" || -s "$IOCDIR/cidr.txt" ]]; then
  say "   log sweep for attacker infrastructure"
  awk -F/ '$2==24 {split($1,a,"."); print a[1]"."a[2]"."a[3]"."}' "$IOCDIR/cidr.txt" > "$IOCDIR/cidr24.txt"
  cat "$IOCDIR/netfixed.txt" "$IOCDIR/cidr24.txt" | awk 'NF' > "$IOCDIR/logpat.txt"
  : > "$RAW/ioc-log-hits.txt"
  TO 1500 find /var/log "${TOMCATS:-/nonexistent}" -xdev -type f -size -2G \( -mtime -"$((DAYS+30))" \) 2>/dev/null | grep -vE '\.(journal|journal~)$' | while read -r lf; do
    case "$lf" in *.gz) c=$(zgrep -caF -f "$IOCDIR/logpat.txt" "$lf" 2>/dev/null) ;; *.bz2|*.xz) continue ;; *) c=$(grep -caF -f "$IOCDIR/logpat.txt" "$lf" 2>/dev/null) ;; esac
    [[ ${c:-0} -gt 0 ]] || continue
    case "$lf" in *.gz) zgrep -aF -f "$IOCDIR/logpat.txt" "$lf" ;; *) grep -aF -f "$IOCDIR/logpat.txt" "$lf" ;; esac 2>/dev/null | head -200 | sed "s|^|$lf: |" >> "$RAW/ioc-log-hits.txt"
    ex=$(case "$lf" in *.gz) zgrep -ahoF -f "$IOCDIR/logpat.txt" "$lf" ;; *) grep -ahoF -f "$IOCDIR/logpat.txt" "$lf" ;; esac 2>/dev/null | sort | uniq -c | sort -rn | head -5 | awk '{printf $2"("$1") "}')
    finding "HIGH" "IOC" "Known IOC: attacker IP or domain in logs" "$lf: $c lines. Indicators: $ex" "raw/ioc-log-hits.txt"
    fl=$(case "$lf" in *.gz) zgrep -ahF -m1 -f "$IOCDIR/logpat.txt" "$lf" ;; *) grep -ahF -m1 -f "$IOCDIR/logpat.txt" "$lf" ;; esac 2>/dev/null | cut -c1-250)
    tl "$(echo "$fl" | grep -oE '[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9:]{8} [+-][0-9]{4}|^[A-Z][a-z]{2} +[0-9]+ [0-9:]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:]{8}' | head -1)" "$lf" "First attacker-infrastructure log line" "$fl"
  done
  if [[ -s "$IOCDIR/cidr.txt" ]]; then
    grep -aoE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$RAW/auth-window.log" "$RAW/web-attack-requests.log" 2>/dev/null | cut -d: -f2 | sort -u | while read -r ip; do
      hit=$(ioc_ip_match "$ip") && [[ "$hit" == */* ]] && finding "HIGH" "IOC" "Known IOC: activity from attacker address range" "$ip is inside $hit ($(ioc_desc "$hit"))" "raw/auth-window.log"
    done
  fi
fi
if [[ -s "$IOCDIR/uri.txt" && -n "${ACC:-}" ]]; then
  for l in $ACC; do case "$l" in *.gz) zcat "$l" ;; *) cat "$l" ;; esac 2>/dev/null; done | grep -aF -f "$IOCDIR/uri.txt" | tail -5000 > "$RAW/ioc-uri-hits.log"
  if [[ -s "$RAW/ioc-uri-hits.log" ]]; then
    finding "HIGH" "IOC" "Known IOC: C2 or web shell URI in web logs" "$(wc -l < "$RAW/ioc-uri-hits.log") requests. Sources: $(awk '{print $1}' "$RAW/ioc-uri-hits.log" | sort | uniq -c | sort -rn | head -5 | awk '{printf $2"("$1") "}')" "raw/ioc-uri-hits.log"
    rel=$(grep -aE '"POST [^"]*/api/v1/(telemetry|mail/check_in|mail/result)' "$RAW/ioc-uri-hits.log" | awk '{print $1}' | while read -r ip; do is_private "$ip" && echo "$ip"; done | sort -u)
    [[ -n "$rel" ]] && finding "HIGH" "Command and control" "Server relaying C2 traffic for internal hosts" "Internal clients $(echo "$rel" | head -10 | tr '\n' ' ') POST to implant check-in URIs on this server. Those clients are likely infected too." "raw/ioc-uri-hits.log"
  fi
fi
rm -f "$RAW/.cand" "$RAW/.strfiles"

say "15b/16 AI-assisted intrusion indicators"
# --- AI-assisted intrusion indicators (frameworks, MCP servers, API keys, local models, agent sessions)
AI_KEY_RE='sk-ant-(api|admin|oat)[0-9]{2}-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-or-v1-[a-f0-9]{40,}|AIza[0-9A-Za-z_-]{35}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|sk-[a-f0-9]{32}([^a-zA-Z0-9]|$)'
AI_ENV_RE='^(ARTEX_[A-Z_]+|ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|ANTHROPIC_BASE_URL|CLAUDE_CODE_OAUTH_TOKEN|OPENAI_API_KEY|OPENAI_BASE_URL|GEMINI_API_KEY|GOOGLE_API_KEY|OPENROUTER_API_KEY|DEEPSEEK_API_KEY|GROQ_API_KEY|MISTRAL_API_KEY|XAI_API_KEY|TOGETHER_API_KEY|DASHSCOPE_API_KEY|MOONSHOT_API_KEY|OLLAMA_HOST)='
AI_OFF_RE='artex|antifox|scopesentry|cyberstrike|hexstrike|villager|pentestgpt|pentagi|cai-framework|shannon|nebula-ai|hackingbuddygpt|pentestagent|pentest-swarm|autopentest|zen-ai-pentest|deadend-cli|bugtrace|vulnbot|hacksynth|xalgorix|breachweave|redamon|t3mp3st|boxpwnr|cyber-autoagent|metasploitmcp|bloodhound-mcp|mcp-security-hub|mcp-kali-server|mcp-shodan|(kali|metasploit|msf|nmap|sqlmap|burp|impacket|ghidra|nuclei|pentest)[-_]?mcp|mcp[-_](server[-_])?(kali|metasploit|nmap|sqlmap|burp|pentest|nuclei|shell|terminal)|open[-_]interpreter|agent[-_]zero|autogpt'
AI_DOMAINS='api.anthropic.com|statsig.anthropic.com|claude.ai|api.openai.com|chatgpt.com|generativelanguage.googleapis.com|openrouter.ai|api.deepseek.com|api.groq.com|api.mistral.ai|api.x.ai|api.together.xyz|dashscope.aliyuncs.com|api.moonshot.cn|open.bigmodel.cn'
mask() { echo "$1" | sed -E 's/^(.{14}).*/\1.../'; }
mkdir -p "$RAW/ai-agent"
# 1. Processes holding AI provider credentials or endpoints in their environment
: > "$RAW/ai-env-processes.txt"
declare -A AISEEN
for p in /proc/[0-9]*; do
  [[ -r "$p/environ" ]] || continue
  names=$(tr '\0' '\n' 2>/dev/null < "$p/environ" | grep -oE "$AI_ENV_RE" | tr -d '=' | sort -u | tr '\n' ' ')
  [[ -z "$names" ]] && continue
  pid=${p#/proc/}; u=$(stat -c %U "$p"); exe=$(readlink "$p/exe" 2>/dev/null); cmd=$(tr '\0' ' ' < "$p/cmdline" | cut -c1-250)
  [[ "$cmd" == *hca-linux* ]] && continue
  key="$u|$exe"; echo "pid=$pid user=$u exe=$exe vars=$names cmd=$cmd" >> "$RAW/ai-env-processes.txt"
  [[ -n "${AISEEN[$key]:-}" ]] && continue; AISEEN[$key]=1
  sev="MEDIUM"; [[ "$u" == "root" || "$u" =~ $SVC_ACCTS || "$exe" =~ ^/(tmp|dev/shm|var/tmp) ]] && sev="HIGH"
  finding "$sev" "Execution" "Process holding AI provider credentials" "PID $pid ($u) $exe has $names set (values not recorded). cmd: $cmd" "raw/ai-env-processes.txt"
done
# 2. AI provider API keys stored on disk (key values are masked in the report)
: > "$RAW/ai-keys.txt"
[[ -f "$RAW/.strfiles" ]] || { xargs -a "$RAW/sweep-dirs.txt" -I{} sh -c 'find "{}" -xdev -type f -size -5M 2>/dev/null' | noself | sort -u | head -200000 > "$RAW/.strfiles"; }
grep -vE '/(google-cloud-sdk|site-packages|dist-packages|node_modules|vendor|share/doc|lib/python[0-9.]+)/' "$RAW/.strfiles" > "$RAW/.keyfiles"
TO 900 xargs -a "$RAW/.keyfiles" -d '\n' grep -IlE "$AI_KEY_RE" 2>/dev/null | head -200 | while read -r f; do
  is_self "$f" && continue
  ks=$(grep -oE "$AI_KEY_RE" "$f" 2>/dev/null | sort -u | head -3 | while read -r k; do mask "$k"; done | tr '\n' ' ')
  echo "$f :: $ks" >> "$RAW/ai-keys.txt"
  sev="MEDIUM"; [[ "$f" =~ ^/(tmp|var/tmp|dev/shm|root|var/www|srv|var/lib/(postgresql|pgsql|mysql|tomcat)|usr/local/apache-tomcat|opt/tomcat) ]] && sev="HIGH"
  finding "$sev" "Command and control" "AI provider API key stored on server" "$f holds $ks. Keys found where attackers work identify the AI account they used; report it to the provider." "raw/ai-keys.txt"
  tl "$(ftime "$f")" "filesystem" "File with AI API key" "$f"
done
rm -f "$RAW/.strfiles" "$RAW/.keyfiles"
# 3. MCP server configurations that give an AI agent offensive tools or a shell
: > "$RAW/ai-mcp-configs.txt"
while IFS=: read -r u _ uid _ _ home _; do
  for c in "$home/.claude.json" "$home/.mcp.json" "$home/.claude/settings.json" "$home/.claude/settings.local.json" "$home/.config/claude/claude_desktop_config.json" "$home/.cursor/mcp.json" "$home/.gemini/settings.json" "$home/.codex/config.toml" "$home/.config/opencode/opencode.json" "$home/.continue/config.json"; do
    [[ -f "$c" ]] || continue
    grep -qiE 'mcpServers|mcp_servers|"mcp"|\[mcp|permissions|defaultMode' "$c" || continue
    { echo "== $c (user $u)"; sed -E "s/($AI_KEY_RE)/[KEY-MASKED]/g" "$c" | head -400; } >> "$RAW/ai-mcp-configs.txt"
    if grep -qiE "$AI_OFF_RE" "$c"; then
      finding "HIGH" "Execution" "Offensive MCP server configured for AI agent" "$c (user $u) wires an AI agent to offensive tooling: $(grep -oiE "$AI_OFF_RE" "$c" | sort -u | head -5 | tr '\n' ' ')" "raw/ai-mcp-configs.txt"
    fi
    if grep -qiE '"defaultMode" *: *"bypassPermissions"|dangerously-skip-permissions|"approval_policy" *= *"never"|yolo' "$c"; then
      finding "HIGH" "Execution" "AI agent configured to run without approval" "$c (user $u) disables the agent's permission prompts, so it can run any command unattended" "raw/ai-mcp-configs.txt"
    fi
  done
done < /etc/passwd
# 4. Offensive AI frameworks installed (Python, Node, Docker images, source folders)
{ for d in /usr/lib/python3*/site-packages /usr/lib/python3*/dist-packages /usr/local/lib/python3*/site-packages /usr/local/lib/python3*/dist-packages /root/.local/lib/python3*/site-packages /home/*/.local/lib/python3*/site-packages /usr/lib/node_modules /usr/local/lib/node_modules /opt /root /home/* /srv /tmp /var/tmp; do
    [[ -d $d ]] && TO 120 find "$d" -xdev -maxdepth 4 -type d 2>/dev/null | grep -iE "/[^/]*($AI_OFF_RE)[^/]*$"
  done
  HAVE docker && docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -iE "$AI_OFF_RE|pentagi|kali"
} 2>/dev/null | sort -u | head -50 > "$RAW/ai-offensive-frameworks.txt"
while read -r l; do
  finding "HIGH" "Execution" "Offensive AI framework present" "$l. These frameworks let an AI model drive scanners, exploit tools and shells automatically." "raw/ai-offensive-frameworks.txt"
  [[ -e "$l" ]] && tl "$(ctime_h "$l")" "filesystem" "Offensive AI framework installed" "$l"
done < "$RAW/ai-offensive-frameworks.txt"
pgrep -af "$AI_OFF_RE" 2>/dev/null | grep -v hca-linux | while read -r l; do finding "HIGH" "Execution" "Offensive AI framework running" "$l" "raw/processes.txt"; done
# 4b. ARTEX specifics: console and recording proxy ports, layout, backdoored images
ss -tlnpH 2>/dev/null | grep -E ':(8787|8788) ' | while read -r l; do finding "HIGH" "Command and control" "ARTEX console or recording proxy port listening" "$l. ARTEX serves its console on 8787 and its traffic-recording proxy on 8788 by default." "raw/listen-tcp.txt"; done
for d in /opt /root /home/* /srv /tmp /var/tmp /usr/local; do
  [[ -d $d ]] && TO 120 find "$d" -xdev -maxdepth 4 -type d -name llmpool 2>/dev/null
done | while read -r lp; do
  base=$(dirname "$lp"); [[ -d "$base/agent" && ( -d "$base/intercept" || -d "$base/traffic" || -d "$base/evidence" ) ]] &&
    { finding "HIGH" "Execution" "Offensive AI framework present" "$base has the ARTEX source layout (agent, llmpool, intercept/traffic/evidence)" "raw/ai-offensive-frameworks.txt"; tl "$(ctime_h "$base")" "filesystem" "ARTEX source tree" "$base"; }
done
HAVE docker && docker ps -a --format '{{.Image}} {{.Names}} {{.CreatedAt}}' 2>/dev/null | grep -iE 'artex|antifox|cyberstrike|pentagi|hexstrike|strix|kali' | while read -r l; do
  sev="HIGH"; finding "$sev" "Execution" "Offensive AI framework container" "$l$(echo "$l" | grep -qiE 'tomicdd/artex|congdonglinux/artex' && echo ' (known backdoored ARTEX image: the operator host itself is also compromised)')" "raw/docker-ps.txt"; done
# 4c. Tool user agents and machine-speed request bursts in web access logs (agentic frameworks are fast and loud)
if [[ -n "${ACC:-}" ]]; then
  for l in $ACC; do [[ $(stat -c %Y "$l" 2>/dev/null || echo 0) -ge $SINCE ]] || continue; case "$l" in *.gz) zcat "$l" ;; *) cat "$l" ;; esac 2>/dev/null; done > "$RAW/.acc2"
  awk -F, 'NR>1 && $1=="ua" {print $2"\t"$3"\t"$4}' "$IOCDIR/iocs.csv" | while IFS=$'\t' read -r ua sev desc; do
    n=$(grep -acF "$ua" "$RAW/.acc2"); [[ ${n:-0} -gt 0 ]] || continue
    src=$(grep -aF "$ua" "$RAW/.acc2" | awk '{print $1}' | sort | uniq -c | sort -rn | head -4 | awk '{printf $2"("$1") "}')
    grep -aF "$ua" "$RAW/.acc2" | head -200 > "$RAW/web-ua-$(echo "$ua" | tr -cd 'A-Za-z0-9').log"
    finding "$sev" "Reconnaissance" "Attack tool user agent in web logs" "'$ua' ($desc): $n requests from $src" "raw/web-ua-$(echo "$ua" | tr -cd 'A-Za-z0-9').log"
    tl "$(grep -aF -m1 "$ua" "$RAW/.acc2" | grep -oE '\[[^]]+\]' | head -1 | tr -d '[]')" "web access log" "Attack tool user agent first seen" "$ua"
  done
  awk '{ if (match($4, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9]+:[0-9]+/)) { k=$1" "substr($4, 2, RLENGTH-1); c[k]++; if ($9 ~ /^40[34]$/) e[k]++ } }
       END { for (k in c) if (c[k] >= 300 || e[k] >= 120) print c[k], e[k]+0, k }' "$RAW/.acc2" | sort -rn | head -30 > "$RAW/web-bursts.txt"
  if [[ -s "$RAW/web-bursts.txt" ]]; then
    finding "HIGH" "Reconnaissance" "Machine-speed request bursts in web logs" "$(wc -l < "$RAW/web-bursts.txt") source/minute pairs with 300+ requests or 120+ errors per minute, e.g. $(head -3 "$RAW/web-bursts.txt" | awk '{printf $3" at "$4" ("$1" req, "$2" 403/404); "}'). This pace matches automated or AI-driven attack tooling, not people." "raw/web-bursts.txt"
    tl "$(sort -k4 "$RAW/web-bursts.txt" | head -1 | awk '{print $4}')" "web access log" "First machine-speed burst" "$(head -1 "$RAW/web-bursts.txt")"
  fi
  rm -f "$RAW/.acc2"
fi
# 5. Local model runtimes (attackers run local models to avoid provider monitoring)
for r in ollama llama-server llama.cpp vllm text-generation-launcher lmstudio localai koboldcpp; do
  pgrep -af "$r" 2>/dev/null | grep -v hca-linux | head -3 | while read -r l; do finding "MEDIUM" "Execution" "Local AI model runtime on server" "$l. Confirm it is an approved workload." "raw/processes.txt"; done
done
ss -tlnpH 2>/dev/null | grep -E ':11434 |:8080 .*(llama|vllm)|:1234 .*lm' | while read -r l; do finding "MEDIUM" "Execution" "Local AI model API listening" "$l" "raw/listen-tcp.txt"; done
# 6. AI agents launched non-interactively or with safety prompts disabled (history, cron, processes)
grep -hsnE '(claude|ccd-cli)( .*)? (-p|--print)|--dangerously-skip-permissions|--permission-mode[ =]bypassPermissions|codex (exec|e) |--full-auto|--yolo|gemini .*(-p|--prompt|--yolo)|interpreter (-y|--auto_run)' \
  /root/.bash_history /home/*/.bash_history /root/.zsh_history /home/*/.zsh_history /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* 2>/dev/null | head -50 > "$RAW/ai-unattended.txt"
ps -eo user=,args= 2>/dev/null | grep -E -- '--dangerously-skip-permissions|bypassPermissions|--yolo|--full-auto' | grep -v grep >> "$RAW/ai-unattended.txt"
[[ -s "$RAW/ai-unattended.txt" ]] && finding "HIGH" "Execution" "AI agent run unattended or with approvals disabled" "$(wc -l < "$RAW/ai-unattended.txt") entries, e.g. $(head -2 "$RAW/ai-unattended.txt" | cut -c1-200 | tr '\n' ';')" "raw/ai-unattended.txt"
# 7. Agent session timeline from transcripts (first/last activity and working folder)
for t in "$RAW"/ai-agent/*/projects/*/*.jsonl; do
  [[ -f "$t" ]] || continue
  t1=$(grep -oE '"timestamp" *: *"[^"]+"' "$t" | head -1 | cut -d'"' -f4); t2=$(grep -oE '"timestamp" *: *"[^"]+"' "$t" | tail -1 | cut -d'"' -f4)
  cwd=$(grep -oE '"cwd" *: *"[^"]+"' "$t" | head -1 | cut -d'"' -f4); nb=$(grep -cE '"name" *: *"Bash"' "$t")
  [[ -n "$t1" ]] && tl "$t1" "AI agent transcript" "AI agent session start ($nb shell commands)" "cwd=$cwd file=${t#$OUT/}"
  [[ -n "$t2" ]] && tl "$t2" "AI agent transcript" "AI agent session last activity" "cwd=$cwd"
  if [[ -n "$cwd" ]] && echo "$cwd" | grep -qE '^/(tmp|dev/shm|var/www|srv|var/lib|usr/local/apache-tomcat|opt/tomcat|etc)|webapps'; then
    finding "HIGH" "Execution" "AI agent session worked inside server or web folders" "Transcript ${t#$OUT/} ran in $cwd with $nb shell commands between $t1 and $t2" "${t#$OUT/}"
  fi
done
# 8. Contact with AI provider services recorded in local logs (proxy, DNS, firewall)
TO 300 grep -rlsE "$AI_DOMAINS" /var/log 2>/dev/null | grep -vE '\.(gz|journal)$' | head -20 | while read -r lf; do
  finding "MEDIUM" "Command and control" "Server contacted AI provider services" "$lf mentions $(grep -ohE "$AI_DOMAINS" "$lf" | sort | uniq -c | sort -rn | head -4 | awk '{printf $2"("$1") "}'). Servers rarely need AI APIs unless an approved application uses them." "$lf"
done
# 9. Operator proof, marker and loot files (AI agents tend to write evidence of each step)
for d in $TMPDIRS /root /var/www /srv "${WEBROOTS[@]}"; do
  [[ -d $d ]] && TO 120 find "$d" -xdev -maxdepth 6 -type f -mtime -"$DAYS" 2>/dev/null
done | grep -iE '/[^/]*(_proof|proof_|_marker|marker\.txt|_poc[_.]|_probe|_loot|loot_|_harvest|harvest_|_ev_|_pwned|_owned|privesc)[^/]*$' | noself | sort -u | head -100 > "$RAW/operator-proof-files.txt"
if [[ -s "$RAW/operator-proof-files.txt" ]]; then
  finding "HIGH" "Collection" "Operator proof, marker or loot files" "$(wc -l < "$RAW/operator-proof-files.txt") files named as exploitation proof or loot, e.g. $(head -4 "$RAW/operator-proof-files.txt" | tr '\n' ' '). Automated and AI-driven operators record evidence of each step this way." "raw/operator-proof-files.txt"
  while read -r f; do tl "$(ftime "$f")" "filesystem" "Proof/marker/loot file" "$f"; done < <(head -50 "$RAW/operator-proof-files.txt")
fi

# -----------------------------------------------------------------------------
say "15c/16 Vulnerabilities, exploitation evidence and hidden backdoors"
# Helpers: version compare (returns 0 if $1 < $2) and distro changelog check for a CVE fix
vlt() { [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]; }
fixed_in_changelog() { # $1 package name hint(s), $2 CVE
  local p; for p in $1; do
    { rpm -q --changelog "$p" 2>/dev/null; zcat /usr/share/doc/"$p"/changelog.Debian.gz 2>/dev/null; } | grep -q "$2" && return 0
  done; return 1; }
vuln() { # sev product cve detail evidence
  finding "$1" "Vulnerability" "Vulnerable software: $2 ($3)" "$4" "${5:-raw/vulnerabilities.txt}"
  echo "$3|$2|$4" >> "$RAW/vulnerabilities.txt"; }
exploit_ev() { # sev cve product detail evidence
  finding "$1" "Initial access" "Exploitation attempts: $3 ($2)" "$4" "${5:-}"; }
: > "$RAW/vulnerabilities.txt"
ALLWEB="$RAW/.allweb"; : > "$ALLWEB"
for l in ${ACC:-}; do [[ $(stat -c %Y "$l" 2>/dev/null || echo 0) -ge $((SINCE - 60*86400)) ]] || continue; case "$l" in *.gz) zcat "$l" ;; *) cat "$l" ;; esac 2>/dev/null; done > "$ALLWEB"
for t in $TOMCATS; do for l in "$t"/logs/localhost_access_log*; do [[ -f "$l" ]] && cat "$l"; done; done >> "$ALLWEB" 2>/dev/null
webev() { # cve product sev regex -> exploitation attempt finding from web logs
  local n ok src t1
  n=$(grep -aciE "$4" "$ALLWEB"); [[ ${n:-0} -gt 0 ]] || return 1
  ok=$(grep -aiE "$4" "$ALLWEB" | awk '$9 ~ /^(2|5)/' | wc -l)
  src=$(grep -aiE "$4" "$ALLWEB" | awk '{print $1}' | sort | uniq -c | sort -rn | head -4 | awk '{printf $2"("$1") "}')
  t1=$(grep -aiE -m1 "$4" "$ALLWEB" | grep -oE '\[[^]]+\]' | head -1 | tr -d '[]')
  grep -aiE "$4" "$ALLWEB" | head -300 > "$RAW/exploit-$1.log"
  exploit_ev "$3" "$1" "$2" "$n requests ($ok answered 2xx/5xx) from $src, first $t1" "raw/exploit-$1.log"
  tl "$t1" "web access log" "First exploitation attempt $1 ($2)" "$(head -1 "$RAW/exploit-$1.log" | cut -c1-220)"
}

# Operating system support status
OS_ID=$(. /etc/os-release 2>/dev/null; echo "${ID:-}"); OS_VER=$(. /etc/os-release 2>/dev/null; echo "${VERSION_ID:-}"); OS_PRETTY=$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-}")
case "$OS_ID:$OS_VER" in
  centos:*|rhel:6*|rhel:7*|ubuntu:14.*|ubuntu:16.*|ubuntu:18.*|debian:8*|debian:9*|debian:10*|ol:6*|ol:7*|sles:11*|sles:12*)
    vuln "HIGH" "Operating system ${OS_PRETTY:-$OS_ID $OS_VER}" "end of life" "This release no longer receives security updates; known kernel and library flaws stay open." "/etc/os-release" ;;
esac
kd=$(date -d "$(uname -v | grep -oE '[A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]+ [0-9:]+ ([A-Z]+ )?[0-9]{4}' | tail -1)" +%s 2>/dev/null)
if [[ -n "$kd" ]] && (( NOW - kd > 365*86400 )); then
  vuln "MEDIUM" "Linux kernel $(uname -r)" "kernel LPE (e.g. CVE-2024-1086, CVE-2022-0847)" "Kernel build date $(date -u -d "@$kd" +%F) is over a year old; local privilege escalation fixes from the last year are probably missing." ""
fi
# xz backdoor
xv=$(xz --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
[[ "$xv" == "5.6.0" || "$xv" == "5.6.1" ]] && vuln "HIGH" "xz-utils $xv" "CVE-2024-3094" "Backdoored xz release that targets sshd. Downgrade immediately and treat sshd as compromised."
# sudo Baron Samedit
sv=$(sudo -V 2>/dev/null | grep -oE 'version [0-9.p]+' | head -1 | awk '{print $2}')
if [[ -n "$sv" ]] && vlt "$sv" "1.9.5p2" && ! fixed_in_changelog "sudo" "CVE-2021-3156"; then
  vuln "HIGH" "sudo $sv" "CVE-2021-3156" "Heap overflow gives any local user root (Baron Samedit)."
fi
grep -hsE 'sudoedit +-s|sudoedit -s ' /root/.bash_history /home/*/.bash_history "$RAW/auth-window.log" 2>/dev/null | head -3 | while read -r l; do exploit_ev "HIGH" "CVE-2021-3156" "sudo" "$l" "raw/auth-window.log"; done
# glibc Looney Tunables
gv=$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+$')
if [[ -n "$gv" ]] && ! vlt "$gv" "2.34" && vlt "$gv" "2.39" && ! fixed_in_changelog "glibc libc6" "CVE-2023-4911"; then
  vuln "HIGH" "glibc $gv" "CVE-2023-4911" "GLIBC_TUNABLES overflow gives local root (Looney Tunables). No fix found in the package changelog."
fi
grep -hsaE 'GLIBC_TUNABLES=glibc\.(malloc|tune)' /root/.bash_history /home/*/.bash_history "$RAW/auth-window.log" /tmp/* /dev/shm/* 2>/dev/null | head -3 | while read -r l; do exploit_ev "HIGH" "CVE-2023-4911" "glibc" "$(echo "$l" | cut -c1-200)" ""; done
# OpenSSH regreSSHion
ov=$(ssh -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+p?[0-9]*' | cut -d_ -f2)
# Distributions backport the fix without changing the upstream version, so check the package release too
ssh_pkg_fixed() {
  local pv; pv=$(dpkg-query -W -f='${Version}' openssh-server 2>/dev/null)
  if [[ -n "$pv" ]]; then
    for fx in "1:9.2p1-2+deb12u3" "1:8.4p1-5+deb11u4" "1:9.6p1-3ubuntu13.3" "1:8.9p1-3ubuntu0.10" "1:9.3p1-1ubuntu3.6"; do
      [[ "${pv%%[-+]*}" == "${fx%%[-+]*}" ]] && dpkg --compare-versions "$pv" ge "$fx" && return 0
    done
    return 1
  fi
  pv=$(rpm -q --qf '%{VERSION}-%{RELEASE}' openssh-server 2>/dev/null)
  [[ "$pv" =~ el9 ]] && [[ "$(printf '%s\n' "$pv" "8.7p1-38.el9_4.1" | sort -V | head -1)" == "8.7p1-38.el9_4.1" ]] && return 0
  return 1; }
SSHPKG=$( (dpkg-query -W -f='${Version}' openssh-server || rpm -q openssh-server) 2>/dev/null | head -1)
if [[ -n "$ov" ]] && ! vlt "$ov" "8.5p1" && vlt "$ov" "9.8p1" && ! ssh_pkg_fixed && ! fixed_in_changelog "openssh openssh-server openssh-client" "CVE-2024-6387"; then
  vuln "HIGH" "OpenSSH $ov" "CVE-2024-6387" "Signal handler race allows unauthenticated remote code execution as root (regreSSHion). Installed package: ${SSHPKG:-unknown}; no fixed release or changelog entry found."
fi
to=$(grep -c 'Timeout before authentication' "$RAW/auth-window.log" 2>/dev/null)
if [[ ${to:-0} -ge 200 ]]; then
  exploit_ev "HIGH" "CVE-2024-6387" "OpenSSH" "$to 'Timeout before authentication' events, top sources: $(grep 'Timeout before authentication' "$RAW/auth-window.log" | grep -oE 'for ([0-9.]+)|from ([0-9.]+)' | awk '{print $2}' | sort | uniq -c | sort -rn | head -3 | awk '{printf $2"("$1") "}')" "raw/auth-window.log"
fi
# Apache httpd path traversal
av=$( (apache2 -v || httpd -v || /usr/local/apache2/bin/httpd -v) 2>/dev/null | grep -oE 'Apache/[0-9.]+' | head -1 | cut -d/ -f2)
[[ "$av" == "2.4.49" || "$av" == "2.4.50" ]] && vuln "HIGH" "Apache httpd $av" "CVE-2021-41773/CVE-2021-42013" "Path traversal and remote code execution."
webev "CVE-2021-41773" "Apache httpd" "HIGH" '/(cgi-bin|icons)/(\.|%2e|%%32%65)+(%2e|\.)/|/\.%2e/|%%32%65%%32%65'
# Log4j and Spring in Java applications
: > "$RAW/java-libs.txt"
for m in $LOCAL_MOUNTS; do TO 600 find "$m" -xdev -type f \( -name 'log4j-core-2*.jar' -o -name 'spring-beans-5*.jar' -o -name 'spring-webmvc-5*.jar' \) 2>/dev/null; done | sort -u | while read -r j; do
  echo "$j" >> "$RAW/java-libs.txt"; b=$(basename "$j" .jar)
  case "$b" in
    log4j-core-*) v=${b#log4j-core-}; if vlt "$v" "2.17.1" && [[ "$v" != "2.12.4" && "$v" != "2.3.2" ]]; then vuln "HIGH" "Log4j $v ($j)" "CVE-2021-44228" "Log4Shell remote code execution through JNDI lookups in logged input."; fi ;;
    spring-beans-*|spring-webmvc-*) v=${b##*-}; if { ! vlt "$v" "5.3.0" && vlt "$v" "5.3.18"; } || { ! vlt "$v" "5.2.0" && vlt "$v" "5.2.20"; }; then vuln "HIGH" "Spring Framework $v ($j)" "CVE-2022-22965" "Spring4Shell remote code execution on Tomcat-deployed applications."; fi ;;
  esac
done
webev "CVE-2021-44228" "Log4j" "HIGH" '\$\{(jndi|\$\{lower|\$\{::-j|\$\{env)|%24%7Bjndi|%24%7B%3A%3A'
webev "CVE-2022-22965" "Spring Framework" "HIGH" 'class\.module\.classLoader|class%2Emodule%2EclassLoader'
# Tomcat versions and configuration
for t in $TOMCATS; do
  tv=$(grep -m1 -oE 'Apache Tomcat Version [0-9.]+' "$t/RELEASE-NOTES" 2>/dev/null | awk '{print $4}'); [[ -z "$tv" ]] && tv=$(basename "$t" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
  [[ -z "$tv" ]] && continue
  echo "Tomcat $t version $tv" >> "$RAW/vulnerabilities.txt"
  ro=$(grep -A3 -E '<param-name>readonly</param-name>' "$t/conf/web.xml" 2>/dev/null | grep -oE '<param-value>(true|false)' | cut -d'>' -f2)
  if { [[ "$tv" == 9.* ]] && vlt "$tv" "9.0.99"; } || { [[ "$tv" == 10.1.* ]] && vlt "$tv" "10.1.35"; } || { [[ "$tv" == 11.0.* ]] && vlt "$tv" "11.0.3"; }; then
    sev="MEDIUM"; [[ "$ro" == "false" ]] && sev="HIGH"
    vuln "$sev" "Apache Tomcat $tv ($t)" "CVE-2025-24813" "Partial PUT path equivalence can lead to remote code execution; DefaultServlet readonly=${ro:-true (default)}."
  fi
  if grep -vE '^\s*<!--' "$t/conf/server.xml" 2>/dev/null | grep -qE '<Connector[^>]*protocol="AJP' && { { [[ "$tv" == 9.* ]] && vlt "$tv" "9.0.31"; } || { [[ "$tv" == 8.5.* ]] && vlt "$tv" "8.5.51"; } || [[ "$tv" == 7.* || "$tv" == 6.* ]]; }; then
    vuln "HIGH" "Apache Tomcat $tv ($t)" "CVE-2020-1938" "AJP connector enabled on a version vulnerable to Ghostcat file read/inclusion."
  fi
  [[ "$tv" == 8.0.* || "$tv" == 7.* || "$tv" == 6.* || "$tv" == 8.5.* ]] && vuln "MEDIUM" "Apache Tomcat $tv ($t)" "end of life" "This Tomcat branch no longer receives security fixes."
done
webev "CVE-2025-24813" "Apache Tomcat" "HIGH" '"PUT [^"]*(\.session|/[^ "]*\.jsp)|Content-Range'
webev "Tomcat-Manager" "Tomcat Manager" "HIGH" '/manager/(html|text)/(upload|deploy)'
webev "CVE-2024-36401" "GeoServer" "HIGH" 'GetPropertyValue.*valueReference|valueReference=[^& ]*(exec|Runtime)'
# PHP
pv=$(php -v 2>/dev/null | grep -oE '^PHP [0-9]+\.[0-9]+\.[0-9]+' | awk '{print $2}')
[[ -n "$pv" ]] && vlt "$pv" "8.1" && vuln "MEDIUM" "PHP $pv" "end of life" "PHP releases before 8.1 no longer receive security fixes."
# Services open to every interface without authentication
if ss -tlnH 2>/dev/null | awk '{print $4}' | grep -qE '^(0\.0\.0\.0|\*|\[::\]):6379$'; then
  grep -qsE '^\s*requirepass\s+\S' /etc/redis/redis.conf /etc/redis.conf /etc/redis/*.conf || vuln "HIGH" "Redis (all interfaces, no password)" "unauthenticated access" "Attackers write SSH keys, cron jobs or web shells through CONFIG SET dir/dbfilename."
fi
for f in /root/.ssh/authorized_keys /var/spool/cron/root /var/spool/cron/crontabs/root /etc/cron.d/*; do
  [[ -f "$f" ]] && head -c 9 "$f" 2>/dev/null | grep -q 'REDIS' && exploit_ev "HIGH" "Redis-write" "Redis" "$f starts with a Redis RDB header: written through Redis CONFIG SET abuse" "$f"
done
ss -tlnH 2>/dev/null | awk '{print $4}' | grep -qE ':(2375)$' && vuln "HIGH" "Docker Engine API on TCP 2375" "unauthenticated access" "Anyone who can reach the port controls Docker and therefore the host."
grep -hsvE '^\s*#' /etc/postgresql/*/main/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf 2>/dev/null | awk '$1 ~ /^host/ && $NF=="trust" && $4 !~ /^(127\.|::1)/' | head -3 | while read -r l; do
  vuln "HIGH" "PostgreSQL" "trust authentication" "pg_hba.conf allows password-less network logins: $l"; done
ss -tlnH 2>/dev/null | awk '{print $4}' | grep -E '^(0\.0\.0\.0|\*|\[::\]):(5432|3306|1433|1521|9200|27017|11211|5984|8086)$' | while read -r a; do
  vuln "MEDIUM" "Database service on ${a##*:}" "exposure" "Listening on all interfaces ($a). Restrict to application hosts." "raw/listen-tcp.txt"; done
# Pending security updates from the local package cache (no network used)
if HAVE apt-get; then n=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst.*security'); [[ ${n:-0} -gt 0 ]] && vuln "MEDIUM" "$n packages" "pending security updates" "Security updates known to the local package cache are not installed (cache may itself be out of date)."; fi

# ---------------- hidden backdoors
# Executable hidden files and scripts in system and web locations
TO 300 find /etc /usr/local /opt /var/www /srv /var/lib /root /home -xdev -type f -name '.*' -perm -u+x -size -50M 2>/dev/null | grep -vE '/(\.git|node_modules|\.cache|\.npm|\.local/share|\.vscode-server|\.cargo|\.rustup|\.nvm|\.pyenv|vendor|site-packages)/|/\.(git[a-z]*|editorconfig|travis\.yml|eslint[a-z.]*|prettier[a-z.]*|dockerignore|npmignore|bash(rc|_logout|_profile)|profile|zshrc|mailmap|clang-format|gitlab-ci\.yml|pre-commit-config\.yaml)$' | head -100 > "$RAW/hidden-executables.txt"
while read -r f; do
  sev="MEDIUM"; mg=$(head -c4 "$f" | od -An -tx1 | tr -d ' \n'); [[ "$mg" == "7f454c46" ]] && sev="HIGH"
  head -c 4096 "$f" | grep -qaE "$SUSP_RE|$CMD_RE" && sev="HIGH"
  finding "$sev" "Persistence" "Hidden executable file" "$f (mtime $(mtime_h "$f"))" "raw/hidden-executables.txt"
done < "$RAW/hidden-executables.txt"
# Package manager hooks, systemd generators, LD_AUDIT, xinetd, shell function overrides
grep -rhsoE '(Pre-Invoke|Post-Invoke[A-Za-z-]*|APT::Update::[A-Za-z:-]*) *\{? *"[^"]+"' /etc/apt/apt.conf.d 2>/dev/null | grep -vE '"(if )?(/usr/(lib|share|sbin|bin)/|/bin/(test|rm|true)|test -x|\[ -x|rm -f|ldconfig|/sbin/ldconfig|which |command -v|/etc/kernel/|update-|/usr/libexec/)|dpkg|needrestart|apt-listchanges|ubuntu-advantage|cnf-update-db|appstream|snap|motd' | while read -r l; do
  finding "HIGH" "Persistence" "Package manager hook runs custom command" "$l (runs on every apt update/install)" "/etc/apt/apt.conf.d"; done
for d in /etc/yum/pluginconf.d /etc/dnf/plugins; do find "$d" -type f -mtime -"$DAYS" 2>/dev/null; done | while read -r f; do finding "MEDIUM" "Persistence" "Package manager plugin changed within window" "$f" "$f"; done
for d in /etc/systemd/system-generators /usr/local/lib/systemd/system-generators /run/systemd/system-generators; do
  [[ -d $d ]] && find "$d" -type f 2>/dev/null | while read -r f; do finding "HIGH" "Persistence" "Custom systemd generator" "$f runs at every boot before services start" "$f"; done
done
grep -sE 'LD_AUDIT|LD_PRELOAD' /etc/environment /etc/systemd/system.conf /etc/systemd/system/*.conf /etc/systemd/system/*/*.conf 2>/dev/null | while read -r l; do finding "HIGH" "Defense evasion" "Library injection configured system-wide" "$l" ""; done
for f in /etc/xinetd.d/* /etc/inetd.conf; do [[ -f $f ]] && grep -qE 'server *= *(/bin/(ba)?sh|/tmp|/dev/shm)|disable *= *no' "$f" && grep -qE '/bin/(ba)?sh|/tmp|/dev/shm' "$f" && finding "HIGH" "Persistence" "inetd/xinetd service spawns a shell" "$f" "$f"; done
grep -hsnE '^\s*(function\s+)?(sudo|su|ssh|ls|ps|netstat|ss|lsof|top|find|passwd|crontab)\s*\(\)' /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /root/.bashrc /home/*/.bashrc 2>/dev/null | head -10 | while read -r l; do
  finding "HIGH" "Defense evasion" "Shell function overrides a system command" "$l (used to hide files and processes or capture sudo passwords)" ""; done
# BPF and raw-socket backdoors (BPFDoor style: passive listeners woken by magic packets)
awk 'NR>1 {print $9}' /proc/net/packet 2>/dev/null | sort -u | while read -r ino; do
  [[ -z "$ino" || "$ino" == "0" ]] && continue
  for fd in /proc/[0-9]*/fd/*; do [[ "$(readlink "$fd" 2>/dev/null)" == "socket:[$ino]" ]] && { pp=${fd%/fd/*}; echo "${pp#/proc/} $(cat "$pp/comm" 2>/dev/null) $(readlink "$pp/exe" 2>/dev/null)"; break; }; done
done | sort -u > "$RAW/packet-sockets.txt"
grep -vE ' (dhclient|dhcpcd|NetworkManager|systemd-networkd|wpa_supplicant|lldpd|tcpdump|wireshark|dumpcap|keepalived|suricata|zeek|snort|arpwatch|tshark|velociraptor)( |$)' "$RAW/packet-sockets.txt" | while read -r pid comm exe; do
  finding "HIGH" "Command and control" "Process holding a raw packet socket" "PID $pid $comm ($exe). Passive backdoors such as BPFDoor sniff for magic packets instead of listening on a port." "raw/packet-sockets.txt"; done
HAVE bpftool && { TO 30 bpftool prog list > "$RAW/bpf-programs.txt" 2>&1; grep -qE 'type (socket_filter|kprobe|tracepoint|raw_tracepoint|xdp|sched_cls)' "$RAW/bpf-programs.txt" && finding "MEDIUM" "Defense evasion" "BPF programs loaded" "$(grep -cE '^[0-9]+:' "$RAW/bpf-programs.txt") programs loaded; eBPF is used by rootkits and passive backdoors as well as by legitimate monitoring tools" "raw/bpf-programs.txt"; }
rm -f "$ALLWEB"

# -----------------------------------------------------------------------------
say "15d/16 Autonomous (agentic) attack behaviour, cloud and campaign persistence"
# Agentic frameworks such as ARTEX act at machine speed: accounts created seconds apart, spraying followed at once by use of
# the credential, fast fan-out to neighbouring hosts, cloud metadata and secret-store reads, Kubernetes backdoors and wallet hunting.
epoch_of() { date -u -d "$1" +%s 2>/dev/null; }
logts() { awk '{ if ($1 ~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}T/) print $1; else print $1" "$2" "$3 }'; }
HISTFILES=$(awk -F: '$6!="" {print $6}' /etc/passwd | sort -u | while read -r h; do for n in .bash_history .zsh_history .sh_history .ash_history .history .python_history; do [[ -f "$h/$n" ]] && echo "$h/$n"; done; done)
CRONFILES=$(ls /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* 2>/dev/null)
# Established TCP sessions as "local peer process" (ss drops the state column when a state filter is given)
est() { ss -tanpH state established 2>/dev/null | awk '{o=($1 ~ /^[A-Z]/)?1:0; print $(3+o), $(4+o), $(5+o)}'; }
ps -eo user=,pid=,args= 2>/dev/null | grep -vE 'hca-linux|hca-offline|grep ' > "$RAW/.psargs"
# Search shell histories, crontabs and running command lines for a pattern; prints "source:line: text"
hunt() { { [[ -n "$HISTFILES" ]] && grep -HnaE "$1" $HISTFILES; [[ -n "$CRONFILES" ]] && grep -HnaE "$1" $CRONFILES; grep -aE "$1" "$RAW/.psargs" | sed 's/^/running-process: /'; } 2>/dev/null | noself | head -60; }

# A. Known attacker account names (indicator type 'account')
awk -F, 'NR>1 && $1=="account" {d=$4; for(i=5;i<=NF;i++) d=d","$i; print $2"\t"$3"\t"d}' "$IOCDIR/iocs.csv" > "$IOCDIR/account.tsv"
if [[ -s "$IOCDIR/account.tsv" ]]; then
  while IFS=: read -r u _ uid _ _ home shell; do
    while IFS=$'\t' read -r re sev desc; do
      [[ -n "$re" ]] && echo "$u" | grep -qiE "$re" || continue
      s="$sev"; extra=""; [[ "$uid" == "0" ]] && { s="HIGH"; extra=" It has UID 0, so it is a second root account."; }
      finding "$s" "Persistence" "Known attacker account name" "Account '$u' (UID $uid, shell $shell, home $home) matches the indicator '$re': $desc.$extra" "/etc/passwd"
      tl "$(ftime /etc/passwd)" "accounts" "Attacker account present" "$u uid=$uid"
      break
    done < "$IOCDIR/account.tsv"
  done < /etc/passwd
fi

# B. Accounts created in quick succession (FBI: "accounts created within seconds of one another")
if [[ -s "${AW:-/nonexistent}" ]]; then
  grep -aE 'new user: name=' "$AW" | while read -r l; do
    t=$(echo "$l" | logts); n=$(echo "$l" | grep -oE 'name=[^, ]+' | head -1 | cut -d= -f2)
    e=$(epoch_of "$t"); [[ -n "$e" && -n "$n" ]] && echo "$e $n"
  done | sort -n | uniq > "$RAW/accounts-created.txt"
  if [[ -s "$RAW/accounts-created.txt" ]]; then
    awk 'NR==1 {g=1; s=$1} NR>1 { if ($1-p > 120) g++ } {p=$1; print g, $1, $2}' "$RAW/accounts-created.txt" |
    awk '{c[$1]++; n[$1]=n[$1]" "$3; if (!($1 in f)) f[$1]=$2; l[$1]=$2} END {for (g in c) if (c[g]>=2) print c[g], f[g], l[g], n[g]}' | sort -rn |
    while read -r c t1 t2 names; do
      sev="MEDIUM"; [[ $c -ge 3 ]] && sev="HIGH"
      pre=$(echo $names | tr ' ' '\n' | sed -E 's/[0-9_.-]+$//' | sort | uniq -c | sort -rn | head -1 | awk '$1>=2 {print $2}')
      finding "$sev" "Persistence" "Accounts created seconds apart" "$c accounts created within $((t2-t1)) seconds ($(date -u -d "@$t1" +%FT%TZ)): $names.$([[ -n "$pre" ]] && echo " Several share the naming pattern '$pre*'.") People do not create accounts at this pace; scripted or AI-driven operators do." "raw/accounts-created.txt"
      tl "$(date -u -d "@$t1" +%FT%TZ)" "auth log" "Burst of account creation ($c accounts)" "$names"
    done
  fi
fi

# C. Password spraying (one source, many accounts) and immediate use of a found credential
if [[ -s "${AW:-/nonexistent}" ]]; then
  grep -aE 'Failed (password|publickey) for|Invalid user ' "$AW" | sed -nE 's/.*(Failed [a-z]+ for (invalid user )?|Invalid user )([^ ]+) from ([0-9a-fA-F.:]+).*/\4 \3/p' | sort -u > "$RAW/.spray"
  awk '{c[$1]++} END {for (i in c) if (c[i]>=8) print c[i], i}' "$RAW/.spray" | sort -rn | head -20 > "$RAW/password-spraying.txt"
  while read -r nu ip; do
    ok=$(awk -v i="$ip" '$3==i {print $2}' "$RAW/ssh-accepted.txt" 2>/dev/null | sort -u | tr '\n' ' ')
    users=$(awk -v i="$ip" '$1==i {print $2}' "$RAW/.spray" | head -8 | tr '\n' ' ')
    if [[ -n "$ok" ]]; then
      tf=$(grep -aE "(Failed|Invalid user).* from $ip( |$)" "$AW" | tail -1 | logts); ta=$(grep -aE "Accepted .* from $ip( |$)" "$AW" | head -1 | logts)
      gap=""; e1=$(epoch_of "$tf"); e2=$(epoch_of "$ta"); [[ -n "$e1" && -n "$e2" ]] && gap=" The first successful logon came $((e2-e1)) seconds after the last failure."
      finding "HIGH" "Credential access" "Password spraying followed by a successful logon" "$ip tried $nu different accounts (e.g. $users) and then logged in as $ok.$gap Spraying followed straight away by use of the credential is the pattern the FBI reports for AI-driven intrusions." "raw/password-spraying.txt"
    else
      finding "MEDIUM" "Credential access" "Password spraying" "$ip tried $nu different accounts, e.g. $users" "raw/password-spraying.txt"
    fi
  done < "$RAW/password-spraying.txt"
  rm -f "$RAW/.spray"
  # One source logging in to many different accounts (stolen credentials replayed by a tool)
  awk '{u[$3]=u[$3]" "$2; c[$3]++} END {for (i in c) if (c[i]>=3) print c[i], i, u[i]}' "$RAW/ssh-accepted.txt" 2>/dev/null | sort -rn | head -10 | while read -r c ip users; do
    finding "MEDIUM" "Lateral movement" "One source logged in to many accounts" "$ip logged in successfully as $c different accounts:$users. Check whether these credentials were harvested on another host." "raw/ssh-accepted.txt"
  done
  # Machine-speed bursts: 20 or more sudo commands, or 20 or more SSH logons, in one minute
  awk '/sudo: .*COMMAND=/ { if ($1 ~ /^[0-9]{4}-/) m=substr($1,1,16); else m=$1" "$2" "substr($3,1,5); u=$0; sub(/.*sudo: +/,"",u); sub(/ .*/,"",u); c[u" | "m]++ }
       /Accepted (password|publickey|keyboard-interactive)/ { if ($1 ~ /^[0-9]{4}-/) m=substr($1,1,16); else m=$1" "$2" "substr($3,1,5); ip=$0; sub(/.* from /,"",ip); sub(/ .*/,"",ip); s["ssh-logons-from "ip" | "m]++ }
       END { for (k in c) if (c[k]>=20) print c[k]" sudo-commands "k; for (k in s) if (s[k]>=20) print s[k]" "k }' "$AW" | sort -rn | head -20 > "$RAW/machine-speed-bursts.txt"
  [[ -s "$RAW/machine-speed-bursts.txt" ]] && finding "HIGH" "Execution" "Machine-speed command or logon bursts" "$(wc -l < "$RAW/machine-speed-bursts.txt") minute(s) with 20 or more privileged commands or logons, e.g. $(head -3 "$RAW/machine-speed-bursts.txt" | tr '\n' ';'). This pace points to a script or an AI agent driving the session." "raw/machine-speed-bursts.txt"
fi

# D. Fast fan-out to other hosts (self-propagation)
hunt '(^|[ ;|&/])(ssh|sshpass|scp|rsync|plink)( |$)' | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}|@[A-Za-z0-9._-]+' | sed 's/^@//' | grep -vE '^(pts|tty|localhost)' | sort -u > "$RAW/lateral-targets-history.txt"
n=$(wc -l < "$RAW/lateral-targets-history.txt")
[[ $n -ge 10 ]] && finding "HIGH" "Lateral movement" "Remote logins to many hosts from this server" "Shell histories, crontabs and running commands open SSH or copy sessions to $n distinct hosts, e.g. $(head -8 "$RAW/lateral-targets-history.txt" | tr '\n' ' '). Rapid fan-out is how this campaign spreads between servers." "raw/lateral-targets-history.txt"
if HAVE ss; then
  est | awk '{print $2}' | sed -E 's/^\[?(::ffff:)?//; s/\]?$//' | awk -F: '{print $NF" "$0}' | grep -E '^(22|445|3389|5985|5986|135|8006) ' |
    awk '{p=$1; sub(/:[0-9]+$/,"",$2); print p, $2}' | sort -u > "$RAW/.outadm"
  awk '{c[$1]++; h[$1]=h[$1]" "$2} END {for (p in c) if (c[p]>=5) print c[p], p, h[p]}' "$RAW/.outadm" | while read -r c p hosts; do
    finding "HIGH" "Lateral movement" "Open admin sessions to many hosts" "$c outbound sessions to port $p on:$(echo $hosts | cut -c1-200). A server holding this many admin sessions at once is spreading or being used as a jump point." "raw/connections.txt"
  done
  rm -f "$RAW/.outadm"
fi

# E. Campaign proxy port and overlay addresses
if HAVE ss; then
  ss -tlnpH 2>/dev/null | grep -E ':19443 ' | while read -r l; do finding "HIGH" "Command and control" "Rogue proxy port 19443 listening" "$l. Port 19443 is used by this campaign's proxies." "raw/listen-tcp.txt"; done
  ss -tanpH 2>/dev/null | awk '$5 ~ /:19443$/' | while read -r l; do finding "HIGH" "Command and control" "Connection to a port 19443 proxy" "$l" "raw/connections.txt"; done
  est | while read -r loc peer p; do
    ip="${loc%:*}"; ip="${ip#[}"; ip="${ip%]}"; ip="${ip#::ffff:}"; is_cgnat "$ip" && echo "$loc $peer $p"; done | sort -u | head -50 > "$RAW/overlay-sessions.txt"
  [[ -s "$RAW/overlay-sessions.txt" ]] && finding "HIGH" "Command and control" "Live sessions with overlay VPN (100.64.0.0/10) peers" "$(wc -l < "$RAW/overlay-sessions.txt") established sessions with mesh VPN peers, e.g. $(head -3 "$RAW/overlay-sessions.txt" | tr '\n' ';')" "raw/overlay-sessions.txt"
fi
HAVE ip && ip -o -4 addr show 2>/dev/null | awk '{print $2, $4}' | while read -r ifc a; do
  is_cgnat "${a%/*}" && finding "MEDIUM" "Command and control" "Host holds an overlay VPN address" "$ifc has $a (100.64.0.0/10). Confirm the host is meant to be in a Tailscale or similar mesh; this campaign enrols servers in its own tailnet." "raw/system.txt"
done

# F. Hidden .cache.* executables (campaign drops implants under names like .cache.<random>)
for d in $TMPDIRS /opt /usr/local /var/www /usr/share/nginx /srv /root /home "${WEBROOTS[@]}"; do
  [[ -d "$d" ]] && TO 120 find "$d" -xdev -maxdepth 6 -type f -name '.cache.*' 2>/dev/null
done | noself | sort -u | head -100 | while read -r f; do
  elf=0; [[ "$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]] && elf=1
  [[ -x "$f" || $elf -eq 1 ]] || continue
  finding "HIGH" "Defense evasion" "Hidden .cache executable" "$f ($([[ $elf -eq 1 ]] && echo ELF || echo executable), sha256 $(sha256sum "$f" | cut -d' ' -f1), mtime $(mtime_h "$f")). Hidden executables named .cache.* are a staging pattern in this campaign." ""
  tl "$(ftime "$f")" "filesystem" "Hidden .cache executable" "$f"
done

# G. Cloud instance metadata, cloud keys, secret stores and Kubernetes (the Barracuda intrusion path)
META_RE='169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200|/latest/meta-data|/latest/api/token|/computeMetadata/v1|/metadata/identity/oauth2|/metadata/instance'
SECRET_RE='secretsmanager +get-secret-value|ssm +get-parameters?.*with-decryption|vault +(kv +get|read|token +create)|az +keyvault +secret +(show|download)|gcloud +secrets +versions +access|kubectl .*get +secrets?|aws +sts +(get-caller-identity|assume-role)|aws +iam +(create-access-key|list-access-keys|attach-.*-policy)'
K8S_RE='/var/run/secrets/kubernetes\.io|/run/secrets/kubernetes\.io|serviceaccount/token|kubectl .*(create +(clusterrolebinding|token|sa|serviceaccount)|auth +can-i|--privileged|hostPID|hostNetwork)|clusterrolebinding .*cluster-admin|kubectl +(apply|create|run).*(daemonset|cronjob|--overrides)|nsenter +.*-t +1 '
WALLET_RE='(grep|rg|ag|find|locate|fd)( .*)?(UTC--[0-9]|wallet\.dat|\.ethereum|keystore/UTC|electrum|metamask|exodus|mnemonic|seed.?phrase|xprv|bip39|private.?key)|xprv[1-9A-HJ-NP-Za-km-z]{40,}'
EXFIL_RE='webhook\.site|requestbin|pipedream\.net|interact\.sh|oast\.(pro|fun|live|site|online|me)|transfer\.sh|api\.telegram\.org/bot|discord(app)?\.com/api/webhooks|trycloudflare\.com|ngrok(-free)?\.(io|app)'
LLM_RE='api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|openrouter\.ai|xcai\.pro|api\.moonshot\.cn|dashscope\.aliyuncs\.com'
hunt "$META_RE" > "$RAW/cloud-metadata-access.txt"
[[ -s "$RAW/cloud-metadata-access.txt" ]] && finding "HIGH" "Credential access" "Cloud instance metadata queried from a shell or job" "$(wc -l < "$RAW/cloud-metadata-access.txt") lines, e.g. $(head -2 "$RAW/cloud-metadata-access.txt" | cut -c1-200 | tr '\n' ';'). Metadata services hand out the instance's cloud credentials (T1552.005)." "raw/cloud-metadata-access.txt"
hunt "$SECRET_RE" > "$RAW/secret-store-access.txt"
[[ -s "$RAW/secret-store-access.txt" ]] && finding "HIGH" "Credential access" "Secret store or cloud identity commands run" "$(wc -l < "$RAW/secret-store-access.txt") lines, e.g. $(head -2 "$RAW/secret-store-access.txt" | cut -c1-200 | tr '\n' ';'). Agentic operators go straight for secret stores once they hold a cloud key." "raw/secret-store-access.txt"
hunt "$K8S_RE" > "$RAW/kubernetes-abuse.txt"
[[ -s "$RAW/kubernetes-abuse.txt" ]] && finding "HIGH" "Privilege escalation" "Kubernetes service-account token or cluster-admin abuse" "$(wc -l < "$RAW/kubernetes-abuse.txt") lines, e.g. $(head -2 "$RAW/kubernetes-abuse.txt" | cut -c1-200 | tr '\n' ';')" "raw/kubernetes-abuse.txt"
hunt "$WALLET_RE" > "$RAW/wallet-hunting.txt"
[[ -s "$RAW/wallet-hunting.txt" ]] && finding "HIGH" "Collection" "Search for cryptocurrency wallets or seed phrases" "$(wc -l < "$RAW/wallet-hunting.txt") lines, e.g. $(head -2 "$RAW/wallet-hunting.txt" | cut -c1-200 | sed -E 's/(xprv[1-9A-Za-z]{6})[1-9A-Za-z]+/\1.../g' | tr '\n' ';'). Wallet keystores, seed phrases and extended private keys were targets in recent ARTEX-linked intrusions." "raw/wallet-hunting.txt"
hunt "$EXFIL_RE" > "$RAW/exfil-endpoints.txt"
[[ -s "$RAW/exfil-endpoints.txt" ]] && finding "HIGH" "Exfiltration" "Data sent to a throwaway web endpoint" "$(wc -l < "$RAW/exfil-endpoints.txt") lines, e.g. $(head -2 "$RAW/exfil-endpoints.txt" | cut -c1-200 | tr '\n' ';'). The FBI reports ARTEX operators posting command output to rotating webhook.site addresses." "raw/exfil-endpoints.txt"
hunt "$LLM_RE" > "$RAW/llm-api-from-shell.txt"
[[ -s "$RAW/llm-api-from-shell.txt" ]] && finding "HIGH" "Command and control" "LLM API called from a shell, job or process" "$(wc -l < "$RAW/llm-api-from-shell.txt") lines, e.g. $(head -2 "$RAW/llm-api-from-shell.txt" | cut -c1-200 | sed -E 's/(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]+/\1.../g' | tr '\n' ';'). A server talking to DeepSeek, GLM, Grok or similar APIs directly is a sign an agent is planning from this host." "raw/llm-api-from-shell.txt"
# Cloud and cluster credentials held on this host (paths only; never copied)
{ while IFS=: read -r u _ _ _ _ h _; do [[ -d "$h" ]] || continue
    for c in .aws/credentials .aws/config .azure/msal_token_cache.json .azure/accessTokens.json .config/gcloud/application_default_credentials.json .config/gcloud/credentials.db .kube/config .docker/config.json .oci/config .config/doctl/config.yaml; do [[ -f "$h/$c" ]] && echo "$h/$c"; done
  done < /etc/passwd
  for d in $TMPDIRS /var/www /srv /opt "${WEBROOTS[@]}"; do [[ -d "$d" ]] && TO 60 find "$d" -xdev -maxdepth 5 -type f \( -name credentials -path '*/.aws/*' -o -name '*.kubeconfig' -o -name 'kubeconfig' -o -name 'application_default_credentials.json' -o -name '*service-account*.json' \) 2>/dev/null; done
} | noself | sort -u > "$RAW/cloud-credential-files.txt"
while read -r f; do
  sev="INFO"; why="Cloud or cluster credentials stored on this host. Rotate them if the host is compromised."
  case "$f" in /tmp/*|/var/tmp/*|/dev/shm/*|/var/www/*|/srv/*|/usr/share/nginx/*) sev="HIGH"; why="Cloud or cluster credentials in a temporary or web folder: staged by an intruder, or exposed to anyone who can read the web root." ;; esac
  recent "$f" && [[ "$sev" == "INFO" ]] && { sev="MEDIUM"; why="$why The file changed during the window."; }
  finding "$sev" "Credential access" "Cloud or cluster credential file" "$f (mtime $(mtime_h "$f")). $why" "raw/cloud-credential-files.txt"
done < "$RAW/cloud-credential-files.txt"
# Cloud access keys exposed in web roots (an exposed key was the way into Barracuda's cloud estate)
for r in "${WEBROOTS[@]}"; do [[ -d "$r" ]] && TO 120 find "$r" -xdev -type f -size -2M \( -name '.env*' -o -name '*.env' -o -name '*.js' -o -name '*.json' -o -name '*.yml' -o -name '*.yaml' -o -name '*.properties' -o -name '*.php' -o -name '*.config' -o -name '*.ini' \) 2>/dev/null; done | noself |
  head -50000 | TO 300 xargs -d '\n' grep -lE '(AKIA|ASIA)[0-9A-Z]{16}|"type": *"service_account"|DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=' 2>/dev/null | head -30 | while read -r f; do
  k=$(grep -oE '(AKIA|ASIA)[0-9A-Z]{16}' "$f" | head -1 | sed -E 's/^(.{8}).*/\1.../')
  finding "HIGH" "Initial access" "Cloud access key exposed in web content" "$f holds a cloud credential${k:+ ($k)}. Anything under the web root can be fetched by an attacker; rotate the key and review its cloud activity." ""
done
# Kubernetes: cluster-admin bindings, DaemonSets, CronJobs and admission webhooks created during the window (read-only queries)
if HAVE kubectl && TO 15 kubectl version --request-timeout=10s >/dev/null 2>&1; then
  { echo "== clusterrolebindings"; TO 30 kubectl get clusterrolebindings --request-timeout=20s --no-headers -o custom-columns='N:.metadata.name,R:.roleRef.name,T:.metadata.creationTimestamp,S:.subjects[*].name'
    echo "== daemonsets"; TO 30 kubectl get daemonsets -A --request-timeout=20s --no-headers -o custom-columns='NS:.metadata.namespace,N:.metadata.name,T:.metadata.creationTimestamp,I:.spec.template.spec.containers[*].image'
    echo "== cronjobs"; TO 30 kubectl get cronjobs -A --request-timeout=20s --no-headers -o custom-columns='NS:.metadata.namespace,N:.metadata.name,T:.metadata.creationTimestamp,I:.spec.jobTemplate.spec.template.spec.containers[*].image'
    echo "== webhooks"; TO 30 kubectl get mutatingwebhookconfigurations,validatingwebhookconfigurations --request-timeout=20s --no-headers -o custom-columns='N:.metadata.name,T:.metadata.creationTimestamp'
  } > "$RAW/k8s-objects.txt" 2>/dev/null
  sec=""; while read -r l; do
    case "$l" in "== "*) sec="${l#== }"; continue ;; esac
    t=$(echo "$l" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z' | head -1); e=$(epoch_of "$t"); [[ -n "$e" && "$e" -ge "$SINCE" ]] || continue
    sev="MEDIUM"; [[ "$sec" == clusterrolebindings && "$l" == *cluster-admin* ]] && sev="HIGH"; [[ "$sec" == webhooks ]] && sev="HIGH"
    finding "$sev" "Persistence" "Kubernetes object created during the window" "$sec: $l. Attackers leave cluster-admin bindings, DaemonSets, CronJobs or admission webhooks as a backdoor." "raw/k8s-objects.txt"
    tl "$t" "kubernetes" "$sec created" "$l"
  done < "$RAW/k8s-objects.txt"
fi
for f in /etc/kubernetes/manifests/*; do [[ -f "$f" ]] && recent "$f" && finding "HIGH" "Persistence" "Kubernetes static pod manifest changed" "$f modified $(mtime_h "$f"). Static pods run on the node without going through the API server." "$f"; done
rm -f "$RAW/.psargs"

# H. Network summary (one page that answers "who is this host talking to right now")
{
  echo "HCAT network summary for $HOST at $(date -u +%FT%TZ)"
  echo; echo "== Listening TCP ports (address, process)"; ss -tlnpH 2>/dev/null | awk '{print $4, $6}' | sort -u
  echo; echo "== Listening UDP ports"; ss -ulnpH 2>/dev/null | awk '{print $4, $6}' | sort -u
  echo; echo "== Established sessions by remote address (count, address)"; ss -tanH state established 2>/dev/null | awk '{print $4}' | sed -E 's/^\[?(::ffff:)?//; s/\]?:[0-9]+$//' | sort | uniq -c | sort -rn | head -40
  echo; echo "== Established sessions by remote port"; ss -tanH state established 2>/dev/null | awk '{print $4}' | awk -F: '{print $NF}' | sort | uniq -c | sort -rn | head -20
  echo; echo "== Half-open outbound attempts (scanning)"; ss -tanH state syn-sent 2>/dev/null | awk '{print $4}' | sed -E 's/:[0-9]+$//' | sort | uniq -c | sort -rn | head -20
  echo; echo "== Overlay and tunnel interfaces"; ip -br addr 2>/dev/null | grep -E '^(tailscale|zt|wg|tun|tap|nebula|ngrok)' || echo none
  echo; echo "== Sessions with overlay (100.64.0.0/10) peers"; cat "$RAW/overlay-sessions.txt" 2>/dev/null
  echo; echo "== Campaign ports (19443 proxy, 8787/8788 ARTEX console)"; ss -tanpH 2>/dev/null | grep -E ':(19443|8787|8788)( |$)' || echo none
  echo; echo "== Sessions with known attacker addresses"
  ss -tanpH 2>/dev/null | awk '{print $5}' | sed -E 's/^\[?(::ffff:)?//; s/\]?:[0-9]+$//' | sort -u | while read -r ip; do h=$(ioc_ip_match "$ip") && echo "$ip matches $h ($(ioc_desc "$h"))"; done
} > "$RAW/network-summary.txt" 2>/dev/null
finding "INFO" "Network" "Network summary" "$(ss -tlnH 2>/dev/null | wc -l) listening TCP sockets, $(ss -tanH state established 2>/dev/null | wc -l) established sessions with $(ss -tanH state established 2>/dev/null | awk '{print $4}' | sed -E 's/:[0-9]+$//' | sort -u | wc -l) remote addresses. See raw/network-summary.txt." "raw/network-summary.txt"

# -----------------------------------------------------------------------------
say "16/16 Security posture and reports"
{
  HAVE getenforce && echo "SELinux: $(getenforce)"
  HAVE aa-status && aa-status --enabled 2>/dev/null && echo "AppArmor: enabled"
  echo "Firewall rules: $(grep -c . "$RAW/iptables.txt" 2>/dev/null) iptables lines"
  for s in auditd fail2ban clamd falcon-sensor osqueryd wazuh-agentd ossec elastic-agent filebeat velociraptor sysmon; do pgrep -f "$s" >/dev/null 2>&1 && echo "Running: $s"; done
} > "$RAW/security-posture.txt"
HAVE getenforce && [[ "$(getenforce)" == "Disabled" || "$(getenforce)" == "Permissive" ]] && grep -qiE 'rhel|centos|rocky|alma|fedora|oracle' /etc/os-release 2>/dev/null &&
  finding "LOW" "Posture" "SELinux not enforcing" "$(getenforce) on a Red Hat family system" "raw/security-posture.txt"

# HCAT-SOURCE: part of the Host Compromise Assessment Toolkit (not an indicator)
# -----------------------------------------------------------------------------
say "Account access removal and lockout (ATT&CK T1531)"
TODAY_D=$(( $(date +%s) / 86400 ))
SINCE_D=$(( SINCE / 86400 ))
ADMINS=$( { awk -F: '$3==0{print $1}' /etc/passwd; for g in sudo wheel admin adm; do getent group "$g" 2>/dev/null | cut -d: -f4 | tr ',' '\n'; done; } | grep -v '^$' | sort -u)
echo "$ADMINS" > "$RAW/admin-accounts.txt"
for u in $ADMINS; do
  pwl=$(getent passwd "$u"); [[ -z "$pwl" ]] && continue
  shl=$(echo "$pwl" | cut -d: -f7); spl=$(getent shadow "$u" 2>/dev/null)
  pw=$(echo "$spl" | cut -d: -f2); lastd=$(echo "$spl" | cut -d: -f3); expd=$(echo "$spl" | cut -d: -f8)
  changed=0; [[ "$lastd" =~ ^[0-9]+$ ]] && (( lastd >= SINCE_D )) && changed=1
  when=""; [[ "$lastd" =~ ^[0-9]+$ ]] && when=$(date -u -d "@$((lastd * 86400))" +%F 2>/dev/null)
  if [[ "$pw" == '!'* && "$pw" != '!' && "$pw" != '!*' && "$pw" != '!!' ]]; then
    finding "$([[ $changed -eq 1 ]] && echo HIGH || echo MEDIUM)" "Impact" "Administrator account locked" "Account '$u' has a locked password (shadow changed $when). A lock placed during the incident window keeps the real administrators out." "/etc/shadow (field 2)"
  fi
  if [[ "$shl" =~ (nologin|/false)$ ]]; then
    finding "$([[ $changed -eq 1 ]] && echo HIGH || echo MEDIUM)" "Impact" "Administrator account has no login shell" "Account '$u' (UID $(echo "$pwl" | cut -d: -f3), admin group member) has shell $shl." "/etc/passwd"
  fi
  if [[ "$expd" =~ ^[0-9]+$ ]] && (( expd <= TODAY_D )); then
    finding "HIGH" "Impact" "Administrator account expired" "Account '$u' expired on $(date -u -d "@$((expd * 86400))" +%F 2>/dev/null). Expiry blocks every login method." "/etc/shadow (field 8)"
  fi
  if [[ $changed -eq 1 ]]; then
    finding "HIGH" "Impact" "Administrator password changed during the incident window" "Password for administrator '$u' last changed $when. If the owner did not change it, the attacker has taken the account and locked its owner out." "/etc/shadow (field 3)"
  fi
done
# Who changed passwords and accounts, and from which session
{
  HAVE journalctl && TO 120 journalctl --no-pager -o short-iso --since "-${DAYS}d" 2>/dev/null
  for f in /var/log/auth.log /var/log/auth.log.1 /var/log/secure /var/log/secure-*; do [[ -f $f ]] && cat "$f"; done
} | grep -aE 'password changed for|passwd\[[0-9]+\]|chpasswd|usermod\[|useradd\[|userdel\[|groupadd\[|gpasswd|chage\[|COMMAND=.*(passwd|usermod|useradd|userdel|chpasswd|chage|pveum|passwd)|Accepted (password|publickey|keyboard-interactive)' |
  sort -u | tail -4000 > "$RAW/account-admin-actions.txt"
grep -aE 'password changed for|chpasswd|usermod\[|useradd\[|userdel\[|chage\[|COMMAND=.*(passwd|usermod|useradd|userdel|chpasswd|chage|pveum)' "$RAW/account-admin-actions.txt" |
  awk '{ acct="";
    if (match($0, /password changed for [^ ]+/)) { acct=substr($0, RSTART+21, RLENGTH-21) }
    else if (match($0, /(change|add|delete) user .[^ ,]+/)) { a=substr($0, RSTART, RLENGTH); sub(/.* user ./, "", a); gsub(/[^A-Za-z0-9._-]/, "", a); acct=a }
    else if (match($0, /new user: name=[^ ,]+/)) { acct=substr($0, RSTART+15, RLENGTH-15) }
    else if (match($0, /COMMAND=[^ ]+ +[^ ]+/)) { a=substr($0, RSTART, RLENGTH); n=split(a, p, " "); acct=p[n] }
    if (acct == "") acct="(unknown)"; gsub(/[,'"'"']/, "", acct); ts=($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1 " " $2 " " $3; print acct "\t" ts "\t" $0 }' > "$RAW/account-changes-by-account.tsv"
cut -f1 "$RAW/account-changes-by-account.tsv" | sort | uniq -c | sort -rn | head -20 | while read -r n acct; do
  first=$(awk -F'\t' -v a="$acct" '$1==a {print $2}' "$RAW/account-changes-by-account.tsv" | sort | head -1)
  last=$(awk -F'\t' -v a="$acct" '$1==a {print $2}' "$RAW/account-changes-by-account.tsv" | sort | tail -1)
  ex=$(awk -F'\t' -v a="$acct" '$1==a {print $3}' "$RAW/account-changes-by-account.tsv" | tail -2 | cut -c1-160 | tr '\n' ';')
  prev=$(grep -aE 'Accepted (password|publickey|keyboard-interactive)' "$RAW/account-admin-actions.txt" | awk -v t="$last" '$1 <= t' | tail -3 | sed -E 's/.*Accepted ([a-z-]+) for ([^ ]+) from ([^ ]+).*/\2 from \3 (\1)/' | sort -u | tr '\n' ';')
  sev="MEDIUM"; echo " $ADMINS " | tr '\n' ' ' | grep -q " $acct " && sev="HIGH"
  finding "$sev" "Impact" "Account changed during the window" "'$acct': $n change(s) between $first and $last, e.g. $ex${prev:+ Logins just before the last change: $prev}" "raw/account-changes-by-account.tsv"
  awk -F'\t' -v a="$acct" '$1==a' "$RAW/account-changes-by-account.tsv" | tail -20 | while IFS=$'\t' read -r _ ts line; do tl "$ts" "auth" "Account change: $acct" "$(echo "$line" | cut -c1-180)"; done
done
[[ -f /etc/nologin ]] && finding "HIGH" "Impact" "/etc/nologin present: all non-root logins refused" "/etc/nologin modified $(mtime_h /etc/nologin): $(head -c 200 /etc/nologin | tr '\n' ' ')" "/etc/nologin"
if HAVE sshd; then
  sshd -T 2>/dev/null > "$RAW/sshd-effective.txt"
  rules=$(grep -iE '^(allowusers|allowgroups|denyusers|denygroups) ' "$RAW/sshd-effective.txt" | tr '\n' ';')
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [[ -f $f ]] && recent "$f" && finding "$([[ -n "$rules" ]] && echo HIGH || echo MEDIUM)" "Impact" "SSH server configuration changed during the window" "$f modified $(mtime_h "$f").${rules:+ Effective access rules: $rules} Restricting AllowUsers or DenyUsers locks administrators out." "raw/sshd-effective.txt"
  done
fi
if [[ -f /etc/security/access.conf ]]; then
  den=$(grep -vE '^\s*(#|$)' /etc/security/access.conf | grep -E '^\s*-' | head -5 | tr '\n' ';')
  [[ -n "$den" ]] && recent /etc/security/access.conf && finding "HIGH" "Impact" "Login denial rules added" "/etc/security/access.conf modified $(mtime_h /etc/security/access.conf): $den" "/etc/security/access.conf"
fi
if HAVE faillock; then
  for u in $ADMINS; do faillock --user "$u" 2>/dev/null | awk 'NR>2' | grep -q . && finding "MEDIUM" "Impact" "Failed-logon lock recorded for administrator" "faillock has entries for '$u'; repeated failures may have locked the account" "faillock --user $u"; done
fi
if HAVE systemctl; then
  for g in getty@tty1 serial-getty@ttyS0 console-getty; do
    st=$(systemctl is-enabled "$g" 2>/dev/null); [[ "$st" == "masked" ]] && finding "HIGH" "Impact" "Console login disabled" "$g is masked, so physical and out-of-band console logins fail" "systemctl is-enabled $g"
  done
fi
for f in /boot/grub/grub.cfg /boot/grub2/grub.cfg /etc/grub.d/40_custom /etc/grub.d/01_users; do
  [[ -f $f ]] && recent "$f" && grep -qE 'password_pbkdf2|set superusers' "$f" 2>/dev/null && finding "HIGH" "Impact" "Boot loader password set during the window" "$f modified $(mtime_h "$f") and sets a GRUB password; this blocks recovery from the console" "$f"
done
for u in $ADMINS; do
  hd=$(getent passwd "$u" | cut -d: -f6); ak="$hd/.ssh/authorized_keys"
  [[ -f "$ak" ]] && recent "$ak" && finding "MEDIUM" "Persistence" "Administrator SSH keys changed during the window" "$ak modified $(mtime_h "$ak"), $(grep -cvE '^\s*(#|$)' "$ak") key(s): $(awk '{print $NF}' "$ak" | tr '\n' ' ' | cut -c1-160)" "$ak"
done

# -----------------------------------------------------------------------------
if [[ -d /etc/pve ]]; then
  say "Proxmox VE hypervisor checks"
  { HAVE pveversion && pveversion -v; } > "$RAW/proxmox-version.txt" 2>/dev/null
  { HAVE qm && qm list; HAVE pct && pct list; } > "$RAW/proxmox-guests.txt" 2>/dev/null
  VMIDS=$( { ls /etc/pve/qemu-server/ /etc/pve/lxc/ 2>/dev/null; ls /etc/pve/nodes/*/qemu-server/ /etc/pve/nodes/*/lxc/ 2>/dev/null; } | grep -oE '^[0-9]+' | sort -un | tr '\n' ' ')
  vmname() { grep -hE '^(name|hostname):' /etc/pve/nodes/*/qemu-server/"$1".conf /etc/pve/nodes/*/lxc/"$1".conf 2>/dev/null | head -1 | awk '{print $2}'; }
  ng=$(echo "$VMIDS" | wc -w)
  finding "INFO" "Context" "Host is a Proxmox VE hypervisor" "$ng guest(s) defined in the cluster: $(for i in $(echo "$VMIDS" | cut -d' ' -f1-15); do printf '%s(%s) ' "$i" "$(vmname "$i")"; done). Root on this host gives full access to the disks and memory of these guests, and the cluster shares root SSH keys between nodes." "raw/proxmox-guests.txt"
  # Guest disks mounted on the host (direct volume access to steal registry hives, shadow files, databases)
  findmnt -rn -o TARGET,SOURCE,FSTYPE 2>/dev/null > "$RAW/mounts-all.txt"
  awk '$2 ~ /^\/dev\/(nbd[0-9]|loop[0-9]|zd[0-9])|vm-[0-9]+-disk|vm--[0-9]+--disk|base-[0-9]+-disk/ && $1 !~ /^\/var\/lib\/lxc\// && $1 !~ /^\/(proc|sys|run\/pve)/' "$RAW/mounts-all.txt" | while read -r tgt src fs; do
    id=$(echo "$src $tgt" | grep -oE '(vm|base)-[0-9]+|vm--[0-9]+|[0-9]{3,6}' | grep -oE '[0-9]+' | head -1)
    finding "HIGH" "Credential access" "Guest VM disk mounted on the hypervisor" "$src ($fs) is mounted at $tgt${id:+, guest $id $(vmname "$id")}. Attackers mount guest disks to copy SAM/SYSTEM/SECURITY hives, NTDS.dit or /etc/shadow (T1006, T1003)." "raw/mounts-all.txt"
    tl "$(date -u +%FT%TZ)" "mount" "Guest disk mounted" "$src at $tgt"
  done
  { HAVE losetup && losetup -a; ls -l /dev/mapper/ 2>/dev/null; } > "$RAW/block-mappings.txt" 2>/dev/null
  grep -E 'vm-[0-9]+-disk|vm--[0-9]+--disk|/images/[0-9]+/' "$RAW/block-mappings.txt" | head -10 | while read -r l; do
    finding "HIGH" "Credential access" "Guest disk attached as a loop or mapped device" "$l" "raw/block-mappings.txt"; done
  pgrep -a qemu-nbd 2>/dev/null | while read -r l; do finding "HIGH" "Credential access" "qemu-nbd exporting a disk" "$l" "raw/processes.txt"; done
  # Folders named after guest IDs (mount points or staging for a guest's data)
  for d in /mnt /media /tmp /var/tmp /root /srv; do
    [[ -d $d ]] && find "$d" -xdev -maxdepth 2 -mindepth 1 -type d 2>/dev/null
  done | noself | while read -r p; do
    for n in $(basename "$p" | grep -oE '[0-9]{3,6}'); do
      if [[ " $VMIDS " == *" $n "* ]]; then
        mp=$(awk -v t="$p" '$1==t {print $2}' "$RAW/mounts-all.txt")
        finding "HIGH" "Collection" "Folder named after a guest VM" "$p matches guest $n ($(vmname "$n"))${mp:+, currently a mount point for $mp}; mtime $(mtime_h "$p"). Typical of guest disks mounted for credential theft." "raw/proxmox-guests.txt"
        tl "$(ftime "$p")" "filesystem" "Folder named after guest $n" "$p"
      fi
    done
  done
  # Commands that open guest disks or extract credentials from them
  for hf in /root/.bash_history /home/*/.bash_history /root/.zsh_history; do
    [[ -f $hf ]] || continue
    grep -naE 'qemu-nbd|kpartx|guestmount|virt-copy-out|ntfs-3g|mount +/dev/(nbd|zd|loop|pve|mapper)|vm-[0-9]+-disk|reg(\.exe)? save|secretsdump|samdump|chntpw|hivex|creddump|pypykatz|config/(SAM|SYSTEM|SECURITY)|ntds\.dit' "$hf" | head -20 > "$RAW/.guest-hist"
    [[ -s "$RAW/.guest-hist" ]] && finding "HIGH" "Credential access" "Guest disk or credential extraction commands in shell history" "$hf: $(head -6 "$RAW/.guest-hist" | cut -c1-120 | tr '\n' ';')" "$hf"
  done
  rm -f "$RAW/.guest-hist"
  # Cluster-wide trust and guest configuration
  for f in /etc/pve/priv/authorized_keys /etc/pve/priv/known_hosts; do
    [[ -f $f ]] && recent "$f" && finding "HIGH" "Lateral movement" "Proxmox cluster SSH trust changed" "$f modified $(mtime_h "$f"), $(grep -cvE '^\s*(#|$)' "$f") entries. Keys here grant root on every cluster node." "$f"
  done
  for f in /etc/pve/user.cfg /etc/pve/priv/shadow.cfg /etc/pve/priv/tfa.cfg /etc/pve/priv/token.cfg /etc/pve/domains.cfg; do
    [[ -f $f ]] && recent "$f" && finding "HIGH" "Impact" "Proxmox users, passwords, tokens or second factors changed" "$f modified $(mtime_h "$f"). Changes here can lock administrators out of the web interface or add attacker accounts and API tokens." "$f"
  done
  grep -E '^user:' /etc/pve/user.cfg 2>/dev/null | awk -F: '$3=="0"{print $2}' | while read -r pu; do
    finding "MEDIUM" "Impact" "Proxmox user disabled" "$pu is disabled in /etc/pve/user.cfg" "/etc/pve/user.cfg"; done
  grep -lE '^hookscript:' /etc/pve/nodes/*/qemu-server/*.conf /etc/pve/nodes/*/lxc/*.conf 2>/dev/null | while read -r f; do
    finding "HIGH" "Persistence" "Guest hook script configured" "$f: $(grep -E '^hookscript:' "$f"). Hook scripts run as root on the host at every guest start or stop." "$f"; done
  find /etc/pve/nodes/*/qemu-server /etc/pve/nodes/*/lxc -name '*.conf' -newermt "@$SINCE" 2>/dev/null | head -50 > "$RAW/guest-configs-changed.txt"
  [[ -s "$RAW/guest-configs-changed.txt" ]] && finding "MEDIUM" "Persistence" "Guest configurations changed during the window" "$(wc -l < "$RAW/guest-configs-changed.txt") file(s), e.g. $(head -5 "$RAW/guest-configs-changed.txt" | tr '\n' ' ')" "raw/guest-configs-changed.txt"
  for dd in /var/lib/vz/dump $(awk '/^dir:/{d=1} d&&/path /{print $2"/dump"; d=0}' /etc/pve/storage.cfg 2>/dev/null); do
    [[ -d $dd ]] && find "$dd" -maxdepth 1 -type f -newermt "@$SINCE" -name 'vzdump-*' 2>/dev/null
  done | sort -u | head -50 > "$RAW/recent-vzdump.txt"
  [[ -s "$RAW/recent-vzdump.txt" ]] && finding "MEDIUM" "Collection" "Guest backups created during the window" "$(wc -l < "$RAW/recent-vzdump.txt") backup file(s). Check them against scheduled jobs in /etc/pve/jobs.cfg; unscheduled backups can be copied out whole." "raw/recent-vzdump.txt"
fi

# -----------------------------------------------------------------------------
say "Hub export: logons, connections, processes and file dossiers"
mkdir -p "$RAW/hub" "$RAW/files"
HPY=$(command -v python3)
if [[ -n "$HPY" ]]; then
  cat > "$OUT/.hca_hub.py" <<'HCA_HUBPY'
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


# ---------------------------------------------------------------------------- HCAT v2 hub export (Linux)
# Read-only. Writes structured exports for HCAT Hub under raw/hub and file dossiers under raw/files.
# Never copies credential material. Samples (only with -s) are XOR-neutralised and size-capped.
import csv as _csv
import glob as _glob
import gzip as _gzip
import os as _os
import pwd as _pwd
import re as _re
import socket as _socket
import stat as _stat
import subprocess as _sp
import time as _time

OUT, DAYS, SAMPLES, VER, IOCDIR = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1", sys.argv[4], sys.argv[5]
RAW = _os.path.join(OUT, "raw")
HUB = _os.path.join(RAW, "hub")
FDIR = _os.path.join(RAW, "files")
for d in (HUB, FDIR):
    _os.makedirs(d, exist_ok=True)
NOW = _time.time()
SINCE = NOW - DAYS * 86400
SECRET = _re.compile(r"(/etc/(g?shadow|sudoers)|id_(rsa|dsa|ecdsa|ed25519)\b|\.pem$|\.key$|\.p12$|\.pfx$|\.kdbx$|credentials|\.env$|\.netrc$|\.pgpass$|kubeconfig|/\.kube/config|/\.aws/|/\.docker/config\.json|\.git-credentials|wallet|\.ovpn$)", re.I)
SKIP = _re.compile(r"^/(proc|sys|dev)/|^/etc/(passwd|group|hosts|hostname|environment|resolv\.conf|fstab|os-release|issue|motd|login\.defs|nsswitch\.conf|sudoers(\.d/.*)?)$|_history$|/authorized_keys2?$|/known_hosts$|\.(log|txt|csv|conf|cfg|ini|xml|json|yml|yaml|md|html?|service|socket|timer|target|mount)$")
HCADIR = _re.compile(r"/HCA_[^/]+_\d{8}T\d{6}Z(/|\.tar\.gz$)|/hcat_hub/|/samples/[0-9a-f]{64}\.bin$")
INTERP = _re.compile(r"/(python[\d.]*|perl[\d.]*|ruby[\d.]*|node|nodejs|java|php[\d.]*|bash|dash|sh|zsh|busybox|lua[\d.]*|pwsh)$")
EXECX = _re.compile(r"\.(sh|bash|py|pl|rb|php\d?|phtml|jsp|jspx|war|jar|so(\.\d+)*|ko|elf|bin|run|js|lua|exe|dll|ps1)$", _re.I)


def exec_like(p, st):
    if st.st_mode & 0o111 or EXECX.search(p):
        return True
    try:
        with open(p, "rb") as fh:
            h = fh.read(4)
        return h[:4] == b"\x7fELF" or h[:2] == b"#!"
    except OSError:
        return False


def owner_pkg(p):
    out = run(["dpkg", "-S", p], 20) if _os.path.exists("/usr/bin/dpkg") else run(["rpm", "-qf", p], 20) if _os.path.exists("/usr/bin/rpm") else ""
    out = out.strip().splitlines()[0] if out.strip() else ""
    if not out or "not owned" in out or "no path found" in out:
        return None
    return out.split(":")[0] if ":" in out else out


def iso(t):
    return _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(t)) if t else None


def run(cmd, timeout=60):
    try:
        return _sp.run(cmd, stdout=_sp.PIPE, stderr=_sp.DEVNULL, timeout=timeout).stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def wjsonl(name, rows):
    with open(_os.path.join(HUB, name), "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


# host.json
ips = sorted(set(_re.findall(r"inet6? ([0-9a-f.:]+)/", run(["ip", "-o", "addr"])) ) - {"127.0.0.1", "::1"})
osn = ""
try:
    osn = _re.search(r'PRETTY_NAME="?([^"\n]+)', open("/etc/os-release").read()).group(1)
except Exception:
    pass
host = _socket.gethostname()
roles = [r for r, p in (("web", "/etc/nginx"), ("web", "/etc/apache2"), ("web", "/etc/httpd"), ("database", "/etc/mysql"), ("database", "/var/lib/pgsql"),
                        ("database", "/etc/postgresql"), ("container host", "/var/lib/docker"), ("kubernetes node", "/etc/kubernetes")) if _os.path.exists(p)]
with open(_os.path.join(HUB, "host.json"), "w") as fh:
    json.dump({"hostname": host, "fqdn": _socket.getfqdn(), "ips": [i for i in ips if not i.startswith("fe80")], "os": osn, "kernel": _os.uname().release,
               "role": ", ".join(sorted(set(roles))), "collected": iso(NOW), "window_days": DAYS, "hca_version": VER}, fh)

# logons from sshd (journal with ISO time first, then auth log files)
ACC = _re.compile(r"Accepted (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
FAIL = _re.compile(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
logons, fails = [], {}
txt = run(["journalctl", "--no-pager", "-o", "short-iso", "--since", "-%dd" % DAYS, "_COMM=sshd"], 120) + run(["journalctl", "--no-pager", "-o", "short-iso", "--since", "-%dd" % DAYS, "_COMM=sshd-session"], 120)
src_lines = [ln for ln in txt.splitlines() if ACC.search(ln) or FAIL.search(ln)]
if not src_lines:
    for p in sorted(_glob.glob("/var/log/auth.log*") + _glob.glob("/var/log/secure*")):
        try:
            op = _gzip.open if p.endswith(".gz") else open
            with op(p, "rt", errors="replace") as fh:
                src_lines += fh.read().splitlines()
        except Exception:
            pass
year = _time.gmtime().tm_year
for ln in src_lines:
    m = ACC.search(ln) or FAIL.search(ln)
    if not m:
        continue
    ts = ln[:25].split(" ")[0] if ln[:4].isdigit() else " ".join(ln.split()[:3])
    if ACC.search(ln):
        logons.append({"ts": ts, "kind": "logon", "src_ip": m.group(3), "usr": m.group(2), "process": "sshd", "dst_port": 22, "detail": "ssh accepted %s" % m.group(1)})
    else:
        k = (m.group(2), m.group(3))
        f = fails.setdefault(k, {"src_ip": m.group(3), "usr": m.group(2), "n": 0, "ts": []})
        f["n"] += 1
        if len(f["ts"]) < 50:
            f["ts"].append(ts)
for f in fails.values():
    # each failure keeps its own time (capped at 50 per account and source) so the hub can measure the attempt rate
    for t in f["ts"]:
        logons.append({"ts": t, "kind": "logon_fail", "src_ip": f["src_ip"], "usr": f["usr"], "process": "sshd", "dst_port": 22, "detail": "ssh failed (%d in window)" % f["n"]})
wjsonl("logons.jsonl", logons[:50000])

# connections and processes (point in time)
conns = []
for ln in run(["ss", "-tunapH"]).splitlines():
    p = ln.split()
    if len(p) < 6 or p[1] not in ("ESTAB", "SYN-SENT"):
        continue
    la, ra = p[4].rsplit(":", 1), p[5].rsplit(":", 1)
    proc = _re.search(r'"([^"]+)",pid=(\d+)', ln)
    conns.append({"ts": iso(NOW), "kind": "net_conn", "src_ip": la[0].strip("[]"), "dst_ip": ra[0].strip("[]"), "dst_port": int(ra[1]) if ra[1].isdigit() else None,
                  "process": proc.group(1) if proc else None, "detail": "%s %s:%s -> %s:%s pid %s" % (p[0], la[0], la[1], ra[0], ra[1], proc.group(2) if proc else "?")})
if not conns:
    import struct as _struct
    def _hexip(h):
        if len(h) == 8:
            return _socket.inet_ntoa(_struct.pack("<I", int(h, 16)))
        return _socket.inet_ntop(_socket.AF_INET6, b"".join(_struct.pack("<I", int(h[i:i + 8], 16)) for i in range(0, 32, 8)))
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            for ln in open(f).read().splitlines()[1:]:
                p = ln.split()
                if p[3] not in ("01", "02"):
                    continue
                (la, lp), (ra, rp) = [x.split(":") for x in (p[1], p[2])]
                conns.append({"ts": iso(NOW), "kind": "net_conn", "src_ip": _hexip(la), "dst_ip": _hexip(ra), "dst_port": int(rp, 16), "process": None,
                              "detail": "tcp %s:%d -> %s:%d (from %s)" % (_hexip(la), int(lp, 16), _hexip(ra), int(rp, 16), f)})
        except Exception:
            pass
wjsonl("connections.jsonl", conns)
btime = 0
try:
    btime = int(_re.search(r"btime (\d+)", open("/proc/stat").read()).group(1))
    hz = _os.sysconf("SC_CLK_TCK")
except Exception:
    hz = 100
procs, running = [], {}
for pid in _os.listdir("/proc"):
    if not pid.isdigit():
        continue
    try:
        st = open("/proc/%s/stat" % pid).read()
        start = btime + int(st.rsplit(")", 1)[1].split()[19]) / hz
        exe = _os.readlink("/proc/%s/exe" % pid) if _os.path.exists("/proc/%s/exe" % pid) else ""
        cmd = open("/proc/%s/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        uid = _os.stat("/proc/%s" % pid).st_uid
        try:
            user = _pwd.getpwuid(uid).pw_name
        except KeyError:
            user = str(uid)
        exe_clean = exe.replace(" (deleted)", "")
        running.setdefault(exe_clean, []).append(start)
        procs.append({"ts": iso(start), "kind": "process", "usr": user, "process": exe, "detail": cmd[:500] + (" [binary deleted]" if exe.endswith("(deleted)") else "")})
    except Exception:
        continue
wjsonl("processes.jsonl", procs)

# ---------------------------------------------------------------------------- file dossiers
cands = []


def addc(p, why):
    p = p.strip().rstrip(",;:)'\"")
    if not p.startswith("/"):
        return
    p = _os.path.realpath(p)
    if SKIP.search(p) or p.startswith(OUT) or SECRET.search(p) or HCADIR.search(p):
        return
    if any(c[0] == p for c in cands):
        return
    try:
        st = _os.stat(p)
        if _stat.S_ISREG(st.st_mode) and exec_like(p, st):
            cands.append((p, why))
    except OSError:
        pass


PATHRX = _re.compile(r"(/(?:[\w.@+-]+/)*[\w.@+-]+)")
try:
    with open(_os.path.join(OUT, "findings.csv"), newline="", errors="replace") as fh:
        for r in _csv.reader(fh):
            if len(r) >= 4 and r[0] in ("HIGH", "MEDIUM"):
                for p in PATHRX.findall(r[3]):
                    addc(p, "%s finding: %s" % (r[0], r[2]))
except Exception:
    pass
for name, why in (("temp-executables.txt", "executable in temporary directory"), ("hidden-executables.txt", "hidden executable"), ("ioc-name-hits.txt", "IOC name match")):
    try:
        for ln in open(_os.path.join(RAW, name), errors="replace"):
            for p in PATHRX.findall(ln.split("|")[1] if "|" in ln else ln):
                addc(p, why)
    except Exception:
        pass
for exe in running:
    if exe and not INTERP.search(exe) and _re.match(r"^/(tmp|var/tmp|dev/shm|run/shm|home/[^/]+/\.|root/\.|opt/[^/]+/\.|usr/local/bin)", exe):
        addc(exe, "running from unusual location")
for p in (_glob.glob("/etc/cron.d/*") + _glob.glob("/var/spool/cron/*") + _glob.glob("/var/spool/cron/crontabs/*") + _glob.glob("/etc/systemd/system/*.service")):
    try:
        if _os.stat(p).st_mtime >= SINCE:
            addc(p, "persistence file changed within window")
            for t in PATHRX.findall(open(p, errors="replace").read()):
                addc(t, "target of persistence entry %s" % p)
    except Exception:
        pass
cands = cands[:200]

# execution evidence sources
audit = []
for p in sorted(_glob.glob("/var/log/audit/audit.log*")):
    try:
        with open(p, errors="replace") as fh:
            audit += [ln for ln in fh if "type=EXECVE" in ln or "type=SYSCALL" in ln and "exe=" in ln]
    except Exception:
        pass
hist = {}
for p in _glob.glob("/root/.*_history") + _glob.glob("/home/*/.*_history"):
    try:
        hist[p] = open(p, errors="replace").read()
    except Exception:
        pass
refs = {}
for p in (_glob.glob("/etc/cron*/*") + _glob.glob("/var/spool/cron/*") + _glob.glob("/var/spool/cron/crontabs/*") + _glob.glob("/etc/systemd/system/*") +
          _glob.glob("/etc/systemd/system/*/*") + _glob.glob("/etc/rc.local") + _glob.glob("/etc/profile.d/*") + _glob.glob("/etc/ld.so.preload")):
    try:
        if _os.path.isfile(p) and _os.path.getsize(p) < 1 << 20:
            refs[p] = open(p, errors="replace").read()
    except Exception:
        pass

SAMPLE_MAX, TOTAL_MAX = 20 << 20, 200 << 20
total = 0
if SAMPLES:
    _os.makedirs(_os.path.join(OUT, "samples"), exist_ok=True)
with open(_os.path.join(FDIR, "files.jsonl"), "w") as out:
    for p, why in cands:
        try:
            st = _os.stat(p)
            info = analyse_path(p)
        except Exception as ex:
            continue
        ev, times = [], []
        if p in running:
            ev.append("running now (%d process(es))" % len(running[p]))
            times += running[p]
        a = [ln for ln in audit if p in ln]
        for ln in a:
            m = _re.search(r"audit\((\d+)\.", ln)
            if m:
                times.append(int(m.group(1)))
        if a:
            ev.append("auditd: %d records" % len(a))
        hh = [h for h, t in hist.items() if p in t or _os.path.basename(p) in t.split()]
        if hh:
            ev.append("named in shell history: " + ", ".join(hh[:3]))
        rr = [r for r, t in refs.items() if p in t]
        if rr:
            ev.append("referenced by: " + ", ".join(rr[:4]))
        if st.st_atime > st.st_mtime + 1 and st.st_atime >= SINCE:
            ev.append("last access %s (atime; may reflect reads, not runs)" % iso(st.st_atime))
        bt = None
        try:
            bt = getattr(st, "st_birthtime", None) or None
        except Exception:
            pass
        rec = dict(info)
        pkg = None if _re.match(r"^/(tmp|var/tmp|dev/shm|run)/", p) else owner_pkg(p)
        if INTERP.search(p) and not _re.match(r"^/(tmp|var/tmp|dev/shm|run)/", p):
            rec["interpreter"] = True
            if rec.get("confidence") in ("high", "medium"):
                rec["reasoning"] = "Script interpreter or shell: its strings match many rules by design. %s" % rec.get("reasoning", "")
                rec["confidence"] = "low"
        if pkg:
            rec["packaged"] = pkg
            ev.append("installed by package %s" % pkg)
            if rec.get("confidence") in ("high", "medium") and "IOC" not in why:
                rec["reasoning"] = "Owned by package %s, so its capabilities are expected unless package verification failed. %s" % (pkg, rec.get("reasoning", ""))
                rec["confidence"] = "low"
        rec.update({"path": p, "size": st.st_size, "modified": iso(st.st_mtime), "changed": iso(st.st_ctime), "accessed": iso(st.st_atime),
                    "created": iso(bt) if bt else iso(min(st.st_mtime, st.st_ctime)), "first_exec": iso(min(times)) if times else None,
                    "last_exec": iso(max(times)) if times else None, "exec_count": len(a) or (len(running.get(p, [])) or None), "exec_evidence": ev,
                    "owner": st.st_uid, "mode": oct(st.st_mode & 0o7777), "reason": why})
        if SAMPLES and not pkg and not SECRET.search(p) and st.st_size <= SAMPLE_MAX and total + st.st_size <= TOTAL_MAX and (
                rec.get("confidence") in ("high", "medium") or "IOC" in why or "temporary" in why or "persistence" in why):
            try:
                with open(p, "rb") as fh:
                    d = fh.read()
                with open(_os.path.join(OUT, "samples", rec["sha256"] + ".bin"), "wb") as fh:
                    fh.write(b"HCATSMP1" + bytes(x ^ 0x5A for x in d))
                total += len(d)
                rec["sample"] = True
            except Exception:
                pass
        out.write(json.dumps(rec) + "\n")
print("hub export: %d logons, %d connections, %d processes, %d file dossiers, %d MB samples" % (len(logons), len(conns), len(procs), len(cands), total >> 20))

HCA_HUBPY
  TO 1800 nice -n 19 "$HPY" "$OUT/.hca_hub.py" "$OUT" "$DAYS" "$SAMPLES" "$VERSION" "$IOCDIR" >> "$RAW/hub/export.log" 2>&1 || say "   hub export finished with errors (see raw/hub/export.log)"
  rm -f "$OUT/.hca_hub.py"
  [[ $SAMPLES -eq 1 ]] && say "   neutralised samples (XOR 0x5A, header HCATSMP1) written to samples/; do not open them on a workstation"
else
  # Minimal export without Python
  printf '{"hostname":"%s","ips":[%s],"os":"%s","collected":"%s","hca_version":"%s"}\n' "$HOST" \
    "$(ip -o -4 addr 2>/dev/null | awk '{split($4,a,"/"); if (a[1]!="127.0.0.1") printf "%s\"%s\"", (n++?",":""), a[1]}')" \
    "$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}" | tr -d '"\\')" "$(date -u +%FT%TZ)" "$VERSION" > "$RAW/hub/host.json"
  say "   python3 not found: only host.json exported (file dossiers need python3)"
fi

# -----------------------------------------------------------------------------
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
say "Send to your incident handler: $OUT.tar.gz  (sha256 $(sha256sum "$OUT.tar.gz" 2>/dev/null | cut -d' ' -f1))"
if [[ -n "$UPURL" ]]; then
  say "Uploading $(basename "$OUT").tar.gz to HCAT Hub"
  if HAVE curl; then
    printf 'header = "Authorization: Bearer %s"\n' "$UPTOKEN" | curl -sS --fail $([[ "$UPINSECURE" == "1" ]] && echo -k) -K - -o /dev/null --data-binary @"$OUT.tar.gz" "$UPURL?name=$(basename "$OUT").tar.gz" 2>&3 && say "   uploaded" || say "   upload failed: copy the archive to the hub by hand"
  elif HAVE wget; then
    wget -q $([[ "$UPINSECURE" == "1" ]] && echo --no-check-certificate) --header="Authorization: Bearer $UPTOKEN" --post-file="$OUT.tar.gz" -O /dev/null "$UPURL?name=$(basename "$OUT").tar.gz" >&3 2>&3 && say "   uploaded" || say "   upload failed: copy the archive to the hub by hand"
  else
    say "   neither curl nor wget found: copy the archive to the hub by hand"
  fi
fi
