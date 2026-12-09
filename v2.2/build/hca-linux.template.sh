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
@@IOC_LOADER@@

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
@@TTP@@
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

@@ACCESS@@
@@HUB@@
# -----------------------------------------------------------------------------
@@REPORT@@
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
