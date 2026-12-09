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
@@IOCS@@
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
