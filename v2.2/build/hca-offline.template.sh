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
TOOL_RE='@@TOOL_RE@@'
CMD_RE='@@CMD_RE@@'
HIST_RE='@@HIST_RE@@'
SUSP_RE='@@SUSP_RE@@'
@@IOC_LOADER@@
# Copies of HCAT on the examined disk are excluded too
find "$ROOT/tmp" "$ROOT/var/tmp" "$ROOT/root" "$ROOT/home" "$ROOT/opt" "$ROOT/srv" "$ROOT/Users" "$ROOT/Temp" -xdev -maxdepth 7 -type f \
  \( -name hca-iocs.csv -o -name hcat-hub.py -o -name hca-linux.sh -o -name hca-windows.ps1 -o -name case.db \) 2>/dev/null |
  while read -r f; do head -c 8192 "$f" | grep -qaE 'Host Compromise Assessment|HCAT|^type,value,severity,description|SQLite' && hcat_root "$f"; done | sort -u >> "$RAW/excluded-hcat-copies.txt"
while read -r d; do [[ -n "$d" ]] && HCA_EXCL_RE+="|^$(printf '%s' "$d" | sed 's/[][\.*^$+?(){}|/]/\\&/g')/"; done < <(grep "^$ROOT" "$RAW/excluded-hcat-copies.txt")
HCA_OUT_RE="$HCA_EXCL_RE"
PY=$(command -v python3 || command -v python)
cat > "$OUT/.hca_offline.py" <<'HCA_OFFPY'
@@OFFPY@@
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
@@REPORT@@
say "Done. Verdict: $VERDICT (HIGH $H, MEDIUM $M, LOW $L)"
say "Report: $OUT/report.pdf and $OUT/report.html"
say "Archive: $OUT.tar.gz  (sha256 $(sha256sum "$OUT.tar.gz" 2>/dev/null | cut -d' ' -f1))"
if [[ -n "$UPURL" ]] && [[ -n "${HCA_UPLOAD_TOKEN:-}" ]] && HAVE curl; then
  printf 'header = "Authorization: Bearer %s"\n' "$HCA_UPLOAD_TOKEN" | curl -sS --fail -K - -o /dev/null --data-binary @"$OUT.tar.gz" "$UPURL?name=$(basename "$OUT").tar.gz" 2>&3 && say "   uploaded to HCAT Hub" || say "   upload failed: copy the archive by hand"
fi
