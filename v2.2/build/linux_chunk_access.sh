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
