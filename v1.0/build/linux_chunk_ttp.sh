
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
done | head -2000 | while read -r f; do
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
    grep -aiE -f "$IOCDIR/name.re" | grep -vF "$OUT" | sort -u | head -3000 > "$RAW/ioc-name-hits.txt"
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
  xargs -a "$RAW/sweep-dirs.txt" -I{} sh -c 'find "{}" -xdev -type f -size -20M 2>/dev/null' | grep -vF "$OUT" | sort -u | head -200000 > "$RAW/.strfiles"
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
