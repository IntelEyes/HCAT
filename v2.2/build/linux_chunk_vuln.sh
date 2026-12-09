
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
