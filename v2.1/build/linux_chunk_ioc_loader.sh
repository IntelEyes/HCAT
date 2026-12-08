
# -----------------------------------------------------------------------------
# Indicator set: embedded defaults plus optional customer or CIRT file (-i)
IOCDIR="$OUT/.ioc"; mkdir -p "$IOCDIR"
cat > "$IOCDIR/iocs.csv" <<'HCA_IOCS'
@@IOCS@@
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
