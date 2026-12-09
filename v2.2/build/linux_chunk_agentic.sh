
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
