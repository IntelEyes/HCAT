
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
[[ -f "$RAW/.strfiles" ]] || { xargs -a "$RAW/sweep-dirs.txt" -I{} sh -c 'find "{}" -xdev -type f -size -5M 2>/dev/null' | grep -vF "$OUT" | sort -u | head -200000 > "$RAW/.strfiles"; }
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
done | grep -iE '/[^/]*(_proof|proof_|_marker|marker\.txt|_poc[_.]|_probe|_loot|loot_|_harvest|harvest_|_ev_|_pwned|_owned|privesc)[^/]*$' | grep -vF "$OUT" | sort -u | head -100 > "$RAW/operator-proof-files.txt"
if [[ -s "$RAW/operator-proof-files.txt" ]]; then
  finding "HIGH" "Collection" "Operator proof, marker or loot files" "$(wc -l < "$RAW/operator-proof-files.txt") files named as exploitation proof or loot, e.g. $(head -4 "$RAW/operator-proof-files.txt" | tr '\n' ' '). Automated and AI-driven operators record evidence of each step this way." "raw/operator-proof-files.txt"
  while read -r f; do tl "$(ftime "$f")" "filesystem" "Proof/marker/loot file" "$f"; done < <(head -50 "$RAW/operator-proof-files.txt")
fi
