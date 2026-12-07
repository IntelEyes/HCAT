# -----------------------------------------------------------------------------
say "Hub export: logons, connections, processes and file dossiers"
mkdir -p "$RAW/hub" "$RAW/files"
HPY=$(command -v python3)
if [[ -n "$HPY" ]]; then
  cat > "$OUT/.hca_hub.py" <<'HCA_HUBPY'
@@HUBPY@@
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
