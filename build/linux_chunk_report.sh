cp "$F" "$RAW/findings-base.csv"
cp "$IOCDIR/iocs.csv" "$RAW/iocs-used.csv" 2>/dev/null
H=$(grep -c '^"HIGH"' "$F"); M=$(grep -c '^"MEDIUM"' "$F"); L=$(grep -c '^"LOW"' "$F"); I=$(grep -c '^"INFO"' "$F")
NIOC=$(grep -c '"Known IOC' "$F")
VERDICT="No strong indicators of compromise found"; [[ $M -gt 0 ]] && VERDICT="Suspicious activity: analyst review required"
[[ $H -gt 0 ]] && VERDICT="Compromise indicators found: treat as an active incident"
[[ $NIOC -gt 0 ]] && VERDICT="Known attacker indicators found: treat as compromised"

PY=$(command -v python3 || command -v python || command -v python2)
cat > "$OUT/.hca_report.py" <<'HCA_PY'
@@REPORTPY@@
HCA_PY
if [[ -n "$PY" ]] && "$PY" "$OUT/.hca_report.py" "$OUT" "$VERSION" >/dev/null 2>>"$OUT/hca-errors.log"; then
  say "   report.pdf, report.html, findings.csv and timeline.csv written"
else
  # Fallback without Python: plain text and HTML only
  say "   Python not available: writing HTML and text reports only (no PDF)"
  {
    echo "HOST COMPROMISE ASSESSMENT  v$VERSION"; echo "Host: $HOST   Run (UTC): $TS   Window: $DAYS days   Root: $IS_ROOT"
    echo "Verdict: $VERDICT"; echo "Findings: HIGH $H  MEDIUM $M  LOW $L  INFO $I  (IOC matches $NIOC)"; echo
    for s in HIGH MEDIUM LOW INFO; do grep "^\"$s\"" "$F"; done
  } > "$OUT/report.txt"
  {
    echo "<!DOCTYPE html><html><head><meta charset='utf-8'><title>HCA $HOST</title><style>body{font-family:Arial;margin:24px}td,th{border:1px solid #ccc;padding:5px;vertical-align:top}table{border-collapse:collapse;width:100%;font-size:13px}</style></head><body>"
    echo "<h1>Host Compromise Assessment: $HOST</h1><p>$TS UTC, window $DAYS days</p><h2>$VERDICT</h2><p>HIGH $H, MEDIUM $M, LOW $L, INFO $I</p><table><tr><th>Severity</th><th>Category</th><th>Check</th><th>Detail</th><th>Evidence</th></tr>"
    for s in HIGH MEDIUM LOW INFO; do grep "^\"$s\"" "$F" | sed -e 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' -e 's/^"//; s/"$//; s/","/<\/td><td>/g; s/^/<tr><td>/; s/$/<\/td><\/tr>/'; done
    echo "</table></body></html>"
  } > "$OUT/report.html"
fi
rm -f "$OUT/.hca_report.py"; rm -rf "$IOCDIR"
( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | xargs -0 sha256sum > SHA256SUMS ) 2>/dev/null
tar -czf "$OUT.tar.gz" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null
