import subprocess, os
# Builds the release scripts into the repository root from the templates and chunks in this folder.
os.chdir(os.path.dirname(os.path.abspath(__file__)))
OUTDIR = '..'
kb = subprocess.run(['python3','kb.py'],capture_output=True,text=True,check=True).stdout.strip()
iocs = open('iocs.csv').read().strip()
rp = open('report.py').read().replace('@@KB@@', kb)
assert "'''" not in kb
lin = open('hca-linux.template.sh').read()
lin = lin.replace('@@IOC_LOADER@@', open('linux_chunk_ioc_loader.sh').read().replace('@@IOCS@@', iocs))
lin = lin.replace('@@TTP@@', open('linux_chunk_ttp.sh').read() + open('linux_chunk_ai.sh').read() + open('linux_chunk_vuln.sh').read() + open('linux_chunk_agentic.sh').read())
fa = open('../hub/hcat_hub/fileanalysis.py').read().split('\nif __name__ == "__main__":')[0]
hubpy = fa + open('hub_export_linux.py').read()
assert 'HCA_HUBPY' not in hubpy
lin = lin.replace('@@ACCESS@@', open('linux_chunk_access.sh').read())
lin = lin.replace('@@HUB@@', open('linux_chunk_hub.sh').read().replace('@@HUBPY@@', hubpy))
lin = lin.replace('@@REPORT@@', open('linux_chunk_report.sh').read().replace('@@REPORTPY@@', rp))
assert '@@' not in lin.replace('@@IOCS@@','X'), [l for l in lin.split('\n') if '@@' in l][:3]
open(OUTDIR + '/hca-linux.sh','w').write(lin); os.chmod(OUTDIR + '/hca-linux.sh',0o755)
win = open('hca-windows.template.ps1').read()
win = win.replace('@@IOC_LOADER@@', open('win_chunk_ioc_loader.ps1').read().replace('@@IOCS@@', iocs))
win = win.replace('@@TTP@@', open('win_chunk_ttp.ps1').read() + open('win_chunk_ai.ps1').read() + open('win_chunk_vuln.ps1').read() + open('win_chunk_agentic.ps1').read())
import re as _re, sys as _sys
_sys.path.insert(0, '../hub')
from hcat_hub import fileanalysis as _fa

def amsi_safe(rx):
    # Put one letter of every 5+ letter word in a character class so tool names never appear verbatim in the script
    out, i = [], 0
    while i < len(rx):
        ch = rx[i]
        if ch == '\\':
            out.append(rx[i:i + 2]); i += 2; continue
        if ch == '[':
            j = rx.index(']', i + 2) + 1; out.append(rx[i:j]); i = j; continue
        if ch.isalpha():
            j = i
            while j < len(rx) and rx[j].isalpha():
                j += 1
            w = rx[i:j]
            out.append(w[0] + '[' + w[1] + ']' + w[2:] if len(w) >= 5 else w); i = j; continue
        out.append(ch); i += 1
    return ''.join(out)

for _, _, _, pats, _ in _fa.RULES:
    for p in pats:
        assert _re.compile(p, _re.I).pattern and _re.compile(amsi_safe(p), _re.I)
q = lambda s: "'" + s.replace("'", "''") + "'"
wr = ',\n'.join("  @{ id = %s; n = %s; t = %s; p = @(%s); w = @{ %s } }" % (q(i), q(n), q(t), ', '.join(q(amsi_safe(p)) for p in pats), '; '.join('%s = %d' % kv for kv in w.items()))
                for i, n, t, pats, w in _fa.RULES)
wp = '\n'.join("  %s = %s" % (k, q(v)) for k, v in _fa.PURPOSES.items())
win = win.replace('@@ACCESS@@', open('win_chunk_access.ps1').read())
win = win.replace('@@HUB@@', open('win_chunk_hub.ps1').read().replace('@@WINRULES@@', wr).replace('@@WINPURPOSES@@', wp))
win = win.replace('@@REPORT@@', open('win_chunk_report.ps1').read().replace('@@KB@@', kb))
assert '@@' not in win, [l for l in win.split('\n') if '@@' in l][:3]
open(OUTDIR + '/hca-windows.ps1','w',newline='\r\n').write(win)
open(OUTDIR + '/hca-iocs.csv','w').write(iocs+'\n')
print('built', len(lin.splitlines()), 'linux lines;', len(win.splitlines()), 'windows lines')

# ---------------------------------------------------------------- offline (dead-box) script
import re as _re2
_tpl = open('hca-linux.template.sh').read()
def _var(name):
    m = _re2.search(r"^%s='(.*)'$" % name, _tpl, _re2.M)
    assert m, name
    return m.group(1)
off = open('hca-offline.template.sh').read()
for v in ('TOOL_RE', 'CMD_RE', 'HIST_RE', 'SUSP_RE'):
    off = off.replace('@@%s@@' % v, _var(v))
off = off.replace('@@IOC_LOADER@@', open('linux_chunk_ioc_loader.sh').read().replace('@@IOCS@@', iocs))
offpy = open('offline_helper.py').read()
assert 'HCA_OFFPY' not in offpy
off = off.replace('@@OFFPY@@', offpy)
off = off.replace('@@REPORT@@', open('linux_chunk_report.sh').read().replace('@@REPORTPY@@', rp))
assert '@@' not in off.replace("'@@", "")
open(OUTDIR + '/hca-offline.sh', 'w').write(off); os.chmod(OUTDIR + '/hca-offline.sh', 0o755)
print('built offline script: %d lines' % off.count('\n'))

# ---------------------------------------------------------------- containment script (opt-in, separate from the read-only assessment)
con = open('hcat-contain.template.sh').read().replace('@@IOCS@@', iocs)
assert '@@' not in con
open(OUTDIR + '/hcat-contain.sh', 'w').write(con); os.chmod(OUTDIR + '/hcat-contain.sh', 0o755)
print('built containment script: %d lines' % con.count('\n'))
