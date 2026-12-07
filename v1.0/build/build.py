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
lin = lin.replace('@@TTP@@', open('linux_chunk_ttp.sh').read() + open('linux_chunk_ai.sh').read() + open('linux_chunk_vuln.sh').read())
lin = lin.replace('@@REPORT@@', open('linux_chunk_report.sh').read().replace('@@REPORTPY@@', rp))
assert '@@' not in lin.replace('@@IOCS@@','X'), [l for l in lin.split('\n') if '@@' in l][:3]
open(OUTDIR + '/hca-linux.sh','w').write(lin); os.chmod(OUTDIR + '/hca-linux.sh',0o755)
win = open('hca-windows.template.ps1').read()
win = win.replace('@@IOC_LOADER@@', open('win_chunk_ioc_loader.ps1').read().replace('@@IOCS@@', iocs))
win = win.replace('@@TTP@@', open('win_chunk_ttp.ps1').read() + open('win_chunk_ai.ps1').read() + open('win_chunk_vuln.ps1').read())
win = win.replace('@@REPORT@@', open('win_chunk_report.ps1').read().replace('@@KB@@', kb))
assert '@@' not in win, [l for l in win.split('\n') if '@@' in l][:3]
open(OUTDIR + '/hca-windows.ps1','w',newline='\r\n').write(win)
open(OUTDIR + '/hca-iocs.csv','w').write(iocs+'\n')
print('built', len(lin.splitlines()), 'linux lines;', len(win.splitlines()), 'windows lines')
