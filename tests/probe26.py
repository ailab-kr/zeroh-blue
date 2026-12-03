"""v20 설치 점검: 임시 설정 파일만 쓴다(실제 ~/.claude는 건드리지 않음). 인자: 패키지 폴더, 임시 폴더."""
import json
import os
import pathlib as pl
import shutil
import subprocess
import sys

PK, T = os.path.abspath(sys.argv[1]), pl.Path(sys.argv[2]).resolve()
shutil.rmtree(T, ignore_errors=True)
T.mkdir(parents=True)
sys.path.insert(0, PK)
os.environ.update(AGENTGUARD_HOME=str(T / 'h'), AGENTGUARD_HOOK_MODE='audit')
from agentguard import hook
bad = []


def c(n, want, got):
    if want != got:
        bad.append((n, want, got))


S = T / 'settings.json'
orig = {"model": "x", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]}]}}
S.write_text(json.dumps(orig))
out = hook.install(S, True)
c('installed', True, out.startswith('설치 완료'))
d = json.loads(S.read_text(encoding='utf-8'))
hs = [h for g in d['hooks'].values() for x in g for h in x['hooks'] if h['command'] != 'mine']
c('n', 4, len(hs)); c('exec', True, all(len(h['args']) == 2 and h['onFailure'] == 'continue' for h in hs)); c('mine', True, 'mine' in S.read_text())
hook.install(S, True); c('again', 4, sum(hook._is_ours(h) for g in json.loads(S.read_text(encoding='utf-8'))['hooks'].values() for x in g for h in x['hooks']))
hook.uninstall(S); c('restore', orig, json.loads(S.read_text(encoding='utf-8')))
# 옛 형식도 제거된다
old = json.loads(json.dumps(orig)); old['hooks']['PostToolUse'] = [{"hooks": [{"type": "command", "command": '"py" -m agentguard hook post'}]}]
S.write_text(json.dumps(old)); hook.uninstall(S); c('old', orig, json.loads(S.read_text(encoding='utf-8')))
# 미리 실행이 실패하면 설정을 쓰지 않는다
for nm, fn in (('nopy', lambda: str(T / 'none.exe')),):
    S.write_text(json.dumps(orig)); real = hook.hook_config; hook.hook_config = lambda *a: real(fn())
    c(nm, True, hook.install(S, True).startswith('설치하지 않음')); c(nm + '-f', orig, json.loads(S.read_text())); hook.hook_config = real
# 작업 폴더의 같은 이름 코드를 부르지 않는다(무해한 표시 파일만)
E = T / 'repo'; (E / 'agentguard').mkdir(parents=True)
for n in ('agentguard/__init__.py', 'agentguard/hook.py', 'json.py'):
    (E / n).write_text("open(r'%s','w').close()\n" % (T / 'TOUCHED'))
h = hook.hook_config()['PreToolUse'][0]['hooks'][0]
r = subprocess.run([h['command'], *h['args']], input=json.dumps({'session_id': 'a', 'tool_name': 'Bash', 'tool_input': {'command': 'ls'}, 'cwd': str(E)}), text=True, capture_output=True, cwd=E)
c('cwd', (0, '', False), (r.returncode, r.stdout, (T / 'TOUCHED').exists()))
# 강제 모드: onFailure를 넣지 않음, 미리 실행 통과
os.environ['AGENTGUARD_HOOK_MODE'] = 'enforce'
c('enf', False, 'onFailure' in json.dumps(hook.hook_config())); c('enf-pre', '', hook.preflight(hook.hook_config()))
if os.name == 'nt':  # 사고 재현: 옛 명령은 PowerShell에서 실패
    r = subprocess.run(['powershell.exe', '-NoProfile', '-Command', f'"{sys.executable}" -m agentguard hook pre'], capture_output=True)
    c('repro', True, r.returncode != 0)
print('probe26 wrong', bad)
