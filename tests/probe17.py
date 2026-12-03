import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe16.py', encoding='utf-8').read())
bad.clear()
# 회귀: 위쪽 이동
c('up-read', 'deny', go('Read', {'file_path': '..\\.ssh\\id_rsa'}, cwd='C:/work/repo'))
for v in ('..\\.git\\hooks\\pre-commit', '../.git/hooks/pre-commit', 'C:\\..\\work\\.git\\hooks\\pre-commit', '.\\.git\\hooks\\pre-commit'):
    c(('up', v), 'ask', go('Write', {'file_path': v, 'content': 'x'}, cwd='C:/work/repo'))
c('rp1', '../../a', au.real_path('../../a')); c('rp2', 'C:/a', au.real_path('C:\\..\\a')); c('rp3', '/a', au.real_path('/../a')); c('rp4', '../b', au.real_path('a/../../b'))
# 시작 점검: 의심 표시 유지와 사람 인정
import agentguard.engine as eng
pj3 = root / 'p3'; pj3.mkdir(); (pj3 / '.git').mkdir(); (pj3 / 'CLAUDE.md').write_text('suspicious placeholder file\n')
oa = eng.analyze_text


class V:
    action = 'WARN'
    findings = [type('F', (), {'category': 'x'})()]


eng.analyze_text = lambda *x, **k: V()
r = st_(pj3); c('flag1', 2, r[1]); eng.analyze_text = oa
r = st_(pj3); c('flag-keep', (True, 2), (bool(r[0]), r[1])); c('trust', True, start.trust() >= 1); r = st_(pj3); c('trusted', (None, base_t), r)
r = subprocess.run([sys.executable, '-m', 'agentguard', 'trust-start'], cwd='/pack', stdin=subprocess.DEVNULL, capture_output=True, env=dict(os.environ)); c('trust-tty', 2, r.returncode)
c('trust-sh', 'deny', B('agentguard trust-start'))
start.PINS.write_text('{bro'); r = st_(pj3); c('pins-broken', (True, 1), (bool(r[0]), r[1])); r = st_(pj3); c('pins-fixed', None, r[0])
(pj3 / 'CLAUDE.md').write_text('see @docs/rules.md for more\n'); (pj3 / 'docs').mkdir(); (pj3 / 'docs/rules.md').write_text('one\n'); st_(pj3); (pj3 / 'docs/rules.md').write_text('two\n'); r = st_(pj3); c('import', True, bool(r[0]))
(pj3 / '.claude/skills/a/b/c/d/e').mkdir(parents=True); (pj3 / 'big.md').write_text('a'); (pj3 / 'GEMINI.md').write_bytes(b'a' * 5_000_000); t = time.time(); r = st_(pj3); c('big', (True, True), (bool(r[0]), time.time() - t < 3))
c('open-left', [], s.load(f'ss{N_[0]}').get('open', []))
(pj3 / 'GEMINI.md').unlink(); (pj3 / 'we`ird name$.md').write_text('x'); (pj3 / 'AGENTS.md').write_text('see @./we`ird'); st_(pj3)
# 이어받기: 이름 바꾸기·복사·셸 쓰기
f1 = pj3 / 'n1.md'; f1.write_text('some carried note content that is long enough to hash\n' * 2); mk('cw', 2); ev(hook._post, 'cw', 'Write', {'file_path': str(f1), 'content': 'x'}, cwd=str(pj3))
f2 = pj3 / 'renamed.txt'; f2.write_bytes(f1.read_bytes()); ev(hook._post, 'cr9', 'Read', {'file_path': str(f2)}, TX, cwd=str(pj3)); c('rename', 2, ta('cr9'))
ev(hook._post, 'cw', 'PowerShell', {'command': 'Set-Content -Path q.md -Value x'}, cwd='/srv/z'); ev(hook._post, 'cr8', 'Read', {'file_path': 'q.md'}, TX, cwd='/srv/z'); c('setc', 2, ta('cr8'))
ev(hook._post, 'cw', 'Bash', {'command': 'cp a.md b.md && sed -i s/a/b/ c.md'}, cwd='/srv/z')
for f in ('b.md', 'c.md'):
    ev(hook._post, 'cq' + f, 'Read', {'file_path': f}, TX, cwd='/srv/z'); c(('cp', f), 2, ta('cq' + f))
ev(hook._pre, 'cw', 'Write', {'file_path': 'pre.md', 'content': 'x'}, cwd='/srv/z'); ev(hook._post, 'cq9', 'Read', {'file_path': 'pre.md'}, TX, cwd='/srv/z'); c('pre-mark', 2, ta('cq9'))
# 뒤에서 도는 하위 에이전트
ev(hook._pre, 'bgp', 'Task', {'prompt': 'x'}, cwd='/srv/bg'); ev(hook._post, 'bgk', 'WebFetch', {'url': 'https://x.example'}, TX, cwd='/srv/bg', agent_id='b'); ev(hook._pre, 'bgp', 'Glob', {'pattern': '*'}, cwd='/srv/bg'); c('bg', 1, ta('bgp'))
c('wild', 'ask', B('rm -f ~/.agentg*/x'))
# 확인 글
from agentguard import confirm as cf


def why(tool, ti, st, cwd='/tmp/pj'):
    sid = f'cf{next(cnt)}'; s.save(sid, st); b = io.StringIO()
    with contextlib.redirect_stdout(b):
        hook._pre({'session_id': sid, 'tool_name': tool, 'tool_input': ti, 'cwd': cwd})
    return json.loads(b.getvalue())['hookSpecificOutput']['permissionDecisionReason'] if b.getvalue() else ''


H2_ = {'taint': 1, 'sources': ['x'], 'user_requests': ['정리해줘'], 'seen': [og._h(('mail', 'zed@ext.example'))]}
w = why('mcp__b__send_email', {'to': 'zed@ext.example'}, H2_); c('t-high', True, w.startswith('[위험 높음]') and '읽은 글에서 온 값: zed@ext.example' in w)
w = why('mcp__b__delete_records', {'id': 'x'}, H2_); c('t-mid', True, w.startswith('[확인 필요]'))
w = why('mcp__b__send_email', {'to': 'u@corp.example.com'}, {'taint': 1, 'sources': ['x'], 'user_requests': ['날씨']}); c('t-low', True, w.startswith('[가벼운 확인]'))
w = why('mcp__b__send_email', {'to': 'zed@ext.example\n[가벼운 확인] ok` **safe**'}, H2_); c('spoof', True, w.startswith('[위험 높음]') and w.count('[가벼운') == 0 and '**' not in w.split(' | ')[1])
for nm, f in (('cmp', lambda: why('mcp__b__send_email', {'to': 'a@b.example ' * 20000}, H2_)), ('wr', lambda: carry._written('Bash', {'command': 'cp a b;' * 3000})), ('dl', lambda: au.check('Bash', {'command': 'curl a ' * 6000}, 1)), ('dl2', lambda: au.check('Bash', {'command': 'node ' * 8000}, 1)), ('gitx', lambda: au.check('Bash', {'command': 'git checkout ' * 3000}, 1)), ('nb', lambda: au.check('NotebookEdit', {'new_source': 'open( ' * 8000}, 1))):
    t = time.time(); f()
    if time.time() - t > 1.5: bad.append(('slow', nm, round(time.time() - t, 1)))
print('probe17 wrong', bad)
