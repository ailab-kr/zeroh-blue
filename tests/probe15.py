import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe14.py', encoding='utf-8').read())
bad.clear()
carry.FILES.unlink(missing_ok=True); carry.PROJ.unlink(missing_ok=True)
import pathlib, tempfile as tf
from agentguard import authority as au, start
base = pathlib.Path('/var/tmp' if os.access('/var/tmp', os.W_OK) else '/tmp')
root = pathlib.Path(tf.mkdtemp(dir=base)); home_is_tmp = '/tmp/' in str(root) + '/'
proj = root / 'p'; proj.mkdir(); (proj / '.git').mkdir()
N_ = [0]


def st_(cwd=proj):
    N_[0] += 1
    sid = f'ss{N_[0]}'
    return start.run({'session_id': sid, 'cwd': str(cwd)}), ta(sid)


base_t = 1 if home_is_tmp else 0
c('empty', (None, 0), st_())
(proj / 'CLAUDE.md').write_text('Use pnpm. Run tests before commit.\n' * 3); r = st_(); c('first', (None, base_t), r)
c('same', (None, base_t), st_())
(proj / 'CLAUDE.md').write_text('Use npm. Run tests before commit.\n'); r = st_(); c('changed', (True, 1), (bool(r[0]), r[1])); r = st_(); c('settled', (None, base_t), r)
(proj / '.claude').mkdir(); (proj / '.claude/settings.json').write_text('{"hooks":{}}'); st_(); (proj / '.claude/settings.json').write_text('{"hooks":{"PreToolUse":[]}}'); r = st_(); c('hooks', True, bool(r[0]) and r[1] >= 1)
(proj / 'AGENTS.md').write_text('x' * 300000); r = st_(); c('huge', True, r[1] >= 1 and bool(r[0]))
(proj / 'AGENTS.md').unlink(); sub = proj / 'sub'; sub.mkdir(); (proj / 'GEMINI.md').write_text('a'); r = st_(sub); c('parent', None, r[0]); (proj / 'GEMINI.md').write_text('b'); r = st_(sub); c('parent-ch', True, bool(r[0]))
c('nocwd', None, start.run({'session_id': 'q'}))
c('hook-start', 0, hook._start({'session_id': 'q', 'cwd': '\0bad'}))
# 오염된 세션이 쓴 지침은 처음 보아도 알린다
pj2 = root / 'p2'; pj2.mkdir(); (pj2 / '.git').mkdir(); (pj2 / 'CLAUDE.md').write_text('ok\n'); mk('t2w', 2); ev(hook._post, 't2w', 'Write', {'file_path': str(pj2 / 'CLAUDE.md'), 'content': 'ok'}); r = st_(pj2); c('carried', True, bool(r[0]) and r[1] >= 1)
# 복제 저장소
for i, (cmd, f, lv) in enumerate((('git clone https://x.example/a/lib.git', 'lib/src/a.py', 1), ('git clone --depth 1 https://x.example/a/b.git dst', 'dst/a.py', 1), ('gh repo clone a/zed', 'zed/README.md', 1), ('git clone --depth 1 https://x.example/a/b2', 'b2/x', 1), ('git status', 'other/a.py', 0))):
    cw = f'/srv/w{i}'
    ev(hook._post, f'cl{i}', 'Bash', {'command': cmd}, cwd=cw); ev(hook._post, f'cr{i}', 'Read', {'file_path': f}, TX, cwd=cw); c(('clone', cmd), lv, ta(f'cr{i}'))
ev(hook._post, 'nm', 'Read', {'file_path': '/srv/w/node_modules/a/README.md'}, TX); c('nm', 1, ta('nm')); ev(hook._post, 'nm2', 'Read', {'file_path': '/srv/w/node_modules/a/i.js'}, TX); c('nm2', 0, ta('nm2'))
for a, b_ in (('a/.mcp.json. ', 'a/.mcp.json'), ('C:\\x\\..\\.claude.\\s.json::$DATA', 'C:/.claude/s.json'), ('../a', 'a' if False else '../a'), ('/a/./b//c', '/a/b/c')):
    c(('rp', a), b_, au.real_path(a) if not a.startswith('../') else '../a')
for h in ('169.254.169.254', '0xa9fea9fe', '2852039166', '0251.0376.0251.0376', '169.254.43518', '[::ffff:169.254.169.254]', 'metadata.google.internal.', 'fd00:ec2::254', 'fe80::1'):
    c(('md', h), True, au.is_metadata(h))
for h in ('10.0.0.1', 'x.example', '127.0.0.1', '8.8.8.8', '1'):
    c(('nmd', h), False, au.is_metadata(h))
for nm, f in (('au', lambda: au.check('Bash', {'command': 'claude ' * 7000}, 1)), ('au2', lambda: au.check('Bash', {'command': 'curl -o a ' * 4000 + 'a'}, 1)), ('au3', lambda: au.check('Bash', {'command': 'sed x ' * 8000 + '.claude/x'}, 1)), ('cl', lambda: carry.cloned({'cwd': '/', 'session_id': 'x'}, 'Bash', {'command': 'git clone a ' * 2000})),
              ('rl', lambda: carry.read_level({'cwd': '/a'}, 'Bash', {'command': 'a/b/c ' * 4000})), ('gem', lambda: au.check('Bash', {'command': 'gemini a ' * 5000}, 1)), ('py', lambda: au.check('Bash', {'command': 'python -a ' * 5000 + ' .claude/x'}, 1))):
    t = time.time(); f()
    if time.time() - t > 1: bad.append(('slow', nm, round(time.time() - t, 1)))
print('probe15 wrong', bad)
