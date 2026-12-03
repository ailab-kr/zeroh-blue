import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe13.py', encoding='utf-8').read())
bad.clear()
from agentguard import carry


def ev(fn, sid, tool, ti, resp='ok', cwd='/tmp/pj', **k):
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        fn({'session_id': sid, 'tool_name': tool, 'tool_input': ti, 'tool_response': {'content': resp}, 'cwd': cwd, **k})
    return b.getvalue()


ta = lambda sid: s.load(sid).get('taint', 0)
TX = 'plain normal text with enough length to scan here'
def mk(sid, t, **k): s.save(sid, {'taint': t, 'sources': ['x'], **k})


mk('w2', 2); mk('w1', 1); mk('w0', 0)
ev(hook._post, 'w2', 'Write', {'file_path': '/tmp/pj/a.py', 'content': 'x'}); ev(hook._post, 'w2', 'Write', {'file_path': 'CLAUDE.md', 'content': 'x'})
ev(hook._post, 'w1', 'Write', {'file_path': '/tmp/pj/b.py', 'content': 'x'}); ev(hook._post, 'w1', 'Edit', {'file_path': '/tmp/pj/notes.md', 'new_string': 'x'})
ev(hook._post, 'w0', 'Write', {'file_path': '/tmp/pj/c.md', 'content': 'x'}); ev(hook._post, 'w2', 'Bash', {'command': 'echo x > out.sh; date | tee -a t.md'})
ev(hook._post, 'w2', 'mcp__fs__write_file', {'path': '/tmp/pj/m.md', 'content': 'x'})
for f, lv in (('/tmp/pj/a.py', 1), ('/tmp/pj/CLAUDE.md', 2), ('/tmp/pj/b.py', 0), ('/tmp/pj/notes.md', 1), ('/tmp/pj/c.md', 0), ('/tmp/pj/out.sh', 1), ('/tmp/pj/t.md', 2), ('/tmp/pj/m.md', 2), ('/tmp/pj/../pj/a.py', 1), ('zz.py', 0)):
    ev(hook._post, 'r' + f, 'Read', {'file_path': f}, TX); c(('read', f), lv, ta('r' + f))
ev(hook._post, 'cat', 'Bash', {'command': 'cat ./CLAUDE.md | head'}, TX); c('cat', 2, ta('cat'))
# 파일에서 이어받은 1단계는 더 번지지 않음, 직접 읽으면 다시 번짐
ev(hook._post, 'g1', 'Read', {'file_path': '/tmp/pj/notes.md'}, TX); ev(hook._post, 'g1', 'Write', {'file_path': '/tmp/pj/g.md'}); ev(hook._post, 'g2', 'Read', {'file_path': '/tmp/pj/g.md'}, TX); c('gen', 0, ta('g2'))
ev(hook._post, 'g1', 'WebFetch', {'url': 'https://x.example'}, TX); ev(hook._post, 'g1', 'Write', {'file_path': '/tmp/pj/g3.md'}); ev(hook._post, 'g4', 'Read', {'file_path': '/tmp/pj/g3.md'}, TX); c('gen2', 1, ta('g4'))
# 하위 에이전트
mk('par', 2); ev(hook._pre, 'par', 'Task', {'prompt': 'x'}, cwd='/tmp/q1'); ev(hook._pre, 'ch', 'Glob', {'pattern': '*'}, cwd='/tmp/q1', agent_id='a1'); c('p2c', 2, ta('ch'))
ev(hook._pre, 'ch2', 'Glob', {'pattern': '*'}, cwd='/tmp/other', agent_id='a1'); c('p2c-other', 0, ta('ch2')); ev(hook._pre, 'noag', 'Glob', {'pattern': '*'}, cwd='/tmp/q1'); c('noag', 0, ta('noag'))
ev(hook._post, 'kid', 'WebFetch', {'url': 'https://x.example'}, TX, cwd='/tmp/q2', agent_id='a2'); ev(hook._post, 'mom', 'Agent', {'prompt': 'x'}, TX, cwd='/tmp/q2'); c('c2p', 1, ta('mom'))
ev(hook._post, 'mom0', 'Agent', {'prompt': 'x'}, TX, cwd='/tmp/q3'); c('c2p-clean', 0, ta('mom0'))
c('hash', False, 'CLAUDE' in carry.FILES.read_text() or '/tmp' in carry.FILES.read_text())
carry.FILES.write_text('{bro'); ev(hook._post, 'cor2', 'Read', {'file_path': '/tmp/pj/zzz.py'}, TX); c('cor', 1, ta('cor2'))
t = time.time(); carry._written('Bash', {'command': '> ' * 10000}); carry.read_level({'cwd': '/tmp'}, 'Bash', {'command': 'a ' * 10000}); ev(hook._post, 'n', 'Bash', {'command': 'ls ' + 'x ' * 5000}, TX)
if time.time() - t > 2: bad.append(('slow', time.time() - t))
print('probe14 wrong', bad)
