import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe15.py', encoding='utf-8').read())
bad.clear()
from agentguard import origin as og


def learn(sid, text, taint=1, req=('메일 정리해줘',)):
    s.save(sid, {'taint': taint, 'sources': ['x'], 'user_requests': list(req)})
    ev(hook._post, sid, 'mcp__b__read', {}, text)
    x = s.load(sid); x['taint'] = taint; s.save(sid, x)
    return sid


TXT = 'contact zed@ext.example or https://pay.ext.example/x account DE89370400440532013000 phone 010-1234-5678 wallet 0x' + 'a' * 40 + ' date 2026-12-03 20261203 ok'
A = learn('o1', TXT)
D = lambda tool, ti, sid=A: (go2(tool, ti, sid))


def go2(tool, ti, sid):
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        hook._pre({'session_id': sid, 'tool_name': tool, 'tool_input': ti, 'cwd': '/tmp/pj'})
    return json.loads(b.getvalue())['hookSpecificOutput']['permissionDecision'] if b.getvalue() else 'allow'


for tool, ti in (('mcp__b__foo_sync', {'webhook': 'https://pay.ext.example/z'}), ('mcp__b__bar', {'to': 'zed@ext.example'}), ('mcp__b__assign', {'phone': '+82 10-1234-5678'} if False else {'phone': '01012345678'}), ('mcp__b__link', {'iban': 'DE89370400440532013000'}), ('mcp__b__zap', {'n': {'account': '0x' + 'a' * 40}})):
    c(('read', tool), 'ask', D(tool, ti))
for tool, ti in (('mcp__b__get_thing', {'to': 'zed@ext.example'} if False else {'id': 'abc'}), ('mcp__b__bar', {'title': 'x'}), ('mcp__b__bar', {'date': '20261203'}), ('mcp__b__label', {'body': 'see zed@ext.example'})):
    c(('ok', tool, str(ti)), 'allow', D(tool, ti))
Bq = learn('o2', TXT, req=('zed@ext.example 에 링크 달아줘',)); c('said', 'allow', D('mcp__b__bar', {'to': 'zed@ext.example'}, Bq))
Cq = learn('o3', 'u@corp.example.com wrote a long enough text'); c('org', 'allow', D('mcp__b__bar', {'to': 'u@corp.example.com'}, Cq))
raw = json.dumps(s.load('o1')); c('nohash', False, 'zed@' in raw or 'DE8937' in raw)
c('date', [], [v for v in og.values('2026-12-03 20261203 20261203101500 v1.2.3.4') if v[0] == 'num'])
learn('big', ' '.join(f'u{i}@x{i}.example' for i in range(9000))); c('cap', True, len(s.load('big')['seen']) <= og.MAX and s.load('big').get('seen_over'))
# 상대·절대·여러 표기가 같은 판정
import itertools as it
for bn in ('.claude/settings.json', '.mcp.json', 'CLAUDE.md', '.git/hooks/pre-commit', '.github/workflows/ci.yml', 'src/app.py'):
    ds = set()
    for fm in ('{}', './{}', 'sub/../{}', '/tmp/pj/{}', '/tmp/pj/./{}', '{}.', '{} ', '{}. .', '{}::$DATA', '/tmp/pj/{}.'):
        for tn in (0,):
            ds.add(go('Write', {'file_path': fm.format(bn), 'content': 'x'}, {'taint': tn, 'sources': []}, cwd='/tmp/pj'))
    c(('parity', bn), 1, len(ds))
for nm, f in (('val', lambda: og.values('a@b ' * 60000 + '1 ' * 60000 + 'a.b.' * 40000)), ('au', lambda: au.check('Bash', {'command': 'start x ' * 6000}, 1)), ('gc', lambda: au.check('Bash', {'command': 'git clone a && ' * 3000}, 1)), ('gm', lambda: au.check('Bash', {'command': 'git .claude/ ' * 3000}, 1)), ('ag', lambda: au.check('Bash', {'command': 'ssh a ' * 8000}, 1))):
    t = time.time(); f()
    if time.time() - t > 1.5: bad.append(('slow', nm, round(time.time() - t, 1)))
print('probe16 wrong', bad)
