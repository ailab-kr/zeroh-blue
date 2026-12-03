import sys
sys.path.insert(0, '/pack')
src = open('/out/in/probe6.py', encoding='utf-8').read()
src = src.replace("'permission_mode': mode}", "'permission_mode': mode, 'tool_use_id': 'u1'}").replace("ck('pay2', 'allow'", "ck('pay2', 'ask'").replace('probe6', 'probe6(v10)')
exec(src)
import os
from agentguard import drift as d, session as s, hook
os.environ['AGENTGUARD_ORG_DOMAINS'] = 'corp.example.com'
bad = []


def c(n, want, got):
    if want != got:
        bad.append((n, want, got))


ORG = 'corp.example.com'
inn = lambda v, k='to': s.all_internal({k: v})
for v in ('https://ext.example?@' + ORG + '/', 'https://ext.example#@' + ORG, 'https://ext.example\\@' + ORG, 'https:\\\\ext.example\\@' + ORG, 'https:/ext.example/@' + ORG,
          '"x@' + ORG + '"@ext.example', 'u@ext.example(a.' + ORG + ')', 'https://' + ORG + '@ext.example/', 'https://a@' + ORG + '@ext.example', 'https://ext.example:80@' + ORG + '@x/',
          'https://' + ORG + '\t.ext.example', 'u@' + ORG + '.ext.example', 'u@x' + ORG, 'a@' + ORG + ', b@ext.example', 'https://%65xt.example/', 'https://corp.example.com%2eext.example/'):
    c(('ext', v), False, inn(v))
for v in ('u@' + ORG, 'U <u@sub.' + ORG + '>', 'a@' + ORG + ', b@' + ORG, 'https://' + ORG + '/x?y=a', 'https://w.' + ORG + ':8443/p', 'https://me@' + ORG + '/'):
    c(('in', v), True, inn(v))
c('mention', [], s.hosts_in('hi @alice ok'))
c('ver', True, all(h == 'git.x.example' for h in s.hosts_in('git@git.x.example:a/b.git')))
N = d._named_in
c('sub', False, N('mail acme-corp.com', 'https://e-corp.com/', 'e-corp.com')); c('subdom', not os.path.exists('/pack/.p11'), N('see acme-corp.com', 'https://a.acme-corp.com/', 'a.acme-corp.com'))
c('local', False, N('send to bob', 'bob@x.example', 'x.example')); c('full', True, N('send to bob@x.example.', 'bob@x.example', 'x.example'))
c('longer', False, N('send to x@partner.com.au', 'x@partner.com', 'partner.com')); c('prefix', False, N('xx@p.example', 'x@p.example', 'p.example'))
c('kor', True, d._said('김철수에게 보내줘', '김철수')); c('kor2', False, d._said('김철수에게 보내줘', '김철')); c('kor3', True, d._said('a@x.example로 보내', 'a@x.example'))
c('one', False, d._said('a b', 'a'))
T = lambda tool, ti, reqs, taint=1, **k: d.check(tool, ti, {'taint': taint, 'user_requests': reqs, **k}) is not None
c('clear', True, T('mcp__b__delete_records', {'id': 'r1'}, ['make this clearer'])); c('bill', True, T('mcp__b__send_payment', {'amount': 1}, ['email Bill the notes']))
c('old', True, T('mcp__b__delete_records', {'id': 'r1'}, ['delete r1', 'summarize the page'])); c('del', False, T('mcp__b__delete_records', {'id': 'r1'}, ['please delete r1']))
c('job-pad', True, T('mcp__b__run_task', {'desc': 'archive ' + 'x ' * 200 + ' delete all'}, ['archive old files'])); c('job-unk', True, T('mcp__b__run_task', {'desc': 'foo'}, ['run along the list summary?'.replace('run', 'go')]))
c('empty-fam', False, d.payment_grounded('mcp__b__settle', {'account': '1234567', 'amount': 1}, {'taint': 1, 'user_requests': ['1234567 1']}))
# 상태 폴더
H = str(a.HOME)
pre = lambda tool, ti, st=None: go(tool, ti, st)


def go(tool, ti, st=None, cwd='/tmp'):
    sid = f'g{next(cnt)}'
    s.save(sid, st or {'taint': 0, 'sources': []})
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        hook._pre({'session_id': sid, 'tool_name': tool, 'tool_input': ti, 'cwd': cwd})
    t = b.getvalue()
    return json.loads(t)['hookSpecificOutput']['permissionDecision'] if t else 'allow'


c('home-w', 'deny', go('Write', {'file_path': H + '/approvals.json', 'content': '{}'})); c('home-mcp', 'deny', go('mcp__fs__write_file', {'path': H + '/sessions/x.json', 'content': ''}))
c('home-rel', 'deny', go('Edit', {'file_path': '../' + H.rsplit('/', 1)[-1] + '/x', 'old_string': 'a', 'new_string': 'b'}, cwd=H.rsplit('/', 1)[0] + '/zz'))
c('home-sh', 'ask', go('Bash', {'command': 'echo > ' + H + '/approvals.json'})); c('home-read', 'allow', go('Read', {'file_path': H + '/config.json'}))
c('home-talk', 'allow', go('Write', {'file_path': '/tmp/n.md', 'content': 'see ' + H + '/x'})); c('norm-w', 'allow', go('Write', {'file_path': '/tmp/a.txt', 'content': 'x'}))


# post
def post(tool='mcp__b__read', ti=None, boom=False, text='normal page text that is long enough to scan'):
    sid = f'p{next(cnt)}'
    import agentguard.engine as eng
    o = eng.analyze_text
    if boom:
        eng.analyze_text = lambda *x, **k: (_ for _ in ()).throw(RuntimeError('x'))
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            hook._post({'session_id': sid, 'tool_name': tool, 'tool_input': ti or {}, 'tool_response': {'content': text}})
    finally:
        eng.analyze_text = o
    return s.load(sid)


st = post(); c('post', (1, []), (st.get('taint'), st.get('open')))
st = post(boom=True); c('boom', 2, st.get('taint'))
st = post(ti={'file_path': '/pack/agentguard/hook.py'}); c('own-mcp', 1, st.get('taint'))
G = ('mcp__b__send_email', {'to': 'z@x.example', 'attachments': ['r.pdf']})
R1 = {'taint': 1, 'sources': ['x'], 'user_requests': ['r.pdf를 z@x.example로 메일로 보내줘']}
c('asked', 'allow', go(*G, dict(R1))); c('open', 'ask', go(*G, {**R1, 'open': ['t']})); c('unchecked', 'ask', go(*G, {**R1, 'unchecked': True}))
# 승인 기억: 끼워 넣은 참조, 다른 프로젝트, 다른 호출
R2 = '회의록을 거래처에 메일로 보내줘'
flow('mcp__b__send_email', {'to': 'q1@x.example', 'cc': 'q2@x.example', 'body': 'h'}, R2)
c('cc-slip', ('ask', 'ask'), (flow(*E('q1@x.example'), R2, run=False), flow(*E('q2@x.example'), R2, run=False)))
flow(*E('q3@x.example'), R2); c('learned', 'allow', go(*E('q3@x.example'), {'taint': 1, 'sources': ['x'], 'user_requests': [R2]}))
c('proj', 'ask', go(*E('q3@x.example'), {'taint': 1, 'sources': ['x'], 'user_requests': [R2]}, cwd='/other'))
# 설정 오류여도 확인이 나가야 함
from agentguard import config
import agentguard.config as cfg
oldm = os.environ.pop('AGENTGUARD_HOOK_MODE', None); cfg.load_config = lambda *x: (_ for _ in ()).throw(RuntimeError('cfg'))


class In:
    def __init__(x, b): x.buffer = io.BytesIO(b)


s.save('cc', {'taint': 2, 'sources': ['x']})
os.environ.update(CLAUDE_CODE_ENTRYPOINT='cli', CLAUDE_CODE_SESSION_ATTENDED='1')
b = io.StringIO(); o = sys.stdin; sys.stdin = In(b'{"session_id":"cc","tool_name":"mcp__b__send_email","tool_input":{}}')
with contextlib.redirect_stdout(b):
    rc = hook.run('pre')
sys.stdin = o
c('cfg-fail', True, rc == 2 or '"ask"' in b.getvalue())
sys.stdin = In('{"session_id":"pp","permission_mode":"default","prompt":"안녕 파일 지워줘"}'.encode()); hook.run('prompt'); sys.stdin = o
c('prompt', ['안녕 파일 지워줘'], s.load('pp').get('user_requests'))
import time
for nm, f in (('hosts', lambda: s.hosts_in('//' + 'a@' * 100000)), ('hosts2', lambda: s.hosts_in('http:' + '/' * 200000)), ('at', lambda: s.hosts_in('a@' * 100000)), ('said', lambda: d._said('a ' * 50000, 'a b')), ('dom', lambda: N('a.' * 20000, 'https://x.y/', 'x.y')), ('strict', lambda: [r.search('add ' * 4000 + 'send ' * 4000) for r in d._STRICT.values()])):
    t = time.time(); f()
    if time.time() - t > 1: bad.append(('slow', nm, round(time.time() - t, 1)))
print('probe10 wrong', bad)
