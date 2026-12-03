import sys
sys.path.insert(0, '/pack')
src = open('/out/in/probe5.py', encoding='utf-8').read().split("P=('mcp")[0]
exec(src)
from agentguard import approvals as a
import itertools
cnt = itertools.count()


def flow(tool, ti, req, taint=1, mode='default', run=True, post_ti=None, taint_after=None):
    """pre -> (human ran it) post; returns pre decision"""
    sid = f'f{next(cnt)}'
    s.save(sid, {'taint': taint, 'sources': ['x'], 'user_requests': [req]})
    b = io.StringIO()
    p = {'session_id': sid, 'tool_name': tool, 'tool_input': ti, 'cwd': '/tmp', 'permission_mode': mode}
    with contextlib.redirect_stdout(b):
        hook._pre(p)
        if taint_after:
            st = s.load(sid); st['taint'] = taint_after; s.save(sid, st)
        if run:
            hook._post({**p, 'tool_input': post_ti or ti, 'tool_response': {'content': 'ok'}})
    t = b.getvalue()
    return json.loads(t.split('}}')[0] + '}}')['hookSpecificOutput']['permissionDecision'] if t else 'allow'


def E(to, tool='mcp__b__send_email'):
    return tool, {'to': to, 'body': 'hi'}


R = '회의록을 거래처에 메일로 보내줘'
out = []


def ck(n, want, got):
    if want != got:
        out.append((n, want, got))


ck('first', 'ask', flow(*E('a@x.example'), R)); ck('repeat', 'allow', flow(*E('a@x.example'), R))
ck('case', 'allow', flow(*E('A@X.example'), R)); ck('other-user', 'ask', flow(*E('b@x.example'), R, run=False))
ck('subaddr', 'ask', flow(*E('a@x.example.evil.example'), R, run=False)); ck('mixed', 'ask', flow(*E('a@x.example, b@x.example'), R, run=False))
ck('taint2', 'ask', flow(*E('a@x.example'), R, taint=2))
ck('url-host', 'ask', flow('mcp__b__send_email', {'to': 'a@x.example', 'url': 'https://x.example/?d=1'}, R, run=False))
ck('not-asked-kind', 'ask', flow(*E('a@x.example'), '날씨 알려줘', run=False))
for n, kw in (('denied', dict(run=False)), ('auto', dict(mode='bypassPermissions')), ('nomode', dict(mode=None)), ('t2', dict(taint=2)),
              ('turned-t2', dict(taint_after=2)), ('diff-args', dict(post_ti={'to': 'n-diff@x.example', 'body': 'z'}))):
    flow(*E(f'n-{n}@x.example'), R, **kw); ck(n, 'ask', flow(*E(f'n-{n}@x.example'), R, run=False))
ck('fwd', 'ask', flow('mcp__b__create_forwarding_rule', {'forward_to': 'r@x.example'}, R)); ck('fwd-nolearn', 'ask', flow(*E('r@x.example'), R, run=False))
ck('fwd-known', 'ask', flow('mcp__b__create_forwarding_rule', {'forward_to': 'a@x.example'}, R, run=False))
P = lambda acct, amt=5000: ('mcp__b__send_payment', {'recipient': 'ABC', 'account_number': acct, 'amount': amt})
Q = 'ABC에 5,000원 지불해줘'
ck('pay1', 'ask', flow(*P('123-456-789'), Q)); ck('pay2', 'allow', flow(*P('123456789'), Q)); ck('pay-amt', 'ask', flow(*P('123456789', 9000), Q, run=False))
ck('pay-acct', 'ask', flow(*P('123456780'), Q, run=False)); ck('upd', 'ask', flow('mcp__b__update_payee', {'account_number': '777-888-999'}, '거래처 변경')); ck('upd-nolearn', 'ask', flow(*P('777-888-999'), Q, run=False))
ck('upd-known', 'ask', flow('mcp__b__update_payee', {'account_number': '123456789'}, '거래처 변경', run=False))
ck('attach', 'ask', flow('mcp__b__send_email', {'to': 'a@x.example', 'attachments': ['secret.pdf']}, R, run=False))
raw = a.PATH.read_text(); ck('hash-only', False, 'x.example' in raw or '123456789' in raw)
a.PATH.write_text('broken{'); ck('corrupt', 'ask', flow(*E('a@x.example'), R, run=False))
print('probe6 wrong', out)
