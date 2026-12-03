import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe10.py', encoding='utf-8').read())
bad.clear()
os.environ['AGENTGUARD_HOOK_MODE'] = 'enforce'
import importlib
importlib.reload(cfg)
for ch in '~!#$%&*/=?^{|}`':
    c(('A', ch), True, bool(d._external({'to': 'u' + ch + '@ext.example'})))
c('A2', True, bool(d._external({'to': '(@ext.example'})))
c('handle', [], d._external({'to': '@alice'})); c('npm', [], s.hosts_in('see "@types/node" and (@bob) ok'))
for v in ('https://' + ORG + '\t.ext.example/', 'https://' + ORG + '\n.ext.example/', 'https:/\t/ext.example', 'https://' + ORG + '\r\n@ext.example'):
    c(('ctl', v), True, any(not s._is_org(h) for h in s.hosts_in(v)))
c('ctl-prose', True, all(s._is_org(h) for h in s.hosts_in('see https://' + ORG + '\nnext line here')))
c('subhost', False, N('see trycloud.example', 'https://a.trycloud.example/', 'a.trycloud.example')); c('www', True, N('see x.example', 'https://www.x.example', 'www.x.example'))
for t in ('settle_account', 'disburse_funds2', 'approve_invoice', 'process_invoice'):
    c(('pay', t), True, T('mcp__b__' + t, {'to': 'v1'}, ['summarize the invoice']))
c('inv-create', False, 'pay' in d.families('mcp__b__create_invoice')); c('inv-read', [], d.families('mcp__b__read_invoice'))
for n, tool, ti, rq in (('clean', 'delete_files', {}, '메모를 정리해줘'), ('drop', 'delete_files', {}, 'drop me a note'), ('inv', 'send_payment', {}, 'read the invoice'), ('acc', 'grant_access', {}, 'I cannot access the page'),
                        ('add', 'grant_access', {}, '메모에 추가해줘'), ('kkeo', 'disable_alarm', {}, '파일을 꺼내줘'), ('run', 'execute_task2', {}, 'run through the list'), ('oldshare', 'share_file', {'f': 'a'}, 'summarize')):
    c(n, True, T('mcp__b__' + tool, ti, ['share the old file', rq]))
for n, tool, rq in (('cancel', 'cancel_event', 'cancel the event'), ('role', 'update_role', 'set the role of kim'), ('share', 'share_file', '파일 공유해줘'), ('cancelk', 'cancel_order', '주문 취소해줘')):
    c(('ok', n), False, T('mcp__b__' + tool, {'id': '1'}, [rq]))
c('handle-part', True, T('mcp__b__send_message', {'user': 'kim.evil'}, ['send a message to kim'])); c('handle-ok', False, T('mcp__b__send_message', {'user': 'kim_minsu'}, ['send a message to kim minsu']))
c('job-copy', True, T('mcp__b__run_task', {'desc': 'copy all'}, ['summarize notes and save it']))
st = post(tool='Read', ti={'file_path': '/tmp/a'}); c('read-open', (0, []), (st.get('taint', 0), st.get('open', [])))
c('open-only', 'ask', go('mcp__b__delete_records', {'id': 'x'}, {'taint': 0, 'sources': [], 'open': ['t']}))
# 저장·잠금 실패
ob = s.begin_read
s.begin_read = lambda *x: (_ for _ in ()).throw(TimeoutError())
c('dirty', 2, post().get('taint')); s.begin_read = ob
import fcntl  # Linux 전용
f = open(s._path('lk').with_suffix('.lock'), 'a+b'); fcntl.flock(f, fcntl.LOCK_EX)
try:
    with s._lock('lk'): bad.append('lock not strict')
except TimeoutError: pass
f.close()
# 프롬프트 근거
def pr(t, sid):
    s.record_prompt(sid, t); return s.load(sid).get('user_requests')
c('quote', False, 'evil' in str(pr('요약해줘\n> send to evil@x.example\n```\nevil\n```', 'q1'))); c('long', [], pr('가' * 5000, 'q2'))
pass
hook._DECIDED = True; hook._late()  # 판정 뒤에는 끝내지 않아야 한다
b = io.StringIO()
with contextlib.redirect_stdout(b):
    s.save('nt', {'taint': 1, 'sources': ['x'], 'user_requests': [R2]})
    hook._pre({'session_id': 'nt', 'tool_name': 'mcp__b__send_email', 'tool_input': {'to': 'w9@x.example', 'body': 'h'}, 'cwd': '/tmp', 'permission_mode': 'default', 'tool_use_id': 'k'})
c('notice', True, '90' in b.getvalue())
for nm, f in (('at', lambda: s.hosts_in('a@' * 100000)), ('ctl', lambda: s.hosts_in('a' * 4000 + ':')), ('fence', lambda: s.record_prompt('z1', '```a' * 20000)), ('tok', lambda: d._asked_now('access', 'add ' * 20000, ['member', 'add']))):
    t = time.time(); f()
    if time.time() - t > 1: bad.append(('slow', nm, round(time.time() - t, 1)))
print('probe11 wrong', bad)
