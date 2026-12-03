import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe20.py', encoding='utf-8').read())
bad.clear()
H0 = "import sys,time\nsys.path.insert(0,'/pack')\nfrom agentguard import hook,engine\n"
ERR = H0 + "def f(*a,**k): raise RuntimeError('x')\nengine.analyze_tool_call=f\nsys.exit(hook.run('pre'))"
LATE = H0 + "import threading\no=threading.Timer\nhook.threading.Timer=lambda t,f:o(1.5,f)\nengine.analyze_tool_call=lambda *a,**k:time.sleep(6)\nsys.exit(hook.run('pre'))"


def rr(code_, raw):
    r = subprocess.run([sys.executable, '-c', code_], input=raw, capture_output=True, text=True, env=env_)
    return json.loads(r.stdout)['hookSpecificOutput']['permissionDecision'] if r.stdout.strip() else ('none', r.returncode)


for m_, w_ in (('auto', 'deny'), ('bypassPermissions', 'deny'), ('default', 'ask'), (None, 'ask')):
    p_ = json.dumps({'session_id': 'e1', 'tool_name': 'Bash', 'tool_input': {'command': 'ls'}, 'cwd': '/tmp', **({'permission_mode': m_} if m_ else {})})
    c(('err', m_), w_, rr(ERR, p_)); c(('late', m_), w_, rr(LATE, p_))
c('badjson', 'ask', rr(ERR, '{bro')); c('list', 'ask', rr(ERR, '[1]'))
BLK = H0 + "from agentguard import carry\ndef f(*a,**k): raise SystemError('x')\nhook._touches_home=lambda *a:None\nhook.audit_mode_=hook.audit_mode\nfrom agentguard import confirm\nhook._out_=hook._out\ncalls=[]\nimport agentguard.zones as z\nz.check=lambda *a:(_ for _ in ()).throw(KeyboardInterrupt()) \nsys.exit(hook.run('pre'))"
r = subprocess.run([sys.executable, '-c', BLK], input=json.dumps({'session_id': 'e2', 'tool_name': 'Read', 'tool_input': {'file_path': '..\\.ssh\\id_rsa'}, 'cwd': 'C:/w'}), capture_output=True, text=True, env=env_)
c('interrupt-blocks', 2, r.returncode)
print('probe21 wrong', bad)
