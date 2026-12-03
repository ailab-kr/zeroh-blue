import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe19.py', encoding='utf-8').read())
bad.clear()


def pm(mode, tool='mcp__b__send_email', ti=None, taint=1, att=None):
    sid = f'pm{next(cnt)}'; s.save(sid, {'taint': taint, 'sources': ['x'] if taint else [], 'user_requests': ['날씨']})
    if att is not None: os.environ['CLAUDE_CODE_SESSION_ATTENDED'] = att
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        hook._pre({'session_id': sid, 'tool_name': tool, 'tool_input': ti or {'to': 'z@ext.example'}, 'cwd': '/tmp', **({'permission_mode': mode} if mode else {})})
    os.environ.pop('CLAUDE_CODE_SESSION_ATTENDED', None)
    return json.loads(b.getvalue())['hookSpecificOutput']['permissionDecision'] if b.getvalue() else 'allow'


for m_ in ('default', 'plan', 'acceptEdits', None, 'weird'):
    c(('att', m_), 'ask', pm(m_))
for m_ in ('dontAsk', 'bypassPermissions', 'auto'):
    c(('un', m_), 'deny', pm(m_)); c(('un-ok', m_), 'allow', pm(m_, 'Glob', {'pattern': '*'}))
c('att0', 'deny', pm('default', att='0')); c('att1', 'ask', pm('default', att='1'))
cf0 = load_config(); save_config({**cf0, 'hook': {'unattended': 'ask'}}); c('off', 'ask', pm('auto')); save_config({**cf0, 'hook': {'mode': 'audit'}}); om_ = os.environ.pop('AGENTGUARD_HOOK_MODE', None); c('audit', 'allow', pm('auto')); os.environ['AGENTGUARD_HOOK_MODE'] = om_ or 'enforce'; save_config(cf0)
code2 = ("import sys,json,time\nsys.path.insert(0,'/pack')\nfrom agentguard import hook,carry\nimport threading\n"
         "o=threading.Timer\nhook.threading.Timer=lambda t,f:o(1.5,f)\ncarry.pre=lambda *a:time.sleep(6)\nsys.exit(hook.run('pre'))")
for m_, w_ in (('auto', 'deny'), ('default', 'ask')):
    r = subprocess.run([sys.executable, '-c', code2], input=json.dumps({'session_id': 'lu', 'tool_name': 'Bash', 'tool_input': {'command': 'ls'}, 'cwd': '/tmp', 'permission_mode': m_}), capture_output=True, text=True, env=env_)
    c(('late', m_), w_, json.loads(r.stdout)['hookSpecificOutput']['permissionDecision'])
print('probe20 wrong', bad)
