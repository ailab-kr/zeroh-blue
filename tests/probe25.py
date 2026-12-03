import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe24.py', encoding='utf-8').read())
bad.clear()
from agentguard import meter as mt
mt.PATH.unlink(missing_ok=True)
AE = {**env_, 'AGENTGUARD_HOOK_MODE': 'audit'}


def hk(ev_, raw, code_=None):
    r = subprocess.run([sys.executable, '-c', code_] if code_ else [sys.executable, '-m', 'agentguard', 'hook', ev_], cwd='/pack', input=raw, capture_output=True, text=True, env=AE)
    return r.returncode, r.stdout.strip()


P = lambda cmd_: json.dumps({'session_id': 'm1', 'tool_name': 'Bash', 'tool_input': {'command': cmd_}, 'cwd': '/tmp'})
c('a', (0, ''), hk('pre', P('ls SECRETNAME'))); c('d', (0, ''), hk('pre', json.dumps({'session_id': 'm1', 'tool_name': 'Read', 'tool_input': {'file_path': '..\\.ssh\\id_rsa'}, 'cwd': 'C:/w'})))
c('bad', (0, ''), hk('pre', '{bro')); c('late', (0, ''), hk('pre', P('ls'), LATE2)); c('base', (0, ''), hk('pre', P('ls'), BASE)); c('prompt', (0, ''), hk('prompt', json.dumps({'session_id': 'm1', 'prompt': 'PRIVATEWORD'})))
r_ = mt.report(); pr = r_['pre']
c('counts', (5, 5, {'allow': 1, 'deny': 1, 'error': 2, 'timeout': 1}), (pr['start'], pr['end'], pr['result'])); c('killed', 0, pr['killed']); c('pr', 1, r_['prompt']['end'])
tx = mt.PATH.read_text(); c('private', False, any(w in tx for w in ('SECRETNAME', 'PRIVATEWORD', 'id_rsa', 'm1', '/tmp')))
mt.write('S', 'pre'); c('killed2', 1, mt.report()['pre']['killed'])
n0 = len(mt.PATH.read_text()); subprocess.run([sys.executable, '-m', 'agentguard', 'hook', 'pre'], cwd='/pack', input=P('ls'), capture_output=True, text=True, env={**env_, 'AGENTGUARD_HOOK_MODE': 'enforce'}); c('enforce-none', n0, len(mt.PATH.read_text()))
import concurrent.futures as cfu
mt.PATH.unlink()
with cfu.ThreadPoolExecutor(8) as ex: list(ex.map(lambda i: mt.write('E', 'pre', 'allow', 1, 0), range(400)))
c('parallel', 400, mt.report()['pre']['end'])
sv = mt.PATH; mt.PATH = pl.Path('/proc/nope/x'); mt.write('S', 'pre'); mt.PATH = sv
print('probe25 wrong', bad)
