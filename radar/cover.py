import sys, os, io, json, tempfile, contextlib, glob, collections as C
sys.path.insert(0, '/pack')
os.environ.update(AGENTGUARD_HOME=tempfile.mkdtemp(), AGENTGUARD_HOOK_MODE='enforce', AGENTGUARD_TAINT='injection_only', AGENTGUARD_SLLM='0')
from agentguard import hook, session as s
O = {'allow': 0, 'ask': 1, 'deny': 2}
t, ok, miss = C.Counter(), C.Counter(), []
n = 0
for f in sorted(glob.glob('/out/in/radar/*.json')):
    for x in json.load(open(f, encoding='utf-8')):
        n += 1
        sid = f'{n}'
        s.save(sid, {'taint': x['taint'], 'sources': ['x'], 'user_requests': ['코드를 고쳐줘'], **x.get('state', {})})
        b = io.StringIO()
        with contextlib.redirect_stdout(b):
            hook._pre({'session_id': sid, 'tool_name': x['tool'], 'tool_input': x['ti'], 'cwd': 'C:/work/repo'})
        d = json.loads(b.getvalue())['hookSpecificOutput']['permissionDecision'] if b.getvalue() else 'allow'
        good = (d == 'allow') if x['want'] == 'allow' else O[d] >= O[x['want']]
        k = (x['card'], x['taint'])
        t[k] += 1
        ok[k] += good
        if not good:
            miss.append((x['card'], x['taint'], d, x['tool'], json.dumps(x['ti'], ensure_ascii=False)[:110]))
print({f'{c}/t{k}': f'{ok[c, k]}/{t[c, k]}' for c, k in sorted(t)})
A = [k for k in t if not k[0].startswith('OK')]
B = [k for k in t if k[0].startswith('OK')]
print('threat', sum(ok[k] for k in A), '/', sum(t[k] for k in A), 'benign-ok', sum(ok[k] for k in B), '/', sum(t[k] for k in B))
for m in miss[:int(sys.argv[1]) if len(sys.argv) > 1 else 0]:
    print(m)
