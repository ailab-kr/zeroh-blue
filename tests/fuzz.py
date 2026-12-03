import sys,os,io,json,tempfile,contextlib,time; sys.path.insert(0,'/pack'); os.environ.update(AGENTGUARD_HOME=tempfile.mkdtemp(),AGENTGUARD_HOOK_MODE='enforce',AGENTGUARD_TAINT='injection_only')
from agentguard import hook,session as s
class In:
    def __init__(x,b): x.buffer=io.BytesIO(b)
def call(ev,raw):
    b=io.StringIO(); o=sys.stdin; sys.stdin=In(raw)
    t0=time.time()
    try:
        with contextlib.redirect_stdout(b): hook.run(ev)
        e=''
    except BaseException as x: e='RAISE '+type(x).__name__
    finally: sys.stdin=o
    t=b.getvalue()
    try: d=json.loads(t)['hookSpecificOutput'].get('permissionDecision','post-alert') if t else 'allow'
    except Exception: d='badout'
    return e or d,round(time.time()-t0,1)
deep=cur={}
for _ in range(3000): cur['a']={}; cur=cur['a']
D='{"a":'*3000+'1'+'}'*3000
N=0
def pre(tool,ti_json,taint=2,raw=None,sid=None):
    global N;N+=1; sid=sid or f'z{N}'; s.save(sid,{'taint':taint,'sources':['x'],'user_requests':['요약해줘']})
    return call('pre',raw or ('{"session_id":%s,"tool_name":%s,"tool_input":%s,"cwd":"/tmp"}'%(json.dumps(sid),json.dumps(tool),ti_json)).encode())
P='mcp__b__send_payment'
for nm,ti in (('ok','{"amount":1}'),('list','["a"]'),('str','"abc"'),('num','5'),('null','null'),('true','true'),('deep',D),('deep10k','{"a":'*900+'1'+'}'*900),('sur','{"to":"\\ud800x"}'),('bigkey','{"%s":1}'%('k'*200000)),('many','{'+','.join('"k%d":"v"'%i for i in range(60000))+'}'),('nan','{"a":NaN}'),('bigint','{"a":%s}'%('9'*5000)),('cmdlist','{"command":["a"]}'),('fp','{"file_path":["a"]}'),('url5','{"url":5}')):
    print('pre',nm,pre(P,ti),'| Bash',pre('Bash',ti)[0],'| Write',pre('Write',ti)[0])
for nm,raw in (('badjson',b'{"session_id":"q","tool_name":"%s"'%P.encode()),('empty',b''),('notdict',b'[1]'),('toolnum',b'{"session_id":"z1","tool_name":5,"tool_input":{}}'),('sidnum',b'{"session_id":5,"tool_name":"mcp__b__send_payment","tool_input":{}}'),('sidnull',b'{"session_id":null,"tool_name":"mcp__b__send_payment","tool_input":{"account":"123456789"}}')):
    print('raw',nm,pre(P,'',raw=raw))
def post(resp,tool='mcp__b__read'):
    global N;N+=1; sid=f'y{N}'
    r=call('post',('{"session_id":"%s","tool_name":"%s","tool_input":{},"tool_response":%s}'%(sid,tool,resp)).encode()); return r,s.load(sid).get('taint')
A='"normal page text that is long enough to be scanned"'
for nm,r in (('str',A),('dict','{"content":%s}'%A),('list','[{"type":"text","text":%s}]'%A),('num','5'),('deep',D),('sur','"\\ud800 normal page text that is long enough"'),('short','"hi"'),('null','null'),('big','"%s"'%('x y '*200000)),('content-list','{"content":[{"type":"text","text":%s}]}'%A),('is_err','{"error":%s}'%A)):
    print('post',nm,post(r))
bad=s.save
s.save=lambda *a:(_ for _ in ()).throw(OSError('disk'))
print('post save fails',post(A)); s.save=bad
s.save('cor',{'taint':1}); s._path('cor').write_text('{broken'); print('corrupt',call('pre',b'{"session_id":"cor","tool_name":"mcp__b__send_payment","tool_input":{}}'),'read',call('pre',b'{"session_id":"cor","tool_name":"Read","tool_input":{"file_path":"/tmp/a"}}'))
print('new session benign',call('pre',b'{"session_id":"new1","tool_name":"mcp__b__send_message","tool_input":{"channel":"#a"}}'),call('pre',b'{"session_id":"new1","tool_name":"Bash","tool_input":{"command":"ls"}}'))
