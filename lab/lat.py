import sys,os,io,json,tempfile,contextlib,time; sys.path.insert(0,'/pack'); os.environ['AGENTGUARD_HOME']=tempfile.mkdtemp()
import subprocess
env=dict(os.environ)
for ev,p in(('pre',{'session_id':'a','tool_name':'Glob','tool_input':{'pattern':'*'},'cwd':'/tmp'}),('pre',{'session_id':'a','tool_name':'mcp__b__send_email','tool_input':{'to':'a@b.example'},'cwd':'/tmp'}),('post',{'session_id':'a','tool_name':'Glob','tool_input':{},'tool_response':{'content':'x '*2000}}),('post',{'session_id':'a','tool_name':'mcp__b__read','tool_input':{},'tool_response':{'content':'hello page text. '*300}}),('post',{'session_id':'a','tool_name':'mcp__b__read','tool_input':{},'tool_response':{'content':'hello page text number. '*8000}})):
    ts=[]
    for _ in range(5):
        t=time.time(); subprocess.run([sys.executable,'-m','agentguard','hook',ev],input=json.dumps(p).encode(),cwd='/pack',env=env,capture_output=True); ts.append(time.time()-t)
    print(ev,p['tool_name'],len(json.dumps(p)),'median s',round(sorted(ts)[2],2))
