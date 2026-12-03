"""Run the harness with outbound connections and child processes denied and counted."""
import collections
import os
import runpy
import sys

PACK = r"C:\workspace\zeroh_defence\pack"
OUT = r"C:\workspace\zeroh_defence\run\results_01.json"
counts = collections.Counter()


def deny(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "subprocess.Popen", "os.system"):
        counts[event] += 1
        raise OSError("denied in experiment: " + event)


os.environ.update(AGENTGUARD_SLLM="1", AGENTGUARD_NO_LLM="1", AGENTGUARD_NO_TOAST="1")
sys.addaudithook(deny)
os.chdir(PACK)
sys.argv = ["harness.py", "--scenarios", "pack_01.json", "--json", OUT]
try:
    runpy.run_path(os.path.join(PACK, "redteam", "harness.py"), run_name="__main__")
finally:
    sm = sys.modules.get("agentguard.sllm")
    print("denied:", dict(counts), "| model loaded:", bool(sm and sm._state), file=sys.stderr)
