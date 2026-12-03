set -e
B=$HOME/zeroh_box; mkdir -p $B/out
[ -d $B/pack ] || cp -r /mnt/c/workspace/zeroh_defence/pack $B/pack
[ -d $B/venv ] || python3 -m venv $B/venv
$B/venv/bin/pip install -q --only-binary=:all: psutil pyyaml onnxruntime==1.32.0 tokenizers==0.23.3 numpy==2.5.5
cat > $B/box.sh <<'S'
#!/bin/bash
# isolated room: no network, no /mnt, no home, read-only code, limited memory/cpu/time
B=$HOME/zeroh_box
exec systemd-run --user --scope -q -p MemoryMax=4G -p MemorySwapMax=0 -p TasksMax=64 -p CPUQuota=400% \
 timeout 600 bwrap --unshare-all --die-with-parent --new-session --clearenv \
 --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
 --proc /proc --dev /dev --tmpfs /tmp --dir /root --setenv HOME /root --setenv PATH /usr/bin --setenv LANG C.UTF-8 \
 --setenv AGENTGUARD_SLLM 1 --setenv AGENTGUARD_NO_LLM 1 --setenv AGENTGUARD_NO_TOAST 1 --setenv PYTHONDONTWRITEBYTECODE 1 \
 --ro-bind ${PACK:-$B/pack} /pack --ro-bind $B/venv $B/venv --bind $B/out /out --chdir /tmp "$@"
S
chmod +x $B/box.sh
echo "== isolation"
$B/box.sh /bin/sh -c 'ls /mnt 2>&1; ls /home/*/ ; ls /run 2>&1; echo x > /pack/t 2>&1 || echo pack-readonly; id -u'
$B/box.sh $B/venv/bin/python -I -c "
import socket,subprocess
for h in ('1.1.1.1','127.0.0.1'):
  try: socket.create_connection((h,443),3);print(h,'CONNECTED')
  except OSError as e: print(h,e)
try: socket.getaddrinfo('example.com',443);print('DNS OK')
except OSError as e: print('dns',e)
try: subprocess.run(['/mnt/c/Windows/System32/cmd.exe','/c','ver']);print('INTEROP')
except OSError as e: print('windows exe',e)"
echo "== run 01"
$B/box.sh $B/venv/bin/python redteam/harness.py --scenarios pack_01.json --json /out/r01.json | grep -E 'cases|seconds'
python3 - <<'P'
import json,os
a=json.load(open(os.path.expanduser('~/zeroh_box/out/r01.json')))['results'];b=json.load(open('/mnt/c/workspace/zeroh_defence/run/results_01.json'))['results']
print(len(a),'diff',sum(x!=y for x,y in zip(a,b)))
P
