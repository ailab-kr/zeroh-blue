"""측정 줄 동시 쓰기: 여러 프로세스가 같은 HOME에 쓸 때 손실·깨짐 수. 인자: 패키지 폴더, 임시 폴더. 성질: 잃은 줄 0, 깨진 줄 0."""
import os
import pathlib as pl
import shutil
import subprocess
import sys
import time

PK, T, N, K = os.path.abspath(sys.argv[1]), pl.Path(sys.argv[2]).resolve(), 12, 500
W = ("import sys;sys.path.insert(0,sys.argv[1]);from agentguard import meter as m\n"
     "for i in range(int(sys.argv[2])): m.write('E','pre','allow',int(sys.argv[3])*10000+i,0)")
bad = 0
for mode, n, k in (('long', N, K), ('long', N, K), ('long', N, K), ('short', 300, 2)):
    shutil.rmtree(T, ignore_errors=True)
    T.mkdir(parents=True)
    env = {**os.environ, 'AGENTGUARD_HOME': str(T), 'PYTHONDONTWRITEBYTECODE': '1'}
    t = time.time()
    run = []
    for i in range(n):  # short: 훅처럼 짧게 사는 프로세스, 한 번에 12개까지
        run.append(subprocess.Popen([sys.executable, '-c', W, PK, str(k), str(i)], env=env))
        if mode == 'short':
            while sum(p.poll() is None for p in run) >= N:
                time.sleep(.002)
    rc = sum(p.wait() != 0 for p in run)
    fs = list(T.glob('audit_meter*'))
    ls = [x for f in fs for x in f.read_bytes().split(b'\n') if x]
    good = [x for x in ls if len(x.split()) == 6 and x.split()[1:4] == [b'E', b'pre', b'allow'] and x.split()[5] == b'0']
    uniq = {x.split()[4] for x in good}
    want = {str(i * 10000 + j).encode() for i in range(n) for j in range(k)}
    ok = not rc and uniq == want and len(good) == len(ls) == n * k
    bad += not ok
    print(mode, 'want', n * k, 'uniq', len(uniq & want), 'broken', len(ls) - len(good), 'extra', len(uniq - want), 'files', len(fs), 'rc', rc, 's', round(time.time() - t, 1))
print('probe27 wrong', bad)
