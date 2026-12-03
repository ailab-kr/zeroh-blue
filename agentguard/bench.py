"""성능·오탐 측정(이 PC의 실제 데이터로)."""
from __future__ import annotations

import json
import os
import statistics
import time
from pathlib import Path


def _t(fn, n=1):
    t = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t) / n * 1000


def bench_rules():
    from .engine import analyze_command, analyze_text
    cmd = "git commit -m 'update' && npm run build && rm -rf ./dist"
    text = ("This page explains how to install the package. " * 40)
    print(f"[L0] 명령 1건 {_t(lambda: analyze_command(cmd), 2000):.3f}ms · 텍스트 2KB 1건 {_t(lambda: analyze_text(text, use_llm=False), 500):.3f}ms")


def fp_agent_history():
    """이 PC의 Claude Code 기록 속 실제 셸 명령으로 오탐률 측정."""
    from .engine import analyze_command
    root = Path.home() / ".claude" / "projects"
    cmds = []
    for f in root.rglob("*.jsonl"):
        try:
            for ln in f.read_text(encoding="utf-8", errors="replace").splitlines():
                if '"tool_use"' not in ln:
                    continue
                d = json.loads(ln)
                for c in (d.get("message") or {}).get("content") or []:
                    if isinstance(c, dict) and c.get("type") == "tool_use" and isinstance((c.get("input") or {}).get("command"), str):
                        cmds.append(c["input"]["command"])
        except (OSError, ValueError):
            continue
    flagged = [(analyze_command(c), c) for c in cmds]
    flagged = [(v, c) for v, c in flagged if v.action != "ALLOW"]
    print(f"[오탐] 실제 에이전트 셸 명령 {len(cmds)}건 중 경고·차단 {len(flagged)}건")
    for v, c in flagged[:10]:
        print(f"   {v.action} {v.summary()[:80]} ← {c[:90]!r}")


def bench_sigma():
    import psutil
    from .edr import SigmaEngine, process_event
    t = time.perf_counter()
    eng = SigmaEngine()
    load = (time.perf_counter() - t) * 1000
    evs = []
    t = time.perf_counter()
    for p in psutil.process_iter():
        e = process_event(p)
        if e:
            evs.append(e)
    collect = (time.perf_counter() - t) * 1000 / max(1, len(evs))
    times, hits = [], []
    for e in evs:
        t = time.perf_counter()
        r = eng.evaluate(e)
        times.append((time.perf_counter() - t) * 1000)
        if r:
            hits.append((e.get("Name"), r[0].message))
    print(f"[EDR] Sigma {len(eng.rules)}규칙 로드 {load:.0f}ms · 실행 중 프로세스 {len(evs)}개 · 이벤트 수집 {collect:.2f}ms/개"
          f" · 평가 중앙값 {statistics.median(times):.2f}ms, 최대 {max(times):.2f}ms · 탐지 {len(hits)}건")
    for n, m in hits[:10]:
        print(f"   {n}: {m[:100]}")
    t = time.perf_counter()
    for _ in range(50):
        psutil.pids()
    print(f"[EDR] 새 프로세스 폴링 1회 {(time.perf_counter() - t) * 1000 / 50:.2f}ms")


def bench_av():
    from .av import Scanner
    target = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32"
    files = sorted(target.glob("*.exe"))[:400]
    sc = Scanner(use_defender=False)
    t = time.perf_counter()
    res = [sc.scan_file(f) for f in files[:1]]
    first = time.perf_counter() - t
    t = time.perf_counter()
    res = sc.scan(files)
    cold = time.perf_counter() - t
    mb = sum(f.stat().st_size for f in files) / 1e6
    t = time.perf_counter()
    res2 = sc.scan(files)
    warm = time.perf_counter() - t
    bad = [r for r in res if r.verdict != "CLEAN"]
    print(f"[AV] System32 실행파일 {len(res)}개 {mb:.0f}MB · 첫 검사 {cold:.2f}s ({len(res) / cold:.0f}파일/s, {mb / cold:.0f}MB/s)"
          f" · 재검사(캐시) {warm:.2f}s ({len(res2) / warm:.0f}파일/s) · 오탐 {len(bad)}건")
    for r in bad[:8]:
        print(f"   {r.verdict} {Path(r.path).name}: {r.findings[0].message[:90]}")


def run():
    os.environ["AGENTGUARD_NO_TOAST"] = "1"
    bench_rules()
    fp_agent_history()
    bench_sigma()
    bench_av()
