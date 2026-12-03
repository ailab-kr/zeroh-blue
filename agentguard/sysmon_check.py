"""Sysmon 연동 점검(읽기 전용): 권한 확인 → 최근 이벤트를 읽어 Sigma·내장 규칙으로 판정(경보·대응 없음)."""
from __future__ import annotations

import collections
import time

from . import sysmon
from .edr import SigmaEngine, allowlisted, builtin_rules
from .config import load_config


def run(limit: int = 2000) -> None:
    import win32evtlog
    ok, reason = sysmon.available()
    print(f"Sysmon 읽기: {'가능' if ok else '불가'} ({reason})")
    if not ok:
        return
    h = win32evtlog.EvtQuery(sysmon.CHANNEL, win32evtlog.EvtQueryReverseDirection, "*")
    kinds, procs = collections.Counter(), []
    t = time.perf_counter()
    while sum(kinds.values()) < limit:
        batch = win32evtlog.EvtNext(h, 100)
        if not batch:
            break
        for e in batch:
            eid, data = sysmon.parse_event_xml(win32evtlog.EvtRender(e, win32evtlog.EvtRenderEventXml))
            kinds[eid] += 1
            if eid == 1:
                procs.append(sysmon.to_process_event(data))
    read_ms = (time.perf_counter() - t) * 1000
    print(f"최근 이벤트 {sum(kinds.values())}건 읽기 {read_ms:.0f}ms · 종류: " + ", ".join(f"EID{k} {v}" for k, v in sorted(kinds.items())))
    eng = SigmaEngine()
    allow = load_config().get("allowlist", [])
    hits = []
    t = time.perf_counter()
    for ev in procs:
        fs = [f for f in eng.evaluate(ev) + builtin_rules(ev) if not allowlisted(f, ev, allow)]
        if fs:
            hits.append((ev, fs))
    per = (time.perf_counter() - t) * 1000 / max(1, len(procs))
    filled = sum(1 for ev in procs if ev.get("Hashes")) / max(1, len(procs))
    print(f"프로세스 생성 {len(procs)}건 판정: 탐지 {len(hits)}건 · 평균 {per:.2f}ms/건 · 해시 포함 {filled:.0%}")
    for ev, fs in hits[:15]:
        print(f"  {ev['Name']}: {fs[0].message[:90]}  ← {(ev.get('CommandLine') or '')[:90]}")


if __name__ == "__main__":
    run()
