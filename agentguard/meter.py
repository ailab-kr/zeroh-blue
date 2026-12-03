"""기록 전용 측정: 시각(일)·사건·결과·시간·오염 단계만 한 줄씩. 명령·파일 이름·내용·세션 번호는 남기지 않는다.

시작(S)과 끝(E)을 따로 적어, 끝이 없는 것은 제한 시간에 죽은 것으로 센다. 잠금을 쓰지 않고 실패해도 무시한다.
"""
from __future__ import annotations

import os
import time

from .config import HOME

PATH = HOME / "audit_meter.log"
MAX = 20_000_000


def write(kind: str, event: str, result: str = "-", ms: int = 0, taint: int = -1) -> None:
    try:
        HOME.mkdir(parents=True, exist_ok=True)
        fd = os.open(PATH, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            if os.fstat(fd).st_size < MAX:
                os.write(fd, f"{time.strftime('%Y%m%d')} {kind} {event} {result} {ms} {taint}\n".encode("ascii", "replace"))
        finally:
            os.close(fd)
    except Exception:  # noqa: BLE001  측정 실패가 작업에 영향을 주지 않는다
        pass


def report() -> dict:
    """숫자만: 사건별 시작·끝, 결과별 개수, 오염 단계, 지연 중앙값·95%."""
    out: dict = {}
    try:
        lines = PATH.read_text(encoding="ascii", errors="replace").splitlines()
    except FileNotFoundError:
        lines = []
    ms: dict = {}
    for ln in lines:
        p = ln.split()
        if len(p) != 6 or p[1] not in ("S", "E"):
            continue
        o = out.setdefault(p[2], {"start": 0, "end": 0, "result": {}, "taint": {}})
        if p[1] == "S":
            o["start"] += 1
            continue
        o["end"] += 1
        o["result"][p[3]] = o["result"].get(p[3], 0) + 1
        o["taint"][p[5]] = o["taint"].get(p[5], 0) + 1
        try:
            ms.setdefault(p[2], []).append(int(p[4]))
        except ValueError:
            pass
    for k, v in ms.items():
        v.sort()
        out[k]["ms_median"], out[k]["ms_p95"] = v[len(v) // 2], v[min(len(v) - 1, int(len(v) * 0.95))]
        out[k]["killed"] = max(0, out[k]["start"] - out[k]["end"])
    return out
