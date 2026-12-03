"""기록 전용 측정: 시각(일)·사건·결과·시간·오염 단계만 한 줄씩. 명령·파일 이름·내용·세션 번호는 남기지 않는다.

시작(S)과 끝(E)을 따로 적어, 끝이 없는 것은 제한 시간에 죽은 것으로 센다. 잠금을 쓰지 않고 실패해도 무시한다.
"""
from __future__ import annotations

import os
import time

from .config import HOME

PATH = HOME / "audit_meter.log"
MAX = 20_000_000


def _append_nt(path: str, data: bytes) -> None:
    """FILE_APPEND_DATA만으로 열면 커널이 끝에 덧붙인다(C 런타임 O_APPEND는 위치 이동과 쓰기가 따로라 줄을 잃음)."""
    import ctypes
    from ctypes import wintypes as w
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    k.CreateFileW.restype = w.HANDLE
    k.WriteFile.argtypes = [w.HANDLE, w.LPCVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID]
    k.CloseHandle.argtypes = [w.HANDLE]
    for i in range(4):
        # 공유: 읽기·쓰기·삭제, 없으면 만들기(OPEN_ALWAYS)
        h = k.CreateFileW(path, 0x4 | 0x100000, 7, None, 4, 0x80, None)
        if h not in (None, w.HANDLE(-1).value):
            break
        if ctypes.get_last_error() not in (5, 32):  # 백신 등이 잠깐 잡은 경우만 다시
            raise OSError("open")
        time.sleep(0.005 * (i + 1))
    else:
        raise OSError("busy")
    try:
        n = w.DWORD()
        if not k.WriteFile(h, data, len(data), ctypes.byref(n), None) or n.value != len(data):
            raise OSError("write")
    finally:
        k.CloseHandle(h)


def _append(path: str, data: bytes) -> None:
    if os.name == "nt":
        return _append_nt(path, data)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def write(kind: str, event: str, result: str = "-", ms: int = 0, taint: int = -1) -> None:
    try:
        HOME.mkdir(parents=True, exist_ok=True)
        if PATH.exists() and PATH.stat().st_size >= MAX:
            return
        _append(str(PATH), f"{time.strftime('%Y%m%d')} {kind} {event} {result} {ms} {taint}\n".encode("ascii", "replace"))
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
    broken = 0
    for ln in lines:
        p = ln.split()
        if len(p) != 6 or p[1] not in ("S", "E"):
            broken += 1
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
    if broken:
        out["_broken_lines"] = broken  # 0이 아니면 이 측정은 믿지 않는다
    return out
