"""Sysmon 이벤트 소스 — 폴링 대신 이벤트 구독(EvtSubscribe)으로 받는다.

  EID 1  프로세스 생성   → Sigma(process_creation) 그대로 평가. 해시·무결성 수준·원본 파일명까지 채워짐
  EID 11 파일 생성        → 랜섬노트 등 파일을 '누가' 만들었는지 지목
  EID 23/26 파일 삭제     → 대량 삭제 프로세스 지목
  EID 13 레지스트리 값 설정 → Run 키 등 지속성 등록을 즉시 탐지(5초 폴링 대체)

Sysmon 로그 읽기 권한이 없으면(설치 전, 또는 권한 미부여) available()이 False → 폴링으로 자동 대체.
파싱 함수는 순수 함수라 Sysmon 없이도 테스트할 수 있다.
"""
from __future__ import annotations

import re
import threading
import time
import xml.etree.ElementTree as ET
from collections import OrderedDict

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def parse_event_xml(xml: str) -> tuple[int, dict]:
    root = ET.fromstring(xml)
    eid = int(root.find(f"{NS}System/{NS}EventID").text)
    data = {}
    for d in root.iter(f"{NS}Data"):
        name = d.get("Name")
        if name:
            data[name] = d.text if d.text not in (None, "-") else None
    return eid, data


def to_process_event(data: dict) -> dict:
    """Sysmon EID1 → Sigma 필드(이름이 같아 거의 그대로). Name은 내장 규칙용."""
    ev = {k: data.get(k) for k in ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "OriginalFileName",
                                   "Description", "Product", "Company", "User", "ParentUser", "IntegrityLevel",
                                   "Hashes", "CurrentDirectory")}
    img = ev.get("Image") or ""
    ev["Name"] = re.split(r"[\\/]", img)[-1] if img else ""
    try:
        ev["ProcessId"] = int(data.get("ProcessId") or 0)
        ev["ParentProcessId"] = int(data.get("ParentProcessId") or 0)
    except ValueError:
        ev["ProcessId"] = ev["ParentProcessId"] = 0
    ev["CommandLine"] = ev.get("CommandLine") or ""
    return ev


class FileAttribution:
    """최근 파일 생성·삭제를 한 프로세스(경로 → 이미지·PID). 랜섬웨어 경보에 '누가'를 붙인다."""

    def __init__(self, keep: int = 20000):
        self.keep = keep
        self.map: OrderedDict[str, tuple[str, int, float]] = OrderedDict()
        self.lock = threading.Lock()

    def add(self, path: str | None, image: str | None, pid: int) -> None:
        if not path:
            return
        with self.lock:
            self.map[path.lower()] = (image or "?", pid, time.time())
            self.map.move_to_end(path.lower())
            while len(self.map) > self.keep:
                self.map.popitem(last=False)

    def who(self, path: str) -> tuple[str, int] | None:
        with self.lock:
            v = self.map.get(path.lower())
        return (v[0], v[1]) if v else None


def available() -> tuple[bool, str]:
    try:
        import win32evtlog
    except ImportError:
        return False, "pywin32 미설치"
    try:
        h = win32evtlog.EvtQuery(CHANNEL, win32evtlog.EvtQueryReverseDirection, "*")
        win32evtlog.EvtNext(h, 1)
        return True, "ok"
    except Exception as e:  # noqa: BLE001  (채널 없음 = 미설치, 접근 거부 = 권한 없음)
        msg = str(e)
        if "15007" in msg or "not found" in msg.lower():
            return False, "Sysmon 미설치"
        if "5" in msg.split(",")[0] or "denied" in msg.lower():
            return False, "Sysmon 로그 읽기 권한 없음"
        return False, f"Sysmon 로그 열기 실패: {msg[:80]}"


class SysmonSource:
    """EvtSubscribe 콜백(별도 스레드)에서 이벤트를 받아 핸들러로 넘긴다."""

    def __init__(self, on_process, on_file=None, on_registry=None):
        self.on_process, self.on_file, self.on_registry = on_process, on_file, on_registry
        self.handle = None
        self.count = 0
        self.errors = 0

    def _cb(self, action, context, event):
        import win32evtlog
        try:
            if action != win32evtlog.EvtSubscribeActionDeliver:
                return 0
            eid, data = parse_event_xml(win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml))
            self.count += 1
            if eid == 1:
                self.on_process(to_process_event(data))
            elif eid in (11, 23, 26) and self.on_file:
                self.on_file(eid, data)
            elif eid in (12, 13, 14) and self.on_registry:
                self.on_registry(eid, data)
        except Exception:  # noqa: BLE001  구독 콜백은 절대 예외를 밖으로 던지지 않는다
            self.errors += 1
        return 0

    def start(self) -> None:
        import win32evtlog
        self.handle = win32evtlog.EvtSubscribe(CHANNEL, win32evtlog.EvtSubscribeToFutureEvents,
                                               Query="*[System[(EventID=1 or EventID=11 or EventID=13 or EventID=23 or EventID=26)]]",
                                               Callback=self._cb)

    def stop(self) -> None:
        self.handle = None  # 핸들 해제 시 구독 종료
