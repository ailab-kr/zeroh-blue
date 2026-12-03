"""랜섬웨어 탐지(경보 전용).

설계 원칙(2026-11-30 사고 이후):
  - 자동 대응(일시정지·종료) 없음. 탐지·경보만 한다. 대응은 사용자가 `agentguard suspend <pid>`로 직접.
  - 파일 이벤트에는 '누가 썼는지'가 없으므로 범인을 추측하지 않는다. 정확한 지목은 Sysmon(EID 11/23/26) 연동 후.
  - 미끼(canary)는 기본 꺼짐. 켜면 설치 시점의 크기·SHA-256을 기억하고, '내용이 실제로 바뀌었거나
    삭제·이름변경'된 경우만 경보한다(읽기·접근시간·속성 변경은 무시). 클라우드 동기화 폴더에는 두지 않는다.
  - 이벤트 처리 비용은 O(1): 카운터를 갱신하고, 무거운 판정은 0.5초에 한 번만.

신호:
  W001 미끼 파일 내용 변경·삭제·이름변경 (critical)
  W002 랜섬 노트(복구·복호화 안내 문구가 들어간 이름) 생성 (high)
  W003 알려진 랜섬웨어 확장자로 이름 변경 3건 이상 (critical)
  W004 짧은 시간에 '확장자가 바뀌는' 이름 변경이 같은 새 확장자로 15건 이상 (high)
  W005 대량 변경 + 원래 압축되지 않은 형식의 파일이 암호문 수준 엔트로피 (critical)
  W006 여러 폴더 대량 변경 (medium)
"""
from __future__ import annotations

import ctypes
import hashlib
import math
import os
import re
import threading
import time
from collections import Counter, deque
from pathlib import Path

from .engine import Finding
from .notify import alert

CANARY_PREFIXES = ("!!!_", "~~~_")
CANARY_NAMES = [f"{p}AgentGuard_보관문서{ext}" for p in CANARY_PREFIXES for ext in (".docx", ".xlsx")]
CANARY_MARK = "AgentGuard canary — 이 파일은 랜섬웨어 탐지용 미끼입니다. 지우거나 고치지 마세요.\n"

RANSOM_EXT = {
    ".locked", ".encrypted", ".crypt", ".crypted", ".cry", ".lockbit", ".akira", ".basta", ".royal",
    ".blacksuit", ".rhysida", ".medusa", ".phobos", ".dharma", ".djvu", ".makop", ".mallox", ".8base",
    ".ryk", ".conti", ".hive", ".babuk", ".cerber", ".locky", ".wncry", ".wnry", ".zepto", ".krab", ".gandcrab",
    ".magniber", ".hakbit", ".lockergoga", ".avos", ".qilin", ".cactus", ".bianlian",
}
# 랜섬 노트: '복호화·복구' + '파일' 맥락이 함께 있어야 한다(README.txt 단독은 정상)
NOTE_RX = re.compile(
    r"(decrypt|recover|restore|unlock)[\w\s\-]{0,20}(files?|data|instructions?|readme|info)"
    r"|(how[_\- ]?to)[\w\s\-]{0,10}(decrypt|recover|restore|unlock|back[_\- ]?files)"
    r"|(ransom|your[_\- ]files[_\- ]are|files[_\- ]encrypted)", re.I)
NOTE_EXT = {".txt", ".html", ".htm", ".hta", ".rtf", ".url"}
LOW_ENTROPY_EXT = {".txt", ".csv", ".log", ".md", ".json", ".xml", ".html", ".htm", ".py", ".js", ".ts", ".c", ".cpp",
                   ".java", ".ini", ".yaml", ".yml", ".sql", ".bmp"}
TEMP_EXT = {".tmp", ".bak", ".part", ".crdownload", ".partial", ".download", ".swp", ".lock", ".~tmp"}
CLOUD_MARKERS = ("onedrive", "dropbox", "google drive", "icloud")

BURST_WINDOW = 10.0
BURST_COUNT = 40
RENAME_SAME_EXT = 15
EVAL_EVERY = 0.5
MAX_EVENTS = 5000


def default_dirs() -> list[Path]:
    home = Path.home()
    cands = [home / d for d in ("Documents", "Desktop", "Pictures", "Downloads", "Videos", "Music")]
    cands += [p for p in home.glob("OneDrive*") if p.is_dir()]
    return [p for p in cands if p.is_dir()]


def is_cloud_synced(path: Path) -> bool:
    low = str(path).lower()
    if any(m in low for m in CLOUD_MARKERS):
        return True
    one = os.environ.get("OneDrive") or os.environ.get("OneDriveConsumer")
    return bool(one) and low.startswith(one.lower())


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _sha(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _set_attr(path: Path, attr: int) -> None:
    if os.name == "nt":
        try:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), attr)
        except (AttributeError, OSError):
            pass


def install_canaries(dirs: list[Path]) -> dict[str, str]:
    """미끼 파일을 만들고 {경로: sha256}을 돌려준다. 클라우드 동기화 폴더는 건너뛴다."""
    made: dict[str, str] = {}
    for d in dirs:
        if is_cloud_synced(d):
            continue
        for name in CANARY_NAMES:
            p = d / name
            if not p.exists():
                p.write_text(CANARY_MARK * 40, encoding="utf-8")
                _set_attr(p, 0x2)  # HIDDEN
            h = _sha(p)
            if h:
                made[str(p)] = h
    return made


def remove_canaries(dirs: list[Path]) -> int:
    n = 0
    for d in dirs:
        for name in CANARY_NAMES:
            p = d / name
            if p.exists():
                _set_attr(p, 0x80)  # NORMAL
                try:
                    p.unlink()
                    n += 1
                except OSError:
                    pass
    return n


def is_canary(path: str) -> bool:
    return Path(path).name in CANARY_NAMES


# ---------------------------------------------------------------- 수동 대응(사용자가 직접 실행)

def _proc_key(pid: int):
    import psutil
    p = psutil.Process(pid)
    return p, p.create_time()


def _suspended_path() -> Path:
    from .config import HOME
    return HOME / "suspended.json"


def suspended_list() -> dict:
    import json
    try:
        return json.loads(_suspended_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_suspended(data: dict) -> None:
    import json
    p = _suspended_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, p)


def suspend(pid: int) -> str:
    """사용자가 명시적으로 요청한 경우에만 호출된다(CLI `agentguard suspend`)."""
    import psutil
    try:
        p, ct = _proc_key(pid)
        name = p.name()
        p.suspend()
    except psutil.Error as e:
        return f"실패: {e}"
    data = suspended_list()
    data[str(pid)] = {"name": name, "create_time": ct, "ts": time.strftime("%Y-%m-%dT%H:%M:%S")}
    _save_suspended(data)
    return f"일시정지: {name}({pid})"


def resume(pid: int) -> str:
    import psutil
    data = suspended_list()
    rec = data.pop(str(pid), None)
    _save_suspended(data)
    try:
        p, ct = _proc_key(pid)
    except psutil.Error:
        return f"{pid}: 이미 종료됨(기록만 정리)"
    if rec and abs(rec.get("create_time", ct) - ct) > 1:
        return f"{pid}: 같은 번호의 다른 프로세스({p.name()})라서 건드리지 않음"
    try:
        p.resume()
        return f"재개: {p.name()}({pid})"
    except psutil.Error as e:
        return f"실패: {e}"


# ---------------------------------------------------------------- 탐지

class RansomwareGuard:
    def __init__(self, dirs: list[Path] | None = None, quiet: bool = False, canaries: bool = False, attribution=None):
        self.dirs = dirs or default_dirs()
        self.attribution = attribution  # Sysmon 파일 생성·삭제 기록(있으면 '누가'를 경보에 붙임)
        self.quiet = quiet
        self.lock = threading.Lock()
        self.events: deque[tuple[float, str, str, str]] = deque(maxlen=MAX_EVENTS)  # (t, kind, path, ext)
        self.changes = 0
        self.rename_ext: Counter = Counter()
        self.ransom_ext: list[str] = []
        self.dirs_touched: Counter = Counter()
        self.recent_low_entropy: deque[str] = deque(maxlen=8)
        self.last_eval = 0.0
        self.cooldown: dict[str, float] = {}
        self.canaries: dict[str, str] = install_canaries(self.dirs) if canaries else {}
        self.observer = None
        self.incidents: list[dict] = []

    # watchdog 스레드에서 호출: O(1)
    def on_event(self, kind: str, src: str, dest: str | None = None) -> None:
        now = time.time()
        for p in (src, dest):
            if p and p in self.canaries:
                self._check_canary(p, kind, dest)
                return
        path = dest or src
        name = Path(path).name
        ext = Path(path).suffix.lower()
        if kind in ("created", "moved") and ext in NOTE_EXT and NOTE_RX.search(Path(name).stem):
            self.incident("W002", "high", f"랜섬 노트로 보이는 파일 생성: {name}", path)
        with self.lock:
            self.events.append((now, kind, path, ext))
            if kind in ("modified", "moved", "deleted"):
                self.changes += 1
                self.dirs_touched[str(Path(path).parent)] += 1
            if kind == "moved" and dest:
                old_ext = Path(src).suffix.lower()
                if ext and ext != old_ext and ext not in TEMP_EXT and old_ext not in TEMP_EXT:
                    self.rename_ext[ext] += 1
                if ext in RANSOM_EXT:
                    self.ransom_ext.append(dest)
            if kind == "modified" and ext in LOW_ENTROPY_EXT:
                self.recent_low_entropy.append(path)
            self._expire(now)
        if now - self.last_eval >= EVAL_EVERY:
            self.last_eval = now
            self._evaluate(now)

    def _expire(self, now: float) -> None:
        while self.events and now - self.events[0][0] > BURST_WINDOW:
            t, kind, path, ext = self.events.popleft()
            if kind in ("modified", "moved", "deleted"):
                self.changes -= 1
                d = str(Path(path).parent)
                self.dirs_touched[d] -= 1
                if self.dirs_touched[d] <= 0:
                    del self.dirs_touched[d]
        if not self.events:
            self.rename_ext.clear()
            self.ransom_ext.clear()

    def _check_canary(self, path: str, kind: str, dest: str | None) -> None:
        if kind in ("deleted", "moved"):
            what = "삭제" if kind == "deleted" else f"이름 변경 → {dest}"
        else:
            now_hash = _sha(Path(path))
            if now_hash == self.canaries.get(path):
                return  # 읽기·접근시간·속성 변경: 무시
            what = "내용 변경"
        self.incident("W001", "critical", f"미끼 파일 {what} — 랜섬웨어 의심", path, force=True)

    def _evaluate(self, now: float) -> None:
        with self.lock:
            ransom = list(self.ransom_ext)
            top = self.rename_ext.most_common(1)
            changes = self.changes
            ndirs = len(self.dirs_touched)
            samples = list(self.recent_low_entropy)
        if len(ransom) >= 3:
            self.incident("W003", "critical", f"알려진 랜섬웨어 확장자로 {len(ransom)}개 파일 이름 변경", ransom[0])
        if top and top[0][1] >= RENAME_SAME_EXT:
            self.incident("W004", "high", f"{BURST_WINDOW:.0f}초 안에 {top[0][1]}개 파일의 확장자가 {top[0][0]}(으)로 바뀜", top[0][0])
        if changes >= BURST_COUNT:
            high = [p for p in samples if self._file_entropy(p) > 7.2]
            if len(high) >= 2:
                self.incident("W005", "critical", f"{changes}개 파일 대량 변경 + 텍스트 파일이 암호문 수준 엔트로피로 바뀜", high[0])
            elif ndirs >= 3:
                self.incident("W006", "medium", f"{BURST_WINDOW:.0f}초 안에 {ndirs}개 폴더에서 {changes}개 파일 변경", "")

    @staticmethod
    def _file_entropy(path: str) -> float:
        try:
            with open(path, "rb") as f:
                return entropy(f.read(65536))
        except OSError:
            return 0.0

    def incident(self, rule: str, sev: str, title: str, evidence: str, force: bool = False) -> None:
        now = time.time()
        if not force and now - self.cooldown.get(rule, 0) < 30:
            return  # 같은 종류는 30초에 한 번
        self.cooldown[rule] = now
        f = Finding(rule, sev, "ransomware", title, evidence, "RW")
        out = [f]
        who = self.attribution.who(evidence) if (self.attribution and evidence) else None
        if who:
            out.append(Finding("W101", "info", "attribution", f"Sysmon 기록상 이 파일을 만든·지운 프로세스: {who[0]} (pid {who[1]})", "", "RW"))
            out.append(Finding("W100", "info", "response", f"자동 대응 없음. 확인 후 `agentguard suspend {who[1]} --yes`", "", "RW"))
        else:
            out.append(Finding("W100", "info", "response",
                               "자동 대응 없음. `agentguard ps --writes`로 쓰기량 상위 프로세스를 확인한 뒤 `agentguard suspend <pid> --yes`", "", "RW"))
        self.incidents.append({"rule": rule, "sev": sev, "title": title, "who": who})
        alert("BLOCK" if sev == "critical" else "WARN", "랜섬웨어", title, out, quiet=self.quiet)

    # ------------------------------------------------------------ 실행

    def start(self) -> None:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        guard = self

        class H(FileSystemEventHandler):
            def on_any_event(self, e):
                if e.is_directory or e.event_type in ("opened", "closed", "closed_no_write"):
                    return
                try:
                    guard.on_event(e.event_type, e.src_path, getattr(e, "dest_path", None) or None)
                except Exception:  # noqa: BLE001  감시 스레드는 절대 죽지 않게
                    pass

        self.observer = Observer()
        for d in self.dirs:
            self.observer.schedule(H(), str(d), recursive=True)
        self.observer.start()

    def stop(self) -> None:
        if self.observer:
            self.observer.stop()
            self.observer.join(3)
        if self.canaries:
            remove_canaries({Path(p).parent for p in self.canaries})
