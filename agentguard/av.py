"""안티바이러스: 파일이 악성인지 판정한다(경보 전용 — 격리·삭제하지 않음).

엔진(빠른 것부터):
  1) 해시 캐시(SQLite): (경로, 크기, mtime_ns) → SHA-256 → 판정. 엔진 키에 규칙·서명 버전과 MOTW 포함.
  2) YARA(YARA-Forge core 5천여 규칙, 컴파일본 캐시): 스레드 병렬(검사 중 GIL 해제).
  3) 휴리스틱: 스크립트의 위험 명령(앞뒤 64KB), 피클 모델 정적 검사, 이중 확장자·RTLO 위장.
  4) Microsoft Defender(MpCmdRun -DisableRemediation): 의심 파일, 인터넷에서 받은 실행파일, --deep일 때만.

판정: MALICIOUS / SUSPICIOUS / CLEAN / SKIPPED. 64MB 초과 파일은 앞 32MB + 끝 8MB만 YARA 검사.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .config import HOME
from .engine import RULES, SEV_ORDER, Finding, _command_findings, _script_lines, _RULES_PATH
from . import modelscan

AV_VERSION = "av4"
PKG_DIR = Path(__file__).resolve().parent.parent
YARA_SRC_CANDIDATES = [
    *([Path(os.environ["AGENTGUARD_YARA"])] if os.environ.get("AGENTGUARD_YARA") else []),
    HOME / "rulesets" / "yara-rules-core.yar",
    PKG_DIR / "rulesets" / "yara" / "packages" / "core" / "yara-rules-core.yar",
]
CACHE_DB = HOME / "scan-cache.db"
MPCMDRUN = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender" / "MpCmdRun.exe"

MAX_SIZE = 64 * 1024 * 1024
BIG_HEAD, BIG_TAIL = 32 * 1024 * 1024, 8 * 1024 * 1024
MAX_BIG = 2 * 1024 * 1024 * 1024
EXEC_EXT = {".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".msi", ".msix", ".appx", ".ocx", ".drv", ".efi", ".pif", ".msc"}
SCRIPT_EXT = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh", ".py", ".lnk", ".scf",
              ".url", ".reg", ".appref-ms", ".library-ms", ".settingcontent-ms"}
DOC_EXT = {".doc", ".docm", ".docx", ".dotm", ".xls", ".xlsm", ".xlsx", ".xlam", ".ppt", ".pptm", ".ppam", ".pdf", ".rtf",
           ".one", ".iso", ".img", ".vhd", ".vhdx", ".zip", ".7z", ".rar", ".cab", ".msu", ".jar", ".chm", ".xll",
           ".html", ".htm", ".svg", ".gz", ".tgz"}
MODEL_EXT = modelscan.PICKLE_EXT | {".safetensors", ".gguf"}
MAGIC = (b"MZ", b"PK\x03\x04", b"%PDF", b"\xd0\xcf\x11\xe0", b"{\\rtf", b"\x7fELF", b"#!", b"7z\xbc\xaf\x27\x1c",
         b"Rar!\x1a\x07", b"MSCF", b"\x1f\x8b")
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "$Recycle.Bin", "WinSxS"}
EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
NO_CACHE_RULES = {"V090", "V091", "V098", "F010", "F099"}  # 일시적 오류는 캐시하지 않음


@dataclass
class ScanResult:
    path: str
    verdict: str
    findings: list[Finding] = field(default_factory=list)
    sha256: str = ""
    ms: int = 0
    cached: bool = False

    def to_dict(self) -> dict:
        return {"path": self.path, "verdict": self.verdict, "sha256": self.sha256, "ms": self.ms, "cached": self.cached,
                "findings": [f.to_dict() for f in self.findings]}


# ---------------------------------------------------------------- YARA

_rules = None
_rules_lock = threading.Lock()
_rules_version = "none"
yara_error = ""


def yara_source() -> Path | None:
    for p in YARA_SRC_CANDIDATES:
        if p.is_file():
            return p
    return None


def load_yara(force: bool = False):
    """원본 해시별 컴파일본(.yarc)을 캐시한다. 컴파일 실패 시 None(나머지 엔진은 계속 동작)."""
    global _rules, _rules_version, yara_error
    with _rules_lock:
        if _rules is not None and not force:
            return _rules
        try:
            import yara
        except ImportError:
            yara_error = "yara-python 미설치"
            return None
        src = yara_source()
        if src is None:
            yara_error = "YARA 규칙 파일 없음"
            return None
        digest = hashlib.sha256(src.read_bytes()).hexdigest()[:12]
        _rules_version = f"yara-{digest}"
        compiled = HOME / f"yara-{digest}.yarc"
        if compiled.exists() and not force:
            try:
                _rules = yara.load(str(compiled))
                return _rules
            except yara.Error:
                pass
        try:
            rules = yara.compile(filepath=str(src), externals=EXTERNALS)
        except yara.Error as e:
            yara_error = f"YARA 컴파일 실패: {e}"
            return None
        HOME.mkdir(parents=True, exist_ok=True)
        tmp = compiled.with_suffix(".tmp")
        rules.save(str(tmp))
        os.replace(tmp, compiled)
        for old in HOME.glob("yara-*.yarc"):
            if old != compiled:
                try:
                    old.unlink()
                except OSError:
                    pass
        _rules = rules
        return _rules


def _yara_sev(meta: dict) -> str:
    """YARA-Forge score: 75↑ 악성 확신, 60–74 의심 강함, 40–59 의심."""
    try:
        score = int(meta.get("score", 60))
    except (TypeError, ValueError):
        score = 60
    if score >= 75:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def _yara_scan(path: Path, size: int) -> list[Finding]:
    rules = load_yara()
    if rules is None:
        return []
    ext = {"filename": path.name, "filepath": str(path), "extension": path.suffix.lower().lstrip("."), "filetype": "", "owner": ""}
    try:
        if size <= MAX_SIZE:
            matches = rules.match(str(path), externals=ext, timeout=15)
        else:
            with path.open("rb") as f:
                head = f.read(BIG_HEAD)
                f.seek(max(0, size - BIG_TAIL))
                tail = f.read(BIG_TAIL)
            matches = rules.match(data=head, externals=ext, timeout=15) + rules.match(data=tail, externals=ext, timeout=15)
    except Exception as e:  # noqa: BLE001  (yara.TimeoutError 등)
        return [Finding("V090", "low", "av", f"YARA 검사 실패: {type(e).__name__}", str(path), "AV")]
    out = []
    for m in matches:
        meta = m.meta or {}
        desc = str(meta.get("description", ""))[:120]
        out.append(Finding("V100", _yara_sev(meta), "malware", f"YARA {m.rule}" + (f": {desc}" if desc else ""), str(path), "AV"))
    return out


# ---------------------------------------------------------------- Defender

def defender_version() -> str:
    if os.name != "nt":
        return ""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Defender\Signature Updates") as k:
            return str(winreg.QueryValueEx(k, "AVSignatureVersion")[0])
    except OSError:
        return ""


def defender_scan(path: Path, timeout: int = 120) -> list[Finding]:
    """-DisableRemediation: 탐지만 보고하고 격리·삭제는 하지 않는다."""
    if not MPCMDRUN.exists():
        return []
    try:
        r = subprocess.run([str(MPCMDRUN), "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"],
                           capture_output=True, timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as e:
        return [Finding("V091", "low", "av", f"Defender 검사 실패: {type(e).__name__}", str(path), "AV")]
    out = r.stdout.decode("utf-8", errors="replace") + r.stderr.decode("utf-8", errors="replace")
    if r.returncode == 2 or "Threat " in out:
        names = re.findall(r"Threat\s*:\s*(.+)", out)
        return [Finding("V001", "critical", "malware", f"Microsoft Defender 탐지: {', '.join(n.strip() for n in names) or '위협'}", str(path), "AV")]
    return []


# ---------------------------------------------------------------- 서명 확인(YARA 오탐 완화)

TRUSTED_SIGNERS = ("O=Microsoft Corporation",)
_SIG_PS = ("$s = Get-AuthenticodeSignature -LiteralPath $env:AG_PATH; "
           "Write-Output ([string]$s.Status + '|' + [string]$s.SignerCertificate.Subject)")


def trusted_signature(path: Path) -> str | None:
    """유효한 Authenticode 서명이고 서명자가 신뢰 목록에 있으면 서명자 문자열. YARA 일치가 있을 때만 호출(느림)."""
    if os.name != "nt":
        return None
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _SIG_PS],
                           env={**os.environ, "AG_PATH": str(path)}, capture_output=True, timeout=20,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = r.stdout.decode("utf-8", errors="replace").strip()
    status, _, subject = out.partition("|")
    if status == "Valid" and any(t in subject for t in TRUSTED_SIGNERS):
        return subject[:120]
    return None


# ---------------------------------------------------------------- 휴리스틱

def _motw(path: Path) -> str | None:
    try:
        with open(str(path) + ":Zone.Identifier", encoding="utf-8", errors="replace") as f:
            txt = f.read(4096)
    except OSError:
        return None
    zone = re.search(r"ZoneId=(\d)", txt)
    url = re.search(r"HostUrl=(\S+)", txt)
    if zone and zone.group(1) in ("3", "4"):
        return url.group(1) if url else "인터넷"
    return None


def _read_head_tail(path: Path, size: int, n: int = 65536) -> str:
    with path.open("rb") as f:
        head = f.read(n)
        tail = b""
        if size > 2 * n:
            f.seek(size - n)
            tail = f.read(n)
    return (head + b"\n" + tail).decode("utf-8", errors="replace")


def _heuristics(path: Path, head: bytes, size: int) -> list[Finding]:
    out: list[Finding] = []
    ext = path.suffix.lower()
    if ext in SCRIPT_EXT:
        try:
            text = _read_head_tail(path, size)
        except OSError:
            text = ""
        for f in _command_findings(_script_lines(text)):
            f.message = "스크립트 내 " + f.message
            f.evidence = f.evidence[:120]
            f.layer = "AV"
            out.append(f)
    if ext in MODEL_EXT:
        out += [f for f in modelscan.scan_file(path) if f.severity != "info"]
    if ext in EXEC_EXT | SCRIPT_EXT and re.search(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|hwpx?)\s*\.[a-z0-9-]+$", path.name, re.I):
        out.append(Finding("V200", "high", "masquerade", "이중 확장자로 문서처럼 위장한 실행 파일", path.name, "AV"))
    if "\u202e" in path.name:
        out.append(Finding("V201", "high", "masquerade", "RTLO 문자로 확장자를 뒤집어 위장", path.name, "AV"))
    return out


def is_target(path: Path, head: bytes = b"") -> bool:
    ext = path.suffix.lower()
    if ext in EXEC_EXT | SCRIPT_EXT | DOC_EXT | MODEL_EXT:
        return True
    return head.startswith(MAGIC)


# ---------------------------------------------------------------- 캐시

class Cache:
    def __init__(self, path: Path = CACHE_DB):
        HOME.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS files2(path TEXT PRIMARY KEY, size INT, mtime_ns INT, sha256 TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS verdicts(sha256 TEXT, engine TEXT, verdict TEXT, findings TEXT, PRIMARY KEY(sha256, engine))")
        self.lock = threading.Lock()

    def sha_for(self, path: Path, st) -> str | None:
        with self.lock:
            row = self.db.execute("SELECT size, mtime_ns, sha256 FROM files2 WHERE path=?", (str(path),)).fetchone()
        if row and row[0] == st.st_size and row[1] == st.st_mtime_ns:
            return row[2]
        return None

    def put_sha(self, path: Path, st, sha: str) -> None:
        with self.lock:
            self.db.execute("REPLACE INTO files2 VALUES(?,?,?,?)", (str(path), st.st_size, st.st_mtime_ns, sha))

    def get(self, sha: str, engine: str):
        with self.lock:
            return self.db.execute("SELECT verdict, findings FROM verdicts WHERE sha256=? AND engine=?", (sha, engine)).fetchone()

    def put(self, sha: str, engine: str, verdict: str, findings_json: str) -> None:
        with self.lock:
            self.db.execute("REPLACE INTO verdicts VALUES(?,?,?,?)", (sha, engine, verdict, findings_json))

    def close(self) -> None:
        with self.lock:
            self.db.close()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _verdict(findings: list[Finding]) -> str:
    worst = max((SEV_ORDER.index(f.severity) for f in findings), default=0)
    if worst >= SEV_ORDER.index("critical"):
        return "MALICIOUS"
    if worst >= SEV_ORDER.index("medium"):
        return "SUSPICIOUS"
    return "CLEAN"


# ---------------------------------------------------------------- 스캐너

class Scanner:
    def __init__(self, deep: bool = False, use_defender: bool = True, workers: int | None = None):
        self.deep = deep
        self.use_defender = use_defender and MPCMDRUN.exists()
        self.cache = Cache()
        self.workers = workers or min(8, (os.cpu_count() or 4))
        load_yara()
        rules_hash = hashlib.sha256(_RULES_PATH.read_bytes()).hexdigest()[:8]
        dv = defender_version() if self.use_defender else ""
        self.engine = f"{AV_VERSION}|{_rules_version}|r{rules_hash}|d{dv}|{'D' if deep else ''}"

    def scan_file(self, path: Path, force_target: bool = False) -> ScanResult:
        try:
            return self._scan_file(Path(path), force_target)
        except Exception as e:  # noqa: BLE001  파일 하나의 오류가 전체 검사를 멈추지 않게
            return ScanResult(str(path), "SKIPPED", [Finding("V098", "info", "av", f"검사 오류: {type(e).__name__}", str(path), "AV")])

    def _scan_file(self, path: Path, force_target: bool) -> ScanResult:
        t0 = time.perf_counter()
        try:
            st = path.stat()
            with path.open("rb") as f:
                head = f.read(16)
        except OSError as e:
            return ScanResult(str(path), "SKIPPED", [Finding("V098", "info", "av", f"읽기 불가: {e.strerror}", str(path), "AV")])
        if st.st_size == 0 or st.st_size > MAX_BIG or not (force_target or is_target(path, head)):
            return ScanResult(str(path), "SKIPPED")
        sha = self.cache.sha_for(path, st)
        if sha is None:
            sha = _sha256(path)
            self.cache.put_sha(path, st, sha)
        motw = _motw(path)
        engine = f"{self.engine}|m{1 if motw else 0}"
        hit = self.cache.get(sha, engine)
        if hit:
            fs = [Finding(**d) for d in json.loads(hit[1])]
            return ScanResult(str(path), hit[0], fs, sha, int((time.perf_counter() - t0) * 1000), True)
        findings = _yara_scan(path, st.st_size) + _heuristics(path, head, st.st_size)
        yara_hits = [f for f in findings if f.rule_id == "V100" and SEV_ORDER.index(f.severity) >= SEV_ORDER.index("medium")]
        if yara_hits and head.startswith(b"MZ"):
            signer = trusted_signature(path)
            if signer:  # 예: MRT.exe(악성코드 제거 도구)는 탐지용 문자열을 품고 있어 YARA에 걸린다
                for f in yara_hits:
                    f.severity = "info"
                    f.message += " — 신뢰 서명 파일이라 무시"
                findings.append(Finding("V310", "info", "origin", f"유효한 서명: {signer}", str(path), "AV"))
        suspicious = any(SEV_ORDER.index(f.severity) >= SEV_ORDER.index("medium") for f in findings)
        risky_type = path.suffix.lower() in EXEC_EXT | SCRIPT_EXT or head.startswith(b"MZ")
        if self.use_defender and (self.deep or suspicious or (motw and risky_type)):
            findings += defender_scan(path)
        if motw and findings:
            findings.append(Finding("V300", "info", "origin", f"인터넷에서 받은 파일(MOTW): {motw[:120]}", str(path), "AV"))
        v = _verdict(findings)
        try:
            st2 = path.stat()
            unchanged = (st2.st_size, st2.st_mtime_ns) == (st.st_size, st.st_mtime_ns)
        except OSError:
            unchanged = False
        if unchanged and not any(f.rule_id in NO_CACHE_RULES for f in findings):
            self.cache.put(sha, engine, v, json.dumps([f.to_dict() for f in findings], ensure_ascii=False))
        return ScanResult(str(path), v, findings, sha, int((time.perf_counter() - t0) * 1000))

    def iter_files(self, roots: list[Path]):
        for root in roots:
            root = Path(root)
            if root.is_file():
                yield root
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for n in filenames:
                    yield Path(dirpath) / n

    def scan(self, roots: list[Path], on_result=None) -> list[ScanResult]:
        """작업 큐에 최대 workers*4개만 올려 메모리를 일정하게 유지한다."""
        results: list[ScanResult] = []
        sem = threading.BoundedSemaphore(self.workers * 4)
        lock = threading.Lock()

        def done(fut):
            sem.release()
            r = fut.result()
            if r.verdict == "SKIPPED":
                return
            with lock:
                results.append(r)
                if on_result:
                    on_result(r)

        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            for f in self.iter_files(roots):
                sem.acquire()
                ex.submit(self.scan_file, f).add_done_callback(done)
        return results
