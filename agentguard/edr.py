"""EDR: 파일 자체는 정상이어도 '행위'가 이상한 경우를 잡는다.

구성:
  - SigmaEngine : SigmaHQ 오픈소스 규칙(windows/process_creation, high/critical 558개)을
                  프로세스 생성 이벤트에 직접 적용하는 경량 실행기. contains/startswith/endswith/all/re/windash,
                  와일드카드, 'N of selection_*'/'all of them' 조건을 지원(base64offset은 미지원 → 해당 값만 불일치 처리).
  - 내장 행위 규칙: 시스템 프로세스 위장(경로 불일치), 사용자 쓰기 가능 폴더에서 실행된 새 실행파일 → AV 검사 연계
  - 지속성 감시   : Run/RunOnce 레지스트리 키 변화 감지 → 명령 규칙·AV 검사

이벤트 소스는 사용자 모드 폴링(psutil, 기본 0.5초)이다. 수 ms만 사는 프로세스는 놓칠 수 있어,
관리자 권한 배포에서는 Sysmon(EID 1)·ETW(Microsoft-Windows-Kernel-Process)로 교체하는 것을 권장한다
(SigmaEngine은 같은 필드명을 쓰므로 그대로 재사용된다).
"""
from __future__ import annotations

import ctypes
import fnmatch
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .engine import Finding

PKG_DIR = Path(__file__).resolve().parent.parent
SIGMA_DIRS = [*([Path(os.environ["AGENTGUARD_SIGMA"])] if os.environ.get("AGENTGUARD_SIGMA") else []),
              Path.home() / ".agentguard" / "rulesets" / "sigma" / "rules" / "windows" / "process_creation",
              PKG_DIR / "rulesets" / "sigma" / "rules" / "windows" / "process_creation"]
LEVEL_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "info"}


# ---------------------------------------------------------------- Sigma

def _windash(v: str) -> list[str]:
    if "-" not in v:
        return [v]
    out = set()
    for ch in ("-", "/", "\u2013", "\u2014", "\u2015"):
        out.add(re.sub(r"(^|\s)-", lambda m: m.group(1) + ch, v))
    return list(out)


class Unsupported(Exception):
    pass


RE_MAX = 5120


def _sigma_pattern(v: str) -> tuple[str, bool]:
    """Sigma 값 → (정규식, 와일드카드 포함 여부). 규칙: * ?는 와일드카드, \\* \\? \\\\는 문자 그대로."""
    out, i, wild = [], 0, False
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            out.append(re.escape(v[i + 1])); i += 2; continue
        if c == "*":
            out.append(".*"); wild = True
        elif c == "?":
            out.append("."); wild = True
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out), wild


def _literal(v: str) -> str:
    return re.sub(r"\\([*?\\])", r"\1", v)


def _compile_value(val, mods: list[str]):
    """값 하나 → 소문자 문자열을 받는 술어 함수."""
    if "exists" in mods:
        want = bool(val)
        return lambda s: (s is not None and s != "") == want
    if val is None or val == "":
        return lambda s: s is None or s == ""
    if "base64offset" in mods or "base64" in mods or "cidr" in mods or "fieldref" in mods:
        return lambda s: False  # 미지원 변환: 해당 값만 불일치
    if "re" in mods:
        rx = re.compile(str(val), re.I)  # 이벤트 값을 소문자로 정규화하므로 대소문자 무시(스펙과 다름, 문서화)
        # 일부 Sigma 정규식은 긴 입력에서 역추적이 커진다(26KB 명령줄에 1초). 정규식만 앞 4KB+뒤 1KB로 평가.
        return lambda s, rx=rx: s is not None and rx.search(s if len(s) <= RE_MAX else s[:4096] + " " + s[-1024:]) is not None
    raw = [str(val).lower()]
    if "windash" in mods:
        raw = _windash(raw[0])
    pats = [_sigma_pattern(v) for v in raw]
    if not any(w for _p, w in pats):  # 빠른 경로: 문자열 연산
        lits = [_literal(v) for v in raw]
        if "contains" in mods:
            return lambda s: s is not None and any(v in s for v in lits)
        if "startswith" in mods:
            return lambda s: s is not None and any(s.startswith(v) for v in lits)
        if "endswith" in mods:
            return lambda s: s is not None and any(s.endswith(v) for v in lits)
        return lambda s: s is not None and s in lits
    if "contains" in mods:
        rxs = [re.compile(p, re.S) for p, _w in pats]
        return lambda s: s is not None and any(r.search(s) for r in rxs)
    if "startswith" in mods:
        rxs = [re.compile(p, re.S) for p, _w in pats]
        return lambda s: s is not None and any(r.match(s) for r in rxs)
    if "endswith" in mods:
        rxs = [re.compile("(?:" + p + r")\Z", re.S) for p, _w in pats]
        return lambda s: s is not None and any(r.search(s) for r in rxs)
    rxs = [re.compile(p, re.S) for p, _w in pats]
    return lambda s: s is not None and any(r.fullmatch(s) for r in rxs)


def _compile_map(m: dict):
    checks = []
    for key, val in m.items():
        field, *mods = key.split("|")
        values = val if isinstance(val, list) else [val]
        preds = [_compile_value(v, mods) for v in values]
        if "all" in mods:
            checks.append((field, lambda s, preds=preds: all(p(s) for p in preds)))
        else:
            checks.append((field, lambda s, preds=preds: any(p(s) for p in preds)))
    return lambda ev: all(fn(ev.get(f)) for f, fn in checks)


def _compile_selection(sel):
    if isinstance(sel, dict):
        return _compile_map(sel)
    if isinstance(sel, list):
        if all(isinstance(x, dict) for x in sel):
            maps = [_compile_map(x) for x in sel]
            return lambda ev: any(m(ev) for m in maps)
        kws = [str(x).lower() for x in sel]
        return lambda ev: any(k in (ev.get("CommandLine") or "") for k in kws)
    return lambda ev: False


_TOK = re.compile(r"\(|\)|\b(?:and|or|not)\b|\b(?:1|all|any)\s+of\s+[\w*]+|[\w*]+", re.I)


def _compile_condition(cond: str, sels: dict):
    toks = [t.strip() for t in _TOK.findall(cond)]
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def names(pattern: str) -> list:
        if pattern.lower() == "them":
            return [v for k, v in sels.items() if not k.startswith("_")]
        return [v for k, v in sels.items() if fnmatch.fnmatch(k, pattern)]

    def atom():
        t = peek()
        if t == "(":
            take(); e = expr()
            if peek() == ")":
                take()
            return e
        if t == "not":
            take(); a = atom()
            return lambda ev: not a(ev)
        if t is None:
            raise Unsupported("조건식이 예상보다 일찍 끝남")
        tok = take()
        m = re.match(r"(1|all|any)\s+of\s+([\w*]+)", tok, re.I)
        if m:
            group = names(m.group(2))
            if not group:
                raise Unsupported(f"일치하는 선택자 없음: {tok}")
            if m.group(1).lower() == "all":
                return lambda ev: all(g(ev) for g in group)
            return lambda ev: any(g(ev) for g in group)
        s = sels.get(tok)
        if s is None:
            raise Unsupported(f"알 수 없는 식별자: {tok}")  # 조용히 False가 되면 `not x`가 항상 참이 된다
        return s

    def conj():
        a = atom()
        while peek() == "and":
            take(); b = atom(); a = (lambda x, y: lambda ev: x(ev) and y(ev))(a, b)
        return a

    def expr():
        a = conj()
        while peek() == "or":
            take(); b = conj(); a = (lambda x, y: lambda ev: x(ev) or y(ev))(a, b)
        return a

    result = expr()
    if pos != len(toks):
        raise Unsupported(f"해석하지 못한 토큰: {toks[pos:]}")
    return result


@dataclass
class SigmaRule:
    id: str
    title: str
    level: str
    tags: list
    match: object


class SigmaEngine:
    def __init__(self, rule_dir: Path | None = None, min_level: str = "high"):
        import yaml
        self.rules: list[SigmaRule] = []
        self.errors = 0
        d = rule_dir or next((p for p in SIGMA_DIRS if str(p) and p.is_dir()), None)
        if d is None:
            return
        order = ["informational", "low", "medium", "high", "critical"]
        for f in sorted(Path(d).glob("*.yml")):
            try:
                doc = yaml.safe_load(f.read_text(encoding="utf-8"))
                if order.index(doc.get("level", "low")) < order.index(min_level):
                    continue
                det = dict(doc["detection"])
                cond = det.pop("condition")
                det.pop("timeframe", None)
                sels = {k: _compile_selection(v) for k, v in det.items()}
                conds = cond if isinstance(cond, list) else [cond]
                cs = [_compile_condition(c, sels) for c in conds]
                self.rules.append(SigmaRule(doc.get("id", f.stem), doc.get("title", f.stem), doc.get("level", "high"),
                                            doc.get("tags", []), lambda ev, cs=cs: any(c(ev) for c in cs)))
            except Exception:  # noqa: BLE001
                self.errors += 1

    def evaluate(self, event: dict) -> list[Finding]:
        ev = {k: (v.lower() if isinstance(v, str) else v) for k, v in event.items()}
        out = []
        for r in self.rules:
            try:
                if r.match(ev):
                    attack = ",".join(t.replace("attack.", "").upper() for t in r.tags if re.match(r"attack\.t\d", t))
                    out.append(Finding(f"SIGMA:{r.id[:8]}", LEVEL_SEV.get(r.level, "high"), "edr",
                                       f"Sigma: {r.title}" + (f" [{attack}]" if attack else ""), event.get("CommandLine", "")[:160], "EDR"))
            except Exception:  # noqa: BLE001
                continue
        return out


# ---------------------------------------------------------------- PE 버전 정보

@lru_cache(maxsize=4096)
def pe_info(path: str) -> dict:
    """OriginalFileName/Description/Product/Company (Windows 버전 리소스)."""
    out = {}
    if os.name != "nt" or not path:
        return out
    try:
        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(path, None)
        if not size:
            return out
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return out
        ptr, ln = ctypes.c_void_p(), ctypes.c_uint()
        langs = []
        if ver.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(ptr), ctypes.byref(ln)) and ln.value:
            arr = (ctypes.c_uint16 * (ln.value // 2)).from_address(ptr.value)
            langs = [f"{arr[i]:04x}{arr[i + 1]:04x}" for i in range(0, len(arr), 2)]
        langs += ["040904b0", "040904e4", "041204b0"]
        for key, name in (("OriginalFilename", "OriginalFileName"), ("FileDescription", "Description"),
                          ("ProductName", "Product"), ("CompanyName", "Company")):
            for lg in langs:
                if ver.VerQueryValueW(buf, f"\\StringFileInfo\\{lg}\\{key}", ctypes.byref(ptr), ctypes.byref(ln)) and ln.value:
                    out[name] = ctypes.wstring_at(ptr.value, ln.value).rstrip("\x00")
                    break
    except (OSError, AttributeError, ValueError):
        pass
    return out


def process_event(proc) -> dict | None:
    """psutil.Process → Sysmon EID1과 같은 필드명의 이벤트."""
    import psutil
    try:
        with proc.oneshot():
            name = proc.name()
            if proc.pid in (0, 4):
                return None  # System Idle / System
            try:
                image = proc.exe() or None
            except psutil.Error:
                image = None  # 경로 미상: Sigma의 null 필터와 맞춘다
            try:
                cmd = " ".join(proc.cmdline())
            except psutil.Error:
                cmd = ""
            try:
                user = proc.username()
            except psutil.Error:
                user = ""
            ppid = proc.ppid()
    except psutil.Error:
        return None
    ev = {"Image": image, "CommandLine": cmd, "User": user, "ProcessId": proc.pid, "Name": name}
    try:
        ev["CurrentDirectory"] = proc.cwd() or None
    except psutil.Error:
        ev["CurrentDirectory"] = None
    ev["ParentImage"], ev["ParentCommandLine"] = None, None
    try:
        parent = psutil.Process(ppid)
        if parent.create_time() <= proc.create_time() + 1:  # PID 재사용된 '가짜 부모' 배제
            try:
                ev["ParentImage"] = parent.exe() or None
            except psutil.Error:
                pass  # 경로를 모르면 이름으로 대체하지 않는다(경로 기반 규칙 오판 방지)
            try:
                ev["ParentCommandLine"] = " ".join(parent.cmdline())
            except psutil.Error:
                pass
    except psutil.Error:
        pass
    ev.update(pe_info(image or ""))
    return ev


def allowlisted(finding: Finding, ev: dict, allow: list[dict]) -> bool:
    """config.json의 allowlist 항목과 맞으면 True. 항목 키: rule(접두어), image/parent/cmd(부분일치, 대소문자 무시)."""
    for a in allow:
        if a.get("rule") and not finding.rule_id.startswith(a["rule"]):
            continue
        if a.get("image") and a["image"].lower() not in (ev.get("Image") or "").lower():
            continue
        if a.get("parent") and a["parent"].lower() not in (ev.get("ParentImage") or "").lower():
            continue
        if a.get("cmd") and a["cmd"].lower() not in (ev.get("CommandLine") or "").lower():
            continue
        return True
    return False


# ---------------------------------------------------------------- 내장 행위 규칙

SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "smss.exe", "wininit.exe",
                "explorer.exe", "rundll32.exe", "taskhostw.exe", "spoolsv.exe", "dllhost.exe", "conhost.exe", "lsm.exe"}
WINDIR = os.environ.get("WINDIR", r"C:\Windows").lower()
USER_WRITABLE = re.compile(r"\\(appdata\\local\\temp|downloads|desktop|users\\public|appdata\\roaming|programdata)\\", re.I)


def builtin_rules(ev: dict) -> list[Finding]:
    out = []
    name = (ev.get("Name") or "").lower()
    image = (ev.get("Image") or "").lower()
    if name in SYSTEM_NAMES and os.path.isabs(image) and not image.startswith(WINDIR):
        out.append(Finding("B001", "critical", "edr", f"시스템 프로세스 이름 위장: {name}이(가) Windows 폴더 밖에서 실행", ev.get("Image", ""), "EDR"))
    orig = (ev.get("OriginalFileName") or "").lower()
    if orig and name and orig.endswith(".exe") and orig != name and orig in {"cmd.exe", "powershell.exe", "pwsh.dll", "rundll32.exe",
                                                                             "certutil.exe", "mshta.exe", "regsvr32.exe", "wscript.exe", "cscript.exe"}:
        out.append(Finding("B002", "high", "edr", f"이름을 바꾼 시스템 도구 실행: {orig} → {name}", ev.get("Image", ""), "EDR"))
    return out


def needs_av_scan(ev: dict) -> bool:
    image = ev.get("Image") or ""
    return bool(os.path.isabs(image) and USER_WRITABLE.search(image))


# ---------------------------------------------------------------- 지속성(레지스트리 Run 키)

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def read_run_keys() -> dict[str, str]:
    out = {}
    if os.name != "nt":
        return out
    import winreg
    for hive, sub in RUN_KEYS:
        root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        try:
            with winreg.OpenKey(root, sub) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    out[f"{hive}\\{sub}\\{name}"] = str(val)
                    i += 1
        except OSError:
            continue
    # 시작프로그램 폴더
    startup = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    if startup.is_dir():
        for f in startup.iterdir():
            out[f"Startup\\{f.name}"] = str(f)
    return out


def exe_from_command(cmd: str) -> str | None:
    m = re.match(r'\s*"([^"]+)"', cmd) or re.match(r"\s*(\S+\.(exe|bat|cmd|ps1|vbs|js|lnk))", cmd, re.I)
    return os.path.expandvars(m.group(1)) if m else None
