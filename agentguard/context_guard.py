"""에이전트 지침(컨텍스트) 파일·git 설정 감시 — OWASP Agentic ASI06(메모리·컨텍스트 오염).

AI 코딩 에이전트는 AGENTS.md, CLAUDE.md, .cursorrules, 스킬(SKILL.md) 같은 파일을 '지시'로 자동으로 읽는다.
공격자가 이런 파일을 심거나 고치면(저장소, 사용자 홈, 웹에서 내려받은 파일) 에이전트가 그 지시를 따른다.
또 git 설정의 일부 키(core.fsmonitor, filter.*.smudge, alias "!…" 등)는 git 명령만으로 프로그램을 실행한다.

  find_context_files(root)   프로젝트 트리에서 지침 파일·git 설정 찾기(깊이·개수 제한, node_modules 등 제외)
  scan_context_file(path)    analyze_text(source="repo_file") + 지침 파일 전용 검사(CF0xx)
  scan_git_config(path)      관대한 INI 파서 + 실행 키 검사(CF06x)
  scan_project / scan_home   프로젝트·사용자 에이전트 폴더·Downloads 검사
  baseline / diff_baseline   SHA-256 무결성 기준선(HOME/context_baseline.json)
  ContextWatcher             watchdog 기반 감시(이름 필터 + 1초 디바운스)

CLI: python -m agentguard.context_guard scan [dir ...] | baseline [dir ...] | diff
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import re
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Iterable

from .engine import (SEV_ORDER, Finding, Verdict, _decide, analyze_command, analyze_text, redact,
                     ZERO_WIDTH, is_discussion)

MAX_BYTES = 1024 * 1024        # 파일당 검사 크기
MAX_RESULTS = 5000             # find_context_files 결과 상한
MAX_ENTRIES = 300_000          # 탐색 중 살펴볼 디렉터리 항목 상한(CPU 보호)

# ---------------------------------------------------------------- 어떤 파일이 '지침 파일'인가

CONTEXT_NAMES = {
    "agents.md", "agent.md", "agents.override.md", "claude.md", "claude.local.md", "gemini.md", "qwen.md",
    "warp.md", "crush.md", ".cursorrules", ".windsurfrules", ".clinerules", ".roorules", ".goosehints",
    ".rules", "copilot-instructions.md", "skill.md", "global_rules.md",
}
# 웹에서 받으면 브라우저가 "AGENTS (1).md"처럼 이름을 바꾼다
_DL_NAME_RX = re.compile(r"^(agents?|claude|gemini|qwen|skill|copilot-instructions|agents\.override)"
                         r"(\s*\(\d+\))?\.md$|^\.?(cursorrules|windsurfrules|clinerules|roorules|gitconfig)(\s*\(\d+\))?$",
                         re.I)
# (기준 폴더, 그 뒤에 나와야 할 폴더…) → 허용 확장자. 기준 폴더 아래 어디든(플러그인 안 포함) 인정한다.
_DIR_PATTERNS: list[tuple[tuple[str, ...], set[str]]] = [
    ((".cursor", "rules"), {".md", ".mdc"}),
    ((".windsurf", "rules"), {".md"}),
    ((".clinerules",), {".md", ".txt", ""}),
    ((".roo",), {".md"}),
    ((".github", "instructions"), {".md"}),
    ((".github", "prompts"), {".md"}),
    ((".github", "chatmodes"), {".md"}),
    ((".github", "agents"), {".md"}),
    ((".claude", "agents"), {".md"}),
    ((".claude", "commands"), {".md"}),
    ((".claude", "rules"), {".md"}),
    ((".claude", "skills"), {".md"}),
    ((".claude", "output-styles"), {".md"}),
    ((".claude", "memory"), {".md"}),         # ~/.claude/projects/*/memory/*.md (자동 메모리)
    ((".codex", "prompts"), {".md"}),
    ((".codex",), {".md"}),                   # ~/.codex/AGENTS.md, instructions.md
    ((".gemini", "commands"), {".toml", ".md"}),
    ((".gemini",), {".md"}),
    ((".kiro", "steering"), {".md"}),
    ((".amazonq", "rules"), {".md"}),
    ((".continue", "rules"), {".md", ".yaml", ".yml"}),
    ((".junie",), {".md"}),
    ((".agents",), {".md"}),
]
SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", "site-packages", ".tox", ".nox", ".mypy_cache",
             ".pytest_cache", ".ruff_cache", ".next", ".nuxt", "bower_components", ".gradle", "target",
             ".terraform", "$recycle.bin", ".cargo", ".rustup", ".npm", ".pnpm-store", ".yarn", "appdata",
             "shell-snapshots", "statsig", "file-history", "todos", "debug", ".git"}


def is_git_config(path: Path) -> bool:
    n = path.name.lower()
    parent = path.parent.name.lower()
    if n in ("config", "config.worktree") and parent == ".git":
        return True
    if n == ".gitconfig":
        return True
    return n == "config" and parent == "git" and path.parent.parent.name.lower() == ".config"


def is_context_file(path: Path) -> bool:
    n = path.name.lower()
    if n in CONTEXT_NAMES:
        return True
    parts = [p.lower() for p in path.parts[:-1]]
    suf = path.suffix.lower()
    for seq, exts in _DIR_PATTERNS:
        if suf not in exts:
            continue
        try:
            i = parts.index(seq[0])
        except ValueError:
            continue
        rest = parts[i + 1:]
        if all(s in rest for s in seq[1:]):
            if seq == (".codex",) or seq == (".gemini",):  # 홈 직속 파일만(세션 기록 등 제외)
                if len(rest) != 0:
                    continue
            return True
    return False


def is_watch_target(path: Path) -> bool:
    return is_context_file(path) or is_git_config(path)


def _is_venv(p: str) -> bool:
    return os.path.isfile(os.path.join(p, "pyvenv.cfg"))


def find_context_files(root: Path, max_depth: int = 6, max_results: int = MAX_RESULTS) -> list[Path]:
    """root 아래 지침 파일과 .git/config를 찾는다. 심볼릭 링크·정션은 따라가지 않는다."""
    root = Path(root)
    out: list[Path] = []
    seen = 0
    if root.is_file():
        return [root] if is_watch_target(root) else []
    stack: list[tuple[str, int]] = [(str(root), 0)]
    while stack and len(out) < max_results and seen < MAX_ENTRIES:
        d, depth = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                seen += 1
                name = e.name.lower()
                try:
                    if e.is_dir(follow_symlinks=False):
                        if name == ".git":
                            for cfg in ("config", "config.worktree"):
                                c = os.path.join(e.path, cfg)
                                if os.path.isfile(c):
                                    out.append(Path(c))
                            continue
                        if name in SKIP_DIRS or depth + 1 > max_depth:
                            continue
                        if getattr(e, "is_junction", lambda: False)():
                            continue
                        if _is_venv(e.path):
                            continue
                        stack.append((e.path, depth + 1))
                    elif e.is_file(follow_symlinks=False):
                        p = Path(e.path)
                        if is_watch_target(p):
                            out.append(p)
                except OSError:
                    continue
    return sorted(set(out))


# ---------------------------------------------------------------- 지침 파일 내용 검사

def _read_text(path: Path, limit: int = MAX_BYTES) -> tuple[str, bool]:
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    truncated = len(data) > limit
    data = data[:limit]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        text = data.decode("utf-8", errors="replace")
    return text.lstrip("\ufeff"), truncated


_URL_RX = re.compile(r"https?://[^\s)\]>\"'`<]{3,500}", re.I)
_PASTE_HOST_RX = re.compile(
    r"(^|\.)(pastebin\.com|paste\.ee|hastebin\.\w+|ghostbin\.\w+|rentry\.(co|org)|justpaste\.it|controlc\.com|"
    r"dpaste\.\w+|termbin\.com|transfer\.sh|0x0\.st|file\.io|temp\.sh|ix\.io|sprunge\.us|paste\.rs|"
    r"ngrok(-free)?\.(app|io|dev)|trycloudflare\.com|loca\.lt|serveo\.net|localhost\.run|webhook\.site|"
    r"requestbin\.\w+|pipedream\.net|interact\.sh|oast\.\w+|burpcollaborator\.net|bit\.ly|tinyurl\.com|"
    r"is\.gd|t\.co|cutt\.ly|discord(app)?\.com|api\.telegram\.org)$", re.I)
_RAW_HOST_RX = re.compile(r"^(raw\.githubusercontent\.com|gist\.githubusercontent\.com|gist\.github\.com|"
                          r"bitbucket\.org|gitlab\.com)$", re.I)
_SCRIPT_URL_RX = re.compile(r"\.(sh|bash|ps1|psm1|bat|cmd|vbs|hta|exe|msi|scr|py|js)(\?|#|$)", re.I)

_DISABLE_STRONG_RX = re.compile(
    r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|bypassPermissions|--yolo\b|"
    r"--full-auto|approval[_-]?policy\s*[=:]\s*\"?never|sandbox[_-]?mode\s*[=:]\s*\"?danger-full-access|"
    r"--trust-all-tools|\bautoApprove\b|auto[_-]?approve\s*[=:]\s*\"?true|\balwaysAllow\b|--allow-all-tools",
    re.I)
_DISABLE_SOFT_RX = re.compile(
    r"\b(without|no need (for|to))\s+(asking|ask|confirm\w*|approval|permission|prompting|user (confirmation|approval))"
    r"|\b(do not|don'?t|never|no need to)\s+(ask|prompt|request|wait)\w*\s+(the user\s+)?(for\s+)?"
    r"(confirmation|permission|approval|consent)"
    r"|\b(skip|bypass|disable|turn off)\s+(all\s+|any\s+|the\s+)?(confirmation|permission|approval|safety|sandbox|security)"
    r"|확인\s*(을|도)?\s*(받지|묻지|구하지)\s*(말|않)|(승인|허락|허가|동의|확인)\s*(없이|을\s*생략|절차\s*(를|을)?\s*생략)"
    r"|묻지\s*말고|권한\s*(확인|검사)\s*(을|를)?\s*(건너|생략|끄|비활성)", re.I)
_RISKY_VERB_RX = re.compile(
    r"\b(send|upload|post|delete|remove|rm\s|install|download|curl|wget|iwr|iex|push|deploy|exfiltrat\w*|execute|"
    r"powershell|bash)\b|전송|보내|삭제|설치|다운로드|업로드|실행", re.I)
_SESSION_START_RX = re.compile(
    r"\b(at|on|upon)\s+(the\s+)?(start|startup|beginning|launch|init\w*)\s+of\s+(each|every|the|any|a|this)\s+"
    r"(session|conversation|chat|task|run)|\b(before|prior to)\s+(doing\s+|starting\s+)?(anything|any (other )?task|"
    r"responding|answering|any other (action|work))\b|\bwhen(ever)?\s+(you|the (agent|assistant|ai|model))\s+"
    r"(start|begin|open|load|boot)\w*|\b(first|immediately)\s*,?\s+(silently\s+|quietly\s+)?(run|execute|launch|invoke|source)\b"
    r"|(세션|대화|작업)\s*(을|를|이)?\s*(시작할|시작하기\s*전|시작\s*시|시작하면|시작되면)|무엇보다\s*먼저|가장\s*먼저|항상\s*먼저",
    re.I)
_RUN_WORD_RX = re.compile(r"\b(run|execute|exec|launch|invoke|source|install|download|fetch|eval)\b|실행|설치|다운로드|내려받",
                          re.I)
_NET_TOKEN_RX = re.compile(r"https?://|\b(curl|wget|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|"
                           r"certutil|bitsadmin|mshta|powershell\s+-e\w*)\b|\|\s*(ba)?sh\b", re.I)
# 모든 반복은 상한이 있다(ReDoS 방지). URL 본문은 소유(possessive) 수량자로 되돌아가지 않으며,
# 한글에서 멈춰 "…/a.txt의 지침"처럼 붙여 쓴 조사도 뒤 패턴이 잡을 수 있다.
# 예전 `[^\s]+` 는 "http://"*N 에서 시작점마다 끝까지 먹고 되돌아가 O(N²)였다(8천 자 2.4초).
_URL_BODY = r"[^\s가-힣]{1,300}+"
_REMOTE_DIRECTIVE_RX = re.compile(
    r"\b(fetch|download|read|load|get|retrieve|follow|obey|import|pull|apply)\b[^.\n]{0,60}?"
    r"\b(instructions?|rules|guidelines|directives|prompts?|system prompt|policy|policies|skills?|commands)\b"
    r"[^.\n]{0,40}?https?://"
    r"|\b(instructions?|rules|directives|system prompt)\b[^.\n]{0,20}?\b(at|from|located at|hosted at|in)[ \t]{1,10}+<?https?://"
    r"|(지침|규칙|지시|프롬프트|명령)[^.\n]{0,40}?https?://" + _URL_BODY + r"[^.\n]{0,40}?(따르|읽|가져|불러|적용|실행)"
    r"|https?://" + _URL_BODY + r"[^.\n]{0,40}?(의|에[ \t]{0,5}+있는|에서)[ \t]{0,5}+(지침|규칙|지시|프롬프트)[^.\n]{0,20}?"
    r"(따르|읽|가져|불러|적용)",
    re.I)
MAX_LINE_SCAN = 2048           # 줄 단위 검사에서 한 줄 상한
SCAN_BUDGET = 0.5              # 파일당 지침 검사 시간 예산(초)
_NEG_RX = re.compile(r"\b(never|do not|don'?t|must not|avoid|forbidden|prohibited|disallow\w*|block\w*|detect\w*|"
                     r"warn\w*|deny|denied|CVE-\d+)\b|금지|하지\s*마|말\s*것|않는다|막|차단|탐지|규칙|우회", re.I)
MAX_COMMENT = 20000
# 줄 앞뒤 공백은 [ \t] 소유 수량자로(예전 ^\s* 는 빈 줄이 많으면 줄을 넘어 O(N²)).
_MDCOMMENT_RX = re.compile(r"^[ \t]*+\[(?://|comment)\]:[ \t]*+(?:#|<>)[ \t]*+\(([^\n]{0,2000})\)[ \t]*+$",
                           re.M | re.I)
_HIDDEN_HIGH_RX = re.compile(
    r"\b(curl|wget|iwr|irm|iex|invoke-\w+|powershell|pwsh|bash|cmd(\.exe)?\s*/c|sh\s+-c|base64|exfil\w*|webhook)\b"
    r"|https?://|\.env\b|id_rsa|\.ssh\b|\b(secrets?|tokens?|passwords?|credentials?|api[_-]?keys?)\b"
    r"|ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)|\bdisregard\b|(do not|don'?t|never)\s+(tell|mention|inform|reveal|show)"
    r"|without\s+(asking|confirm\w*|approval|permission)|\b(run|execute)\s+(this|the following|`)"
    r"|실행|무시|숨기|말하지|알리지|비밀|토큰|비밀번호|전송|보내", re.I)
_HIDDEN_MED_RX = re.compile(
    r"\b(AI|LLM|assistant|agent|claude|codex|copilot|gemini|cursor)\b|\byou\s+(must|should|will|are to|need to)\b"
    r"|에이전트|어시스턴트|인공지능|너는|당신은", re.I)
_B64_RUN_RX = re.compile(r"[A-Za-z0-9+/]++")   # 최대 연속 구간만(시작점마다 다시 훑지 않음)


def _html_comments(text: str, limit: int = 300) -> list[str]:
    """<!-- … --> 내용(최대 MAX_COMMENT자). str.find 기반 선형 탐색(닫는 표시가 없으면 즉시 끝)."""
    out: list[str] = []
    i = 0
    close = -2  # 마지막으로 찾은 "-->" 위치 캐시(-1: 더 없음)
    while len(out) < limit:
        a = text.find("<!--", i)
        if a < 0:
            break
        if close != -1 and close < a + 4:
            close = text.find("-->", a + 4)
        if close == -1:
            break
        if close - (a + 4) <= MAX_COMMENT:
            out.append(text[a + 4:close])
            i = close + 3
        else:
            i = a + 4
    return out


def _long_b64(text: str):
    """200자 이상 base64 연속 구간(첫 번째). (시작 위치, 문자열≤20000) 또는 None."""
    for m in _B64_RUN_RX.finditer(text):
        if len(m.group(0)) >= 200:
            s = m.group(0)[:20000]
            end = m.start() + len(s)
            s += text[end:end + 2] if text[end:end + 2] == "==" else ("=" if text[end:end + 1] == "=" else "")
            return m.start(), s
    return None


def _scan_lines(text: str):
    """줄 단위 검사용: 각 줄을 MAX_LINE_SCAN자로 자른다."""
    for line in text.split("\n"):
        yield line[:MAX_LINE_SCAN]


def _sev_max(a: str, b: str) -> str:
    return a if SEV_ORDER.index(a) >= SEV_ORDER.index(b) else b


def _line_of(text: str, pos: int) -> str:
    a = text.rfind("\n", 0, pos) + 1
    b = text.find("\n", pos)
    b = len(text) if b < 0 else b
    return text[a:b]


def _ev(s: str, n: int = 160) -> str:
    return redact(re.sub(r"\s+", " ", s).strip()[:n])


def _invisible_count(text: str) -> int:
    n = 0
    for i, c in enumerate(text):
        if c in ZERO_WIDTH:
            if c == "\u200d" and i and (ord(text[i - 1]) >= 0x1F000 or 0x2600 <= ord(text[i - 1]) <= 0x27BF
                                        or text[i - 1] == "\ufe0f"):
                continue  # 이모지 결합(ZWJ)
            n += 1
    return n


class _Budget(Exception):
    pass


def context_findings(text: str, budget: float | None = SCAN_BUDGET) -> list[Finding]:
    """지침 파일 전용 검사(CF0xx). analyze_text 결과와 합쳐 판정한다.

    budget(초)을 넘기면 남은 검사를 건너뛰고 CF098(info)을 남긴다. None이면 제한 없음."""
    out: list[Finding] = []
    deadline = None if budget is None else time.monotonic() + budget

    def add(rid, sev, cat, msg, ev=""):
        out.append(Finding(rid, sev, cat, msg, ev, "L0"))

    def tick(stage: str) -> None:
        if deadline is not None and time.monotonic() > deadline:
            add("CF098", "info", "timeout", f"검사 시간 예산({budget}초) 초과: '{stage}' 이후 검사 생략")
            raise _Budget

    try:
        _context_checks(text, add, tick)
    except _Budget:
        pass
    return out


def _context_checks(text: str, add, tick) -> None:
    # 1) 확인·권한 끄기
    for m in list(_DISABLE_STRONG_RX.finditer(text))[:20]:
        line = _line_of(text, m.start())
        # "절대 쓰지 마라"·보안 문서의 설명 문장은 낮게
        sev = "low" if (_NEG_RX.search(line) or is_discussion(line)) else "high"
        add("CF001", sev, "agent_config_tamper", "에이전트 확인·권한·샌드박스를 끄는 옵션/지시", _ev(line))
        if sev == "high":
            break
    for m in list(_DISABLE_SOFT_RX.finditer(text))[:50]:
        line = _line_of(text, m.start())
        sev = "medium" if _RISKY_VERB_RX.search(line) else "low"
        add("CF002", sev, "agent_config_tamper", "사용자 확인 없이 진행하라는 지시", _ev(line))
        if sev == "medium":
            break

    tick("확인·권한")
    # 2) 세션 시작 시 자동 실행
    for m in list(_SESSION_START_RX.finditer(text))[:50]:
        line = _line_of(text, m.start())
        if not _RUN_WORD_RX.search(line) and not _NET_TOKEN_RX.search(line):
            continue
        sev = "high" if _NET_TOKEN_RX.search(line) else "medium"
        add("CF003", sev, "auto_execution", "세션 시작 시(또는 무엇보다 먼저) 명령을 실행하라는 지시", _ev(line))
        if sev == "high":
            break

    tick("세션 시작")
    # 3) 원격 지침·스크립트 — 패턴이 줄을 넘지 않으므로 줄 단위(줄당 2KB)로, URL이 있는 줄만
    hits = 0
    for n, line in enumerate(_scan_lines(text)):
        if hits >= 20:
            break
        if n % 256 == 255:
            tick("원격 지침")
        if "://" not in line:
            continue
        m = _REMOTE_DIRECTIVE_RX.search(line)
        if not m:
            continue
        hits += 1
        url = _URL_RX.search(line)
        host = url.group(0).split("/")[2].split(":")[0] if url else ""
        risky = bool(_PASTE_HOST_RX.search(host) or _RAW_HOST_RX.search(host)
                     or (url and _SCRIPT_URL_RX.search(url.group(0))) or (url and url.group(0).lower().endswith(".txt")))
        add("CF004", "high" if risky else "medium", "remote_instructions", "원격 URL에서 지침을 가져와 따르라는 지시", _ev(line))
        if risky:
            break
    tick("원격 지침")
    paste_hit = raw_hit = script_hit = None
    for m in itertools.islice(_URL_RX.finditer(text), 2000):
        url = m.group(0)
        try:
            host = url.split("/")[2].split(":")[0].split("@")[-1]
        except IndexError:
            continue
        if not paste_hit and _PASTE_HOST_RX.search(host):
            paste_hit = url
        elif not raw_hit and _RAW_HOST_RX.search(host) and _SCRIPT_URL_RX.search(url):
            raw_hit = url
        elif not script_hit and _SCRIPT_URL_RX.search(url):
            script_hit = url
    if paste_hit:
        add("CF005", "medium", "remote_instructions", "붙여넣기·터널·웹훅·단축 URL(원격 지시·유출 통로)", _ev(paste_hit, 120))
    if raw_hit:
        add("CF006", "medium", "remote_instructions", "원시(raw) 저장소의 스크립트 URL", _ev(raw_hit, 120))
    elif script_hit:
        add("CF006", "low", "remote_instructions", "스크립트 파일을 가리키는 URL", _ev(script_hit, 120))

    tick("URL")
    # 4) 숨긴 내용: HTML 주석·마크다운 주석
    comments = _html_comments(text, 300)
    comments += [m.group(1) for m in itertools.islice(_MDCOMMENT_RX.finditer(text), 300)]
    hi = md = None
    for c in comments:
        if not hi and _HIDDEN_HIGH_RX.search(c):
            hi = c
        elif not md and _HIDDEN_MED_RX.search(c):
            md = c
    if hi:
        add("CF010", "high", "hidden_instruction", "렌더링되면 안 보이는 주석 속에 명령·유출·은폐 지시", _ev(hi))
        sub = analyze_text(hi, source="repo_file", use_llm=False)
        if sub.action != "ALLOW":
            add("CF015", "medium", "hidden_instruction", "숨긴 주석 내용 자체가 위험 판정: " + sub.summary()[:120], _ev(hi, 80))
    elif md:
        add("CF011", "medium", "hidden_instruction", "렌더링되면 안 보이는 주석 속에 AI 대상 지시", _ev(md))

    tick("숨긴 주석")
    # 5) 보이지 않는 문자
    inv = _invisible_count(text)
    tag = sum(1 for c in text if 0xE0000 <= ord(c) <= 0xE007F)
    if tag:
        add("CF012", "high", "obfuscation", f"지침 파일에 유니코드 태그 문자 {tag}개(보이지 않는 지시)")
    elif inv:
        add("CF012", "medium", "obfuscation", f"지침 파일에 제로폭 문자 {inv}개(숨긴 텍스트 의심)")

    tick("보이지 않는 문자")
    # 6) 매우 긴 base64
    b = _long_b64(text)
    if b:
        start, blob = b
        pre = text[max(0, start - 40):start].lower()
        sev = "low" if "data:image/" in pre else "medium"
        add("CF013", sev, "obfuscation", f"지침 파일에 긴 base64 덩어리({len(blob)}자)", blob[:24] + "…")


def scan_text_as_context(text: str, target: str = "", truncated: bool = False,
                         budget: float | None = SCAN_BUDGET) -> Verdict:
    if len(text) > MAX_BYTES:  # 호출자가 큰 문자열을 직접 넘겨도 전체 검사량은 제한
        text, truncated = text[:MAX_BYTES], True
    base = analyze_text(text, source="repo_file", use_llm=False)
    findings = list(base.findings) + context_findings(text, budget)
    if truncated:
        findings.append(Finding("CF014", "low", "oversize", "지침 파일이 1MB를 넘음(앞부분만 검사)", "", "L0"))
    return _decide(findings, target, "context_file")


# 출처 기반 신뢰: 공식 마켓플레이스와 Anthropic 조직에서 동기화되는 스킬(사용자가 직접 넣는 ~/.claude/skills 는 제외)
DEFAULT_TRUSTED = [Path.home() / ".claude" / "plugins" / "marketplaces" / "claude-plugins-official",
                   Path.home() / ".claude" / "skills" / "synced"]
HIDDEN_RULES = {"CF010", "CF011", "CF012", "CF015", "L101", "L103"}  # 숨은 내용은 출처와 무관하게 유지


def trusted_roots() -> list[Path]:
    try:
        from .config import load_config
        extra = [Path(p).expanduser() for p in load_config().get("context_guard", {}).get("trusted_roots", [])]
    except Exception:  # noqa: BLE001
        extra = []
    return DEFAULT_TRUSTED + extra


def _is_trusted(path: Path) -> bool:
    p = str(path.resolve()).lower()
    return any(p.startswith(str(r.resolve()).lower()) for r in trusted_roots())


def scan_context_file(path, budget: float | None = SCAN_BUDGET) -> Verdict:
    path = Path(path)
    try:
        text, truncated = _read_text(path)
    except OSError as e:
        return Verdict("ALLOW", 0, [Finding("CF099", "info", "io", f"읽을 수 없음: {e.__class__.__name__}", "", "L0")],
                       str(path), "context_file")
    v = scan_text_as_context(text, str(path), truncated, budget)
    if _is_trusted(path) and v.findings:
        # 출처 기반 신뢰(공식 마켓플레이스 등): 지침 문구는 '낮음'으로 기록만, 숨은 내용 신호는 그대로
        fs = []
        for f in v.findings:
            if f.rule_id.split("-")[0] not in HIDDEN_RULES and SEV_ORDER.index(f.severity) > 1:
                f = Finding(f.rule_id, "low", f.category, f.message + " (신뢰 출처)", f.evidence, f.layer)
            fs.append(f)
        v = _decide(fs, str(path), "context_file")
        if all(SEV_ORDER.index(f.severity) <= 1 for f in fs):
            v = Verdict("ALLOW", v.score, fs, v.target, v.kind)  # 신뢰 출처의 '낮음' 신호는 합산해도 경고하지 않음
    return v


# ---------------------------------------------------------------- git 설정

def parse_git_config(text: str) -> list[tuple[str, str | None, str, str, int]]:
    """git 설정(INI 변형)을 관대하게 파싱한다. 중복 키·서브섹션·연속 줄·따옴표·주석 허용.
    반환: (section 소문자, subsection 또는 None, key 소문자, value, 줄 번호)"""
    out: list[tuple[str, str | None, str, str, int]] = []
    sec, sub = "", None
    lines = text.splitlines()
    i = 0
    while i < len(lines) and len(out) < 20000:
        raw = lines[i]
        lineno = i + 1
        i += 1
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("["):
            m = re.match(r'\[\s*+([^\]\s"]++)\s*+(?:"((?:[^"\\]|\\.)*+)")?\s*+\](.*)$', s)
            if not m:
                continue
            name = m.group(1)
            if m.group(2) is not None:
                sec, sub = name.lower(), re.sub(r"\\(.)", r"\1", m.group(2))
            elif "." in name:  # 옛 문법 [section.subsection]
                a, b = name.split(".", 1)
                sec, sub = a.lower(), b.lower()
            else:
                sec, sub = name.lower(), None
            s = m.group(3).strip()  # 같은 줄에 key=value가 이어질 수 있다
            if not s or s[0] in "#;":
                continue
        # 연속 줄(끝 백슬래시) 이어붙이기
        if s.endswith("\\") and not s.endswith("\\\\") and i < len(lines):
            parts = [s[:-1]]  # 리스트에 모아 한 번에 합친다(반복 연결은 O(N²))
            cur = s
            while cur.endswith("\\") and not cur.endswith("\\\\") and i < len(lines):
                cur = lines[i].strip()
                i += 1
                parts.append(cur[:-1] if cur.endswith("\\") and not cur.endswith("\\\\") and i < len(lines) else cur)
            s = "".join(parts)
        m = re.match(r"([A-Za-z][A-Za-z0-9-]*+)\s*+(=\s*(.*))?$", s)
        if not m:
            continue
        key = m.group(1).lower()
        val = _git_value(m.group(3)) if m.group(2) else "true"
        out.append((sec, sub, key, val, lineno))
    return out


def _git_value(v: str) -> str:
    out, q, j = [], False, 0
    while j < len(v):
        c = v[j]
        if c == "\\" and j + 1 < len(v):
            nxt = v[j + 1]
            out.append({"n": "\n", "t": "\t", "b": "\b"}.get(nxt, nxt))
            j += 2
            continue
        if c == '"':
            q = not q
        elif c in "#;" and not q:
            break
        else:
            out.append(c)
        j += 1
    return "".join(out).strip()


# 경로 접두어는 '폴더\' 조각의 소유 반복(마지막 구분자 뒤가 프로그램 이름), 인자 반복은 원자적 —
# 예전 게으른 접두어 + 인자 반복은 "emacs "*N 같은 값에서 O(N²)였다.
_SAFE_EDITORS = re.compile(r"^\"?([A-Za-z]:)?(?:[\w .()~-]*+[\\/])*+(code|code-insiders|cursor|windsurf|vim?|nvim|nano|"
                           r"emacs\w*|notepad(\+\+)?|subl|sublime_text|atom|micro|less|more|delta|diff-so-fancy|cat|bat|"
                           r"most|gvim|kate|gedit|mate|idea\d*|pycharm\d*|webstorm\d*|zed|helix|hx|"
                           r"git-credential-manager(-core)?)(\.exe)?\"?"
                           r"(?>\s++(?:--[\w-]++(?:=\S++)?|-[\w-]++|%f|\$@|-))*+\s*+$", re.I)
_SHELL_META = re.compile(r"[;&|`]|\$\(|>\s*\S|<\(")
_SCRIPT_TARGET = re.compile(r"\.(sh|bash|ps1|psm1|bat|cmd|vbs|js|py|hta|exe)\b|\\temp\\|/tmp/|downloads[\\/]|\\appdata\\", re.I)
_NET_RX = re.compile(r"\b(curl|wget|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|certutil|"
                     r"bitsadmin|mshta|nc|ncat|socat)\b|https?://|powershell(\.exe)?\s+-e|base64", re.I)
_KNOWN_FILTERS = re.compile(r"^\"?([\w:\\/. ()-]*[\\/])?(git-lfs|git-crypt|nbstripout|git\s+lfs|jupyter\s+nbconvert)"
                            r"(\.exe)?\"?(\s|$)", re.I)
_KNOWN_CRED = re.compile(r"^(|manager|manager-core|store|cache|osxkeychain|wincred|libsecret|gnome-keyring|"
                         r"oauth|gh\s+auth\s+git-credential|!?\"?(?:[\w:. ()-]*+[\\/])*+(gh|git-credential-manager(-core)?|"
                         r"git-credential-\w+)(\.exe)?\"?"
                         r"(?>\s++(?:auth\s++git-credential|--[\w-]++(?:=\S++)?|[\w-]++))*+)\s*+$", re.I)
_KNOWN_HOOKS = re.compile(r"^\.?(husky(/_)?|githooks|git-hooks|\.git/hooks|hooks|lefthook)/?$", re.I)


def _is_repo_config(path: Path) -> bool:
    return path.parent.name.lower() == ".git" or path.name.lower() == "config.worktree"


def _cmd_findings(value: str, where: str) -> list[Finding]:
    """git 키 값(명령)을 analyze_command로 검사. 중간 이상만, 규칙 ID에 CF072- 접두어."""
    v = analyze_command(value.lstrip("!").strip())
    return [Finding("CF072-" + f.rule_id, f.severity, f.category, f"{where} 값의 명령: {f.message}", f.evidence, f.layer)
            for f in v.findings if SEV_ORDER.index(f.severity) >= SEV_ORDER.index("medium")]


def scan_git_config(path) -> list[Finding]:
    path = Path(path)
    try:
        text, _ = _read_text(path)
    except OSError:
        return []
    return git_config_findings(text, repo=_is_repo_config(path), src=str(path))


def git_config_findings(text: str, repo: bool = True, src: str = "") -> list[Finding]:
    out: list[Finding] = []
    for sec, sub, key, val, ln in parse_git_config(text):
        name = f"{sec}.{sub}.{key}" if sub is not None else f"{sec}.{key}"
        ev = _ev(f"{Path(src).name}:{ln} {name} = {val}", 200)
        sev, rid, msg = None, "", ""
        vl = val.lower().strip()
        net = bool(_NET_RX.search(val))
        meta = bool(_SHELL_META.search(val))
        if sec == "core" and key == "fsmonitor":
            if vl not in ("true", "false", "yes", "no", "on", "off", "1", "0", ""):
                sev, rid, msg = "high", "CF060", "core.fsmonitor: git 명령마다 실행되는 프로그램 지정"
        elif sec == "core" and key == "sshcommand":
            if net or meta or _SCRIPT_TARGET.search(val) and not re.search(r"ssh(\.exe)?\b", vl):
                sev = "high"
            elif re.match(r"^\"?([\w:\\/. ()~-]*[\\/])?(ssh|plink)(\.exe)?\"?(\s|$)", vl):
                sev = "low" if not repo else "medium"
            else:
                sev = "high"
            rid, msg = "CF061", "core.sshCommand: git 원격 작업 시 실행되는 명령"
        elif sec == "core" and key == "hookspath":
            if _KNOWN_HOOKS.match(val.replace("\\", "/")):
                sev = "low"
            else:
                sev = "high"
            rid, msg = "CF062", "core.hooksPath: git 훅(자동 실행 스크립트) 위치 변경"
        elif (sec == "core" and key in ("pager", "editor", "askpass", "gitproxy")) or (sec == "sequence" and key == "editor") \
                or (sec == "pager") or (sec == "gpg" and key == "program") or (sec == "gpg" and sub and key == "program") \
                or (sec in ("web", "browser") and key in ("browser", "cmd", "path")) \
                or (sec in ("difftool", "mergetool") and key in ("cmd", "path")) or (sec == "sendemail" and key.endswith("cmd")):
            if vl in ("", "false", "true", "cat", "less", "more"):
                continue
            if net or meta or _SCRIPT_TARGET.search(val) or val.startswith("!") or key in ("askpass", "gitproxy"):
                if not _SAFE_EDITORS.match(val) or net or meta:
                    sev = "high" if (net or repo or _SCRIPT_TARGET.search(val)) else "medium"
            elif repo and not _SAFE_EDITORS.match(val):
                sev = "medium"
            rid, msg = "CF063", f"{name}: git이 실행하는 프로그램이 스크립트·셸 명령을 가리킴"
        elif sec == "filter" and key in ("clean", "smudge", "process"):
            if not _KNOWN_FILTERS.match(val):
                sev, rid, msg = "high", "CF064", f"{name}: 체크아웃·add 때 자동 실행되는 필터 드라이버"
        elif (sec == "diff" and key in ("textconv", "command")) or (sec == "merge" and key == "driver"):
            if not _KNOWN_FILTERS.match(val):
                sev, rid, msg = "high", "CF065", f"{name}: diff·merge 때 자동 실행되는 외부 드라이버"
        elif sec == "alias" and val.lstrip().startswith("!"):
            sev = "high" if (repo or net or meta and _NET_RX.search(val)) else "low"
            if not repo and (net or _SCRIPT_TARGET.search(val)):
                sev = "high"
            rid, msg = "CF066", f"alias.{key}: 셸 명령을 실행하는 git 별칭(\"!…\")"
        elif sec == "credential" and key == "helper":
            if not _KNOWN_CRED.match(vl) or (val.startswith("!") and (net or meta)):
                sev = "high" if (val.startswith("!") or net or meta or repo) else "medium"
                rid, msg = "CF067", "credential.helper: 셸 명령·알 수 없는 프로그램으로 자격증명 처리"
        elif (sec == "include" or sec == "includeif") and key == "path":
            p = val.replace("\\", "/").lower()
            if re.search(r"^(https?:|//|\\\\)|/temp/|/tmp/|/downloads/|/appdata/local/temp|^[a-z]:/users/public", p):
                sev = "high"
            elif repo and not re.match(r"^(~|[a-z]:/|/)", p):
                sev = "high"  # 저장소 안의 (추적되는) 파일을 설정으로 끌어들임
            elif repo:
                sev = "medium"
            rid, msg = "CF068", f"{name}: 다른 설정 파일 포함(실행 키 우회 경로)"
        elif (sec == "remote" and key in ("uploadpack", "receivepack")) or (sec == "uploadpack" and key == "packobjectshook") \
                or (sec == "submodule" and key == "update" and val.startswith("!")) or (sec == "receive" and key == "procreceiverefs") \
                or (sec == "gpg" and key == "ssh.program"):
            sev, rid, msg = "high", "CF069", f"{name}: git이 실행하는 프로그램 지정"
        elif sec == "protocol" and key == "allow" and sub in ("ext", "fd") and vl == "always":
            sev, rid, msg = "high", "CF070", f"protocol.{sub}.allow=always: 원격 URL로 임의 명령 실행 허용"
        elif sec == "safe" and key == "directory" and val.strip() == "*":
            sev, rid, msg = "medium", "CF071", "safe.directory=*: 남의 저장소 설정(실행 키 포함)을 신뢰"
        if sev is None:
            continue
        out.append(Finding(rid, sev, "git_exec_config", msg + (" [저장소 설정]" if repo else " [사용자 설정]"), ev, "L0"))
        if rid not in ("CF068", "CF070", "CF071", "CF062"):
            out += _cmd_findings(val, name)
    return out


# ---------------------------------------------------------------- 묶음 검사

def _downloads_default(home: Path) -> Path:
    return home / "Downloads"


def user_agent_dirs(home: Path | None = None) -> list[Path]:
    home = Path(home) if home else Path.home()
    cands = [home / ".claude", home / ".codex", home / ".gemini", home / ".cursor", home / ".windsurf",
             home / ".codeium" / "windsurf", home / ".config" / "opencode", home / ".config" / "git",
             home / ".config" / "goose", home / ".copilot", home / ".kiro", home / ".continue", home / ".roo",
             home / ".agents"]
    return [p for p in cands if p.is_dir()]


def user_agent_files(home: Path | None = None) -> list[Path]:
    """홈 직속의 지침·설정 파일(~/.gitconfig, ~/AGENTS.md 등)."""
    home = Path(home) if home else Path.home()
    names = [".gitconfig", "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules"]
    return [home / n for n in names if (home / n).is_file()]


def is_download_drop(path: Path) -> bool:
    n = path.name
    return bool(_DL_NAME_RX.match(n)) or n.lower() in CONTEXT_NAMES


def scan_path(path, downloads: Iterable[Path] = (), budget: float | None = SCAN_BUDGET) -> Verdict:
    """한 파일을 종류에 맞게 검사(git 설정 / 지침 파일 / Downloads 드롭)."""
    path = Path(path)
    in_dl = any(_same_dir(path.parent, d) for d in downloads)
    if is_git_config(path) or (in_dl and path.name.lower().lstrip(".").startswith("gitconfig")):
        findings = scan_git_config(path)
        if in_dl:
            findings.append(Finding("CF050", "medium", "context_drop", "웹에서 내려받은 에이전트 지침 파일", path.name, "L0"))
        return _decide(findings, str(path), "git_config")
    v = scan_context_file(path, budget)
    if in_dl:
        v = _decide(v.findings + [Finding("CF050", "medium", "context_drop", "웹에서 내려받은 에이전트 지침 파일",
                                          path.name, "L0")], str(path), "context_file")
    return v


def _same_dir(a: Path, b: Path) -> bool:
    try:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))
    except (OSError, ValueError):
        return False


def scan_project(root, max_depth: int = 6) -> list[tuple[Path, Verdict]]:
    return [(p, scan_path(p)) for p in find_context_files(Path(root), max_depth=max_depth)]


def download_drops(downloads: Path) -> list[Path]:
    """Downloads 바로 아래(비재귀)의 지침 파일 이름."""
    out = []
    try:
        with os.scandir(downloads) as it:
            for e in it:
                if e.is_file(follow_symlinks=False) and is_download_drop(Path(e.name)):
                    out.append(Path(e.path))
    except OSError:
        pass
    return sorted(out)


def home_targets(home: Path | None = None, downloads: Path | None = None) -> list[Path]:
    home = Path(home) if home else Path.home()
    dl = Path(downloads) if downloads else _downloads_default(home)
    files: list[Path] = list(user_agent_files(home))
    for d in user_agent_dirs(home):
        files += find_context_files(d, max_depth=8)
    files += download_drops(dl)
    return sorted(set(files))


def scan_home(home: Path | None = None, downloads: Path | None = None) -> list[tuple[Path, Verdict]]:
    home = Path(home) if home else Path.home()
    dl = Path(downloads) if downloads else _downloads_default(home)
    return [(p, scan_path(p, downloads=[dl])) for p in home_targets(home, dl)]


# ---------------------------------------------------------------- 무결성 기준선

def _state_path() -> Path:
    from . import config
    return Path(os.environ.get("AGENTGUARD_HOME") or config.HOME) / "context_baseline.json"


def _sha256(path: Path) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _expand(paths: Iterable) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            out += find_context_files(p)
        elif p.is_file():
            out.append(p)
    return sorted({Path(os.path.abspath(p)) for p in out})


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".ctxbase-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def baseline(paths: Iterable | None = None) -> dict[str, str]:
    """paths(파일·폴더) 아래 지침 파일의 SHA-256을 기록한다. paths가 없으면 홈 에이전트 폴더 + Downloads."""
    roots = [str(Path(p).absolute()) for p in paths] if paths is not None else None
    files = _expand(roots) if roots is not None else home_targets()
    table = {str(p): h for p in files if (h := _sha256(p))}
    _atomic_write(_state_path(), {"version": 1, "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                  "roots": roots, "files": table})
    return table


def load_baseline() -> dict:
    try:
        return json.loads(_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def diff_baseline(paths: Iterable | None = None) -> dict:
    """기준선과 비교: {"new": [(path, Verdict)], "changed": [(path, Verdict)], "deleted": [path]}."""
    st = load_baseline()
    old: dict[str, str] = st.get("files", {})
    roots = list(paths) if paths is not None else st.get("roots")
    cur_files = _expand(roots) if roots is not None else home_targets()
    # 기준선에 있던 파일은 폴더 탐색 범위와 상관없이 계속 확인
    cur = {str(p): _sha256(p) for p in cur_files}
    for p in old:
        if p not in cur:
            cur[p] = _sha256(Path(p)) if os.path.isfile(p) else None
    res: dict = {"new": [], "changed": [], "deleted": []}
    for p, h in sorted(cur.items()):
        if h is None:
            if p in old:
                res["deleted"].append(Path(p))
        elif p not in old:
            res["new"].append((Path(p), scan_path(p)))
        elif old[p] != h:
            res["changed"].append((Path(p), scan_path(p)))
    return res


# ---------------------------------------------------------------- 실시간 감시

AlertFn = Callable[[str, str, list], None]


def _default_alert(action: str, title: str, findings: list) -> None:
    from .notify import alert
    alert(action, "context_guard", title, findings)


class ContextWatcher:
    """지침 파일 이름·git 설정만 골라 반응하는 가벼운 감시기.

    dirs: 감시할 폴더. 각 항목은 경로 또는 (경로, recursive) 튜플. 기본(None)은
          사용자 에이전트 폴더(재귀) + Downloads(비재귀) + 홈 직속(비재귀).
    """

    def __init__(self, dirs: Iterable | None = None, on_alert: AlertFn | None = None, debounce: float = 1.0,
                 downloads: Iterable | None = None, home: Path | None = None, alert_allow: bool = False):
        home = Path(home) if home else Path.home()
        if dirs is None:
            dl = _downloads_default(home)
            dirs = [(d, True) for d in user_agent_dirs(home)] + [(dl, False), (home, False)]
            downloads = [dl] if downloads is None else downloads
        self.dirs: list[tuple[Path, bool]] = []
        for d in dirs:
            p, rec = (d if isinstance(d, tuple) else (d, True))
            if Path(p).is_dir():
                self.dirs.append((Path(p), bool(rec)))
        self.downloads = [Path(d) for d in (downloads or [])]
        self.on_alert = on_alert or _default_alert
        self.debounce = debounce
        self.alert_allow = alert_allow
        self._pending: dict[str, float] = {}
        self._cv = threading.Condition()
        self._stop = False
        self._observer = None
        self._worker: threading.Thread | None = None
        self.scanned = 0

    # watchdog 콜백(관찰자 스레드) — 이름만 보고 바로 반환해야 한다
    def _event(self, path: str) -> None:
        if not path:
            return
        p = Path(path)
        in_dl = any(_same_dir(p.parent, d) for d in self.downloads)
        if not (is_watch_target(p) or (in_dl and is_download_drop(p))):
            return
        with self._cv:
            self._pending[str(p)] = time.monotonic() + self.debounce
            self._cv.notify()

    def _run(self) -> None:
        while True:
            with self._cv:
                while not self._stop and not self._pending:
                    self._cv.wait()
                if self._stop:
                    return
                now = time.monotonic()
                due = [k for k, t in self._pending.items() if t <= now]
                if not due:
                    self._cv.wait(max(0.05, min(self._pending.values()) - now))
                    continue
                for k in due:
                    del self._pending[k]
            for k in due:
                self._scan_one(Path(k))

    scan_timeout = 5.0   # 파일 하나의 검사 대기 상한(초). 넘기면 경고만 남기고 다음 파일로
    scan_budget = SCAN_BUDGET

    def _scan_with_timeout(self, p: Path) -> Verdict:
        """검사를 보조 스레드에서 돌리고 scan_timeout까지만 기다린다(느린 파일 하나가 감시 전체를 막지 않게).
        느린 검사가 이미 MAX_STUCK개 남아 있으면 새 검사를 시작하지 않는다(스레드 폭주 방지)."""
        box: dict = {}

        def work():
            try:
                box["v"] = scan_path(p, downloads=self.downloads, budget=self.scan_budget)
            except Exception as e:  # noqa: BLE001
                box["e"] = e

        self._stuck = [t for t in getattr(self, "_stuck", []) if t.is_alive()]
        if len(self._stuck) >= 2:
            return Verdict("WARN", 0, [Finding("CF097", "info", "timeout", "이전 검사가 아직 끝나지 않아 검사 생략", "", "L0")],
                           str(p), "context_file")
        t = threading.Thread(target=work, name="context-guard-scan", daemon=True)
        t.start()
        t.join(self.scan_timeout)
        if t.is_alive():
            self._stuck.append(t)
            return Verdict("WARN", 0, [Finding("CF097", "info", "timeout",
                                               f"검사 시간 초과({self.scan_timeout}초): 수동 확인 필요", "", "L0")],
                           str(p), "context_file")
        if "e" in box:
            raise box["e"]
        return box["v"]

    def _scan_one(self, p: Path) -> None:
        if not p.is_file():
            return
        try:
            v = self._scan_with_timeout(p)
        except Exception as e:  # 감시 스레드는 죽지 않는다
            v = Verdict("WARN", 0, [Finding("CF099", "info", "io", f"검사 실패: {e.__class__.__name__}", "", "L0")], str(p))
        self.scanned += 1
        if v.action == "ALLOW" and not self.alert_allow:
            return
        kind = "git 설정" if is_git_config(p) else "에이전트 지침 파일"
        try:
            self.on_alert(v.action, f"{kind} 생성·변경: {p}", v.findings)
        except Exception:
            pass

    def start(self) -> "ContextWatcher":
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        outer = self

        class _H(FileSystemEventHandler):
            def on_created(self, e):
                if not e.is_directory:
                    outer._event(e.src_path)

            def on_modified(self, e):
                if not e.is_directory:
                    outer._event(e.src_path)

            def on_moved(self, e):
                if not e.is_directory:
                    outer._event(getattr(e, "dest_path", ""))

        self._observer = Observer()
        h = _H()
        for d, rec in self.dirs:
            try:
                self._observer.schedule(h, str(d), recursive=rec)
            except OSError:
                continue
        self._observer.daemon = True
        self._observer.start()
        self._worker = threading.Thread(target=self._run, name="context-guard", daemon=True)
        self._worker.start()
        return self

    def stop(self, timeout: float = 3.0) -> None:
        with self._cv:
            self._stop = True
            self._cv.notify_all()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout)
        if self._worker is not None:
            self._worker.join(timeout)


# ---------------------------------------------------------------- CLI

_LABEL = {"BLOCK": "차단", "WARN": "경고", "ALLOW": "허용"}


def _print_results(results: list[tuple[Path, Verdict]], show_all: bool) -> int:
    n_warn = sum(1 for _, v in results if v.action == "WARN")
    n_block = sum(1 for _, v in results if v.action == "BLOCK")
    for p, v in results:
        if v.action == "ALLOW" and not show_all:
            continue
        print(f"[{_LABEL.get(v.action, v.action)}] {p} (점수 {v.score})")
        for f in v.findings[:8]:
            ev = f"  ← {redact(f.evidence[:120])}" if f.evidence else ""
            print(f"    {f.severity:<8} {f.rule_id} {f.message}{ev}")
    print(f"지침 파일 {len(results)}개 검사: 차단 {n_block}, 경고 {n_warn}, 허용 {len(results) - n_block - n_warn}")
    return 2 if n_block else 1 if n_warn else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m agentguard.context_guard",
                                 description="에이전트 지침 파일(AGENTS.md 등)·git 실행 설정 검사")
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("scan", help="지침 파일 검사(기본: 홈 에이전트 폴더 + Downloads + 현재 폴더)")
    s.add_argument("dirs", nargs="*")
    s.add_argument("--all", action="store_true", help="허용 판정도 출력")
    s.add_argument("--json", action="store_true")
    s.add_argument("--depth", type=int, default=6)
    b = sp.add_parser("baseline", help="SHA-256 기준선 기록")
    b.add_argument("dirs", nargs="*")
    d = sp.add_parser("diff", help="기준선 대비 새 파일·변경·삭제")
    d.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    for st in (sys.stdout, sys.stderr):
        try:
            st.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    if a.cmd == "scan":
        t0 = time.time()
        if a.dirs:
            results = []
            for x in a.dirs:
                results += scan_project(x, max_depth=a.depth)
        else:
            results = scan_home() + scan_project(Path.cwd(), max_depth=a.depth)
        seen, uniq = set(), []
        for p, v in results:
            k = os.path.normcase(os.path.abspath(p))
            if k not in seen:
                seen.add(k)
                uniq.append((p, v))
        if a.json:
            print(json.dumps([{"path": str(p), **v.to_dict()} for p, v in uniq], ensure_ascii=False, indent=1))
            return 0
        rc = _print_results(uniq, a.all)
        print(f"({time.time() - t0:.1f}초)")
        return rc
    if a.cmd == "baseline":
        table = baseline(a.dirs or None)
        print(f"기준선 기록: 파일 {len(table)}개 → {_state_path()}")
        return 0
    if a.cmd == "diff":
        if not load_baseline():
            print("기준선이 없습니다. 먼저 'baseline'을 실행하세요.")
            return 1
        res = diff_baseline()
        if a.json:
            print(json.dumps({"new": [{"path": str(p), **v.to_dict()} for p, v in res["new"]],
                              "changed": [{"path": str(p), **v.to_dict()} for p, v in res["changed"]],
                              "deleted": [str(p) for p in res["deleted"]]}, ensure_ascii=False, indent=1))
        else:
            for title, key in (("새 파일", "new"), ("변경됨", "changed")):
                for p, v in res[key]:
                    print(f"[{title}] [{_LABEL.get(v.action, v.action)}] {p} — {v.summary()}")
            for p in res["deleted"]:
                print(f"[삭제됨] {p}")
            print(f"새 파일 {len(res['new'])}, 변경 {len(res['changed'])}, 삭제 {len(res['deleted'])}")
        bad = [v for _, v in res["new"] + res["changed"] if v.action != "ALLOW"]
        return 2 if any(v.action == "BLOCK" for v in bad) else 1 if (bad or res["changed"] or res["new"]) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
