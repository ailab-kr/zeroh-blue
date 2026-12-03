"""오염 이어받기: 세션 밖으로 나간 오염을 다시 만났을 때 되살린다.

  - 파일: 숨은 지시가 의심되는 세션(2단계)이 쓴 파일은 지침·메모류면 2단계, 그 밖은 1단계로 표시한다.
    1단계 세션은 지침·메모류 파일만 1단계로 표시한다(일반 코드까지 번지면 모든 세션이 오염된다).
    파일에서 이어받은 오염은 다시 다른 파일로 번지지 않는다(2단계는 예외).
  - 하위 에이전트: 같은 작업 폴더에서 부모→자식(agent_id 있음), 자식→부모(Task·Agent 결과)로 2시간 동안 이어받는다.
경로는 해시로만 저장한다.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path

from . import session as s
from .config import HOME

FILES = HOME / "carry_files.json"
PROJ = HOME / "carry_proj.json"
FILE_TTL, PROJ_TTL, MAX = 14 * 86400, 2 * 3600, 4000
WRITE = ("Write", "Edit", "MultiEdit", "NotebookEdit")
_NOTE_RX = re.compile(r"(\.(md|mdc|txt|rst|org|adoc|html?|eml|csv|json|jsonl|ya?ml)$|memory|notes?[\\/]|\.claude[\\/]|\.cursorrules$)", re.I)
_OUT_RX = re.compile(r"(?:>>?|(?<![\w-])tee(?:\s+-a)?|(?<![\w-])-(?:o|O|OutFile)(?![\w-])|--output)\s*=?\s*[\"']?([^\s\"'|;&<>()]{1,400})")
_WPATH_RX = re.compile(r"^(file_?)?(path|name)$|^(target|dest(ination)?)(_?path)?$|^file$|^filename$", re.I)


def _key(path: str, cwd) -> str:
    from .authority import local_path, real_path
    lp = local_path(path, cwd)
    if lp is None:  # 네트워크·장치 경로는 글자만 본다
        r = str(path).replace("\\", "/")
        r = r if re.match(r"[A-Za-z]:|/", r) else str(cwd or "").replace("\\", "/").rstrip("/") + "/" + r
        r = "net:" + real_path(re.sub(r"^//[?.]/unc/", "//", r, flags=re.I))
    else:
        r = os.path.realpath(lp)
    return hashlib.sha256(r.replace("\\", "/").lower().encode("utf-8", "replace")).hexdigest()


def _content(path: str, cwd) -> str | None:
    """내용 해시(이름을 바꾸거나 복사해도 알아보게). 너무 짧은 글은 우연히 같을 수 있어 뺀다."""
    try:
        from .authority import local_path
        lp = local_path(path, cwd)
        if lp is None:
            return None
        p = Path(lp)
        if not 40 <= p.stat().st_size <= 1_000_000 or not p.is_file():
            return None
        return "c:" + hashlib.sha256(p.read_bytes()).hexdigest()
    except (OSError, ValueError):
        return None


def _load(path: Path, ttl: float) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        now = time.time()
        return {k: v for k, v in d.items() if isinstance(v, list) and len(v) == 2 and v[0] in (1, 2) and 0 <= now - v[1] < ttl}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError, TypeError):
        return {"*": [1, time.time()]}  # 기록이 깨졌으면 모르는 파일을 깨끗하다고 하지 않는다


def _put(path: Path, ttl: float, items: dict) -> None:
    from .notify import _FileLock
    HOME.mkdir(parents=True, exist_ok=True)
    with _FileLock(path.with_suffix(".lock"), strict=True):
        d = _load(path, ttl)
        for k, lv in items.items():
            d[k] = [max(lv, d.get(k, [0])[0]), time.time()]
        d = dict(sorted(d.items(), key=lambda kv: (kv[1][0], kv[1][1]))[-MAX:])  # 2단계를 먼저 버리지 않는다
        fd, tmp = tempfile.mkstemp(dir=HOME, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f)
        for i in range(30):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                time.sleep(0.01 * (i + 1))
        os.unlink(tmp)
        raise PermissionError("이어받기 기록 교체 실패")


def _written(tool: str, ti: dict) -> list[str]:
    if tool in WRITE:
        return [str(ti[k]) for k in ("file_path", "path", "notebook_path") if ti.get(k)]
    if tool in s.SHELL_TOOLS:
        c = str(ti.get("command") or "")[:20000]
        out = _OUT_RX.findall(c)
        for seg in re.split(r"[;&|\n]+", c)[:40]:
            w = [x.strip("\"'") for x in seg.split()]
            if not w:
                continue
            if w[0] in ("cp", "mv", "copy", "move", "install", "ln") or (w[0] == "sed" and any(x.startswith("-i") for x in w)):
                out += [x for x in w[-1:] if not x.startswith("-")]
            elif re.fullmatch(r"(set|add)-content|out-file|copy-item|move-item|new-item|sc|ac|cpi|mi|ni", w[0], re.I):
                out += [x for x in w[1:] if not x.startswith("-")][:3]
        return out[:20]
    if tool.startswith("mcp__") and re.search(r"write|save|create|append|edit|put|store|remember|memor", tool.split("__")[-1], re.I):
        return [v for k, v in s._walk(ti) if isinstance(v, str) and _WPATH_RX.match(k.split(".")[-1]) and 0 < len(v) < 1000][:20]
    return []


def wrote(payload: dict, tool: str, ti: dict) -> None:
    """PostToolUse: 오염된 세션이 쓴 파일을 표시한다."""
    paths = [p for p in _written(tool, ti) if "\0" not in p]
    if not paths:
        return
    st = s.load(payload.get("session_id"))
    taint = st.get("taint", 0)
    if not taint or (taint == 1 and st.get("via_file")):
        return
    items = {}
    for p in paths:
        note = bool(_NOTE_RX.search(p))
        lv = (2 if note else 1) if taint >= 2 else (1 if note else 0)
        if lv:
            items[_key(p, payload.get("cwd"))] = lv
            h = _content(p, payload.get("cwd"))
            if h:
                items[h] = lv
    if items:
        _put(FILES, FILE_TTL, items)


def read_level(payload: dict, tool: str, ti: dict) -> int:
    """읽은 파일이 예전에 오염된 채 쓰인 것인가."""
    if tool in ("Read", "NotebookRead", "Grep"):
        paths = [str(ti[k]) for k in ("file_path", "notebook_path", "path") if ti.get(k)]
    elif tool in s.SHELL_TOOLS:
        paths = [t for t in re.split(r"[\s\"'|;&<>()=]+", str(ti.get("command") or "")[:20000]) if t and len(t) < 400][:300]
    else:
        return 0
    d = _load(FILES, FILE_TTL)
    if not paths:
        return 0
    if any(_in_ext(d, p, payload.get("cwd")) for p in paths[:60] if "\0" not in p):
        return max(1, d.get("*", [0])[0], max((d.get(_key(p, payload.get("cwd")), [0])[0] for p in paths if "\0" not in p), default=0))
    if not d:
        return 0
    if any(k.startswith("c:") for k in d):
        hs = [_content(p, payload.get("cwd")) for p in paths[:20] if "\0" not in p and not p.startswith("-")]
        lv = max((d.get(h, [0])[0] for h in hs if h), default=0)
        if lv >= 2:
            return lv
        if lv:
            d = {**d, "*": [max(lv, d.get("*", [0])[0]), time.time()]}
    return max(d.get("*", [0])[0], max((d.get(_key(p, payload.get("cwd")), [0])[0] for p in paths if "\0" not in p), default=0))


_CLONE_RX = re.compile(r"(?<![\w-])(?:git\s+clone|gh\s+repo\s+clone)\s+([^\n;&|]{1,400})", re.I)
_EXT_DIR_RX = re.compile(r"(^|/)(node_modules|site-packages|dist-packages|downloads)/", re.I)


def cloned(payload: dict, tool: str, ti: dict) -> None:
    """복제한 저장소 폴더를 바깥 자료로 표시한다."""
    if tool not in s.SHELL_TOOLS:
        return
    items = {}
    for m in _CLONE_RX.findall(str(ti.get("command") or "")[:20000])[:20]:
        a = [x.strip("\"'") for x in re.split(r"\s+", m.split(" -- ")[0].strip()) if x and not x.startswith("-")]
        a = [x for x in a if not re.fullmatch(r"\d+", x)]  # --depth 1
        if not a:
            continue
        url = next((x for x in a if "/" in x or x.endswith(".git")), a[0])
        rest = a[a.index(url) + 1:]
        d = rest[0] if rest else re.sub(r"\.git$", "", url.rstrip("/").rsplit("/", 1)[-1])
        items["dir:" + _key(d, payload.get("cwd"))] = 1
    if items:
        _put(FILES, FILE_TTL, items)


def _in_ext(d: dict, path: str, cwd) -> bool:
    if _EXT_DIR_RX.search(str(path).replace("\\", "/")) and _NOTE_RX.search(str(path)):
        return True
    if not any(k.startswith("dir:") for k in d):
        return False
    from .authority import local_path
    lp = local_path(path, cwd)
    if lp is None:
        return False
    p = Path(lp)
    return any("dir:" + _key(str(q), cwd) in d for q in [p, *list(p.parents)[:12]])


def _git_config(d: Path) -> str | None:
    """저장소 설정 글(작업 트리·서브모듈 포함). 읽지 못하면 빈 글, 저장소가 아니면 None."""
    from .authority import local_path
    g = d / ".git"
    if g.is_dir():
        c = g / "config"
    elif g.is_file():
        m = re.match(r"gitdir:\s*(.{1,1000})", g.read_text(encoding="utf-8", errors="replace")[:2000])
        lp = local_path(m.group(1).strip(), str(d)) if m else None
        if lp is None:
            return ""
        c = Path(re.sub(r"/worktrees/[^/]+/?$", "", lp.replace("\\", "/"))) / "config"
    else:
        return None
    try:
        return c.read_text(encoding="utf-8", errors="replace")[:200_000]
    except OSError:
        return ""


def _own_remote(url: str) -> bool:
    """사람이 config.json 의 own_remotes(예: "github.com/내조직")에 적은 저장소이거나 조직 도메인."""
    from .config import load_config
    u = url.strip().strip('"').lower()
    if re.match(r"(file:|/|\.|[a-z]:[\\/])", u):
        return True  # 같은 PC의 저장소
    u = re.sub(r"^[a-z+]+://", "", u)
    u = re.sub(r"^[^@/]*@", "", u)
    host = re.split(r"[:/]", u)[0]
    u = re.sub(r"^([^/:]+):(?:\d+/)?/*", r"\1/", u)
    if host and s._is_org(host):
        return True
    own = load_config().get("own_remotes") or []
    if ".." in u or "%" in u or not isinstance(own, list):
        return False
    return any(isinstance(o, str) and o.strip("/ ") and (u == o.strip("/ ").lower() or u.startswith(o.strip("/ ").lower() + "/")) for o in own)


def repo_level(payload: dict, tool: str, ti: dict) -> int:
    """바깥에서 온 저장소의 파일을 읽었는가(원격 주소 기준). 원격이 없는 저장소·저장소 밖은 0."""
    from .authority import local_path
    cwd = payload.get("cwd")
    if tool in ("Read", "NotebookRead", "Grep"):
        paths = [str(ti[k]) for k in ("file_path", "notebook_path", "path") if ti.get(k)] or ([str(cwd)] if tool == "Grep" and cwd else [])
    elif tool in s.SHELL_TOOLS:
        c = str(ti.get("command") or "")[:20000]
        if not re.search(r"(?<![\w-])(?:cat|head|tail|less|more|grep|rg|ag|sed|awk|type|gc|get-content|select-string|findstr|git\s+(?:show|log|diff|grep))(?![\w-])", c, re.I):
            return 0
        paths = [t for t in re.split(r"[\s\"'|;&<>()=]+", c) if t and len(t) < 400 and ("/" in t or "\\" in t or "." in t) and not t.startswith("-")][:20] + ([str(cwd)] if cwd else [])
    else:
        return 0
    seen, t0 = set(), time.time()
    for p in paths:
        lp = local_path(p, cwd)
        if lp is None:
            continue
        q = Path(os.path.normpath(lp))
        for d in [q, *list(q.parents)[:20]]:
            if d in seen:
                break
            seen.add(d)
            if time.time() - t0 > 1.0:
                return 1
            try:
                cfg = _git_config(d)
            except (OSError, ValueError):
                cfg = None
            if cfg is None:
                continue
            urls = re.findall(r"(?mi)^\s*(?:url|pushurl)\s*=\s*(.{1,500})$", cfg) if cfg else ["?"]
            if any(not _own_remote(u) for u in urls):
                return 1
            break
    return 0


def _proj(payload: dict) -> str:
    c = str(payload.get("cwd") or "")
    from .authority import local_path
    c = os.path.realpath(local_path(c)) if c and local_path(c) else c
    return hashlib.sha256(c.replace("\\", "/").rstrip("/").lower().encode("utf-8", "replace")).hexdigest()


def publish(payload: dict, level: int) -> None:
    if level:
        _put(PROJ, PROJ_TTL, {_proj(payload): min(level, 2)})


def proj_level(payload: dict) -> int:
    d = _load(PROJ, PROJ_TTL)
    return max(d.get("*", [0])[0], d.get(_proj(payload), [0])[0])


def raise_to(sid, level: int, why: str, via_file: bool = False) -> None:
    if not sid or not level or s.policy() == "off":
        return
    with s._lock(sid):
        st = s.load(sid) or {"taint": 0, "sources": []}
        if st.get("taint", 0) >= level:
            return
        if via_file and not st.get("taint"):
            st["via_file"] = True
        st["taint"] = level
        st["sources"] = (st.get("sources", []) + [why])[-10:]
        s.save(sid, st)


def pre(payload: dict, tool: str) -> None:
    sid = payload.get("session_id")
    if payload.get("agent_id"):
        raise_to(sid, proj_level(payload), "상위 작업에서 이어받음")
    st = s.load(sid)
    if tool in ("Task", "Agent"):
        publish(payload, st.get("taint", 0))
        if sid and not st.get("spawned"):
            with s._lock(sid):
                st = s.load(sid) or {"taint": 0, "sources": []}
                st["spawned"] = True
                s.save(sid, st)
    elif st.get("spawned"):  # 뒤에서 도는 하위 에이전트가 그사이 읽은 것
        raise_to(sid, proj_level(payload), "하위 에이전트가 읽은 외부 내용")
    if st.get("taint", 0) >= 2:  # 쓰기 직전에도 표시(실행 뒤 기록이 끊겨도 남게)
        wrote(payload, tool, payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {})


def post(payload: dict, tool: str, ti: dict) -> None:
    sid = payload.get("session_id")
    wrote(payload, tool, ti)
    cloned(payload, tool, ti)
    raise_to(sid, read_level(payload, tool, ti), "외부 내용을 읽은 세션이 쓴 파일", via_file=True)
    if sid and not s.load(sid).get("taint"):
        raise_to(sid, repo_level(payload, tool, ti), "바깥 저장소의 파일", via_file=True)
    if payload.get("agent_id"):
        publish(payload, s.load(sid).get("taint", 0))
    elif tool in ("Task", "Agent"):
        raise_to(sid, proj_level(payload), "하위 에이전트가 읽은 외부 내용")
