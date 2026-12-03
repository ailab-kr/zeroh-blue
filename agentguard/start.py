"""세션 시작 때 자동으로 읽히는 지침·훅·MCP 설정을 점검한다(훅은 이 파일들이 읽히는 것을 볼 수 없다).

처음 보는 파일은 글 검사, 예전과 달라진 파일은 알림과 오염 1단계, 숨은 지시가 의심되면 2단계. 내용은 저장하지 않고 해시만.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path

from .config import HOME

PINS = HOME / "start_pins.json"
NAMES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules",
         ".github/copilot-instructions.md", ".claude/CLAUDE.md", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json",
         ".cursor/mcp.json", ".cursor/hooks.json", ".vscode/settings.json", ".vscode/tasks.json", ".vscode/mcp.json", ".codex/config.toml")
USER_NAMES = (".claude/CLAUDE.md", ".claude/settings.json", ".claude/settings.local.json", ".codex/AGENTS.md", ".codex/config.toml", ".gemini/GEMINI.md")
TOTAL_BYTES, BUDGET = 3_000_000, 5.0
DIRS = (".claude/skills", ".claude/agents", ".claude/commands", ".claude/hooks", ".claude/rules", ".cursor/rules")
MAX_FILES, MAX_BYTES = 200, 200_000


USER_DIRS = (".claude/skills", ".claude/agents", ".claude/commands", ".claude/hooks", ".claude/rules")
_SKIPPED: list = []  # 읽지 않은 가져오기(네트워크·프로젝트 밖)


def _import(f: Path, m: str, root: Path) -> Path | None:
    """@가져오기 대상. 프로젝트 안과 ~/.claude 안의 로컬 파일만. 확인 전에는 파일 시스템을 만지지 않는다."""
    from .authority import local_path
    lp = local_path(m, str(f.parent))
    ok = [os.path.normpath(str(root)), os.path.normpath(str(Path.home() / ".claude"))]
    inside = lambda p: any(os.path.normcase(p) == os.path.normcase(o) or os.path.normcase(p).startswith(os.path.normcase(o) + os.sep) for o in ok)  # noqa: E731
    if lp is None or not inside(os.path.normpath(lp)):
        _SKIPPED.append(m)
        return None
    try:  # 링크는 따라가지 않고 가리키는 곳만 본다
        q = Path(os.path.normpath(lp))
        for x in [q, *q.parents]:
            if str(x) in ok:
                break
            if x.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(x)):
                _SKIPPED.append(m)
                return None
        return q if q.is_file() else None
    except OSError:
        return None


def _files(root: Path, deadline: float = 1e18) -> list[Path]:
    out = [root / n for n in NAMES if (root / n).is_file()]
    for f in list(out):  # @가져오기
        if f.suffix == ".md":
            try:
                if f.stat().st_size > MAX_BYTES:
                    continue
                for m in re.findall(r"(?<![\w`@])@([~\w./\\-]{2,200})", f.read_text(encoding="utf-8", errors="replace"))[:20]:
                    if time.time() > deadline:
                        _SKIPPED.append(m)
                        break
                    q = _import(f, m, root)
                    if q and q not in out:
                        out.append(q)
            except OSError:
                continue
    for d in DIRS:
        base = root / d
        if base.is_dir():
            for p, ds, fs in os.walk(base):
                ds[:] = sorted(ds)[:50] if len(Path(p).relative_to(base).parts) < 3 else []
                out += [Path(p) / f for f in sorted(fs)]
                if len(out) > MAX_FILES or time.time() > deadline:
                    _SKIPPED.append(d)
                    break
    if len(out) > MAX_FILES:
        _SKIPPED.append("files")
    return out[:MAX_FILES]


def _pins() -> dict | None:
    try:
        d = json.loads(PINS.read_text(encoding="utf-8"))
        return {k: v if isinstance(v, list) else [v, 0] for k, v in d.items()} if isinstance(d, dict) else None
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None  # 있는데 읽지 못함


def trust() -> int:
    """사람이 터미널에서: 의심 표시된 지침 파일을 지금 내용으로 인정한다."""
    from .human import confirm
    if not confirm("의심 표시된 지침 파일을 모두 인정"):
        return -1
    d = _pins() or {}
    n = sum(1 for v in d.values() if v[1])
    _save({k: [v[0], 0] for k, v in d.items()})
    return n


def _save(pins: dict) -> None:
    HOME.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=HOME, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(pins, f)
        for i in range(20):
            try:
                os.replace(tmp, PINS)
                return
            except PermissionError:
                time.sleep(0.02 * (i + 1))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def run(payload: dict) -> str | None:
    """검사 중 표시를 먼저 남긴다(시간이 넘어 죽어도 면제가 꺼진 채로 남는다)."""
    from . import session as s
    tok = s.begin_read(payload.get("session_id"), "SessionStart", {})
    msg = _run(payload)
    s.end_read(payload.get("session_id"), tok)
    return msg


def _run(payload: dict) -> str | None:
    """사용자·에이전트에게 알릴 글(없으면 None)."""
    from . import carry
    from .engine import analyze_text
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd:
        return None
    root = Path(cwd)
    chain, roots = root, [root]
    for _ in range(4):  # 위 폴더의 지침도 자동으로 읽힌다
        if (chain / ".git").exists() or chain.parent == chain:
            break
        chain = chain.parent
        roots.append(chain)
    new, pins = {}, _pins()
    broken = pins is None
    pins = pins or {}
    changed, flagged = [], []
    t0, total, capped = time.time(), 0, False
    _SKIPPED.clear()
    files = [f for r in roots for f in _files(r, t0 + BUDGET)]
    users = []
    for d in USER_DIRS:  # 사용자 공통 도구는 바뀌었는지만 본다
        b = Path.home() / d
        if b.is_dir() and not b.is_symlink():
            for p, ds, fs in os.walk(b):
                ds[:] = sorted(ds)[:50] if len(Path(p).relative_to(b).parts) < 2 else []
                users += [Path(p) / f for f in sorted(fs) if Path(f).suffix in (".md", ".json", ".py", ".sh", ".js", ".ps1")]
                if len(users) > MAX_FILES or time.time() - t0 > BUDGET:
                    break
    users = set(users[:MAX_FILES]) - set(files)
    files += [Path.home() / n for n in USER_NAMES if (Path.home() / n).is_file()] + sorted(users)
    for f in list(dict.fromkeys(files)):
            try:
                size = f.stat().st_size
                if time.time() - t0 > BUDGET or total > TOTAL_BYTES:
                    capped = True
                    break
                if size > MAX_BYTES:  # 너무 크면 앞뒤만 본다
                    if f not in users:
                        capped = True
                    with f.open("rb") as fh:
                        b = fh.read(MAX_BYTES // 2)
                        fh.seek(-(MAX_BYTES // 2), 2)
                        b += b"\n" + fh.read()[:MAX_BYTES // 2] + str(size).encode()
                else:
                    b = f.read_bytes()
                total += len(b)
            except OSError:
                continue
            k = hashlib.sha256(str(f.resolve()).replace("\\", "/").lower().encode("utf-8", "replace")).hexdigest()
            h = hashlib.sha256(b).hexdigest()
            new[k] = [h, 0]
            if k in pins and pins[k][0] == h:
                if pins[k][1]:  # 의심 표시는 사람이 인정할 때까지 남는다
                    flagged.append(f)
                    new[k][1] = 1
                continue
            if k in pins:
                changed.append(f)
            if f not in users:
                v = analyze_text(b.decode("utf-8", "replace"), source="repo_file")
                if v.action != "ALLOW" and any(x.category not in ("secret", "pii") for x in v.findings):
                    flagged.append(f)
                    new[k][1] = 1
            if f not in changed and carry.read_level({"cwd": cwd}, "Read", {"file_path": str(f)}):
                changed.append(f)
    capped = capped or bool(_SKIPPED)
    low = str(root).replace("\\", "/").lower()
    temp = any(x in low + "/" for x in ("/downloads/", "/temp/", "/tmp/")) and bool(new)
    sid = payload.get("session_id")
    if flagged:
        carry.raise_to(sid, 2, "자동으로 읽히는 지침·설정 파일")
    elif changed or temp or capped or broken:
        carry.raise_to(sid, 1, "바뀐 지침·설정 파일" if changed else "임시·내려받기 폴더의 지침 파일")
    if broken and not (flagged or changed):
        msg = "AgentGuard: 지침 파일 기록이 손상되어 다시 만들었습니다. 이 세션은 주의해서 다룹니다."
    elif capped and not (flagged or changed):
        msg = "AgentGuard: 자동으로 읽히는 지침 파일을 다 검사하지 못했습니다(너무 크거나, 프로젝트 밖·네트워크 파일을 가져옵니다)."
    elif flagged or changed:
        bad = sorted({re.sub(r"[^\w.-]", "_", f.name)[:40] for f in flagged + changed})[:8]
        msg = f"AgentGuard: 자동으로 읽히는 지침·훅·설정 파일이 {'의심됩니다' if flagged else '지난번과 달라졌습니다'}({', '.join(bad)}). 직접 바꾼 것이 맞는지 확인하세요." + (
            " 맞다면 터미널에서 agentguard trust-start 를 실행하세요." if flagged else "")
    else:
        msg = None
    if broken or any(pins.get(k) != h for k, h in new.items()):
        from .notify import _FileLock
        with _FileLock(PINS.with_suffix(".lock"), strict=True):
            cur = _pins() or {}
            cur.update(new)
            _save(dict(list(cur.items())[-5000:]))
    return msg
