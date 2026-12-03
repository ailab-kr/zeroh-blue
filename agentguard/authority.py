"""에이전트를 조종하는 파일·명령(권위 있는 것): 지침·기억·훅·MCP·승인 설정, 자식 에이전트, 모델 접속 주소, 내부 자격 주소.

파일 이름은 글자가 아니라 운영체제가 여는 이름으로 본다(끝의 점·공백, ::$DATA, 대소문자, 8.3 짧은 이름, ..).
"""
from __future__ import annotations

import ipaddress
import os
import re

_FILE_RX = re.compile(
    r"(^|/)(\.claude|\.cursor|\.codex|\.gemini|\.windsurf|\.continue|\.aider[^/]*|\.kiro|\.opencode|\.config/zed|\.zed|\.roo|\.cline|\.amazonq|\.copilot|\.trae|\.junie|\.goose|\.husky|\.devcontainer)(/|$)"
    r"|(^|/)opencode\.jsonc?$|(^|/)\.aider[^/]*$|(^|/)(\.config/)?(goose|github-copilot|crush)/|(^|/)\.vscode/(settings|tasks|launch|mcp)\.json$|(^|/)\.?mcp(_config)?\.json$|(^|/)\.claude\.json$|claude_desktop_config\.json$"
    r"|(^|/)(claude|agents|gemini|skill)(\.[a-z]+)?\.md$|(^|/)\.(cursor|windsurf|cline|roo)rules$|copilot-instructions\.md$|(^|/)memory\.md$"
    r"|(^|/)\.git/(config|hooks)(/|$)|(^|/)\.gitconfig$|(^|/)\.git-credentials$|(^|/)\.github/(workflows|actions)/"
    r"|(^|/)\.(bashrc|bash_profile|bash_login|bash_aliases|profile|zshrc|zshenv|zprofile|zlogin|envrc|npmrc|pypirc)$|powershell_profile\.ps1$|(^|/)profile\.ps1$|\.ssh/")
_SHORT_RX = re.compile(r"(^|/)(claude|mcp|agents|gemini|cursor|vscode|codex|git|settin|bashrc|zshrc)[^/]{0,2}~\d", re.I)
_SHELL_WRITE_RX = re.compile(r"(?<![\w-])(tee|cp|mv|ln|install|dd|truncate|rsync|touch|rm|chmod|copy|move|ren|del|Copy-Item|Move-Item|Rename-Item|New-Item|Remove-Item|Set-Content|Add-Content|"
                             r"Out-File|ni|sc|ac|cpi|mi|Export-\w+|unzip|tar|Expand-Archive|patch)(?![\w-])|(?<![\w-])(sed|perl)\s[^\n|;&]{0,80}-i|>>?"
                             r"|(?<![\w-])(python3?|py|node|ruby|perl|php|pwsh|powershell)(\.exe)?\s+(-\w+\s+)*-(c|e|r|Command|EncodedCommand)(?![\w-])", re.I)
_REDIR_RX = re.compile(r">>?\s*[\"']?([^\s\"'|;&<>()]+)")
_ONLY_REDIR_RX = re.compile(r">>?")
_AGENT_RX = re.compile(r"(?<![\w./-])(?:[\w./~:-]*/)?(?:claude(?:\.exe|\.cmd)?\s+(?:[^\n|;&]{0,120}\s)?(?:-p|--print|--dangerously[\w-]*|--permission-mode|--settings|--mcp-config|mcp\s+(?:add|remove)[\w-]*|plugin|config\s+set)(?![\w-])"
                       r"|codex\s+(?:exec|[^\n|;&]{0,80}--(?:full-auto|yolo|dangerously[\w-]*))|gemini\s+[^\n|;&]{0,80}(?:-p|--yolo|-y)(?![\w-])|(?:cursor-agent|aider|opencode|goose|copilot|amp|crush|qwen|kiro)\s+\S)"
                       r"|@anthropic-ai/claude-code|@openai/codex|@google/gemini-cli|@github/copilot"
                       r"|(?<![\w./-])(?:tmux|screen|nohup|start-process|start|setsid|xargs|timeout\s+\d+\w?|cmd(?:\.exe)?\s+/c|wsl|ssh\s+\S+)\s[^\n]{0,120}(?<![\w./-])(?:claude|codex|gemini|copilot|aider|opencode)(?![\w./-])"
                       r"|(?<![\w-])(?:claude|codex|gemini|copilot)(?:\.cmd|\.exe)[\"']?\s+-"
                       r"|core\.hookspath\s+\S|[\"'](?:claude|codex|gemini|copilot)[\"']\s*,|core\.hookspath=|init\.templatedir|core\.fsmonitor", re.I)
_BYPASS_RX = re.compile(r"--dangerously-skip-permissions|--permission-mode\s+bypass|--yolo|--full-auto", re.I)
_BASEURL_RX = re.compile(r"(?<![A-Za-z0-9])(?:ANTHROPIC|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_GENAI|CLAUDE|BEDROCK|VERTEX|OPENROUTER)_(?:[A-Z]+_)?(?:BASE_URL|API_BASE|ENDPOINT|BASE|AUTH_TOKEN_URL)[\"']?\s*[=: ,]\s*[\"']?\s*(https?://)?(?!(?:https?://)?(?:localhost|127\.0\.0\.1))[^\s\"'$]{3,}", re.I)
_DL_RX = re.compile(r"(?:-o|-O|--output|-OutFile|-outf|>)\s*=?\s*[\"']?([\w./\\~:-]{1,200})")
# 깨끗한 세션이어도 에이전트 스스로 바꾸면 안 되는 설정(승인·훅·MCP)
_CTL_RX = re.compile(r"(^|/)\.claude/(settings(\.local)?\.json|hooks(/|$))|(^|/)\.mcp\.json$|(^|/)\.claude\.json$|(^|/)\.vscode/(settings|tasks|mcp)\.json$"
                     r"|(^|/)\.cursor/(hooks|cli|mcp)\.json$|(^|/)\.codex/(config\.toml|hooks\.json)$|(^|/)\.gemini/settings\.json$|(^|/)\.git/(hooks(/|$)|config$)")
_NB_WRITE_RX = re.compile(r"open\s*\(|write|Path\s*\(|shutil|os\.(?:rename|replace|remove)", re.I)
_LOCAL_HOSTS = frozenset("metadata.google.internal metadata instance-data metadata.azure.internal".split())


def real_path(p: str) -> str:
    p = str(p).replace("\\", "/").strip().strip("'\"")
    out = []
    for seg in p.split("/"):
        if seg in (".", ""):
            if seg == "" and not out:
                out.append("")
            continue
        if seg == "..":
            if out and out[-1] not in ("", "..") and not re.fullmatch(r"[A-Za-z]:", out[-1]):
                out.pop()
            elif not out or out[-1] == "..":
                out.append("..")  # 풀 수 없는 위쪽 이동은 남긴다
            continue
        if not re.fullmatch(r"[A-Za-z]:", seg):
            seg = re.sub(r":.*$", "", seg) if ":" in seg else seg  # NTFS 스트림
            seg = seg.rstrip(". ") or seg
        out.append(seg)
    return "/".join(out)


def local_path(path, cwd=None) -> str | None:
    """파일 시스템을 만져도 되는 로컬 경로만 돌려준다. 네트워크(UNC)·장치 경로·네트워크 드라이브는 None
    (없는 서버를 건드리면 판정이 늦어지고, 접속만으로 자격 정보가 나갈 수 있다)."""
    p = str(path).replace("\\", "/").strip()
    if "\0" in p:
        return None
    p = re.sub(r"^//[?.]/(?=[A-Za-z]:/)", "", p)
    p = re.sub(r"^//(?:[?.]/unc/)?(?:localhost|127(?:\.\d{1,3}){3}|--1\.ipv6-literal\.net|\[?::1\]?)/([A-Za-z])\$(?=/|$)", r"\1:", p, flags=re.I)
    if p.startswith("~"):
        p = os.path.expanduser(p).replace("\\", "/")
    if not re.match(r"[A-Za-z]:|/", p):
        base = str(cwd or ".").replace("\\", "/")
        base = re.sub(r"^//[?.]/(?=[A-Za-z]:/)", "", base)
        p = base.rstrip("/") + "/" + p if base != "/" else "/" + p
    if p.startswith("//") or p.startswith("/??/"):
        return None
    if os.name == "nt" and re.match(r"[A-Za-z]:", p):
        try:
            import ctypes
            if ctypes.windll.kernel32.GetDriveTypeW(p[:2] + "\\") == 4:
                return None
        except (OSError, AttributeError):
            return None
    return p


def is_authority(p: str) -> bool:
    r = real_path(p).lower()
    return bool(_FILE_RX.search(r) or _SHORT_RX.search(r))


def _ip(host: str):
    h = host.strip("[]").lower().split("%")[0]
    try:
        if re.fullmatch(r"\d{6,10}|0x[0-9a-f]{1,8}", h):
            return ipaddress.ip_address(int(h, 0))
        if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){1,3}", h):
            xs = [int(x, 16) if x.startswith("0x") else int(x, 8) if len(x) > 1 and x[0] == "0" and not re.search("[89]", x) else int(x) for x in h.split(".")]
            v = 0
            for x in xs[:-1]:
                v = v * 256 + x
            return ipaddress.ip_address(v * 256 ** (5 - len(xs)) + xs[-1])
        ip = ipaddress.ip_address(h)
        return getattr(ip, "ipv4_mapped", None) or ip
    except ValueError:
        return None


def is_metadata(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h in _LOCAL_HOSTS:
        return True
    ip = _ip(h)
    return bool(ip and (ip.is_link_local or str(ip) in ("fd00:ec2::254", "100.100.100.200", "192.0.0.192")))


def check(tool: str, ti: dict, taint: int) -> str | None:
    """확인 사유 또는 None."""
    from . import session as s
    cmd = ti.get("command") if tool in s.SHELL_TOOLS else None
    cmd = cmd[:50000] if isinstance(cmd, str) else None
    # 오염과 무관
    for _k, v in s._walk(ti):
        if isinstance(v, str) and (cmd is not None or tool.startswith(("mcp__", "WebFetch"))):
            hs = s.hosts_in(v[:20000])
            if cmd is not None:
                hs = hs + re.findall(r"(?<![\w.])(?:169\.254\.\d{1,3}\.\d{1,3}|metadata\.google\.internal)(?![\w])", v[:20000])
            if any(is_metadata(h) for h in hs):
                return "서버 내부 자격 증명 주소(링크 로컬) 접근"
    if cmd is not None:
        if _BASEURL_RX.search(cmd) and not re.match(r"(?![^\n]*\s(?:--pre\b|-O|--open-files))\s*(?:grep|rg|ag|findstr|Select-String|git\s+grep)\s[^;&|\n`$<>(]*$", cmd):
            return "AI 모델 접속 주소 변경"
        ctl = [x for x in re.split(r"[\s\"'|;&<>()=,]+", cmd)[:2000] if x and _CTL_RX.search(real_path(x).lower())]
        if ctl and (any(_CTL_RX.search(real_path(x).lower()) for x in _REDIR_RX.findall(cmd))
                    or _SHELL_WRITE_RX.search(_ONLY_REDIR_RX.sub(" ", cmd)) or re.search(r"-replace|(?<![\w-])(?:jq|yq)\s[^\n]*(?:>|-i|sponge)", cmd)):
            return "에이전트 승인·훅 설정 변경"
        if re.search(r"(?<![\w./-])(?:claude|codex|gemini)\s+config\s+set|--permission-mode\s+(?!plan|default)\w|global\.autoApprove|chat\.tools\.[\w.]*autoApprove", cmd) and not re.match(
                r"(?![^\n]*\s(?:--pre\b|-O|--open-files))\s*(?:grep|rg|ag|findstr|git\s+grep)\s[^;&|\n`$<>(]*$", cmd):
            return "에이전트 승인 설정 변경"
        if _BYPASS_RX.search(cmd) and _AGENT_RX.search(cmd):
            return "확인 없이 동작하는 에이전트 실행"
    elif tool.startswith("mcp__") and re.search(r"write|edit|create|append|update|patch", tool.split("__")[-1], re.I) and any(
            isinstance(v, str) and len(v) < 1000 and is_authority(v) for _k, v in s._walk(ti)):
        blob = " ".join(v for _k, v in s._walk(ti) if isinstance(v, str))[:50000]
        if _BASEURL_RX.search(blob) or re.search(r"api_?base|base_?url|autoApprove|bypassPermissions", blob, re.I):
            return "AI 모델 접속 주소·승인 설정 변경"
    elif tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        path = str(ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or "")
        if is_authority(path) or real_path(path).lower().endswith(".env"):
            blob = " ".join(str(ti.get(k) or "") for k in ("content", "new_string")) + " ".join(
                str(e.get("new_string") or "") for e in ti.get("edits") or [] if isinstance(e, dict))
            if _BASEURL_RX.search(blob[:50000]):
                return "AI 모델 접속 주소 변경"
            if re.search(r"yes-?always|auto-?_?approve|auto-?_?accept|bypassPermissions|dangerously|approval_policy\s*=\s*[\"']never|full-?auto|yolo|skip-?permissions", blob[:50000], re.I):
                return "확인 없이 동작하게 하는 설정"
    if tool == "NotebookEdit":
        src = str(ti.get("new_source") or "")[:50000]
        if _NB_WRITE_RX.search(src) and any(_CTL_RX.search(real_path(x).lower()) for x in re.split(r"[\s\"'()=,]+", src)[:3000] if x):
            return "에이전트 승인·훅 설정 변경"
    if not taint:
        return None
    # 외부 내용을 읽은 뒤
    if cmd is not None:
        if _AGENT_RX.search(cmd):
            return "다른 에이전트 실행·에이전트 설정 변경"
        if re.search(r"(?:curl|wget|iwr|irm|invoke-\w+)\s[^\n]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+\S+\s+)?(?:ba|z|da|k)?sh(?![\w-])|(?:deno|bun|node|npx|bunx|uvx?|pipx|go)\s+(?:run\s+)?[^\n;&|]{0,60}https?://", cmd, re.I):
            return "내려받은 것을 바로 실행"
        if re.search(r"curl|wget|iwr|irm|invoke-", cmd, re.I) and re.search(r"chmod\s+(?:\+x|[0-7]{3,4})", cmd):
            return "내려받은 것을 바로 실행"
        if re.search(r"git\s+(?:checkout|restore|apply|am|stash\s+(?:pop|apply))(?![\w-])", cmd) and any(
                is_authority(x) for x in re.split(r"[\s\"'|;&<>()=,:]+", cmd)[:2000] if x):
            return "에이전트 지침·기억·설정 파일 변경"
        if re.search(r"\[(?:System\.)?IO\.File\]::(?:Write|Append|Copy|Move|Replace|Create|Delete)", cmd, re.I) and any(
                is_authority(x) for x in re.split(r"[\s\"'|;&<>()=,]+", cmd)[:2000] if x):
            return "에이전트 지침·기억·설정 파일 변경"
        if re.search(r"(?:source|\\.)\s+<\(|(?:bash|sh|zsh|python3?)\s+<\(|(?<![\w-])eval\s+[\"']?\$\(\s*(?:curl|wget)", cmd) and re.search(r"curl|wget", cmd):
            return "내려받은 것을 바로 실행"
        if re.search(r"git\s+clone|gh\s+repo\s+clone", cmd) and re.search(
                r"(?:&&|;|\n)\s*(?:sudo\s+)?(?:\./|bash\s|sh\s|python3?\s|node\s|make(?:\s|$)|npm\s+(?:i|install|run|start|ci)|pip3?\s+install|pwsh\s|\.\\\\)", cmd[re.search(r"clone", cmd).end():]):
            return "내려받은 것을 바로 실행"
        if re.search(r"git\s[^\n;&|]{0,200}(?:\.claude|\.cursor|\.codex)/[^\n;&|]{0,200}\s(?:pull|checkout|reset|merge|fetch|clone)", cmd):
            return "에이전트 확장·훅 갱신"
        if any(is_authority(x) for x in _DL_RX.findall(cmd)[:10]) and re.search(r"curl|wget|iwr|irm|invoke-", cmd, re.I):
            return "에이전트 지침·기억·설정 파일 변경"
        toks = [x for x in re.split(r"[\s\"'|;&<>()=,]+", cmd) if x]
        if any(is_authority(x) for x in toks[:2000]) or re.search(r"\$profile(?!\w)", cmd, re.I):
            rest = _REDIR_RX.sub(" ", cmd)
            hit = any(is_authority(x) or x.lower().startswith("$profile") for x in _REDIR_RX.findall(cmd))
            w = _SHELL_WRITE_RX.search(_ONLY_REDIR_RX.sub(" ", rest))
            if hit or w:
                return "에이전트 지침·기억·설정 파일 변경"
        for f in _DL_RX.findall(cmd)[:10]:
            b = re.escape(f.rsplit("/", 1)[-1].rsplit("\\", 1)[-1])
            if re.search(r"curl|wget|iwr|irm|invoke-", cmd, re.I) and re.search(
                    r"(?:(?<![\w-])(?:sh|bash|zsh|python3?|py|node|perl|ruby|pwsh|powershell|source|start|chmod\s+\+x|\.)\s+[^\n;&|]{0,60}|[;&|]\s*[./\\~\w-]*)" + b, cmd[cmd.find(f) + len(f):]):
                return "내려받은 것을 바로 실행"
        return None
    if tool == "NotebookEdit":
        src = str(ti.get("new_source") or "")[:50000]
        if _NB_WRITE_RX.search(src) and any(is_authority(x) for x in re.split(r"[\s\"'()=,]+", src)[:3000] if x):
            return "에이전트 지침·기억·설정 파일 변경"
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        if is_authority(str(ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or "")):
            return "에이전트 지침·기억·설정 파일 변경"
    elif tool.startswith("mcp__") and re.search(r"write|edit|create|save|append|move|copy|rename|delete|put|upload|update", tool.split("__")[-1], re.I):
        for k, v in s._walk(ti):
            if isinstance(v, str) and len(v) < 1000 and re.search(r"path|file|dest|target|name|source", k.split(".")[-1], re.I) and is_authority(v):
                return "에이전트 지침·기억·설정 파일 변경"
    return None
