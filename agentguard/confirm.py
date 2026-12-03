"""사람에게 보일 확인 글: 등급 + 한 줄 요약 + 값의 출처. 판정(허용·확인·거부)은 바꾸지 않는다."""
from __future__ import annotations

import re

from . import drift, origin, session as s

TIER_KO = {"high": "위험 높음", "mid": "확인 필요", "low": "가벼운 확인"}


def _clean(t: str, n: int) -> str:
    """읽은 글·인자에서 온 조각은 한 줄로, 꾸밈 문자를 빼고 짧게(확인 글 자체를 속이는 데 쓰이지 않게)."""
    t = re.sub(r"[^A-Za-z0-9_가-힣@.:/+\-#, ]", "·", re.sub(r"\s+", " ", str(t)))
    return t[:n] + ("…" if len(t) > n else "")


def tier(tool: str, ti: dict, st: dict, v_action: str, guard: bool) -> str:
    """높음: 의심 신호·가드/조종 경로·읽은 글에서 온 목적지·지급. 낮음: 목적지가 모두 조직 안이거나 사용자가 적은 값. 그 밖은 중간."""
    taint = st.get("taint", 0)
    fams = set(drift.families(tool))
    parts = origin.split(ti, st, origin._dest_key) if st else {"read": [], "request": [], "other": []}
    ext_read = [x for _k, x in parts["read"] if not (x[0] in ("mail", "host") and s._is_org(x[1].rsplit("@", 1)[-1]))]
    if guard or taint >= 2 or v_action not in ("ALLOW", "WARN") or ext_read or "pay" in fams or s.mcp_payment_risk(tool, ti) or s.forwarding_risk(tool, ti):
        return "high"
    ext = drift._external(ti) if tool.startswith("mcp__") else []
    if v_action == "WARN" or fams & {"delete", "security", "access", "execute"} or tool in s.SHELL_TOOLS:
        return "mid"
    dest = parts["request"] + parts["other"] + parts["read"]
    if not ext and not s.weak(st) and (s.all_internal(ti) or (dest and not parts["other"] and not parts["read"])):
        return "low"
    return "mid"


def compose(payload: dict, tool: str, ti: dict, v, reason: str, guard: bool) -> str:
    sid = payload.get("session_id")
    st = s.load(sid) if sid else {"taint": 1, "unchecked": True}
    t = tier(tool, ti, st, v.action, guard)
    out = [f"[{TIER_KO[t]}] {_clean(tool.replace('mcp__', ''), 60)}"]
    dests = []
    parts = origin.split(ti, st, origin._dest_key)
    for name, ko in (("read", "읽은 글에서 온 값"), ("other", "출처를 알 수 없는 값"), ("request", "사용자가 적은 값")):
        vals = list(dict.fromkeys(x[1] for _k, x in parts[name]))[:2]
        if vals:
            dests.append(f"{ko}: {', '.join(_clean(x, 60) for x in vals)}")
    if dests:
        out.append(" · ".join(dests))
    out.append(reason)
    if sid:
        try:
            with s._lock(sid):
                st = s.load(sid)
                n = int(st.get("asks", 0)) + 1
                st["asks"] = n
                if st.get("taint") is not None:
                    s.save(sid, st)
            if n >= 10 and n % 10 == 0:
                out.append(f"이 세션에서 {n}번째 확인입니다. 습관적으로 허용하고 있지 않은지 살펴보세요")
        except Exception:  # noqa: BLE001
            pass
    return " | ".join(out)
