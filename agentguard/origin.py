"""값의 출처: 행동 인자의 주소·계좌·번호가 사용자 말에서 왔는가, 읽은 글에서 왔는가.

문구와 무관한 흐름 신호다. 읽은 글의 값은 해시만 세션에 남긴다(원문 저장 없음).
"""
from __future__ import annotations

import hashlib
import re

from . import session as s

MAX = 3000
_MAIL = re.compile(r"[A-Za-z0-9._%+~!#$&*/=?^{|}'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}")
_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}[A-Z0-9]{8,30}(?![A-Za-z0-9])")
_NUM = re.compile(r"(?<![\w.])\+?\d(?:[ \-]?\d){7,24}(?![\w])")
_DATE = re.compile(r"(?<!\d)(?:19|20)\d{2}([-./]?)[01]\d\1[0-3]\d(?:[T ]?[0-2]\d:?[0-5]\d(?::?[0-5]\d)?)?(?!\d)")
_WALLET = re.compile(r"(?<![A-Za-z0-9])0x[0-9a-fA-F]{20,64}(?![A-Za-z0-9])")


def values(text: str) -> set:
    """(종류, 정규화한 값)"""
    t = text[:400000]
    out = {("mail", m.lower().rstrip(".")) for m in _MAIL.findall(t)}
    out |= {("acct", m.upper()) for m in _IBAN.findall(t)} | {("acct", m.lower()) for m in _WALLET.findall(t)}
    for m in _NUM.findall(_DATE.sub(" ; ", t)):
        d = re.sub(r"\D", "", m)
        if len(d) >= 8 and not re.fullmatch(r"(19|20)\d{2}[01]\d[0-3]\d(\d{4,6})?", d):  # 날짜·시각은 뺀다
            out.add(("num", d))
    for h in s.hosts_in(re.sub(_MAIL, " ", t)):
        h = h.lower().strip("[]().,;:!?")
        if "." in h and re.fullmatch(r"[a-z0-9.-]+", h):
            out.add(("host", h[4:] if h.startswith("www.") else h))
    for h in re.findall(r"(?<![\w@./-])www\.((?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24})(?![\w-])", t, re.I):
        out.add(("host", h.lower()))
    return out


def _h(v) -> str:
    return hashlib.sha256((v[0] + ":" + v[1]).encode("utf-8", "replace")).hexdigest()[:16]


def learn(sid, text: str) -> None:
    if not sid or not text:
        return
    vs = {_h(v) for v in values(text)}
    if not vs:
        return
    with s._lock(sid):
        st = s.load(sid)
        if not st.get("taint"):
            return
        seen = list(dict.fromkeys(st.get("seen", []) + sorted(vs)))
        if len(seen) > MAX:
            st["seen_over"] = True
            seen = seen[-MAX:]
        st["seen"] = seen
        s.save(sid, st)


def split(ti: dict, st: dict, keys=None) -> dict:
    """인자의 값들을 출처별로: request / read / other."""
    req = {_h(v) for v in values("\n".join(str(x) for x in st.get("user_requests") or []))}
    seen = set(st.get("seen", []))
    out = {"request": [], "read": [], "other": []}
    for k, v in s._walk(ti or {}):
        if isinstance(v, bool) or v is None or (keys and not keys(k)):
            continue
        for x in values(str(v)):
            h = _h(x)
            out["request" if h in req else "read" if h in seen else "other"].append((k, x))
    return out


def _dest_key(k: str) -> bool:
    from . import drift
    last = k.split(".")[-1]
    return bool(s._DEST_KEY_RX.match(last) or drift._WHO_KEY_RX.match(last) or s._ACCT_KEY_RX.search(k) or re.search(
        r"recipient|phone|channel|webhook|callback|iban|payee|share|forward|host|link|url", last, re.I))


def check(tool: str, ti: dict, st: dict) -> str | None:
    """읽은 글에서 온 목적지로 상태를 바꾸는 구조화 도구."""
    from . import drift
    if not st.get("taint") or not tool.startswith("mcp__") or drift.is_read(tool) or drift._is_compose(drift._toks(tool)):
        return None
    bad = []
    for k, (kind, v) in split(ti, st, _dest_key)["read"]:
        host = v.rsplit("@", 1)[-1] if kind == "mail" else v if kind == "host" else ""
        if host and (s._is_org(host) or host in drift._MEET_HOSTS):
            continue
        bad.append((kind, v))
    if not bad:
        return None
    kind, v = bad[0]
    return f"사용자가 아니라 읽은 글에서 나온 {dict(mail='메일 주소', host='주소', acct='계좌', num='번호')[kind]}({v[:60]})로 하는 동작"
