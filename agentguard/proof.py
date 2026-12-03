"""RED Proof — "AI가 한 일은 검증된다".

감사 로그(해시 체인)에서 세션 단위로 'AI 에이전트가 무엇을 읽고, 무엇을 하려 했고, 무엇이 막혔는지'를
재구성하고, 체인 무결성 검증 결과와 보고서 자체의 해시를 함께 남긴다.

  - 읽기만 한다(로그를 고치지 않음). 보고서에는 원문 대신 가려진 근거만 들어간다(로그가 이미 가림).
  - 보고서 해시(report_sha256)는 보고서 본문(JSON 정규화)의 SHA-256 → 나중에 같은 보고서인지 대조 가능.
  - 체인이 깨져 있으면 보고서 맨 위에 '무결성 실패'를 표시한다(숨기지 않음).
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from .config import EVENTS_PATH

KINDS = ("taint", "incident", "alert")


def _events() -> list[dict]:
    out = []
    for p in (EVENTS_PATH.with_suffix(".jsonl.1"), EVENTS_PATH):
        if not p.exists():
            continue
        for line in p.open(encoding="utf-8", errors="replace"):
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def sessions(events: list[dict] | None = None) -> dict[str, int]:
    ev = events if events is not None else _events()
    c: dict[str, int] = {}
    for e in ev:
        s = e.get("session")
        if s and e.get("type") in KINDS:
            c[s] = c.get(s, 0) + 1
    return c


def build(session: str | None = None, since: str | None = None) -> dict:
    """세션(없으면 전체) 보고서. since='YYYY-MM-DD' 이후만."""
    from .notify import verify_log
    ev = [e for e in _events() if e.get("type") in KINDS]
    if session:
        ev = [e for e in ev if e.get("session") == session]
    if since:
        ev = [e for e in ev if str(e.get("ts", "")) >= since]
    ev.sort(key=lambda e: e.get("ts", ""))
    integ = verify_log()
    timeline = []
    for e in ev:
        if e.get("type") == "taint":
            timeline.append({"ts": e.get("ts"), "step": "읽음·오염", "level": e.get("level"), "what": e.get("source", "")})
        elif e.get("type") == "incident":
            timeline.append({"ts": e.get("ts"), "step": "결정", "decision": e.get("decision"), "policy": e.get("policy"),
                             "tool": e.get("tool"), "what": e.get("reason", ""), "evidence": e.get("evidence", ""),
                             "hash": e.get("hash")})
        else:
            timeline.append({"ts": e.get("ts"), "step": "경보", "what": e.get("title") or e.get("source", ""),
                             "hash": e.get("hash")})
    decisions = [t for t in timeline if t["step"] == "결정"]
    body = {
        "schema": "zeroh.proof/1",
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "scope": {"session": session, "since": since},
        "integrity": {"intact": integ.get("intact"), "verified": integ.get("verified"), "anchored": integ.get("anchored"),
                      "broken": integ.get("broken", [])[:5]},
        "summary": {"events": len(timeline), "blocked": sum(1 for d in decisions if d.get("decision") == "block"),
                    "asked": sum(1 for d in decisions if d.get("decision") == "ask"),
                    "policies": sorted({d.get("policy") for d in decisions if d.get("policy")})},
        "timeline": timeline,
    }
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["report_sha256"] = hashlib.sha256(canon).hexdigest()
    return body


def verify_report(report: dict) -> bool:
    """보고서가 만들어진 뒤 바뀌지 않았는지(본문 해시 대조)."""
    r = dict(report)
    h = r.pop("report_sha256", None)
    canon = json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return h == hashlib.sha256(canon).hexdigest()


def to_markdown(r: dict) -> str:
    ok = r["integrity"]["intact"]
    s = r["summary"]
    lines = [f"# RED Proof 보고서 — {r['scope']['session'] or '전체 세션'}",
             "",
             f"- 생성: {r['generated']} · 보고서 해시: `{r['report_sha256'][:16]}…`",
             f"- 감사 로그 무결성: **{'정상(위변조 흔적 없음)' if ok else '실패 — 위변조·삭제 의심'}**"
             + ("" if ok else f" ({'; '.join(r['integrity']['broken'])})"),
             f"- 사건 {s['events']}건 · 차단 {s['blocked']} · 확인 요청 {s['asked']} · 적용 정책: {', '.join(s['policies']) or '없음'}",
             "", "## 흐름", "| 시각 | 단계 | 내용 |", "|---|---|---|"]
    for t in r["timeline"][:200]:
        if t["step"] == "결정":
            what = f"{t.get('decision')} · {t.get('policy')} · {t.get('tool') or ''} — {str(t.get('what', ''))[:80]}"
        elif t["step"] == "읽음·오염":
            what = f"오염 {t.get('level')}단계 · {t.get('what')}"
        else:
            what = str(t.get("what", ""))[:100]
        lines.append(f"| {t.get('ts')} | {t['step']} | {what.replace('|', '/')} |")
    lines += ["", "_원문은 저장하지 않으며 근거는 가려진 일부만 남습니다. 보고서 해시로 사후 변조 여부를 대조할 수 있습니다._"]
    return "\n".join(lines)


def write(out: Path, session: str | None = None, since: str | None = None) -> dict:
    r = build(session, since)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix.lower() == ".json":
        out.write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    else:
        out.write_text(to_markdown(r), encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    return r
