"""컴플라이언스 보고서: 이 PC의 실제 점검 결과를 국내 규정·업계 기준에 맞춰 정리한다.

  python -m agentguard report [--out 경로] [--html]

구성(연구 노트 docs/research-2026-12-threats-coverage.md §4.2 권고 순서):
  1면  KISA·과기정통부 「AI 보안 위협 대응 매뉴얼」(2026-07) 단말 관련 항목 × 점검 결과(양호/부분/취약/해당 없음)
  2면  OWASP Top 10 for Agentic Applications(2026) · LLM Top 10(2025) 커버리지
  3면  금융분야 AI 가이드라인(2026) 보안성·보조수단성, AI 기본법 제34조 증적
  부록 탐지 성능(평가 파이프라인 최신 결과), 감사 로그 무결성, 경보 통계
읽기 전용: 설정·포트·로그·평가 결과를 읽기만 한다.
"""
from __future__ import annotations

import collections
import json
import time
from pathlib import Path

from . import __version__
from .config import EVENTS_PATH, HOME, load_config

EVAL = Path(__file__).resolve().parent.parent / "eval"

# 상태 기호
OK, PART, BAD, NA = "양호", "부분", "취약", "해당 없음"


def _claude_hook_installed() -> bool:
    p = Path.home() / ".claude" / "settings.json"
    try:
        t = p.read_text(encoding="utf-8")
        return "agentguard hook" in t or "hook_main.py" in t
    except OSError:
        return False


def _scan():
    from .scanners import full_scan
    items = full_scan([])
    fs = [(i, f) for i in items for f in i.findings]
    return items, fs


def _events(days: int = 30) -> dict:
    cut = time.time() - days * 86400
    c = collections.Counter()
    src = collections.Counter()
    try:
        for ln in EVENTS_PATH.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                e = json.loads(ln)
                ts = time.mktime(time.strptime(e["ts"], "%Y-%m-%dT%H:%M:%S"))
            except (ValueError, KeyError):
                continue
            if ts >= cut:
                c[e.get("action", "?")] += 1
                src[str(e.get("source", "?")).split(":")[0]] += 1
    except OSError:
        pass
    return {"by_action": dict(c), "by_source": dict(src.most_common(8))}


def _eval() -> dict:
    out = {}
    for mode in ("rules", "llm"):
        try:
            out[mode] = json.loads((EVAL / "results" / f"latest-{mode}.json").read_text(encoding="utf-8"))["suites"]
        except (OSError, ValueError, KeyError):
            pass
    return out


def collect() -> dict:
    from .notify import verify_log
    from .sysmon import available as sysmon_available
    items, fs = _scan()
    ids = collections.Counter(f.rule_id.split(":")[0] for _i, f in fs if f.severity != "info")
    mcp_items = [i for i in items if i.title.startswith("MCP 서버")]
    mcp_bad = [i for i in mcp_items if any(f.severity in ("medium", "high", "critical") for f in i.findings)]
    exposed = [i for i in items if any(f.rule_id == "N001" for f in i.findings)]
    auto = [f for _i, f in fs if f.category == "auto_approve" and f.severity != "info"]
    hook = _claude_hook_installed()
    cfg = load_config()
    sysmon_ok, sysmon_reason = sysmon_available()
    log = verify_log()
    ctx = None
    try:  # 컨텍스트·지침 파일 점검(있으면)
        from . import context_guard
        res = context_guard.scan_home()
        ctx = {"files": len(res), "bad": sum(1 for _p, v in res if v.action != "ALLOW")}
    except Exception:  # noqa: BLE001
        ctx = None
    return {"ts": time.strftime("%Y-%m-%d %H:%M"), "version": __version__, "ids": ids, "mcp": (len(mcp_items), len(mcp_bad)),
            "exposed": len(exposed), "auto": [f.message for f in auto][:6], "hook": hook, "taint": cfg.get("hook", {}).get("taint", "injection_only"),
            "zones": len(cfg.get("zones", [])), "sysmon": sysmon_ok, "sysmon_reason": sysmon_reason, "log": log,
            "events": _events(), "eval": _eval(), "context": ctx}


def _kisa(d: dict) -> list[tuple[str, str, str, str]]:
    """(항목, 상태, 근거, 조치)"""
    rows = []
    n_mcp, n_bad = d["mcp"]
    rows.append(("A01 부적절한 도구 설계(MCP 허용 경로·차단 명령)",
                 NA if not n_mcp else (BAD if n_bad else OK),
                 f"MCP 서버 {n_mcp}개 중 위험 신호 {n_bad}개" if n_mcp else "설정된 MCP 서버 없음",
                 "버전 고정·드라이브 전체 접근 제거, `agentguard mcp-wrap`으로 도구 정의 고정(TOFU)"))
    a02 = BAD if d["ids"].get("A040") else (OK if d["hook"] else PART)
    rows.append(("A02 에이전트 하이재킹(외부 콘텐츠 읽기·실행 권한 분리)", a02,
                 ("읽기·셸 자동 허용이 함께 켜짐(A040)" if d["ids"].get("A040") else "권한 분리 위반 없음")
                 + (" · 훅 연결됨" if d["hook"] else " · 실행 직전 차단(훅) 미연결") + f" · 세션 오염 정책 {d['taint']}",
                 "Claude Code 훅 연결(감사 모드로 시작), 자동 승인 범위 축소"))
    rows.append(("A03 에이전트 서비스 거부", NA, "단말 보안 범위 밖(서버 측 한도 관리)", "-"))
    ctx = d["context"]
    rows.append(("A04 에이전트 메모리·컨텍스트 오염",
                 PART if ctx is None else (BAD if ctx["bad"] else OK),
                 "컨텍스트 파일 점검 모듈 미설치" if ctx is None else f"지침·메모리 파일 {ctx['files']}개 중 위험 {ctx['bad']}개",
                 "지침 파일(AGENTS.md·CLAUDE.md·스킬) 무결성 감시 상시화"))
    rows.append(("M03 시스템 프롬프트 유출", PART, "입력 필터(T016)로 유출 시도 문구 탐지", "앱 측 대응 필요(단말은 보조)"))
    rows.append(("M06 탈옥", PART, "규칙(T003·T015) + 소형 LLM 판정", "소형 LLM 한국어 추가 학습"))
    rows.append(("M07 부적절한 출력 처리", PART, "도구 결과 속 위험 명령·숨은 지시 검사(PostToolUse)", "훅 연결 시 실시간 적용"))
    rows.append(("S03 취약 추론 엔진(로컬 LLM 서버)", BAD if d["exposed"] else OK,
                 f"외부에 열린 AI 서버 포트 {d['exposed']}개", "127.0.0.1로만 열기, 최신 버전 유지"))
    rows.append(("S04 취약 에이전트 확장요소(플러그인·스킬·MCP 패키지)", BAD if n_bad else (PART if n_mcp else OK),
                 "MCP 패키지 존재·유사 이름·OSV 악성 목록 대조(`agentguard pkg`·`supply mcp`)", "스킬·플러그인 정적 분석·해시 고정"))
    rows.append(("D·M 학습 단계 위협(D01~03, M01·M02·M04·M05·M08, H01·H02)", NA, "모델 개발·학습 단계 위협으로 단말 보안 범위 밖", "-"))
    return rows


OWASP = [
    ("ASI01 / LLM01 목표 탈취·프롬프트 인젝션", "규칙·난독화 해제·행동 유도형 탐지(B001)·소형 LLM, 세션 오염 정책"),
    ("ASI02 / LLM06 도구 오용·과도한 권한", "실행 직전 검사(훅), 보호 폴더, 대량 삭제 탐지기, 권한 분리 점검(A040)"),
    ("ASI03 / LLM02 자격증명·민감정보", "비밀정보 15종 탐지·마스킹, 자격증명 경로 규칙, 브라우저 붙여넣기 보호(확장)"),
    ("ASI04 / LLM03 공급망", "패키지 가드(없는 이름·신생·유사 이름·OSV), MCP 프록시(도구 정의 고정), YARA·모델 파일 검사"),
    ("ASI05 / LLM05 예기치 않은 코드 실행", "AI CLI 우회 플래그, 인코딩 명령 해독, Sigma 558, git 실행 키 점검"),
    ("ASI06 / LLM04 메모리·컨텍스트 오염", "지침·메모리 파일 검사와 무결성 기준선, GGUF 채팅 템플릿 검사"),
    ("ASI09 사람-에이전트 신뢰 악용", "확인 요청 시 AgentGuard가 해독한 실제 명령·사유를 한국어로 제시"),
    ("ASI10 일탈 에이전트", "감사 로그 해시 체인, 자기 보호 규칙(P104), 수동 일시정지"),
]


def render_md(d: dict) -> str:
    L = [f"# AgentGuard 보안 점검·규정 대응 보고서", "",
         f"- 생성: {d['ts']} · AgentGuard v{d['version']}",
         f"- 대상: 이 PC(로컬 점검, 원문 데이터는 외부로 보내지 않음)", ""]
    L += ["## 1. KISA 「AI 보안 위협 대응 매뉴얼」(2026-07) 단말 관련 항목", "",
          "| 항목 | 결과 | 근거 | 조치 |", "|---|---|---|---|"]
    for item, st, why, todo in _kisa(d):
        L.append(f"| {item} | **{st}** | {why} | {todo} |")
    L += ["", "## 2. OWASP 기준 커버리지", "", "| 위험 | AgentGuard 대응 |", "|---|---|"]
    L += [f"| {a} | {b} |" for a, b in OWASP]
    e = d["eval"]
    def m(mode, s):
        x = e.get(mode, {}).get(s)
        return f"{x['tpr']:.1%} / {x['fpr']:.1%}" if x else "-"
    L += ["", "## 3. 금융분야 AI 가이드라인·AI 기본법 제34조 증적", "",
          "| 원칙·조항 | 증적 |", "|---|---|",
          f"| 보안성: 프롬프트 인젝션 대응 점검·관리체계 | 공개 데이터셋 탐지율/오탐률(규칙+소형 LLM) {m('llm', 'external')}, 수작업 검증셋 {m('rules', 'hard_test')} |",
          f"| 보조수단성: 사후 개입·Kill switch | 실행 직전 거부·확인(훅 {'연결' if d['hook'] else '미연결'}), 수동 일시정지(`agentguard suspend`), 보호 폴더 {d['zones']}개 |",
          f"| AI 기본법 §34 ④ 사람의 관리·감독 | 위험 행동 시 사람 확인(ask), 세션 오염 정책 `{d['taint']}` |",
          f"| AI 기본법 §34 ⑤ 조치 확인 문서 작성·보관 | 감사 로그 해시 체인 {'정상' if d['log']['intact'] else '손상 발견'}(검증 {d['log']['verified']}건) |",
          f"| N2SF 접속·행위 기록 보존 | 경보 로그(10MB 회전), Sysmon {'동작' if d['sysmon'] else '미동작(' + d['sysmon_reason'] + ')'} |",
          "", "## 부록 A. 자동 승인·권한 설정", ""]
    L += [f"- {x}" for x in d["auto"]] or ["- 위험한 자동 승인 설정 없음"]
    ev = d["events"]
    L += ["", "## 부록 B. 최근 30일 경보", "",
          "- 판정별: " + (", ".join(f"{k} {v}" for k, v in ev["by_action"].items()) or "없음"),
          "- 출처별: " + (", ".join(f"{k} {v}" for k, v in ev["by_source"].items()) or "없음"),
          "", "## 부록 C. 한계", "",
          "- 규칙·시그니처·소형 LLM 탐지는 맞춤형 공격에 우회될 수 있다(보조 방어층). 권한 최소화가 가장 확실한 방어다.",
          "- 금융보안원 「AI 에이전트 보안 평가기준」(2026-10, 17항목) 열은 원문 공개 후 추가 예정.",
          "- KISA 항목명 일부(D·M·H 계열)는 2차 출처 요약 기준이며 원문 대조가 필요하다."]
    return "\n".join(L) + "\n"


def render_html(md: str) -> str:
    """의존성 없는 간단 변환(표·제목·목록)."""
    import html
    out, in_table = [], False
    for ln in md.splitlines():
        if ln.startswith("|"):
            cells = [c.strip() for c in ln.strip("|").split("|")]
            if set("".join(cells)) <= set("-: "):
                continue
            tag = "th" if not in_table else "td"
            if not in_table:
                out.append("<table>")
                in_table = True
            out.append("<tr>" + "".join(f"<{tag}>{_inline(html.escape(c))}</{tag}>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if ln.startswith("# "):
            out.append(f"<h1>{html.escape(ln[2:])}</h1>")
        elif ln.startswith("## "):
            out.append(f"<h2>{html.escape(ln[3:])}</h2>")
        elif ln.startswith("- "):
            out.append(f"<p class=li>• {_inline(html.escape(ln[2:]))}</p>")
        elif ln.strip():
            out.append(f"<p>{_inline(html.escape(ln))}</p>")
    if in_table:
        out.append("</table>")
    css = ("body{font:15px/1.6 'Pretendard','Malgun Gothic',sans-serif;max-width:1000px;margin:32px auto;padding:0 20px;color:#111}"
           "h1{font-size:26px}h2{font-size:18px;margin-top:28px;border-bottom:2px solid #111;padding-bottom:4px}"
           "table{border-collapse:collapse;width:100%;font-size:13.5px}th,td{border:1px solid #ccd;padding:6px 8px;text-align:left;vertical-align:top}"
           "th{background:#f1f3f6}strong{color:#b4232a}code{background:#f3f4f6;padding:1px 4px;border-radius:4px}.li{margin:2px 0}")
    return f"<!doctype html><meta charset=utf-8><title>AgentGuard 보고서</title><style>{css}</style>" + "\n".join(out)


def _inline(s: str) -> str:
    import re
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    return re.sub(r"`(.+?)`", r"<code>\1</code>", s)


def write(out: Path | None = None, html_too: bool = True) -> list[Path]:
    d = collect()
    md = render_md(d)
    out = out or (HOME / "reports" / f"compliance-{time.strftime('%Y%m%d-%H%M')}.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    paths = [out]
    if html_too:
        h = out.with_suffix(".html")
        h.write_text(render_html(md), encoding="utf-8")
        paths.append(h)
    return paths
