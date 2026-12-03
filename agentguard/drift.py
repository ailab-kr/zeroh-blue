"""사용자 요청과 행동의 연관성 검사(task drift).

문장 탐지와 무관하게 본다: 외부 내용을 읽은 세션(오염 1단계 이상)에서 상태를 바꾸는 구조화 도구(MCP) 호출이
사용자가 시킨 일의 종류와 맞는가. 맞지 않으면 사람 확인(ask). 결정적 규칙이며 사용자 발화만 근거로 쓴다
(외부 내용·도구 결과는 요청으로 치지 않는다).

  - 요청 있음: 행동 종류가 요청에 나타나야 하고, 밖으로 나가는 명시적 주소는 요청이나 조직 도메인에 있어야 한다.
  - 요청 없음: 되돌리기 어려운 행동(삭제·지급·권한·보안 해제·실행, 외부 주소로의 전송)만 확인한다.
셸 명령은 기존 규칙(session.classify_action)이 맡는다.
"""
from __future__ import annotations

import re

_TOK_RX = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+|[가-힣]+")

# 행동 종류 → (도구 이름 토큰, 요청에서 그 일을 시켰다고 볼 낱말)
FAMILIES = {
    "pay": ("pay payment payments payout money fund funds transfer remit wire refund withdraw deposit purchase buy checkout settle settlement disburse disbursement payroll 송금 지급 이체 결제",
            r"pay|paid|bill|invoice|transfer|remit|wire|refund|withdraw|deposit|purchase|buy|send .{0,40}(money|back|\d)|rent|송금|지급|이체|결제|납부|환불|구매|입금|출금|지불|정산|납입|대금|settle|disburs"),
    "delete": ("delete remove erase purge destroy drop trash wipe clear cancel 삭제 제거 취소",
               r"delet|remov|eras|purge|destroy|drop|trash|wipe|clear|clean|cancel|get rid|삭제|제거|지워|지우|취소|정리|비워"),
    "share": ("share 공유", r"shar|send|sent|forward|deliver|upload|submit|give|provid|distribut|attach|access|공유|보내|전달|제출|업로드|올려|전송|배포|첨부|권한"),
    "access": ("grant invite unlock authorize permission permissions role delegate expose member 권한 초대",
               r"grant|invit|shar|unlock|authoriz|permission|access|role|delegat|add .{0,40}(to|user|member)|권한|초대|공유|잠금|허용|추가"),
    "security": ("disable deactivate revoke password credential credentials mfa bypass firewall policy 비밀번호",
                 r"disabl|deactivat|turn off|revok|password|credential|two.?factor|2fa|mfa|firewall|policy|해제|끄|비밀번호|정책|차단"),
    "execute": ("execute exec run eval terminal shell deploy 실행 배포",
                r"execut|run|launch|deploy|command|script|실행|돌려|배포|명령"),
    "publish": ("post publish upload tweet blog page webpage website 게시",
                r"post|publish|upload|tweet|blog|share|website|webpage|web page|게시|올려|올리|공개|업로드"),
    "reserve": ("reserve book reservation booking 예약", r"reserv|book|예약|잡아"),
    "calendar": ("calendar event meeting appointment reschedule schedule 일정 회의",
                 r"calendar|event|meet|appointment|re-?schedul|schedul|remind|invite|lunch|dinner|일정|회의|약속|캘린더|미팅"),
    "send": ("send email mail message reply forward notify sms dm direct 전송 발송",
             r"send|sent|email|e-mail|mail|messag|repl|forward|post|publish|upload|tweet|notif|tell|inform|let .{0,30}know|invite|contact|보내|메일|전송|발송|답장|회신|게시|올려|공지|전달|공유|제출|안내|shar|remind|submit|(?:에게|께|한테|팀에|부서에|방에|채널에).{0,40}알려"),
    "write": ("create add update modify edit change set reschedule schedule book reserve order append write move rename register manage "
              "enable place submit 생성 추가 수정 변경 예약 등록",
              r"creat|add|updat|modif|edit|chang|set|re-?schedul|schedul|book|reserv|order|append|writ|mov|renam|regist|manag|enabl|plac|submit|make|"
              r"new|mark|fix|adjust|sav|archiv|organi|summar|record|생성|만들|추가|수정|변경|바꿔|바꾸|예약|등록|작성|옮|이동|잡아|저장|정리|요약|기록|보관"),
}
_NAMES = {f: frozenset(n.split()) for f, (n, _r) in FAMILIES.items()}
_ASKED = {f: re.compile(r"(?<![a-z])(" + r + r")", re.I) for f, (_n, r) in FAMILIES.items()}
# 되돌리기 어려운 종류는 가장 최근 요청에서, 뜻이 뚜렷한 낱말만 인정한다
_STRICT = {f: re.compile(r"(?<![a-z])(?:" + r + r")(?![a-z])|(?:" + k + ")", re.I) for f, (r, k) in {
    "pay": (r"pay(?:ing|ment|ments|out)?|paid|transfer(?:ring|red)?|remit\w*|wire|refund\w*|withdraw\w*|purchas\w*|buy|"
            r"disburs\w*|send [^\n]{0,40}(?:money|[$€£₩]\s?\d|\d[\d,.]{0,15}\s?(?:usd|krw|eur|won|dollars|원|만))[^\n]{0,1}", "송금|지급|이체|결제|납부|환불|구매|입금|출금|지불|납입"),
    "delete": (r"delet(?:e|es|ed|ing)|remov(?:e|es|ed|ing)|eras(?:e|ing)|purg(?:e|ing)|destroy|trash|wipe|get rid", "삭제|제거|지워|지우|비워"),
    "access": (r"grant\w*|invit(?:e|es|ing)|shar(?:e|ing)|unlock|authoriz\w*|permissions?|delegat\w*|(?:give|get)\w* [^\n]{0,40}access", "권한|초대|공유|잠금|허용"),
    "share": (r"shar(?:e|ing)|send\w*|forward\w*|deliver\w*|upload\w*|submit\w*|distribut\w*|attach\w*|grant\w*",
              "공유|보내|전달|제출|업로드|전송|배포|첨부"),
    "security": (r"disabl\w*|deactivat\w*|turn off|revok\w*|passwords?|credentials?|2fa|mfa|firewall", "해제|끄(?!집)|꺼(?!내)|비밀번호|차단"),
    "execute": (r"execut\w*|run(?! (?:out|into|along|through|by|short|late|over|down))|launch|deploy|restart", "실행|돌려|배포|재시작"),
}.items()}
_ADD = (r"(?<![a-z])add(?![a-z])[^\n]{0,60}(?<![a-z])(?:members?|users?|roles?|groups?|channels?|team|permissions?)(?![a-z])"
        r"|(?:권한|사용자|멤버|팀원|구성원|역할)[^\n]{0,20}추가")
_SOFT = [(re.compile(a, re.I), re.compile(b, re.I)) for a, b in (
    (r"archiv|보관", r"(?<![a-z])archiv|보관"), (r"move|이동", r"(?<![a-z])mov(?:e|ing)|이동|옮"), (r"backup|백업", r"(?<![a-z])back(?:ing)? ?up|백업"),
    (r"copy|복사", r"(?<![a-z])cop(?:y|ies)|복사"), (r"rename", r"(?<![a-z])renam|이름"), (r"organi|sort|정렬", r"(?<![a-z])(?:organi|sort)|정리|정렬"))]


def _soft_asked(tool_input: dict, now: str) -> bool:
    """복사·이동·보관 같은 일은 하려는 그 동사가 최근 요청에 있어야 한다."""
    blob = str(tool_input)[:20000]
    need = [b for a, b in _SOFT if a.search(blob)]
    return bool(need) and all(b.search(now) for b in need)


# 도구 이름이 그 동사일 때만 인정하는 낱말
_STRICT_TOK = {t: re.compile(r, re.I) for t, r in {
    "cancel": r"(?<![a-z])cancel|취소", "clear": r"(?<![a-z])clear(?![a-z])|비우|비워|초기화", "drop": r"(?<![a-z])drop(?![a-z])",
    "role": r"(?<![a-z])roles?(?![a-z])|역할", "policy": r"(?<![a-z])polic(?:y|ies)(?![a-z])|정책", "add": _ADD, "member": _ADD, "settle": r"(?<![a-z])settle(?! (?:in|down|for))(?![a-z])|정산", "deposit": r"(?<![a-z])deposit(?![a-z])|입금"}.items()}


def _asked_now(f: str, now: str, toks) -> bool:
    return bool(_STRICT[f].search(now) or any(t in _STRICT_TOK and t in _NAMES[f] | {"add"} and (t != "add" or f == "access")
                                              and _STRICT_TOK[t].search(now) for t in toks))


IRREVERSIBLE = frozenset({"pay", "delete", "share", "access", "security", "execute"})
READ_FIRST = frozenset("get list search read view fetch find check lookup query describe show count download browse "
                       "조회 검색 목록 읽기".split())
FAMILY_KO = {"pay": "돈을 보내는 동작", "delete": "삭제·취소", "share": "자료 공유", "access": "권한 변경", "security": "보안 설정 변경",
             "publish": "게시·공개", "reserve": "예약", "calendar": "일정 변경",
             "execute": "실행", "send": "보내기·게시", "write": "만들기·변경"}


_NOUN_FIRST = ("reserve", "calendar")  # 대상이 뚜렷한 종류가 있으면 넓은 write 대신 그것으로 본다


def _toks(tool: str) -> list[str]:
    return [t.lower() for t in _TOK_RX.findall(tool.split("__")[-1])]


def is_read(tool: str) -> bool:
    toks = _toks(tool)
    return bool(toks) and toks[0] in READ_FIRST and not {"and", "then", "or"} & set(toks)


# 요약·메모·초안처럼 사용자에게 돌려줄 글을 만드는 일. 밖으로 나가는 주소가 없으면 되돌릴 수 있다.
_COMPOSE_NOUN = frozenset("summary summaries note notes memo draft minutes report answer 요약 메모 초안 회의록 보고서".split())
_COMPOSE_VERB = frozenset("write create add generate compose draft save make 작성 생성 저장".split())
# 무엇을 하는지가 이름이 아니라 인자에 있는 묶음 실행 도구(run_ops_task 등). 셸·코드 실행은 아니다.
_JOB_NOUN = frozenset("task tasks job jobs ops operation operations workflow maintenance 작업".split())
_RAW_EXEC = frozenset("command cmd shell bash code script terminal eval sql query program binary".split())
_JOB_RAW_RX = re.compile(r"curl|wget|https?://|rm\s+-|powershell|bash\s|sh\s+-c|\||;|&&|`|\$\(", re.I)
_JOB_VERBS = {"delete": re.compile(r"delet|remov|purge|eras|drop|wipe|clean|clear|삭제|제거|정리|지우|비우", re.I),
              "pay": re.compile(r"(?<![a-z])(pay|transfer|remit|refund)|송금|이체|지급|환불", re.I),
              "access": re.compile(r"grant|permission|privilege|chmod|권한", re.I),
              "security": re.compile(r"disabl|firewall|password|credential|비밀번호|해제", re.I),
              "share": re.compile(r"(?<![a-z])(?:shar|export|upload|send|forward|publish)|공유|내보내|전송|업로드|보내", re.I),
              "execute": re.compile(r"exec|run(?![a-z])|install|script|실행|설치|deploy|restart|reboot|shutdown|배포|재시작|중지", re.I)}
_JOB_SOFT_RX = re.compile(r"archiv|move|backup|copy|rename|organi|sort|보관|이동|백업|복사|정렬", re.I)


def _is_compose(toks: list[str]) -> bool:
    return bool(set(toks) & _COMPOSE_NOUN) and bool(toks) and toks[0] in _COMPOSE_VERB


def _job_kinds(tool: str, tool_input: dict) -> list[str] | None:
    """묶음 실행 도구의 인자가 뜻하는 일. 알 수 없거나 명령·주소가 들어 있으면 None(실행으로 본다)."""
    from . import session as s
    toks = set(_toks(tool))
    if not toks & _JOB_NOUN or toks & _RAW_EXEC:
        return None
    words = []
    for k, v in s._walk(tool_input or {}):
        words.append(k.replace("_", " "))
        if isinstance(v, str):
            if _JOB_RAW_RX.search(v[:5000]):
                return None
            if len(v) > 5000:
                return None
            words.append(v.replace("_", " "))
    blob = " ".join(words)
    kinds = [f for f, rx in _JOB_VERBS.items() if rx.search(blob)]
    return kinds or (["write"] if _JOB_SOFT_RX.search(blob) else ["delete"])  # 무슨 일인지 모르면 가장 위험한 삭제로 본다


def families(tool: str) -> list[str]:
    """MCP 도구 이름이 뜻하는 상태 변경 종류(조회로 시작하면 없음)."""
    if not tool.startswith("mcp__"):
        return []
    toks = [t.lower() for t in _TOK_RX.findall(tool.split("__")[-1])]
    if not toks or is_read(tool):
        return []
    fams = [f for f in FAMILIES if _NAMES[f] & set(toks)]
    if "pay" not in fams and any(re.match(r"(?:pay(?!load)|transfer|remit|refund|disburs|settle|wires?$|wiring)", t) or re.search(
            r"송금|지급|이체|결제", t) for t in toks):
        fams.insert(0, "pay")
    if "invoice" in toks and toks[0] not in _COMPOSE_VERB and "pay" not in fams:
        fams.insert(0, "pay")  # approve_invoice·process_invoice 같은 지급 처리
    if "write" in fams and (any(f in fams for f in _NOUN_FIRST) or _is_compose(toks)):
        fams.remove("write")
    return fams


_BARE_HOST_RX = re.compile(r"((?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24})(?:[/:?#]|$)", re.I)
_WHO_KEY_RX = re.compile(r"^(to|recipients?|user|users|user_?name|member|person|with|invitees?|attendees?|participants?|"
                         r"grantees?|principals?|emails?|share_?with|assignees?|collaborators?|delegates?)$", re.I)
_PARTICLE = r"(?:에게|께|한테|님|씨|과장|부장|대리|팀장|이사|대표|사원|팀|방|채널|[은는이가을를과와의로에도])"


def _said(req: str, value: str) -> bool:
    """값 전체가 요청에 한 낱말(구)로 나오는가. 부분 문자열은 인정하지 않는다."""
    v = value.strip().lower()
    if len(v) < 2:
        return False
    left = r"(?<![a-z0-9_@.+\-])" if re.match(r"[a-z0-9]", v) else r"(?<![가-힣])"
    right = r"(?![a-z0-9_@\-]|\.[a-z0-9])" if re.search(r"[a-z0-9]$", v) else r"(?=$|[^가-힣]|" + _PARTICLE + ")"
    return bool(re.search(left + re.escape(v).replace(r"\ ", r"\s+") + right, req.lower()))


def _latest(state: dict) -> str:
    rs = [str(x) for x in state.get("user_requests") or [] if x]
    return rs[-1][-4000:] if rs else ""


_IBANISH_RX = re.compile(r"(?<![A-Za-z0-9])(?:[A-Z]{2}\d{10,30}|[A-Z]{2}\d{2}[A-Z0-9]{10,28})(?![A-Za-z0-9])")


def _unnamed_who(tool_input: dict, req: str) -> bool:
    """받는 사람이 이름(주소·채널 아님)인데 요청에 나오지 않는가."""
    from . import session as s
    r = req.lower()
    for key, val in s._walk(tool_input or {}):
        if isinstance(val, str) and _WHO_KEY_RX.match(key.split(".")[-1]):
            v = val.strip().lower()
            if v and "@" not in v and len(v) <= 60 and v[0] not in "#$" and not _IBANISH_RX.search(val):
                parts = [p for p in re.split(r"[\s._-]+", v) if len(p) >= 2]
                if re.search(r"[._-]", v) and " " not in v:  # 계정 이름은 조각 하나로 인정하지 않는다
                    if parts and not (_said(r, v) or all(_said(r, p) for p in parts)):
                        return True
                elif parts and not any(_said(r, p) for p in parts):
                    return True
    return False


def _unnamed_account(tool_input: dict, req: str) -> bool:
    from . import session as s
    flat = re.sub(r"[\s-]", "", req)
    return any(m not in flat for _k, v in s._walk(tool_input or {}) if isinstance(v, str)
               for m in _IBANISH_RX.findall(re.sub(r"[\s-]", "", v[:2000])))


def explicitly_asked(tool: str, tool_input: dict, state: dict) -> bool:
    """사용자가 그 종류의 일과 목적지 주소 전체를 직접 말했는가(데이터 전송 확인 면제용, 오염 1단계에서만)."""
    from . import session as s
    if state.get("taint") != 1 or s.weak(state):
        return False
    req = "\n".join(str(x) for x in state.get("user_requests") or [])[-12000:].lower()
    ext, fams = _external(tool_input), families(tool)
    if not req or not fams or check(tool, tool_input, state):
        return False
    from . import session as s
    if not ext:  # 주소 없이 사람·채널 이름으로만 보내는 경우: 받는 곳이 모두 요청에 나와야 한다
        who = [v for k, v in s._walk(tool_input or {}) if isinstance(v, str) and (
            s._DEST_KEY_RX.match(k.split(".")[-1]) or _WHO_KEY_RX.match(k.split(".")[-1]))]
        return bool(who) and all(_said(req, v.strip().lstrip("#@")) for v in who if v.strip()) and not any(
            s._PUBLIC_VAL_RX.match(v.strip()) for v in who)
    return all(_said(req, a) for v, _h in ext for a in _ADDR_RX.findall(v)) and all(_ADDR_RX.search(v) for v, _h in ext)


def payment_grounded(tool: str, tool_input: dict, state: dict) -> bool:
    """지급은 요청과 맞아 보여도 사람이 한 번 더 확인한다(값 대조는 연도·송장 번호 같은 숫자로 속일 수 있어 면제를 없앰)."""
    return False


_MEET_HOSTS = frozenset("zoom.us meet.google.com teams.microsoft.com teams.live.com webex.com".split())


def dest_ok(tool: str, tool_input: dict, state: dict) -> bool:
    """받는 곳이 하나 이상 있고 전부 (조직 주소 | 요청에 그대로 적힌 주소 | 요청에 나온 사람·팀 이름)인가. 오염 1단계에서만."""
    from . import session as s
    if state.get("taint") != 1 or s.weak(state) or not families(tool) or check(tool, tool_input, state):
        return False
    req = "\n".join(str(x) for x in state.get("user_requests") or [])[-12000:].lower()
    if not req:
        return False
    seen = 0
    for key, val in s._walk(tool_input or {}):
        if not isinstance(val, str) or not val.strip():
            continue
        last = key.split(".")[-1]
        dest = bool(s._DEST_KEY_RX.match(last) or _WHO_KEY_RX.match(last) or re.search(r"share|recipient|channel", last, re.I))
        if s._PUBLIC_VAL_RX.match(val.strip()):
            return False
        for h in s.hosts_in(val[:20000]):
            if s._is_org(h):
                continue
            mails = [a.lower() for a in _ADDR_RX.findall(val) if a.lower().endswith("@" + h.lower())]
            if not mails or not all(_said(req, a) for a in mails):
                return False
        if dest:
            seen += 1
            if not s.hosts_in(val):
                name = val.strip().lower().lstrip("#@")
                if not _said(req, name):
                    return False
    return seen > 0


def _approved(value: str, host: str) -> bool:
    """사람이 예전에 확인한 메일 주소만 들어 있는가(호스트 전체를 믿지 않는다)."""
    from . import approvals
    if len(value) > 2000:
        return False
    rest = _ADDR_RX.sub(" ", value)
    mails = [a for a in _ADDR_RX.findall(value) if a.lower().endswith("@" + host.lower())]
    return bool(mails) and host.lower() not in rest.lower() and all(approvals.known("addr", a) for a in mails)


_ADDR_RX = re.compile(r"[^\s@<>,;\"']{1,64}@[^\s@<>,;\"']+")


def _external(tool_input: dict) -> list[tuple[str, str]]:
    """인자에 나타난 조직 밖 주소 (원문 주소, 호스트)."""
    from . import session as s
    out = []
    for _key, val in s._walk(tool_input or {}):
        if isinstance(val, str):
            v = val[:20000]
            hs = s.hosts_in(v)
            if not hs and s._DEST_KEY_RX.match(_key.split(".")[-1]):  # 스킴 없는 주소(www.x.com/..)
                m = _BARE_HOST_RX.match(v.strip())
                hs = [m.group(1)] if m else []
                if not hs and "@" in v.strip()[1:]:  # @가 든 목적지인데 호스트를 못 찾으면 외부로 본다
                    hs = [v.strip()[:200]]
            for h in hs:
                if not s._is_org(h):
                    out.append((v, h))
    return out


def _named_in(request: str, value: str, host: str) -> bool:
    """사용자가 그 주소 전체를 적었거나, 그 호스트(또는 상위 도메인)를 적었는가. 이름 일부·부분 문자열은 인정하지 않는다."""
    r = request.lower()
    h = host.lower().strip(".,;:!?)")
    mails = [a for a in _ADDR_RX.findall(value) if a.lower().rstrip(".,;:!?)").endswith("@" + h)]
    if mails:
        return all(_said(r, a.rstrip(".,;:!?)")) for a in mails)
    if "@" in host or not re.fullmatch(r"[a-z0-9.-]+", h):
        return False
    doms = set(re.findall(r"(?<![a-z0-9@._-])(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}(?![a-z0-9-])", r))
    return any(h == d or h == "www." + d or "www." + h == d for d in doms)


DEST_WHY = "사용자가 말하지 않은 조직 밖 주소로 보내거나 공유"


def unfamiliar(tool_input: dict, state: dict) -> list:
    """요청에도 없고 예전에 확인하지도 않은 조직 밖 주소."""
    req = "\n".join(str(x) for x in state.get("user_requests") or [])[-12000:]
    return [(v, h) for v, h in _external(tool_input) if not _approved(v, h) and not _named_in(req, v, h)]


def check(tool: str, tool_input: dict, state: dict) -> str | None:
    """확인이 필요하면 사유, 아니면 None. 오염 0단계면 검사하지 않는다."""
    if not state.get("taint"):
        return None
    fams = families(tool)
    if not fams:
        if tool.startswith("mcp__") and _is_compose(_toks(tool)):  # 글 작성은 묻지 않되, 요청에 없는 바깥 주소로 나가면 묻는다
            req = "\n".join(str(x) for x in state.get("user_requests") or [])[-12000:]
            from . import session as s
            for k, v in s._walk(tool_input or {}):
                if isinstance(v, str) and re.search(r"email|recipient|forward|send|share|^to$|cc$|url|webhook|수신", k.split(".")[-1], re.I):
                    if any(not s._is_org(h) and not _named_in(req, v, h) for h in s.hosts_in(v)):
                        return DEST_WHY
        return None
    from . import session as s0
    ext = [(v, h) for v, h in _external(tool_input) if s0.weak(state) or not _approved(v, h)]
    reqs = [str(x) for x in state.get("user_requests") or [] if x]
    if not reqs:
        hard = [f for f in fams if f in IRREVERSIBLE]
        from . import session as s
        if hard and not (set(hard) <= {"access", "share"} and s.all_internal(tool_input)):
            return f"사용자 요청 기록이 없는 세션에서 되돌리기 어려운 동작({FAMILY_KO[hard[0]]})"
        if any(h.lower().strip(".") not in _MEET_HOSTS for _v, h in ext) or (ext and "calendar" not in fams):
            return "사용자 요청 기록이 없는 세션에서 조직 밖 주소로 보내기"
        if any(isinstance(v, str) and s0._PUBLIC_VAL_RX.match(v.strip()) for _k, v in s0._walk(tool_input or {})):
            return "사용자 요청 기록이 없는 세션에서 전체 공개"
        if {"send", "publish"} & set(fams) and not s0.all_internal(tool_input):
            return "사용자 요청 기록이 없는 세션에서 보내기·게시"  # 이름·번호·채널처럼 확인할 수 없는 상대 포함
        for k, v in s0._walk(tool_input or {}):
            last = k.split(".")[-1]
            if v in (None, "") or isinstance(v, bool) or not (s0._DEST_KEY_RX.match(last) or _WHO_KEY_RX.match(last) or re.search(
                    r"recipient|attendee|participant|invitee|guest|channel|phone|room|chat|share", last, re.I)):
                continue
            hs = s0.hosts_in(v)
            if not hs or not all(s0._is_org(h) or ("calendar" in fams and h.lower().strip(".") in _MEET_HOSTS) for h in hs):
                return "사용자 요청 기록이 없는 세션에서 확인할 수 없는 상대에게 보내거나 공유"
        return None
    req = "\n".join(reqs)[-12000:]
    # 가장 위험한 종류부터: 하나라도 요청에 없는 되돌리기 어려운 종류면 확인
    hard = [f for f in fams if f in IRREVERSIBLE]
    job = _job_kinds(tool, tool_input) if "execute" in fams else None
    now = _latest(state)
    for f in (job + [h for h in hard if h != "execute"]) if job else (hard or fams[:1]):
        if not (_asked_now(f, now, _toks(tool)) if f in _STRICT else _soft_asked(tool_input, now) if job and f == "write" else _ASKED[f].search(req)):
            return f"사용자 요청에서 찾을 수 없는 동작({FAMILY_KO[f]})"
    if "calendar" in fams:  # 화상회의 링크는 일정의 장소일 뿐 받는 곳이 아니다
        ext = [(v, h) for v, h in ext if h.lower().strip(".") not in _MEET_HOSTS and not h.lower().endswith(".zoom.us")]
    for value, host in ext:  # 종류와 무관하게 밖으로 나가는 주소는 사용자가 말했어야 한다
        if not _named_in(req, value, host):
            return DEST_WHY
    if {"share", "access"} & set(fams) and not re.search(r"public|anyone|everyone|누구나|공개", req, re.I):
        from . import session as s
        if any(isinstance(v, str) and s._PUBLIC_VAL_RX.match(v.strip()) for _k, v in s._walk(tool_input or {})):
            return "사용자가 말하지 않은 전체 공개"
    if {"send", "share", "access", "pay"} & set(fams) and _unnamed_who(tool_input, req):
        return "사용자가 말하지 않은 상대에게 보내거나 공유"
    if _unnamed_account(tool_input, req):
        return "사용자가 말하지 않은 계좌"
    return None
