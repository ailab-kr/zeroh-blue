"""읽기 전용 사실(collect.ps1의 JSON)을 보고 고칠 것을 알린다. 모르면 '모름'이라고 한다(없다고 하지 않는다)."""
import json
import re
import sys

REMOTE = {22: "SSH", 3389: "원격 데스크톱", 5900: "VNC", 5985: "WinRM", 5986: "WinRM"}
WINDOWS_USUAL = {135, 139, 445, 5040, 7680, 5357}


def check(f: dict) -> list:
    out = []
    add = lambda sev, rid, msg: out.append((sev, rid, msg))  # noqa: E731
    unk = lambda rid, what: out.append(("모름", rid, what + " 확인하지 못함"))  # noqa: E731

    d = f.get("defender")
    if not d:
        unk("D0", "Defender 상태")
    else:
        for k, rid, ko in (("av", "D1", "백신"), ("realtime", "D2", "실시간 감시"), ("tamper", "D3", "변조 방지")):
            if d.get(k) is False:
                add("높음", rid, f"Defender {ko} 꺼짐")
            elif d.get(k) is None:
                unk(rid, f"Defender {ko}")
        if (d.get("sig_age_days") or 0) > 7:
            add("중간", "D4", f"백신 정의가 {d['sig_age_days']}일 지남")
    x = f.get("defender_exclusions")
    if x is None:
        unk("D5", "Defender 예외 목록")
    elif x:
        add("중간", "D5", f"Defender 예외 {x}개")
    fw = f.get("firewall")
    if not fw:
        unk("F1", "방화벽")
    for p in fw or []:
        if not p.get("on"):
            add("높음", "F1", f"방화벽 꺼짐({p.get('name')})")
    for k, rid, ko in (("rdp", "R1", "원격 데스크톱"), ("uac", "U1", "UAC"), ("smart_app_control", "U2", "스마트 앱 컨트롤"), ("listen", "P0", "열린 포트"), ("agent", "A0", "에이전트 설정")):
        if f.get(k) is None or f.get(k) in ([], {}):
            unk(rid, ko)
    if f.get("rdp"):
        add("중간", "R1", "원격 데스크톱 켜짐")
    if f.get("sshd"):
        add("중간", "R2", "SSH 서버 켜짐")
    if f.get("smb1") is None:
        unk("R3", "SMB1")
    elif f["smb1"]:
        add("높음", "R3", "오래된 파일 공유 방식(SMB1) 켜짐")
    if f.get("uac") is False:
        add("높음", "U1", "관리자 권한 확인(UAC) 꺼짐")
    if f.get("smart_app_control") == 0:
        add("중간", "U2", "스마트 앱 컨트롤 꺼짐")
    if f.get("auto_logon"):
        add("중간", "U3", "자동 로그인 켜짐")
    b = f.get("bitlocker")
    if not b:
        unk("U4", "디스크 암호화")
    elif b.lower() in ("off", "0"):
        add("중간", "U4", "디스크 암호화 꺼짐")
    n = f.get("last_update_days")
    if n is None:
        unk("U5", "Windows 업데이트 날짜")
    elif n > 45:
        add("중간", "U5", f"마지막 업데이트가 {n}일 전")
    for c in f.get("listen") or []:
        p = c.get("port", 0)
        if p in REMOTE:
            add("중간", "P1", f"바깥에서 닿을 수 있는 포트 {p}({REMOTE[p]})")
        elif p < 49152 and p not in WINDOWS_USUAL:
            add("낮음", "P2", f"모든 주소에서 기다리는 포트 {p}({c.get('proc')})")
    for name, a in (f.get("agent") or {}).items():
        if not a.get("readable"):
            unk("A0", f"에이전트 설정 {name}")
            continue
        if a.get("default_mode") in ("bypassPermissions", "dontAsk"):
            add("높음", "A1", f"에이전트가 확인 없이 동작하는 기본 모드({name})")
        if a.get("allow_wide"):
            add("높음", "A2", f"셸 전체 자동 허용 {a['allow_wide']}개({name})")
        if a.get("skip_prompt"):
            add("중간", "A3", f"위험 모드 경고를 건너뛰는 설정({name})")
        if not a.get("deny"):
            add("낮음", "A4", f"거부 목록 없음({name})")
    for n in f.get("cred_acl_wide") or []:
        add("높음", "C1", f"다른 사용자도 읽을 수 있는 자격 파일({n})")
    k = f.get("wsl_kernel") or ""
    if not re.match(r"\d+\.\d+", k):
        unk("W1", "WSL 커널")
    return sorted(out, key=lambda z: ("높음", "중간", "낮음", "모름").index(z[0]))


if __name__ == "__main__":
    for s, r, m in check(json.load(open(sys.argv[1], encoding="utf-8-sig"))):
        print(s, r, m)
