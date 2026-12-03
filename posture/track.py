"""점검 한 바퀴: 자산 목록 → 변화 → 우선순위 → 조치 안내 → 같은 검사로 재확인 → 이력. 읽기 전용(자기 장부만 씀), 통신 없음.

사용: track.py run <facts.json> <장부.json> [--osv pypi.zip 폴더] [--kev kev.json] | track.py numbers <장부.json>
상태: 열림 / 확인 못 함(전에 열렸는데 이번엔 볼 수 없음) / 고침 확인 / 재발 / 감수(기한까지)
'확인 못 함'을 '고침'으로 세지 않는다.
"""
import argparse
import datetime as dt
import importlib.util as u
import json
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
OPEN = ("열림", "재발", "감수", "확인 못 함")
RANK = {"높음": 3, "중간": 2, "낮음": 1, "모름": 0}
SEV = {"CRITICAL": "높음", "HIGH": "높음", "MODERATE": "중간", "MEDIUM": "중간", "LOW": "낮음"}
GUIDE = {"D": "Windows 보안에서 바이러스 및 위협 방지 상태를 확인", "F": "Windows 보안에서 방화벽 켜기", "R": "쓰지 않으면 원격 접속·옛 공유 기능 끄기", "U1": "계정 컨트롤(UAC) 켜기",
         "U2": "직접 끈 것인지 확인, 설정에서 다시 켤 수 있는지 보기", "U3": "자동 로그인 끄기", "U4": "디스크 암호화 켜기(복구 키 먼저 보관)", "U5": "Windows 업데이트", "P": "쓰는 기능인지 확인하고 아니면 닫기",
         "A": "에이전트 권한 설정 줄이기", "C": "자격 파일 읽기 권한을 본인만으로", "V": "고친 판으로 올린 뒤 다시 점검", "W": "WSL 상태 확인"}
PREFIX_UNKNOWN = {"D0": ("D",), "F1": ("F",), "P0": ("P",), "A0": ("A",)}  # 이 '모름'이면 같은 갈래 전체를 못 본 것


def load(n):
    s = u.spec_from_file_location(n, HERE / f"{n}.py")
    m = u.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def guide(rid):
    return GUIDE.get(rid) or GUIDE.get(rid[0], "확인 필요")


def collect(facts, osv=None, kev=None):
    """(찾은 것 {키: 항목}, 못 본 규칙 집합)"""
    found, blind = {}, set()
    for sev, rid, msg in load("check").check(facts):
        if sev == "모름":
            blind.add(rid)
            continue
        key = f"{rid}|{msg}" if rid in ("P1", "P2", "A0", "A1", "A2", "A3", "A4", "C1", "F1") else rid
        found[key] = {"rule": rid, "sev": sev, "msg": msg, "known_exploited": False}
    if osv is None:
        blind.add("V")
    for (name, ver), cves in (osv or {}).items():
        ex = sorted(set(cves) & (kev or set()))
        sev = max((SEV.get(s, "중간") for s in cves.values()), key=RANK.get)
        found[f"V|{name}"] = {"rule": "V", "sev": "높음" if ex else sev, "msg": f"{name} {ver}: 알려진 취약점 {len(cves)}개", "known_exploited": bool(ex)}
    return found, blind


def is_blind(rule, blind):
    return rule in blind or any(rule.startswith(p) for b in blind for p in PREFIX_UNKNOWN.get(b, ()))


def assets(facts, pk):
    a = {f"port:{c.get('port')}/{c.get('proc')}" for c in facts.get("listen") or [] if c.get("port", 0) < 49152}
    return sorted(a | {f"agent:{n}" for n in facts.get("agent") or {}} | {f"pkg:{n}" for n in pk or {}})


def update(led, found, blind, now, asset_list):
    items = led.setdefault("items", {})
    for k, f in found.items():
        it = items.get(k)
        if not it:
            items[k] = {**f, "state": "열림", "first": now, "opened": now, "fixed": None, "reopened": 0}
            continue
        it.update(f, last=now)
        if it["state"] == "고침 확인":
            it.update(state="재발", opened=now, reopened=it["reopened"] + 1)
        elif it["state"] == "확인 못 함":
            it["state"] = it.pop("before", "열림")
        if it["state"] == "감수" and it.get("until", "") < now[:10]:
            it["state"] = "열림"
    for k, it in items.items():
        if k in found or it["state"] == "고침 확인":
            continue
        if is_blind(it["rule"], blind):
            if it["state"] != "확인 못 함":
                it.update(before=it["state"], state="확인 못 함")
        else:
            it.pop("before", None)
            it.update(state="고침 확인", fixed=now)
    old = led.get("assets")
    led["change"] = {"first": old is None, "added": sorted(set(asset_list) - set(old or asset_list)), "removed": sorted(set(old or []) - set(asset_list))}
    led.update(assets=asset_list, blind=sorted(blind), last_run=now, runs=led.get("runs", 0) + 1)
    return led


def ordered(led):
    return sorted(((k, i) for k, i in led["items"].items() if i["state"] in OPEN),
                  key=lambda z: (z[1]["state"] == "감수", not z[1]["known_exploited"], -RANK[z[1]["sev"]], z[1]["state"] != "재발", z[1]["opened"]))


def numbers(led):
    st, days = {}, []
    for i in led["items"].values():
        st[i["state"]] = st.get(i["state"], 0) + 1
        if i["fixed"]:
            days.append((dt.datetime.fromisoformat(i["fixed"]) - dt.datetime.fromisoformat(i["opened"])).total_seconds() / 86400)
    days.sort()
    return {"runs": led.get("runs", 0), "assets": len(led.get("assets") or []), "added": len(led["change"]["added"]), "removed": len(led["change"]["removed"]), "blind_rules": len(led.get("blind", [])),
            "state": st, "open_high": sum(i["sev"] == "높음" for _, i in ordered(led)), "known_exploited": sum(i["known_exploited"] for _, i in ordered(led)),
            "reopened": sum(i["reopened"] for i in led["items"].values()), "fix_days_median": round(days[len(days) // 2], 2) if days else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["run", "numbers"])
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--osv", nargs=2)
    ap.add_argument("--kev")
    a = ap.parse_args()
    if a.cmd == "numbers":
        print(json.dumps(numbers(json.load(open(a.paths[0], encoding="utf-8"))), ensure_ascii=False))
        return
    facts = json.load(open(a.paths[0], encoding="utf-8-sig"))
    path = pathlib.Path(a.paths[1])
    led = json.load(open(path, encoding="utf-8")) if path.exists() else {}
    pk = osv = None
    if a.osv:
        o = load("osv_offline")
        pk = o.installed(a.osv[1])
        if pk:  # 폴더를 못 읽어 0개면 '취약점 없음'이 아니라 못 본 것
            osv = o.scan(a.osv[0], pk)[2]
    kev = {v["cveID"] for v in json.load(open(a.kev, encoding="utf-8"))["vulnerabilities"]} if a.kev else set()
    found, blind = collect(facts, osv, kev)
    led = update(led, found, blind, dt.datetime.now().isoformat(timespec="seconds"), assets(facts, pk))
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(led, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    ch = led["change"]
    print("첫 점검" if ch["first"] else f"새 자산 {ch['added']} 사라진 자산 {ch['removed']}")
    for _, i in ordered(led):
        print(f"[{i['sev']}] {i['state']} {i['msg']}{' (실제 악용 확인)' if i['known_exploited'] else ''} → {guide(i['rule'])}")
    print(json.dumps(numbers(led), ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
