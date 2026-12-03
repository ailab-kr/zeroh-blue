import copy
import importlib.util as u
import pathlib

H = pathlib.Path(__file__).resolve().parent


def ld(n):
    s = u.spec_from_file_location(n, H / f"{n}.py")
    m = u.module_from_spec(s)
    s.loader.exec_module(m)
    return m


t = ld("track")
OK = {"defender": {"av": True, "realtime": True, "tamper": True, "sig_age_days": 0}, "defender_exclusions": 0, "firewall": [{"name": "Public", "on": True}], "rdp": False, "sshd": False, "smb1": False, "uac": True,
      "smart_app_control": 1, "listen": [{"addr": "0.0.0.0", "port": 135, "proc": "svchost"}], "last_update_days": 5, "bitlocker": "On", "auto_logon": False, "wsl_kernel": "6.18",
      "agent": {"settings.json": {"readable": True, "default_mode": "default", "allow": 1, "allow_wide": 0, "deny": 1, "skip_prompt": False}}, "cred_acl_wide": []}
led, day, n = {}, [0], [0]


def go(chg=None, osv={}, kev=set()):
    f = copy.deepcopy(OK)
    if chg:
        chg(f)
    day[0] += 1
    fd, bl = t.collect(f, osv, kev)
    t.update(led, fd, bl, f"2026-12-{day[0]:02d}T00:00:00", t.assets(f, {}))


def st(k, want):
    assert led["items"][k]["state"] == want, (k, led["items"][k]["state"], want)
    n[0] += 1


go(); assert not led["items"] and led["change"]["first"]
go(lambda f: f.update(rdp=True)); st("R1", "열림")
go(lambda f: f.update(rdp=None)); st("R1", "확인 못 함")          # 못 본 것은 고침이 아니다
go(lambda f: f.update(rdp=True)); st("R1", "열림")
go(); st("R1", "고침 확인"); assert t.numbers(led)["fix_days_median"] == 3.0
go(lambda f: f.update(rdp=True)); st("R1", "재발"); assert t.numbers(led)["reopened"] == 1
go(lambda f: f["defender"].update(realtime=False)); st("D2", "열림"); st("R1", "고침 확인")
go(lambda f: f.update(defender=None)); st("D2", "확인 못 함")
go(lambda f: f["listen"].append({"port": 8080, "proc": "x"})); k = "P2|모든 주소에서 기다리는 포트 8080(x)"; st(k, "열림"); assert led["change"]["added"] == ["port:8080/x"]
go(lambda f: f.update(listen=[])); st(k, "확인 못 함")
go(osv={("a", "1"): {"CVE-1": "LOW"}}); st("V|a", "열림"); assert led["items"]["V|a"]["sev"] == "낮음"
go(osv=None); st("V|a", "확인 못 함")
go(lambda f: f.update(uac=False), osv={("a", "1"): {"CVE-1": "LOW"}}, kev={"CVE-1"}); assert t.ordered(led)[0][0] == "V|a" and led["items"]["V|a"]["sev"] == "높음"
go(); st("V|a", "고침 확인")
go(lambda f: f.update(rdp=True)); led["items"]["R1"].update(state="감수", until="2026-12-16"); go(lambda f: f.update(rdp=True)); st("R1", "감수"); go(lambda f: f.update(rdp=True)); st("R1", "열림")
fd, bl = t.collect({}, None); assert not fd and "V" in bl
print("track ok", n[0])
