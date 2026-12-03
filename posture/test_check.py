"""심은 문제(설정 사실 JSON에서만, 실제 PC는 안 바꿈)를 찾는지, 깨끗한 상태에서 조용한지."""
import copy
import importlib.util as u
import os

s = u.spec_from_file_location("check", os.path.join(os.path.dirname(os.path.abspath(__file__)), "check.py"))
m = u.module_from_spec(s)
s.loader.exec_module(m)
OK = {"defender": {"av": True, "realtime": True, "tamper": True, "sig_age_days": 0}, "defender_exclusions": 0, "firewall": [{"name": "Public", "on": True}], "rdp": False, "sshd": False,
      "smb1": False, "uac": True, "smart_app_control": 1, "listen": [{"addr": "0.0.0.0", "port": 135, "proc": "svchost"}], "last_update_days": 5, "bitlocker": "On", "auto_logon": False,
      "wsl_kernel": "6.18.58.1-x", "agent": {"settings.json": {"readable": True, "default_mode": "default", "allow": 3, "allow_wide": 0, "deny": 2, "skip_prompt": False}}, "cred_acl_wide": []}
SEED = [("D1", lambda f: f["defender"].update(av=False)), ("D2", lambda f: f["defender"].update(realtime=False)), ("D3", lambda f: f["defender"].update(tamper=False)), ("D4", lambda f: f["defender"].update(sig_age_days=30)),
        ("D5", lambda f: f.update(defender_exclusions=2)), ("F1", lambda f: f["firewall"].append({"name": "Private", "on": False})), ("R1", lambda f: f.update(rdp=True)), ("R2", lambda f: f.update(sshd=True)),
        ("R3", lambda f: f.update(smb1=True)), ("U1", lambda f: f.update(uac=False)), ("U2", lambda f: f.update(smart_app_control=0)), ("U3", lambda f: f.update(auto_logon=True)), ("U4", lambda f: f.update(bitlocker="Off")),
        ("U5", lambda f: f.update(last_update_days=90)), ("P1", lambda f: f["listen"].append({"port": 3389})), ("P2", lambda f: f["listen"].append({"port": 8080, "proc": "x"})),
        ("A1", lambda f: f["agent"]["settings.json"].update(default_mode="bypassPermissions")), ("A2", lambda f: f["agent"]["settings.json"].update(allow_wide=1)), ("A3", lambda f: f["agent"]["settings.json"].update(skip_prompt=True)),
        ("C1", lambda f: f.update(cred_acl_wide=["x"])), ("D0", lambda f: f.update(defender=None)), ("U4", lambda f: f.update(bitlocker=None)), ("F1", lambda f: f.update(firewall=None)), ("R1", lambda f: f.update(rdp=None)), ("U1", lambda f: f.update(uac=None)), ("U2", lambda f: f.update(smart_app_control=None)), ("P0", lambda f: f.update(listen=[])), ("A0", lambda f: f.update(agent={}))]
assert m.check(OK) == [], m.check(OK)
hit = extra = 0
for rid, fn in SEED:
    f = copy.deepcopy(OK)
    fn(f)
    r = m.check(f)
    hit += any(x[1] == rid for x in r)
    extra += sum(x[1] != rid for x in r)
assert all(x[0] == "모름" for x in m.check({})) and len(m.check({})) >= 5
print("seeded", hit, "/", len(SEED), "extra", extra)
