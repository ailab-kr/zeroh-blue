"""공개 취약점 목록(OSV PyPI)을 통째로 받아 이 PC에서 대조한다. 패키지 이름을 밖으로 보내지 않는다.
사용: osv_offline.py <pypi.zip> <site-packages 폴더> ...   (읽기 전용, 설치본을 import 하지 않음)
"""
import json
import pathlib
import re
import sys
import zipfile

try:
    from packaging.version import InvalidVersion, Version
except ImportError:
    from pip._vendor.packaging.version import InvalidVersion, Version

norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()  # noqa: E731


def installed(d):
    out = {}
    for m in pathlib.Path(d).glob("*.dist-info/METADATA"):
        head = m.read_text(encoding="utf-8", errors="replace").split("\n\n", 1)[0]
        n, v = re.search(r"^Name:\s*(\S+)", head, re.M), re.search(r"^Version:\s*(\S+)", head, re.M)
        if n and v:
            out[norm(n[1])] = v[1]
    return out


def hit(aff, ver):
    if ver in (aff.get("versions") or []):
        return True
    try:
        v = Version(ver)
        for r in aff.get("ranges") or []:
            if r.get("type") != "ECOSYSTEM":
                continue
            on = False
            ev = []
            for e in r.get("events", []):
                for k in ("introduced", "fixed", "last_affected"):
                    if k in e:
                        ev.append((Version("0.dev0" if e[k] == "0" else e[k]), k))
            for x, k in sorted(ev, key=lambda z: z[0]):
                if k == "introduced" and v >= x:
                    on = True
                elif (k == "fixed" and v >= x) or (k == "last_affected" and v > x):
                    on = False
            if on:
                return True
    except InvalidVersion:
        return None
    return False


def scan(zpath, pk):
    names = set(pk)
    res, unknown, total = {}, 0, 0
    with zipfile.ZipFile(zpath) as z:
        for n in z.namelist():
            if not n.endswith(".json"):
                continue
            total += 1
            j = json.loads(z.read(n))
            if j.get("withdrawn"):
                continue
            for a in j.get("affected") or []:
                nm = norm(a.get("package", {}).get("name", ""))
                if nm in names and a.get("package", {}).get("ecosystem") == "PyPI":
                    h = hit(a, pk[nm])
                    if h is None:
                        unknown += 1
                    elif h:
                        ids = [i for i in [j["id"]] + (j.get("aliases") or []) if i.startswith("CVE")] or [j["id"]]
                        sev = (j.get("database_specific") or {}).get("severity") or "-"
                        old = res.setdefault((nm, pk[nm]), {}).get(ids[0], "-")
                        res[(nm, pk[nm])][ids[0]] = sev if old == "-" else old
    return total, unknown, res


if __name__ == "__main__":
    for d in sys.argv[2:]:
        pk = installed(d)
        t, u, r = scan(sys.argv[1], pk)
        print(f"목록 {t}건, 패키지 {len(pk)}개, 취약 {len(r)}개, 판단 못 함 {u}")
        for (n, v), c in sorted(r.items()):
            print(" ", n, v, dict(sorted(c.items())))
