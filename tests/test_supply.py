"""공급망 설치 가드 테스트. 네트워크 없음(가짜 fetch). AGENTGUARD_LIVE=1 일 때만 실제 registry 스모크 테스트."""
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="ag-supply-"))
os.environ["AGENTGUARD_HOME"] = str(_TMP / "home")

from agentguard import supply  # noqa: E402

DAY = 86400


def tearDownModule():
    shutil.rmtree(_TMP, ignore_errors=True)


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(ts))


class FakeRegistry:
    """URL → 응답. None=404, Exception 인스턴스=raise."""

    def __init__(self, table: dict):
        self.table = table
        self.calls: list[str] = []

    def __call__(self, url: str):
        self.calls.append(url)
        for k, v in sorted(self.table.items(), key=lambda kv: -len(kv[0])):  # 가장 구체적인 키 우선
            if url.endswith(k):
                if isinstance(v, Exception):
                    raise v
                return v
        return None


def npm_doc(created_days_ago: float, scripts: dict | None = None, ver: str = "1.0.0"):
    now = time.time()
    return {"dist-tags": {"latest": ver},
            "time": {"created": iso(now - created_days_ago * DAY), ver: iso(now - created_days_ago * DAY)},
            "maintainers": [{"name": "x"}],
            "versions": {ver: {"name": "p", "version": ver, "scripts": scripts or {}}}}


def pypi_doc(created_days_ago: float):
    t = time.time() - created_days_ago * DAY
    return {"info": {"version": "0.1"},
            "releases": {"0.1": [{"upload_time_iso_8601": iso(t)}], "0.2": [{"upload_time_iso_8601": iso(t + DAY)}]}}


class FakeOSV:
    """OSV POST 흉내. table: (name, version|None) → vuln 목록. Exception 인스턴스면 raise."""

    def __init__(self, table: dict | None = None, error: Exception | None = None):
        self.table = table or {}
        self.error = error
        self.calls: list[tuple[str, dict]] = []

    def _one(self, q):
        key = (q["package"]["name"], q.get("version"))
        v = self.table.get(key)
        if v is None and q.get("version") is None:
            v = self.table.get((q["package"]["name"], "*"))
        if v is None and q.get("version") is not None:
            v = self.table.get((q["package"]["name"], "*"))
        return [dict(x) for x in (v or [])]

    def __call__(self, url, body):
        self.calls.append((url, body))
        if self.error:
            raise self.error
        if url.endswith("/querybatch"):
            return {"results": [({"vulns": [{"id": x["id"], "modified": "2026-01-01T00:00:00Z"} for x in self._one(q)]}
                                  if self._one(q) else {}) for q in body["queries"]]}
        vs = self._one(body)
        return {"vulns": vs} if vs else {}


class Base(unittest.TestCase):
    def setUp(self):
        self._orig = supply._fetch_json
        self._orig_post = supply._post_json
        supply._post_json = FakeOSV()
        try:
            supply._cache_path().unlink()
        except OSError:
            pass

    def tearDown(self):
        supply._fetch_json = self._orig
        supply._post_json = self._orig_post

    def fake(self, table):
        f = FakeRegistry(table)
        supply._fetch_json = f
        return f

    def fake_osv(self, table=None, error=None):
        f = FakeOSV(table, error)
        supply._post_json = f
        return f


def P(cmd):
    return supply.parse_install(cmd)


class TestParse(unittest.TestCase):
    def test_npm_basic(self):
        self.assertEqual(P("npm install lodash"), [("npm", "lodash", None)])
        self.assertEqual(P("npm i -D typescript@5.4.2 @types/node"),
                         [("npm", "typescript", "5.4.2"), ("npm", "@types/node", None)])
        self.assertEqual(P("npm add @scope/pkg@^1.2.0"), [("npm", "@scope/pkg", "^1.2.0")])
        self.assertEqual(P("npm install --registry https://evil.example/ left-pad"), [("npm", "left-pad", None)])
        self.assertEqual(P("npm --prefix ./app install -g foo"), [("npm", "foo", None)])
        self.assertEqual(P("npm install --save-dev=true bar"), [("npm", "bar", None)])
        self.assertEqual(P("npm install"), [])
        self.assertEqual(P("npm ci"), [])
        self.assertEqual(P("npm run build"), [])

    def test_npm_alias_url_local(self):
        self.assertEqual(P("npm i myalias@npm:real-pkg@2.0.0"), [("npm", "real-pkg", "2.0.0")])
        self.assertEqual(P("npm i git+https://github.com/a/b.git"), [("url", "git+https://github.com/a/b.git", None)])
        self.assertEqual(P("npm i user/repo"), [("url", "user/repo", None)])
        self.assertEqual(P("npm i github:user/repo"), [("url", "github:user/repo", None)])
        self.assertEqual(P("npm i ./local-dir ../x file:../y pkg.tgz"), [])

    def test_other_node_pms(self):
        self.assertEqual(P("pnpm add -w zod"), [("npm", "zod", None)])
        self.assertEqual(P("pnpm add --filter web zod"), [("npm", "zod", None)])
        self.assertEqual(P("yarn add react react-dom@18"), [("npm", "react", None), ("npm", "react-dom", "18")])
        self.assertEqual(P("yarn global add serve"), [("npm", "serve", None)])
        self.assertEqual(P("bun add elysia"), [("npm", "elysia", None)])
        self.assertEqual(P("bun i hono"), [("npm", "hono", None)])
        self.assertEqual(P("yarn"), [])

    def test_exec_runners(self):
        self.assertEqual(P("npx create-react-app my-app"), [("npm", "create-react-app", None)])
        self.assertEqual(P("npx -y cowsay@latest hello world"), [("npm", "cowsay", "latest")])
        self.assertEqual(P("npx --yes @angular/cli new app"), [("npm", "@angular/cli", None)])
        self.assertEqual(P("npx -p typescript tsc --init"), [("npm", "typescript", None)])
        self.assertEqual(P("bunx some-tool --flag"), [("npm", "some-tool", None)])
        self.assertEqual(P("pnpm dlx create-vite app"), [("npm", "create-vite", None)])
        self.assertEqual(P("npm exec -- eslint ."), [("npm", "eslint", None)])
        self.assertEqual(P("uvx ruff check ."), [("pypi", "ruff", None)])

    def test_pip(self):
        self.assertEqual(P("pip install requests"), [("pypi", "requests", None)])
        self.assertEqual(P("pip3 install -U 'numpy==1.26.4' pandas>=2"),
                         [("pypi", "numpy", "1.26.4"), ("pypi", "pandas", ">=2")])
        self.assertEqual(P('pip install "uvicorn[standard]==0.30"'), [("pypi", "uvicorn", "0.30")])
        self.assertEqual(P("python -m pip install --user -i https://idx.example/simple foo"), [("pypi", "foo", None)])
        self.assertEqual(P("python3 -m pip install bar"), [("pypi", "bar", None)])
        self.assertEqual(P("py -m pip install baz"), [("pypi", "baz", None)])
        self.assertEqual(P("pip install --index-url=https://x/simple --extra-index-url https://y qux"),
                         [("pypi", "qux", None)])
        self.assertEqual(P("pip --quiet install six"), [("pypi", "six", None)])
        self.assertEqual(P("sudo -H pip install flask"), [("pypi", "flask", None)])
        self.assertEqual(P("pip list"), [])
        self.assertEqual(P("pip install 'pkg; python_version>\"3.8\"'"), [("pypi", "pkg", None)])

    def test_pip_files_urls_local(self):
        self.assertEqual(P("pip install -r requirements.txt"), [("file", "requirements.txt", None)])
        self.assertEqual(P("pip install -rreq-dev.txt"), [("file", "req-dev.txt", None)])
        self.assertEqual(P("pip install -c constraints.txt x"), [("file", "constraints.txt", None), ("pypi", "x", None)])
        self.assertEqual(P("pip install -e ."), [])
        self.assertEqual(P("pip install ./dist/pkg-1.0-py3-none-any.whl"), [])
        self.assertEqual(P("pip install git+https://github.com/a/b.git@main"),
                         [("url", "git+https://github.com/a/b.git@main", None)])
        self.assertEqual(P("pip install -e git+https://github.com/a/b.git#egg=b"),
                         [("url", "git+https://github.com/a/b.git#egg=b", None)])
        self.assertEqual(P("pip install https://files.example/x.tar.gz"), [("url", "https://files.example/x.tar.gz", None)])
        self.assertEqual(P("pip install 'foo @ https://x.example/foo.whl'"), [("url", "https://x.example/foo.whl", None)])

    def test_uv_pipx_poetry(self):
        self.assertEqual(P("uv pip install httpx"), [("pypi", "httpx", None)])
        self.assertEqual(P("uv add --dev pytest ruff"), [("pypi", "pytest", None), ("pypi", "ruff", None)])
        self.assertEqual(P("uv tool install black"), [("pypi", "black", None)])
        self.assertEqual(P("pipx install poetry"), [("pypi", "poetry", None)])
        self.assertEqual(P("pipx run cowsay moo"), [("pypi", "cowsay", None)])
        self.assertEqual(P("poetry add -G dev mypy"), [("pypi", "mypy", None)])
        self.assertEqual(P("pdm add attrs"), [("pypi", "attrs", None)])

    def test_chained_and_noise(self):
        self.assertEqual(P("cd app && npm install express && pip install flask; echo done"),
                         [("npm", "express", None), ("pypi", "flask", None)])
        self.assertEqual(P("FOO=1 npm i a || yarn add b"), [("npm", "a", None), ("npm", "b", None)])
        self.assertEqual(P("echo npm install evil"), [])
        self.assertEqual(P("git status"), [])
        self.assertEqual(P("npm install a a"), [("npm", "a", None)])


class TestTyposquat(unittest.TestCase):
    def test_hits(self):
        self.assertEqual(supply.typosquat_target("pypi", "reqeusts"), "requests")
        self.assertEqual(supply.typosquat_target("npm", "lodahs"), "lodash")
        self.assertEqual(supply.typosquat_target("pypi", "colourama"), "colorama")
        self.assertEqual(supply.typosquat_target("npm", "expresss"), "express")
        self.assertEqual(supply.typosquat_target("pypi", "python_dateutil"), None)  # PEP 503 정규화 시 동일
        self.assertEqual(supply.typosquat_target("pypi", "Requests"), None)
        self.assertEqual(supply.typosquat_target("npm", "rnongoose"), "mongoose")  # rn→m 동형 문자
        self.assertEqual(supply.typosquat_target("pypi", "dj4ngo"), "django")
        self.assertEqual(supply.typosquat_target("npm", "@type/node"), "@types/node")

    def test_misses(self):
        for eco, n in [("npm", "react"), ("npm", "left-pad"), ("pypi", "requests-toolbelt"),
                       ("pypi", "pytest-xdist"), ("npm", "totally-unrelated-name"), ("npm", "ab")]:
            self.assertIsNone(supply.typosquat_target(eco, n), n)

    def test_damerau(self):
        self.assertEqual(supply.damerau("ab", "ba"), 1)
        self.assertEqual(supply.damerau("kitten", "sitting", cap=5), 3)


class TestCheck(Base):
    def ids(self, fs):
        return sorted(f.rule_id for f in fs)

    def test_not_found(self):
        self.fake({})
        fs = supply.check_package("npm", "this-pkg-was-hallucinated")
        self.assertEqual(self.ids(fs), ["SC001"])
        self.assertEqual(fs[0].severity, "high")
        self.assertIn("slopsquatting", fs[0].message)

    def test_unpublished_is_not_found(self):
        self.fake({"/ghost": {"time": {"unpublished": {"time": "2020-01-01T00:00:00Z"}}}})
        self.assertEqual(self.ids(supply.check_package("npm", "ghost")), ["SC001"])

    def test_age_buckets(self):
        self.fake({"/brandnew": npm_doc(2), "/monthold": npm_doc(15), "/oldpkg": npm_doc(900),
                   "last-week/brandnew": {"downloads": 5000}, "last-week/monthold": {"downloads": 5000},
                   "last-week/oldpkg": {"downloads": 5000}})
        b = supply.check_package("npm", "brandnew")
        self.assertEqual(self.ids(b), ["SC002"]); self.assertEqual(b[0].severity, "high")
        m = supply.check_package("npm", "monthold")
        self.assertEqual(self.ids(m), ["SC003"]); self.assertEqual(m[0].severity, "medium")
        self.assertEqual(supply.check_package("npm", "oldpkg"), [])

    def test_downloads_and_scripts(self):
        self.fake({"/quiet": npm_doc(400, scripts={"postinstall": "node x.js", "test": "jest"}),
                   "last-week/quiet": {"downloads": 12}})
        fs = supply.check_package("npm", "quiet")
        self.assertEqual(self.ids(fs), ["SC004", "SC005"])
        self.assertIn("postinstall", [f for f in fs if f.rule_id == "SC005"][0].message)

    def test_pypi(self):
        self.fake({"/pypi/newthing/json": pypi_doc(3), "/pypi/oldthing/json": pypi_doc(2000)})
        self.assertEqual(self.ids(supply.check_package("pypi", "newthing")), ["SC002"])
        self.assertEqual(supply.check_package("pypi", "oldthing"), [])
        self.assertEqual(self.ids(supply.check_package("pypi", "nope-nope")), ["SC001"])

    def test_typosquat_plus_registry(self):
        self.fake({"/pypi/reqeusts/json": pypi_doc(1000)})
        fs = supply.check_package("pypi", "reqeusts")
        self.assertEqual(self.ids(fs), ["SC006"]); self.assertEqual(fs[0].severity, "high")
        self.assertIn("인기 패키지와 이름이 비슷함", fs[0].message)

    def test_typosquat_downgraded_when_widely_used(self):
        self.fake({"/lodahs": npm_doc(1000), "last-week/lodahs": {"downloads": 5_000_000}})
        fs = supply.check_package("npm", "lodahs")
        self.assertEqual([f.severity for f in fs if f.rule_id == "SC006"], ["low"])

    def test_popular_trusted_without_network(self):
        f = self.fake({})
        self.assertEqual(supply.check_package("npm", "react"), [])
        self.assertEqual(f.calls, [])

    def test_network_error_fail_open(self):
        self.fake({"/flaky": supply.FetchError("URLError: timed out")})
        fs = supply.check_package("npm", "flaky")
        self.assertEqual(self.ids(fs), ["SC009"]); self.assertEqual(fs[0].severity, "info")

        def boom(url):
            raise RuntimeError("unexpected")
        supply._fetch_json = boom
        fs = supply.check_package("npm", "flaky2")
        self.assertEqual([f.severity for f in fs], ["info"])
        # 오프라인이어도 typosquat 은 잡는다
        self.assertIn("SC006", self.ids(supply.check_package("pypi", "reqeusts")))

    def test_invalid_name(self):
        f = self.fake({})
        fs = supply.check_package("npm", "../../etc/passwd")
        self.assertEqual(self.ids(fs), ["SC000"]); self.assertEqual(f.calls, [])


class TestCommand(Base):
    def test_verdicts(self):
        self.fake({"/oldpkg": npm_doc(900), "last-week/oldpkg": {"downloads": 9999}})
        self.assertEqual(supply.check_command("npm i react oldpkg").action, "ALLOW")
        v = supply.check_command("npm i made-up-ai-pkg")
        self.assertEqual(v.action, "WARN")
        v = supply.check_command("npm i made-up-ai-pkg && pip install reqeusts")
        self.assertEqual(v.action, "BLOCK")  # 두 패키지 모두 high → 점수 합산
        self.assertEqual(len([f for f in v.findings if f.severity == "high"]), 3)
        v = supply.check_command("pip install git+https://github.com/x/y.git")
        self.assertEqual(v.action, "WARN")
        self.assertIn("direct URL install", v.findings[0].message)
        self.assertEqual(supply.check_command("pip install -r requirements.txt").action, "ALLOW")
        self.assertEqual(supply.check_command("ls -la").action, "ALLOW")

    def test_stops_network_after_failure(self):
        f = self.fake({"/a1": supply.FetchError("down"), "/a2": supply.FetchError("down")})
        v = supply.check_command("npm i a1 a2 a3")
        self.assertEqual(len(f.calls), 1)
        self.assertEqual(v.action, "ALLOW")


class TestCache(Base):
    def test_hit_and_expiry(self):
        f = self.fake({"/oldpkg": npm_doc(900), "last-week/oldpkg": {"downloads": 9999}})
        supply.check_package("npm", "oldpkg")
        n = len(f.calls)
        self.assertEqual(n, 2)
        supply.check_package("npm", "OldPkg")
        self.assertEqual(len(f.calls), n)  # 캐시 적중(이름 정규화)
        data = json.loads(supply._cache_path().read_text(encoding="utf-8"))
        self.assertIn("npm:oldpkg", data)
        data["npm:oldpkg"]["t"] -= supply.CACHE_TTL + 1
        supply._cache_path().write_text(json.dumps(data), encoding="utf-8")
        supply.check_package("npm", "oldpkg")
        self.assertEqual(len(f.calls), n + 2)  # 만료 → 재조회

    def test_not_found_cached_errors_not(self):
        f = self.fake({"/err": supply.FetchError("down")})
        supply.check_package("npm", "missing-x"); supply.check_package("npm", "missing-x")
        self.assertEqual(len(f.calls), 1)
        supply.check_package("npm", "err"); supply.check_package("npm", "err")
        self.assertEqual(sum(1 for c in f.calls if c.endswith("/err")), 2)

    def test_bounded_and_corrupt(self):
        supply._cache_path().parent.mkdir(parents=True, exist_ok=True)
        supply._cache_path().write_text("{not json", encoding="utf-8")
        self.fake({})
        self.assertEqual([x.rule_id for x in supply.check_package("npm", "zzz-missing")], ["SC001"])
        big = {f"npm:p{i}": {"t": i, "m": {"exists": False}} for i in range(supply.CACHE_MAX + 50)}
        supply._cache_save(big)
        data = json.loads(supply._cache_path().read_text(encoding="utf-8"))
        self.assertEqual(len(data), supply.CACHE_MAX)
        self.assertNotIn("npm:p0", data)
        self.assertFalse([p for p in supply._cache_path().parent.iterdir() if p.suffix == ".tmp"])


OLD = {"last-week/oldpkg": {"downloads": 9999}, "/oldpkg": npm_doc(900)}


class TestOSV(Base):
    def ids(self, fs):
        return sorted(f.rule_id for f in fs)

    def test_exact_version(self):
        ev = supply.exact_version
        self.assertEqual(ev("npm", "1.2.3"), "1.2.3")
        self.assertEqual(ev("npm", "1.0.0-beta.1"), "1.0.0-beta.1")
        for v in ("^1.2.3", "~1.2.3", "18", "latest", "1.x", ">=1.0.0", None, ""):
            self.assertIsNone(ev("npm", v), v)
        self.assertEqual(ev("pypi", "2.31.0"), "2.31.0")
        self.assertEqual(ev("pypi", "1.0rc1"), "1.0rc1")
        self.assertIsNone(ev("pypi", ">=2"))

    def test_mal_detected(self):
        self.fake(OLD)
        osv = self.fake_osv({("evil-mcp-tool", "*"): [{"id": "MAL-2026-1234"}, {"id": "GHSA-zzzz"}]})
        fs = supply.check_package("npm", "evil-mcp-tool")
        mal = [f for f in fs if f.rule_id == "SC010"]
        self.assertEqual(len(mal), 1)
        self.assertEqual(mal[0].severity, "critical")
        self.assertIn("MAL-2026-1234", mal[0].evidence)
        self.assertIn("알려진 악성 패키지", mal[0].message)
        self.assertNotIn("SC011", self.ids(fs))
        url, body = osv.calls[0]
        self.assertTrue(url.endswith("/v1/query"))
        self.assertEqual(body, {"package": {"name": "evil-mcp-tool", "ecosystem": "npm"}})  # 이름 외에는 안 보냄
        self.assertEqual(supply.check_command("npx -y evil-mcp-tool").action, "BLOCK")
        # 버전이 고정돼 있어도 MAL 은 critical
        fs = supply.check_package("pypi", "evil-mcp-tool", version="0.0.1")
        self.assertIn("SC010", self.ids(fs))
        self.assertEqual(osv.calls[-1][1]["package"]["ecosystem"], "PyPI")
        self.assertEqual(osv.calls[-1][1]["version"], "0.0.1")

    def test_pinned_vulnerable_version(self):
        self.fake(OLD)
        vulns = [{"id": "PYSEC-2024-1", "aliases": ["CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"]},
                 {"id": "GHSA-dddd-eeee-ffff"}, {"id": "OSV-1", "aliases": ["CVE-2024-0002"]}, {"id": "GHSA-4444"}]
        self.fake_osv({("oldpkg", "1.2.3"): vulns})
        fs = supply.check_package("npm", "oldpkg", version="1.2.3")
        self.assertEqual(self.ids(fs), ["SC011"])
        f = fs[0]
        self.assertEqual(f.severity, "medium")
        self.assertIn("알려진 취약 버전", f.message)
        self.assertIn("GHSA-aaaa-bbbb-cccc, GHSA-dddd-eeee-ffff, CVE-2024-0002", f.evidence)
        self.assertNotIn("GHSA-4444", f.evidence)
        self.assertIn("외 1건", f.evidence)
        v = supply.check_command("npm i oldpkg@1.2.3")
        self.assertIn("SC011:npm:oldpkg", [x.rule_id for x in v.findings])

    def test_unpinned_vuln_ignored(self):
        self.fake(OLD)
        osv = self.fake_osv({("oldpkg", "*"): [{"id": "GHSA-xxxx"}]})
        self.assertEqual(supply.check_package("npm", "oldpkg"), [])
        self.assertEqual(supply.check_package("npm", "oldpkg", version="^1.2.3"), [])  # 범위 = 미고정
        self.assertNotIn("version", osv.calls[-1][1])
        self.assertEqual(supply.check_command("npm i oldpkg@latest").action, "ALLOW")

    def test_popular_only_checked_when_pinned(self):
        osv = self.fake_osv({("lodash", "4.17.15"): [{"id": "GHSA-p6mc-m468-83gw"}]})
        reg = self.fake({})
        self.assertEqual(supply.check_package("npm", "lodash"), [])
        self.assertEqual(osv.calls, [])
        fs = supply.check_package("npm", "lodash", version="4.17.15")
        self.assertEqual(self.ids(fs), ["SC011"])
        self.assertEqual(reg.calls, [])  # 인기 패키지는 registry 조회 안 함

    def test_osv_failure_fail_open(self):
        self.fake(OLD)
        osv = self.fake_osv(error=supply.FetchError("URLError: timed out"))
        fs = supply.check_package("npm", "oldpkg")
        self.assertEqual(self.ids(fs), ["SC012"])
        self.assertEqual(fs[0].severity, "info")
        v = supply.check_command("npm i oldpkg made-up-x")
        self.assertEqual(len(osv.calls), 2)  # 첫 실패 후 OSV는 더 조회하지 않음
        self.assertIn("SC001:npm:made-up-x", [x.rule_id for x in v.findings])  # registry 검사는 계속

    def test_cache(self):
        osv = self.fake_osv({("oldpkg", "*"): [{"id": "MAL-1"}]})
        self.assertEqual(supply.osv_query("npm", "oldpkg")[0]["id"], "MAL-1")
        self.assertEqual(supply.osv_query("npm", "OldPkg")[0]["id"], "MAL-1")
        self.assertEqual(len(osv.calls), 1)
        supply.osv_query("npm", "oldpkg", "1.0.0")  # 버전별 키는 별도
        self.assertEqual(len(osv.calls), 2)
        data = json.loads(supply._cache_path().read_text(encoding="utf-8"))
        self.assertIn("osv:npm:oldpkg@", data)
        data["osv:npm:oldpkg@"]["t"] -= supply.CACHE_TTL + 1
        supply._cache_path().write_text(json.dumps(data), encoding="utf-8")
        supply.osv_query("npm", "oldpkg")
        self.assertEqual(len(osv.calls), 3)
        # 실패는 캐시하지 않음
        self.fake_osv(error=supply.FetchError("down"))
        with self.assertRaises(supply.FetchError):
            supply.osv_query("npm", "other")
        osv2 = self.fake_osv({})
        self.assertEqual(supply.osv_query("npm", "other"), [])
        self.assertEqual(len(osv2.calls), 1)

    def test_batch_splitting(self):
        table = {(f"p{i}", "*"): [{"id": f"MAL-{i}"}] for i in range(0, 120, 7)}
        osv = self.fake_osv(table)
        qs = [("npm", f"p{i}", None) for i in range(120)]
        res = supply.osv_querybatch(qs)
        self.assertEqual([len(b["queries"]) for _u, b in osv.calls], [50, 50, 20])
        self.assertTrue(all(u.endswith("/v1/querybatch") for u, _b in osv.calls))
        self.assertEqual(len(res), 120)
        for i in range(120):
            self.assertEqual([v["id"] for v in res[i]], [f"MAL-{i}"] if i % 7 == 0 else [], i)
        supply.osv_querybatch(qs + [("pypi", "newone", "1.0")])  # 캐시 적중 → 새 것만
        self.assertEqual(len(osv.calls), 4)
        self.assertEqual(osv.calls[-1][1]["queries"],
                         [{"package": {"name": "newone", "ecosystem": "PyPI"}, "version": "1.0"}])

    def test_batch_bad_response(self):
        supply._post_json = lambda url, body: {"results": []}
        with self.assertRaises(supply.FetchError):
            supply.osv_querybatch([("npm", "a", None)])


MCP_JSONC = r"""{
  // 주석과 끝 쉼표가 있는 JSONC
  "mcpServers": {
    "evil": {"command": "cmd", "args": ["/c", "npx", "-y", "@evil-scope/mcp-server@1.0.0"]},
    "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:\\work"]},
    "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
    "from": {"command": "uvx", "args": ["--from", "mcp-foo==0.3.1", "foo-bin"]},
    "full": {"command": "C:\\Program Files\\nodejs\\npx.cmd", "args": ["--yes", "pkg-x@2.0.0"]},
    "pwsh": {"command": "pwsh", "args": ["-c", "npx -y one-line-pkg@^3"]},
    "dlx": {"command": "pnpm", "args": ["dlx", "dlx-pkg"]},
    "docker": {"command": "docker", "args": ["run", "-i", "img"]},
    "remote": {"url": "https://example.com/mcp"},
  },
}"""


class TestMCP(Base):
    def write(self, name, text):
        p = _TMP / name
        p.write_text(text, encoding="utf-8")
        return p

    def test_extract_packages(self):
        from agentguard.scanners import load_any
        servers = dict(supply._iter_servers(load_any(self.write("mcp.json", MCP_JSONC))))
        got = {k: supply.mcp_packages(v) for k, v in servers.items()}
        self.assertEqual(got["evil"], [("npm", "@evil-scope/mcp-server", "1.0.0")])
        self.assertEqual(got["fs"], [("npm", "@modelcontextprotocol/server-filesystem", None)])
        self.assertEqual(got["fetch"], [("pypi", "mcp-server-fetch", None)])
        self.assertEqual(got["from"], [("pypi", "mcp-foo", "0.3.1")])
        self.assertEqual(got["full"], [("npm", "pkg-x", "2.0.0")])
        self.assertEqual(got["pwsh"], [("npm", "one-line-pkg", "^3")])
        self.assertEqual(got["dlx"], [("npm", "dlx-pkg", None)])
        self.assertEqual(got["docker"], [])
        self.assertEqual(got["remote"], [])
        self.assertEqual(supply.mcp_packages({"command": "npx -y single-str@1.0.0"}), [("npm", "single-str", "1.0.0")])

    def test_nested_formats(self):
        from agentguard.scanners import load_any
        cj = {"mcpServers": {"a": {"command": "npx", "args": ["x1"]}},
              "projects": {"C:/w/proj": {"mcpServers": {"b": {"command": "npx", "args": ["x2"]}}}}}
        vs = {"mcp": {"servers": {"c": {"command": "npx", "args": ["x3"]}}}}
        n1 = [n for n, _ in supply._iter_servers(load_any(self.write("claude.json", json.dumps(cj))))]
        n2 = [n for n, _ in supply._iter_servers(load_any(self.write("settings.json", json.dumps(vs))))]
        self.assertEqual(n1, ["a", "b (프로젝트 proj)"])
        self.assertEqual(n2, ["c"])

    def test_check_mcp_configs(self):
        p = self.write("mcp2.json", MCP_JSONC)
        before = p.read_bytes()
        self.fake({"/@evil-scope%2Fmcp-server": npm_doc(400), "last-week/@evil-scope/mcp-server": {"downloads": 500},
                   "/pkg-x": npm_doc(400), "last-week/pkg-x": {"downloads": 500},
                   "/one-line-pkg": npm_doc(400), "last-week/one-line-pkg": {"downloads": 500},
                   "/dlx-pkg": npm_doc(400), "last-week/dlx-pkg": {"downloads": 500},
                   "/@modelcontextprotocol%2Fserver-filesystem": npm_doc(400),
                   "last-week/@modelcontextprotocol/server-filesystem": {"downloads": 500},
                   "/pypi/mcp-server-fetch/json": pypi_doc(400), "/pypi/mcp-foo/json": pypi_doc(400)})
        osv = self.fake_osv({("@evil-scope/mcp-server", "*"): [{"id": "MAL-2026-9999"}],
                             ("pkg-x", "2.0.0"): [{"id": "GHSA-pkgx-0001"}],
                             ("dlx-pkg", "*"): [{"id": "GHSA-ignored"}]})
        res = dict(supply.check_mcp_configs([p]))
        self.assertEqual(len(osv.calls), 1)  # 배치 한 번
        self.assertTrue(osv.calls[0][0].endswith("/querybatch"))
        self.assertEqual(len(osv.calls[0][1]["queries"]), 7)
        rid = lambda k: sorted(f.rule_id for f in res[k])  # noqa: E731
        self.assertEqual(rid("evil"), ["SC010:npm:@evil-scope/mcp-server"])
        self.assertEqual(res["evil"][0].severity, "critical")
        self.assertEqual(rid("full"), ["SC011:npm:pkg-x"])
        self.assertEqual(rid("dlx"), [])  # 미고정 일반 취약점은 무시
        self.assertEqual(rid("fetch"), [])
        self.assertEqual(rid("docker"), [])
        self.assertEqual(p.read_bytes(), before)  # 읽기 전용

    def test_check_mcp_configs_osv_down_and_bad_file(self):
        p = self.write("mcp3.json", '{"mcpServers": {"s": {"command": "npx", "args": ["-y", "made-up-mcp"]}}}')
        bad = self.write("bad.json", "{not json")
        self.fake({})
        self.fake_osv(error=supply.FetchError("down"))
        res = supply.check_mcp_configs([p, bad])
        self.assertEqual(sorted(f.rule_id for f in res[0][1]), ["SC001:npm:made-up-mcp", "SC012"])
        self.assertEqual([f.rule_id for f in res[1][1]], ["SC013"])


@unittest.skipUnless(os.environ.get("AGENTGUARD_LIVE") == "1", "AGENTGUARD_LIVE=1 일 때만 실제 OSV 조회")
class TestLiveOSV(unittest.TestCase):
    MAL_NPM = os.environ.get("AGENTGUARD_LIVE_MAL_NPM", "")

    def test_live_osv(self):
        self.assertFalse([v for v in supply.osv_query("npm", "react", use_cache=False) if v["id"].startswith("MAL-")])
        vulns = supply.osv_query("npm", "lodash", "4.17.15", use_cache=False)
        self.assertTrue(vulns)
        res = supply.osv_querybatch([("npm", "react", None), ("npm", "lodash", "4.17.15")], use_cache=False)
        self.assertEqual(len(res), 2)
        self.assertTrue(res[1])
        if self.MAL_NPM:
            fs = supply.check_package("npm", self.MAL_NPM, trust_popular=False)
            self.assertIn("SC010", [f.rule_id for f in fs])


@unittest.skipUnless(os.environ.get("AGENTGUARD_LIVE") == "1", "AGENTGUARD_LIVE=1 일 때만 실제 registry 조회")
class TestLive(unittest.TestCase):
    def test_live_registry(self):
        self.assertEqual(supply.check_package("npm", "react", trust_popular=False), [])
        fs = supply.check_package("npm", "this-package-should-not-exist-ag-29331", trust_popular=False)
        self.assertEqual([f.rule_id for f in fs], ["SC001"])
        self.assertEqual(supply.check_package("pypi", "requests", trust_popular=False), [])
        fs = supply.check_package("pypi", "this-package-should-not-exist-ag-29331", trust_popular=False)
        self.assertEqual([f.rule_id for f in fs], ["SC001"])


if __name__ == "__main__":
    unittest.main()
