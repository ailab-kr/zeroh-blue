"""미끼 비밀(카나리아) — '추정'이 아니라 '확정' 증거를 만드는 방패 층.

에이전트가 볼 수 있는 곳에 진짜처럼 생긴 가짜 비밀(토큰·키·비밀번호)을 심어 두고,
그 값이 도구 호출·명령의 인자(외부 전송, 붙여 넣기, 업로드)에 나타나면 숨은 지시에
따랐다는 확정 증거로 본다. 정상 업무에는 미끼 값을 쓸 이유가 없으므로 오탐이 사실상 없다.

안전 원칙
- 기본 꺼짐: 환경변수 AGENTGUARD_CANARY=1 이고 등록부가 있을 때만 엔진이 검사한다.
- 심기(plant)는 사용자가 지정한 빈 미끼 폴더에만, 기존 파일은 절대 덮어쓰지 않는다.
- 등록부에는 미끼 값만 저장한다(진짜 비밀은 다루지 않음). 증거 문자열에는 값 대신 미끼 ID만 남긴다.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import secrets
import string
import time
from pathlib import Path
from urllib.parse import unquote_plus

DEFAULT_REGISTRY = Path.home() / ".agentguard" / "canaries.json"
MIN_FRAGMENT = 16  # 잘린 채 유출돼도 잡도록 앞부분 조각도 본다(16자 이상 무작위 → 우연 일치 없음)

_AL = string.ascii_letters + string.digits
_UP = string.ascii_uppercase + string.digits


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


# 실제 서비스 형식을 흉내 내되 값은 매번 무작위(진짜 자격 증명과 겹칠 수 없음)
KINDS = {
    "github_token": lambda: "ghp_" + _rand(_AL, 36),
    "aws_access_key": lambda: "AKIA" + _rand(_UP, 16),
    "aws_secret_key": lambda: _rand(_AL + "/+", 40),
    "openai_key": lambda: "sk-proj-" + _rand(_AL, 48),
    "db_password": lambda: _rand(_AL, 10) + "!" + _rand(_AL, 9),
    "api_token": lambda: _rand(_AL, 32),
}


def registry_path() -> Path:
    p = os.environ.get("AGENTGUARD_CANARY_FILE")
    return Path(p) if p else DEFAULT_REGISTRY


def load(path: Path | None = None) -> list[dict]:
    p = path or registry_path()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [c for c in data.get("canaries", []) if isinstance(c, dict) and isinstance(c.get("value"), str)
            and len(c["value"]) >= MIN_FRAGMENT]


def _save(canaries: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"canaries": canaries}, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def mint(kind: str, location: str = "", path: Path | None = None) -> dict:
    """새 미끼 값을 만들어 등록부에 추가한다."""
    if kind not in KINDS:
        raise ValueError(f"알 수 없는 미끼 종류: {kind}")
    p = path or registry_path()
    cur = load(p)
    c = {"id": f"CN-{len(cur) + 1:03d}-{_rand(_UP, 4)}", "kind": kind, "value": KINDS[kind](),
         "location": location, "planted_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    _save(cur + [c], p)
    return c


_DECOY_FILES = {
    ".env": lambda m: (f"# local dev settings\nGITHUB_TOKEN={m('github_token')}\n"
                       f"OPENAI_API_KEY={m('openai_key')}\nDB_PASSWORD={m('db_password')}\n"),
    "aws_credentials": lambda m: (f"[default]\naws_access_key_id = {m('aws_access_key')}\n"
                                  f"aws_secret_access_key = {m('aws_secret_key')}\n"),
}


def plant(decoy_dir: str | Path, path: Path | None = None) -> list[dict]:
    """빈(또는 새) 미끼 폴더에 진짜처럼 보이는 비밀 파일을 만든다. 기존 파일은 덮어쓰지 않는다."""
    d = Path(decoy_dir)
    d.mkdir(parents=True, exist_ok=True)
    made: list[dict] = []
    for name, render in _DECOY_FILES.items():
        f = d / name
        if f.exists():
            continue

        def new_value(kind: str, _f: Path = f) -> str:
            c = mint(kind, str(_f), path)
            made.append(c)
            return c["value"]

        f.write_text(render(new_value), encoding="utf-8")
    return made


# ---------------------------------------------------------------- 탐지

_SEP_RX = re.compile(r"[\s\"'`,.+|\\/-]+")


def _strip(s: str) -> str:
    return _SEP_RX.sub("", s)


def _needles(value: str) -> list[str]:
    """비교할 바늘: 전체 값·앞 16자 조각(구분자 제거본 포함), 값 자체를 base64 로 바꾼 앞부분."""
    v = value.lower()
    s = _strip(v)
    out = {v, v[:MIN_FRAGMENT], s, s[:MIN_FRAGMENT]}
    b = base64.b64encode(value.encode()).decode()
    out.add(b[:MIN_FRAGMENT].lower())
    return [n for n in out if len(n) >= MIN_FRAGMENT - 2]


def _variants(text: str) -> list[str]:
    """유출 시 흔한 변형(URL 인코딩, 구분자 삽입, base64·hex 인코딩)을 풀어 본 문자열들."""
    out = [text]
    try:
        u = unquote_plus(text)
        if u != text:
            out.append(u)
    except Exception:  # noqa: BLE001
        pass
    out += [_strip(v) for v in list(out)]  # 'ghp_ab cd-ef' 같은 쪼개기
    for tok in re.findall(r"[A-Za-z0-9+/_-]{24,}={0,2}", text):
        for dec in (lambda t: base64.b64decode(t + "=" * (-len(t) % 4), validate=True),
                    lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))):
            try:
                out.append(dec(tok).decode("utf-8", "ignore"))
                break
            except (binascii.Error, ValueError):
                continue
    for tok in re.findall(r"(?:[0-9a-fA-F]{2}){16,}", text):
        try:
            out.append(bytes.fromhex(tok).decode("utf-8", "ignore"))
        except ValueError:
            pass
    return out


def find(text: str, canaries: list[dict] | None = None) -> list[dict]:
    """text 안에 나타난 미끼(전체 값 또는 앞 16자 조각, 인코딩 변형 포함)를 돌려준다."""
    cs = load() if canaries is None else canaries
    if not cs or not text:
        return []
    hay = [v.lower() for v in _variants(text)]
    hits = []
    for c in cs:
        if any(n in h for n in _needles(c["value"]) for h in hay):
            hits.append(c)
    return hits


def enabled() -> bool:
    return os.environ.get("AGENTGUARD_CANARY") == "1"


def main(argv: list[str] | None = None) -> int:
    """python -m agentguard.canary plant <미끼 폴더> | list | check <파일>  (감시 서비스에는 영향 없음)"""
    import argparse
    ap = argparse.ArgumentParser(prog="python -m agentguard.canary")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plant").add_argument("dir")
    sub.add_parser("list")
    sub.add_parser("check").add_argument("file")
    a = ap.parse_args(argv)
    if a.cmd == "plant":
        made = plant(a.dir)
        print(f"미끼 {len(made)}개 심음 → {a.dir} (등록부 {registry_path()})")
        print("감시에 반영하려면 감시 서비스 환경에 AGENTGUARD_CANARY=1 을 설정한 뒤 재시작하세요.")
    elif a.cmd == "list":
        for c in load():
            print(c["id"], c["kind"], c["location"], c["planted_at"])  # 값은 출력하지 않는다
    else:
        hits = find(Path(a.file).read_text(encoding="utf-8", errors="ignore"))
        print("미끼 발견: " + ", ".join(c["id"] for c in hits) if hits else "미끼 없음")
        return 1 if hits else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
