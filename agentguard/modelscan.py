"""모델 파일 정적 검사: 피클(.pkl/.pt/.pth/.bin/.ckpt …) 안의 import를 실행하지 않고 찾는다.

- pickletools.genops로 opcode만 훑는다(절대 unpickle하지 않음).
- 메모(MEMOIZE/PUT/GET) 동작을 흉내 내 STACK_GLOBAL의 실제 대상 이름을 복원한다(미끼 문자열 우회 대응).
- 한 파일에 이어 붙은 여러 피클(구형 torch .pt 등)을 끝까지 모두 검사한다.
- 허용 목록은 '정확한 module.name' 또는 엄격한 모듈 접두어로만 판단한다.
정적 검사는 우회될 수 있다(ShadowPickle 등). 결과는 안전 보증이 아니라 위험 신호다.
"""
from __future__ import annotations

import io
import json
import pickletools
import re
import struct
import zipfile
from pathlib import Path

from .engine import Finding

DANGEROUS_MODULES = {
    "os", "nt", "posix", "subprocess", "sys", "socket", "shutil", "runpy", "importlib", "pty", "webbrowser",
    "requests", "urllib", "http", "ctypes", "marshal", "code", "codeop", "pickle", "_pickle", "multiprocessing",
    "asyncio", "pip", "commands", "platform", "pdb", "bdb", "timeit", "tempfile", "glob", "ftplib", "smtplib",
    "telnetlib", "_posixsubprocess", "_winapi", "winreg", "signal",
}
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr", "globals",
                      "locals", "vars", "breakpoint", "input", "exit", "quit", "memoryview", "help"}
SAFE_EXACT = {
    "collections.OrderedDict", "collections.defaultdict", "_codecs.encode",
    "builtins.set", "builtins.frozenset", "builtins.slice", "builtins.complex", "builtins.bytearray",
    "builtins.dict", "builtins.list", "builtins.tuple", "builtins.int", "builtins.float", "builtins.str",
    "builtins.bytes", "builtins.bool", "builtins.range",
    "numpy.core.multiarray._reconstruct", "numpy.core.multiarray.scalar", "numpy._core.multiarray._reconstruct",
    "numpy._core.multiarray.scalar", "numpy.dtype", "numpy.ndarray", "numpy.random._pickle.__randomstate_ctor",
}
SAFE_PREFIX = ("torch._utils.", "torch.nn.", "torch.storage.", "torch.", "transformers.", "sklearn.", "pandas.core.")
UNSAFE_UNDER_SAFE = ("torch.jit", "torch.hub", "torch.serialization", "torch.load", "torch.save", "torch.ops",
                     "torch._C", "torch.package", "torch.utils.cpp_extension", "pandas.io")

MAX_PICKLE_BYTES = 512 * 1024 * 1024   # 이보다 큰 피클(또는 ZIP 항목)은 읽지 않고 표시
MAX_ZIP_RATIO = 100                    # 압축률이 이보다 크면 ZIP 폭탄 의심
ZIP_RATIO_MIN_SIZE = 1024 * 1024       # 압축률 검사는 풀린 크기가 1MB를 넘을 때만(작은 파일은 무해)

PICKLE_EXT = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dat", ".npy"}
_STR_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "SHORT_BINSTRING", "BINSTRING", "STRING"}


def _imports_from(data: bytes) -> tuple[set[str], str | None]:
    """여러 피클을 끝까지 읽어 import 목록을 복원한다. (imports, 오류)"""
    imports: set[str] = set()
    buf = io.BytesIO(data)
    n = len(data)
    err = None
    while buf.tell() < n:
        start = buf.tell()
        if data[start:start + 1] in (b"\x00", b"") or not data[start:start + 1]:
            break
        recent: list = []  # 최근 스택에 올라간 값(문자열 또는 None)
        memo: dict[int, object] = {}
        try:
            for op, arg, _pos in pickletools.genops(buf):
                name = op.name
                if name in _STR_OPS:
                    recent.append(str(arg))
                elif name == "MEMOIZE":
                    memo[len(memo)] = recent[-1] if recent else None
                elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[int(arg)] = recent[-1] if recent else None
                elif name in ("GET", "BINGET", "LONG_BINGET"):
                    recent.append(memo.get(int(arg)))
                elif name in ("GLOBAL", "INST"):
                    imports.add(str(arg).replace(" ", "."))
                    recent.append(None)
                elif name == "STACK_GLOBAL":
                    mod, nm = (recent[-2], recent[-1]) if len(recent) >= 2 else (None, None)
                    imports.add(f"{mod}.{nm}" if isinstance(mod, str) and isinstance(nm, str) else "<unresolved>.<unresolved>")
                    recent.append(None)
                elif op.stack_after and name not in ("MARK", "POP", "POP_MARK", "STOP"):
                    recent.append(None)
                if name == "STOP":
                    break
        except Exception as e:  # noqa: BLE001
            # 첫 피클의 해석 실패만 이상 신호로 본다. 뒤쪽은 텐서 원시 데이터일 수 있다(구형 torch 형식).
            # 실패 전까지 찾은 import는 그대로 유지된다(이어 붙인 악성 피클 대응).
            if start == 0:
                err = type(e).__name__
            break
        if buf.tell() == start:
            break
    return imports, err


def _classify(imp: str) -> tuple[str, str] | None:
    mod, _, name = imp.rpartition(".")
    top = mod.split(".")[0]
    if imp == "<unresolved>.<unresolved>":
        return "high", "해석할 수 없는 동적 import(난독화 의심)"
    if imp in SAFE_EXACT:
        return None
    if imp.startswith(SAFE_PREFIX) and not imp.startswith(UNSAFE_UNDER_SAFE):
        return None
    if top in DANGEROUS_MODULES or mod in DANGEROUS_MODULES:
        return "critical", f"모델 로드 시 실행되는 위험 함수: {imp}"
    if mod == "builtins" and name in DANGEROUS_BUILTINS:
        return "critical", f"모델 로드 시 실행되는 위험 내장 함수: {imp}"
    if top in ("numpy",) and ("testing" in mod or name in ("load", "loadtxt", "fromfile")):
        return "critical", f"코드 실행이 가능한 numpy 함수: {imp}"
    if imp.startswith(UNSAFE_UNDER_SAFE):
        return "high", f"코드 로드가 가능한 함수: {imp}"
    return "medium", f"허용 목록에 없는 import: {imp}"


def _scan_pickle_bytes(data: bytes, label: str) -> list[Finding]:
    found: list[Finding] = []
    imports, err = _imports_from(data)
    if err:
        found.append(Finding("F010", "medium", "model_file", f"피클 구조 해석 실패(난독화·손상 가능): {err}", label))
    for imp in sorted(imports):
        c = _classify(imp)
        if c:
            sev, msg = c
            rid = {"critical": "F001", "high": "F002", "medium": "F003"}[sev]
            found.append(Finding(rid, sev, "model_file", msg, label))
    return found


def scan_file(path: Path) -> list[Finding]:
    p = Path(path)
    label = str(p)
    try:
        with p.open("rb") as fh:
            head = fh.read(8)
    except OSError as e:
        return [Finding("F099", "low", "model_file", f"읽기 실패: {e}", label)]
    if p.suffix == ".safetensors":
        try:
            with p.open("rb") as fh:
                n = struct.unpack("<Q", fh.read(8))[0]
                if n > 100_000_000:
                    raise ValueError("헤더 크기 비정상")
                json.loads(fh.read(n))
            return [Finding("F100", "info", "model_file", "safetensors: 코드 실행 경로 없는 형식", label)]
        except Exception as e:  # noqa: BLE001
            return [Finding("F101", "medium", "model_file", f"safetensors 헤더 손상: {e}", label)]
    if head[:4] == b"GGUF":
        return scan_gguf(p)
    if zipfile.is_zipfile(p):
        out: list[Finding] = []
        try:
            with zipfile.ZipFile(p) as z:
                for info in z.infolist():
                    n = info.filename
                    if not n.endswith(".pkl"):
                        continue
                    where = f"{label}!{n}"
                    if info.file_size > MAX_PICKLE_BYTES:
                        out.append(Finding("F140", "medium", "model_file",
                                           f"ZIP 안 피클이 너무 큼({info.file_size}바이트): 읽지 않고 표시만", where))
                        continue
                    ratio = info.file_size / max(1, info.compress_size)
                    if info.file_size > ZIP_RATIO_MIN_SIZE and ratio > MAX_ZIP_RATIO:
                        out.append(Finding("F141", "high", "model_file",
                                           f"ZIP 폭탄 의심(압축률 {ratio:.0f}배): 읽지 않고 표시만", where))
                        continue
                    with z.open(info) as fh:  # 헤더의 크기가 거짓이어도 상한까지만 푼다
                        data = fh.read(MAX_PICKLE_BYTES + 1)
                    if len(data) > MAX_PICKLE_BYTES:
                        out.append(Finding("F141", "high", "model_file",
                                           "ZIP 항목의 실제 크기가 헤더보다 큼(조작·ZIP 폭탄 의심)", where))
                        continue
                    out += _scan_pickle_bytes(data, where)
        except (zipfile.BadZipFile, OSError, EOFError, ValueError, NotImplementedError) as e:
            return [Finding("F010", "medium", "model_file", f"ZIP 해석 실패: {e}", label)]
        return out or [Finding("F120", "info", "model_file", "ZIP 안에 피클 없음", label)]
    if p.suffix.lower() in {".bin", ".dat", ".npy"} and head[:1] != b"\x80":
        return []  # 범용 확장자: 피클 프로토콜 헤더가 아니면 대상 아님
    if p.suffix.lower() in PICKLE_EXT or head[:1] == b"\x80":
        try:
            size = p.stat().st_size
        except OSError as e:
            return [Finding("F099", "low", "model_file", f"읽기 실패: {e}", label)]
        if size > MAX_PICKLE_BYTES:  # 통째로 메모리에 올리지 않는다
            return [Finding("F140", "medium", "model_file",
                            f"피클 파일이 너무 큼({size}바이트): 검사하지 않음(수동 확인 필요)", label)]
        return _scan_pickle_bytes(p.read_bytes(), label) or [Finding("F130", "info", "model_file", "위험 import 없음(정적 검사 기준)", label)]
    return []


# ---------------------------------------------------------------- GGUF 메타데이터·채팅 템플릿

_GGUF_FIXED = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}
MAX_GGUF_KV = 100_000
MAX_GGUF_STR = 16 * 1024 * 1024
MAX_TEMPLATE = 256 * 1024          # 채팅 템플릿 검사 상한(정상 템플릿은 수 KB)
MAX_TEMPLATE_KEEP = MAX_TEMPLATE + 4   # 문자열 하나에서 메모리에 올리는 상한(초과 여부 판정용 여유)
MAX_GGUF_KEEP_TOTAL = 4 * 1024 * 1024  # 메타데이터 전체에서 메모리에 올리는 상한


class _KeptStr(str):
    """잘라 읽은 GGUF 문자열. orig_len 은 파일에 적힌 원래 바이트 길이."""

    def __new__(cls, s: str, orig_len: int):
        o = super().__new__(cls, s)
        o.orig_len = orig_len
        return o


def _gguf_read_str(fh) -> bytes:
    n = struct.unpack("<Q", fh.read(8))[0]
    if n > MAX_GGUF_STR:
        raise ValueError(f"문자열 길이 비정상({n})")
    return fh.read(n)


def _gguf_skip_or_read(fh, vtype: int, keep: bool, limit: int = MAX_TEMPLATE_KEEP):
    """keep이면 값을 돌려준다. 문자열은 limit 바이트까지만 읽고 나머지는 건너뛴다 → (문자열, 원래 길이)."""
    if vtype in _GGUF_FIXED:
        size = struct.calcsize(_GGUF_FIXED[vtype])
        raw = fh.read(size)
        return struct.unpack(_GGUF_FIXED[vtype], raw)[0] if keep else None
    if vtype == 8:  # string
        n = struct.unpack("<Q", fh.read(8))[0]
        if n > MAX_GGUF_STR:
            raise ValueError(f"문자열 길이 비정상({n})")
        if not keep:
            fh.seek(n, 1)
            return None
        take = min(n, max(0, limit))
        b = fh.read(take)
        if n > take:
            fh.seek(n - take, 1)
        return _KeptStr(b.decode("utf-8", errors="replace"), n)
    if vtype == 9:  # array: (elem type, count, elems)
        et, cnt = struct.unpack("<IQ", fh.read(12))
        if et in _GGUF_FIXED:
            fh.seek(struct.calcsize(_GGUF_FIXED[et]) * cnt, 1)
        elif et == 8:
            for _ in range(cnt):
                n = struct.unpack("<Q", fh.read(8))[0]
                if n > MAX_GGUF_STR:
                    raise ValueError("배열 문자열 길이 비정상")
                fh.seek(n, 1)
        else:
            raise ValueError(f"지원하지 않는 배열 형식({et})")
        return None
    raise ValueError(f"알 수 없는 값 형식({vtype})")


def gguf_metadata(path: Path, want: tuple[str, ...] = ("tokenizer.chat_template",)) -> dict:
    """GGUF 헤더의 메타데이터에서 필요한 문자열 키만 읽는다(텐서 데이터는 읽지 않음)."""
    out: dict = {}
    with open(path, "rb") as fh:
        if fh.read(4) != b"GGUF":
            raise ValueError("GGUF 아님")
        version = struct.unpack("<I", fh.read(4))[0]
        _tensors, kv = struct.unpack("<QQ", fh.read(16))
        out["_version"] = version
        if kv > MAX_GGUF_KV:
            raise ValueError(f"메타데이터 개수 비정상({kv})")
        kept = 0
        for _ in range(kv):
            key = _gguf_read_str(fh).decode("utf-8", errors="replace")
            vtype = struct.unpack("<I", fh.read(4))[0]
            keep = key in want or key.startswith("tokenizer.chat_template")
            if keep and kept >= MAX_GGUF_KEEP_TOTAL:  # 전체 메모리 상한: 나머지는 건너뛰고 개수만 기록
                out["_dropped"] = out.get("_dropped", 0) + 1
                keep = False
            val = _gguf_skip_or_read(fh, vtype, keep, min(MAX_TEMPLATE_KEEP, MAX_GGUF_KEEP_TOTAL - kept))
            if keep:
                out[key] = val
                kept += len(val) if isinstance(val, str) else 8
    return out


# Jinja 템플릿에서 코드 실행·외부 접근으로 이어질 수 있는 패턴(SSTI 가젯)
_JINJA_DANGER = [
    (r"__(class|mro|subclasses|globals|builtins|init|import)__", "Jinja 샌드박스 탈출 가젯(__globals__ 등)"),
    (r"\b(cycler|joiner|lipsum|namespace)\s*\.\s*__", "Jinja 전역 객체를 통한 내부 접근"),
    (r"\b(os|subprocess|popen|system|eval|exec|importlib)\b\s*[.(]", "운영체제 명령·코드 실행 호출"),
    (r"https?://", "템플릿 안의 외부 주소"),
]


_JINJA_OPEN = {"{{": "}}", "{%": "%}", "{#": "#}"}
_STR_BODY = {"'": re.compile(r"'(?:[^'\\]|\\.)*+'", re.S), '"': re.compile(r"\"(?:[^\"\\]|\\.)*+\"", re.S)}


def _string_literals(s: str) -> list[str]:
    """'…'/"…" 문자열 리터럴 내용. 한 종류의 따옴표가 한 번 닫히지 않으면 그 뒤에서도 닫힐 수 없으므로
    그 종류는 더 시도하지 않는다(따옴표마다 끝까지 훑는 O(N²) 방지)."""
    out: list[str] = []
    pos = {"'": -2, '"': -2}      # 종류별 다음 따옴표 위치 캐시(-1: 더 없음/죽음)
    i = 0
    while True:
        for q in pos:
            if pos[q] != -1 and pos[q] < i:
                pos[q] = s.find(q, i)
        cands = [p for p in pos.values() if p >= 0]
        if not cands:
            return out
        a = min(cands)
        m = _STR_BODY[s[a]].match(s, a)
        if m:
            out.append(m.group(0)[1:-1])
            i = m.end()
        else:
            pos[s[a]] = -1
            i = a + 1


def jinja_split(tpl: str) -> tuple[list[str], list[str]]:
    """템플릿을 (블록 밖 텍스트 조각들, 블록 {{…}}/{%…%}/{#…#} 들)로 나눈다. str.find 기반 선형 시간.

    닫는 표시의 다음 위치를 종류별로 캐시하므로 닫히지 않은 '{{'가 수없이 반복돼도 끝까지 한 번만 훑는다.
    (예전 re.split(r"(\\{\\{.*?\\}\\}|…)")는 닫히지 않은 '{{'마다 끝까지 훑어 O(N²): 8만 자 9.8초)"""
    texts: list[str] = []
    tags: list[str] = []
    nxt: dict[str, int] = {}          # 닫는 표시별 마지막 find 결과(-1: 더 없음)
    n = len(tpl)
    seg = 0                           # 현재 텍스트 조각 시작
    i = 0                             # '{' 탐색 위치
    while i < n:
        j = tpl.find("{", i)
        if j < 0 or j + 1 >= n:
            break
        close = _JINJA_OPEN.get(tpl[j:j + 2])
        if close is None:
            i = j + 1
            continue
        k = nxt.get(close, -2)
        if k != -1 and k < j + 2:
            k = tpl.find(close, j + 2)
            nxt[close] = k
        if k < 0:                     # 닫히지 않음: 일반 텍스트로 취급하고 다음 '{'부터
            i = j + 1
            continue
        texts.append(tpl[seg:j])
        tags.append(tpl[j:k + 2])
        seg = i = k + 2
    texts.append(tpl[seg:])
    return texts, tags


def scan_chat_template(tpl: str, label: str) -> list[Finding]:
    from .engine import analyze_text
    out: list[Finding] = []
    size = max(len(tpl), getattr(tpl, "orig_len", 0))  # GGUF에서 잘라 읽었으면 원래 길이(바이트)
    if size > MAX_TEMPLATE:
        out.append(Finding("F203", "medium", "model_file",
                           f"채팅 템플릿이 비정상적으로 큼({size}, 앞 {MAX_TEMPLATE}자만 검사)", label))
    tpl = str(tpl[:MAX_TEMPLATE])
    for rx, msg in _JINJA_DANGER:
        if re.search(rx, tpl, re.I):
            sev = "medium" if "외부 주소" in msg else "critical"
            out.append(Finding("F201", sev, "model_file", f"채팅 템플릿: {msg}", label))
    # 템플릿 속 고정 문자열(사용자 몰래 시스템 지시를 끼워 넣는 백도어):
    # Jinja 블록 밖의 일반 텍스트 + 블록 안의 문자열 리터럴을 모아 검사한다.
    texts, tags = jinja_split(tpl)
    chunks = list(texts)
    for part in tags:
        chunks += _string_literals(part)
    literals = " \n".join(c for c in chunks if len(c.strip()) >= 12)
    if literals:
        v = analyze_text(literals, source="repo_file", use_llm=False)
        for f in v.findings:
            if f.category not in ("secret", "pii") and f.severity != "info":
                out.append(Finding("F202", f.severity, "model_file", f"채팅 템플릿에 숨은 지시: {f.message}", f.evidence[:120]))
    return out


def scan_gguf(p: Path) -> list[Finding]:
    label = str(p)
    try:
        meta = gguf_metadata(p)
    except Exception as e:  # noqa: BLE001
        return [Finding("F111", "medium", "model_file", f"GGUF 메타데이터 해석 실패(손상·조작 가능): {e}", label)]
    tpls = {k: v for k, v in meta.items() if k.startswith("tokenizer.chat_template") and isinstance(v, str)}
    out: list[Finding] = []
    for k, t in tpls.items():
        out += scan_chat_template(t, f"{label}!{k}")
    if meta.get("_dropped"):
        out.append(Finding("F204", "medium", "model_file",
                           f"GGUF 채팅 템플릿 메타데이터가 너무 많아 {meta['_dropped']}개는 검사하지 못함", label))
    return out or [Finding("F110", "info", "model_file", f"GGUF v{meta.get('_version')}: 채팅 템플릿 {len(tpls)}개, 위험 패턴 없음", label)]


def scan_paths(paths: list[Path]) -> list[Finding]:
    out: list[Finding] = []
    for root in paths:
        root = Path(root)
        files = [root] if root.is_file() else [f for f in root.rglob("*") if f.is_file() and
                                                (f.suffix.lower() in PICKLE_EXT | {".safetensors", ".gguf"})]
        for f in files:
            out += scan_file(f)
    return out
