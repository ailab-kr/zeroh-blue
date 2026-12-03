"""사람이 터미널 앞에 있는지 확인: 실제 콘솔 + 화면에 나온 숫자를 콘솔 키보드로 다시 입력.

같은 사용자 권한의 프로그램이 파일을 직접 고치는 것까지 막지는 못한다(그것은 파일 보호 규칙의 몫).
"""
from __future__ import annotations

import os
import secrets
import sys


def console() -> bool:
    if os.environ.get("CLAUDECODE"):
        return False  # 에이전트가 연 셸
    try:
        if os.name != "nt":
            return os.isatty(0) and os.isatty(1)
        import ctypes
        import msvcrt
        k = ctypes.windll.kernel32
        k.GetStdHandle.restype = ctypes.c_void_p
        mode = ctypes.c_ulong()
        for fd in (0, 1):  # NUL은 isatty가 참이지만 콘솔 모드가 없다
            h = msvcrt.get_osfhandle(fd)
            if k.GetFileType(ctypes.c_void_p(h)) != 2 or not k.GetConsoleMode(ctypes.c_void_p(h), ctypes.byref(mode)):
                return False
        return True
    except (OSError, ValueError, AttributeError, ImportError):
        return False


def confirm(what: str) -> bool:
    if not console():
        return False
    code = f"{secrets.randbelow(9000) + 1000}"
    try:
        o, i = ("CONOUT$", "CONIN$") if os.name == "nt" else ("/dev/tty", "/dev/tty")
        with open(o, "w", encoding="utf-8", errors="replace") as w, open(i, encoding="utf-8", errors="replace") as r:
            w.write(f"{what}: 계속하려면 {code} 을(를) 입력하세요> ")
            w.flush()
            return r.readline().strip() == code
    except OSError:
        return False
