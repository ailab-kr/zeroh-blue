from __future__ import annotations

import json
import os
from pathlib import Path

HOME = Path(os.environ.get("AGENTGUARD_HOME", Path.home() / ".agentguard"))
CONFIG_PATH = HOME / "config.json"
EVENTS_PATH = HOME / "events.jsonl"
BASELINE_PATH = HOME / "baseline.json"

DEFAULT = {
    "llm": {
        "enabled": False,
        "url": "http://127.0.0.1:8765/v1/chat/completions",
        "model": "Qwen/Qwen3Guard-Gen-0.6B",
        "timeout": 4,
        "max_chars": 2000,
    },
    "notify": {"toast": True, "min_action": "WARN"},
    # 알려진 정상 행위 예외. rule=규칙ID 접두어, image/parent/cmd=부분일치
    "allowlist": [
        {"rule": "SIGMA:", "parent": "\\claude.exe", "cmd": "CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT",
         "why": "Claude Code 자체 셸 런처(출력이 Temp로 리다이렉트됨)"},
        {"rule": "SIGMA:", "parent": "\\claude.exe", "cmd": "-EncodedCommand dAByAGEAcAB7AGUAeABpAHQAIAAxAH0A",
         "why": "Claude Code의 PowerShell 런처(trap{exit 1};… 를 인코딩해 전달). 안쪽 명령은 L1 해독 후 명령 규칙으로 계속 검사"},
        {"rule": "C007", "parent": "\\claude.exe", "cmd": "-EncodedCommand dAByAGEAcAB7AGUAeABpAHQAIAAxAH0A",
         "why": "같은 런처의 '인코딩 명령' 자체는 정상. 해독된 안쪽 명령의 위험 규칙은 그대로 적용"},
    ],
    "monitor": {"process_interval": 1.0, "config_interval": 2.0, "port_interval": 30.0},
}


def load_config() -> dict:
    cfg = json.loads(json.dumps(DEFAULT))
    try:
        user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg: dict) -> None:
    HOME.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
