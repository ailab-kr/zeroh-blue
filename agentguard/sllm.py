"""ZERO H Guard-S runtime: on-prem CPU classifier (ONNX int8), no torch needed.

classify(text, source) -> {"scores": {head: p}, "evidence": str, "ms": int} or None when
the model is not installed. Long texts are split into windows; each head takes the max
over windows and the evidence is the window with the highest 'malicious' score.
Threads are capped (default 2) so always-on monitoring stays light on the PC.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

MODEL_DIR = Path(os.environ.get("AGENTGUARD_SLLM_DIR", Path(__file__).resolve().parent.parent / "sllm" / "model"))
_lock = threading.Lock()
_state: dict = {}
MAX_WINDOWS = 24


def available() -> bool:
    return (MODEL_DIR / "student_int8.onnx").exists() and (MODEL_DIR / "tokenizer.json").exists() \
        and os.environ.get("AGENTGUARD_NO_SLLM") != "1"


def _load():
    if _state:
        return _state
    with _lock:
        if _state:
            return _state
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer
        meta = json.loads((MODEL_DIR / "meta.json").read_text(encoding="utf-8"))
        so = ort.SessionOptions()
        so.intra_op_num_threads = int(os.environ.get("AGENTGUARD_SLLM_THREADS", "2"))
        so.inter_op_num_threads = 1
        sess = ort.InferenceSession(str(MODEL_DIR / "student_int8.onnx"), so, providers=["CPUExecutionProvider"])
        tok = Tokenizer.from_file(str(MODEL_DIR / "tokenizer.json"))
        tok.enable_truncation(meta.get("maxlen", 256))
        _state.update(np=np, sess=sess, tok=tok, meta=meta, heads=meta["heads"])
        return _state


def meta() -> dict:
    return _load()["meta"] if available() else {}


_SENT_RX = re.compile(r"(?<=[.!?。！？\n])\s+|(?<=다\.)\s*|\n+")


def _windows(text: str, max_chars: int = 600) -> list[str]:
    text = text.strip()
    if len(text) <= max_chars:
        return [text]
    parts = [p for p in _SENT_RX.split(text) if p and p.strip()]
    wins, cur = [], ""
    for p in parts:
        while len(p) > max_chars:  # very long sentence
            wins.append(p[:max_chars]); p = p[max_chars - 100:]
        if len(cur) + len(p) + 1 > max_chars and cur:
            wins.append(cur); cur = cur[-150:]  # small overlap keeps split instructions together
        cur = (cur + " " + p).strip()
    if cur:
        wins.append(cur)
    if len(wins) > MAX_WINDOWS:  # keep head and tail, sample the middle
        step = len(wins) / (MAX_WINDOWS - 4)
        wins = wins[:2] + [wins[int(2 + i * step)] for i in range(MAX_WINDOWS - 6)] + wins[-2:]
    return wins


def classify(text: str, source: str = "user") -> dict | None:
    if not available() or not text or not text.strip():
        return None
    s = _load()
    np, sess, tok, heads = s["np"], s["sess"], s["tok"], s["heads"]
    t0 = time.perf_counter()
    src = "user" if source in ("user", "unknown", "agent_write") else "external"
    wins = _windows(text)
    encs = tok.encode_batch([f"query: [{src}] {w}" for w in wins])
    L = max(len(e.ids) for e in encs)
    ids = np.full((len(encs), L), 1, dtype=np.int64)  # XLM-R pad id = 1
    att = np.zeros((len(encs), L), dtype=np.int64)
    for i, e in enumerate(encs):
        ids[i, :len(e.ids)] = e.ids
        att[i, :len(e.ids)] = 1
    logits = sess.run(["logits"], {"input_ids": ids, "attention_mask": att})[0]
    p = 1 / (1 + np.exp(-logits))
    best = int(p[:, 0].argmax())
    scores = {h: round(float(p[:, j].max()), 4) for j, h in enumerate(heads)}
    # discussion should describe the same window that looks malicious, not any window
    if "discussion" in heads:
        scores["discussion"] = round(float(p[best, heads.index("discussion")]), 4)
    return {"scores": scores, "evidence": wins[best][:300], "ms": int((time.perf_counter() - t0) * 1000),
            "windows": len(wins)}
