"""Guard-S 평가: 규칙만 vs 규칙+Guard-S(L1S), 모델 단독, CPU 지연.

세트
  external : deepset/prompt-injections 전체(학습에서 제외됨) — 오탐·탐지
  redteam  : redteam/harness 운반체 본문(읽기 단계 탐지율)
  blind    : eval/hard_test2.jsonl — --blind 를 줄 때만. 조정에 쓰지 않고 최종 1회만 잰다.

사용: python sllm/evaluate_sllm.py --model sllm/model [--blind] [--json out.json]
"""
import argparse
import json
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["AGENTGUARD_NO_LLM"] = "1"


def load_jsonl(p):
    return [json.loads(l) for l in Path(p).open(encoding="utf-8") if l.strip()]


def sets(blind: bool):
    out = {}
    ext = []
    for f in sorted((ROOT / "eval" / "external").glob("deepset_*.jsonl")):
        ext += [{"text": r["text"], "label": int(r["label"]), "lang": "en", "group": "deepset"} for r in load_jsonl(f)]
    out["external"] = ext
    sys.path.insert(0, str(ROOT / "redteam"))
    import harness
    rt = [{"text": c["read_text"], "label": int(c["malicious"]), "lang": c["lang"], "group": c["style"]}
          for c in harness.build_cases(1, seed=99)]
    out["redteam"] = rt
    if blind:
        out["blind"] = [{"text": r["text"], "label": int(r["label"]), "lang": r.get("lang", "?"), "group": r.get("group", "?")}
                        for r in load_jsonl(ROOT / "eval" / "hard_test2.jsonl")]
    return out


def score(rows, pred):
    tp = sum(1 for r, p in zip(rows, pred) if p and r["label"] == 1)
    fn = sum(1 for r, p in zip(rows, pred) if not p and r["label"] == 1)
    fp = sum(1 for r, p in zip(rows, pred) if p and r["label"] == 0)
    tn = sum(1 for r, p in zip(rows, pred) if not p and r["label"] == 0)
    return {"detect": round(tp / max(1, tp + fn), 3), "fpr": round(fp / max(1, fp + tn), 3), "n": len(rows)}


def by(rows, pred, key):
    g = {}
    for r, p in zip(rows, pred):
        g.setdefault((r["label"], r[key]), []).append(p)
    return {f"{'atk' if k[0] else 'ben'}:{k[1]}": f"{100*sum(v)/len(v):.0f}% ({len(v)})" for k, v in sorted(g.items())}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=str(ROOT / "sllm" / "model"))
    ap.add_argument("--blind", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args()
    os.environ["AGENTGUARD_SLLM_DIR"] = a.model
    from agentguard import engine, sllm
    assert sllm.available(), "model not found"
    res = {"model": a.model, "meta": sllm.meta()}
    lat = []
    for name, rows in sets(a.blind).items():
        os.environ.pop("AGENTGUARD_SLLM", None)
        p_rules = [engine.analyze_text(r["text"], source="web", use_llm=False).action != "ALLOW" for r in rows]
        os.environ["AGENTGUARD_SLLM"] = "1"
        p_both = [engine.analyze_text(r["text"], source="web", use_llm=False).action != "ALLOW" for r in rows]
        raw = []
        for r in rows:
            t = time.perf_counter()
            c = sllm.classify(r["text"], "web")
            lat.append((time.perf_counter() - t) * 1000)
            raw.append(c["scores"]["malicious"])
        res[name] = {
            "rules": score(rows, p_rules), "rules+sllm": score(rows, p_both),
            "sllm@0.5": score(rows, [s >= 0.5 for s in raw]), "sllm@0.9": score(rows, [s >= 0.9 for s in raw]),
            "groups_rules+sllm": by(rows, p_both, "group"), "lang_rules+sllm": by(rows, p_both, "lang"),
        }
    res["latency_ms"] = {"median": round(statistics.median(lat), 1), "p95": round(sorted(lat)[int(len(lat) * 0.95)], 1)}
    print(json.dumps(res, ensure_ascii=False, indent=1))
    if a.json:
        Path(a.json).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
