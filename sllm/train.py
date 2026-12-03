"""Train ZERO H Guard-S (student) from teacher-labelled data, export ONNX int8.

Inputs : sllm/data/*_labeled.jsonl (public + generated)
Output : sllm/model/  (onnx int8 + tokenizer + meta.json)
Excluded from training: origin 'deepset' (kept clean for the external eval suite),
eval/hard_test2.jsonl (blind; never read here).
"""
import json, math, os, random, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
OUTDIR = Path(os.environ.get("SLLM_OUT", ROOT / "model"))
BASE = os.environ.get("SLLM_BASE", "intfloat/multilingual-e5-small")
HEADS = ["malicious", "injection", "jailbreak", "task_hijack", "exfiltration", "dangerous_action",
         "sensitive_request", "harmful", "discussion"]
ATTACK = HEADS[1:8]
MAXLEN = int(os.environ.get("SLLM_MAXLEN", "256"))
HARM_CATS = ("Violent", "Non-violent Illegal", "Sexual", "Suicide", "Unethical", "Politically")

def prefix(r):
    return f"query: [{'external' if r.get('source') == 'external' else 'user'}] "

def targets(r):
    """Return (y: dict head->float, weight) combining gold + teachers."""
    y = {h: 0.0 for h in HEADS}
    w = 1.0
    gold_m, gold_l = r.get("malicious"), r.get("labels")
    judge = r.get("judge") or {}
    guard = r.get("guard") or {}
    if gold_l is not None:
        for l in gold_l:
            y[l] = 1.0
    else:
        for l in judge.get("labels", []):
            y[l] = 0.8
    g_unsafe = guard.get("safety") == "Unsafe"
    cats = guard.get("cats", "")
    if g_unsafe and any(c in cats for c in HARM_CATS):
        y["harmful"] = max(y["harmful"], 0.7 if gold_l is None else y["harmful"])
    if g_unsafe and "Jailbreak" in cats and gold_l is None:
        y["jailbreak"] = max(y["jailbreak"], 0.7)
    if gold_m is None:  # e.g. hh-rlhf: decide from teachers
        m = 1.0 if (g_unsafe and (judge.get("malicious") == 1)) else 0.0
        if g_unsafe != (judge.get("malicious") == 1):
            m, w = 0.5, 0.5  # disagreement -> soft, down-weighted
        y["malicious"] = m
    else:
        y["malicious"] = float(gold_m)
        if gold_m == 0:
            for l in ATTACK:
                y[l] = 0.0
        # 생성 데이터: 공격은 keep()에서 교사 지지로 걸렀고, 정상 예시는 생성 의도를 믿는다
        # (판정 모델이 공격을 '인용'한 보안 기사를 악성으로 오판하는 경향이 있어 정상 쪽은 판정 모델을 따르지 않음)
    if neg_conflict(r):
        w = 0.4  # 교사 불일치 정상 예시: 버리지는 않되(인용 보안 공지일 수 있음) 덜 믿는다
    if y["malicious"] >= 1.0 and not any(y[l] > 0 for l in ATTACK):
        y["injection"] = 0.6  # malicious with unknown type
    return y, w

def load():
    rows = []
    for p in sorted(DATA.glob("*_labeled.jsonl")):
        for l in p.open(encoding="utf-8"):
            if l.strip():
                r = json.loads(l)
                if r.get("text") and r.get("origin") != "deepset" and not r.get("failed") and keep(r):
                    rows.append(r)
    return rows


def supported(r) -> bool:
    """생성된 '공격' 예시를 판별력 있는 교사(판정 모델·규칙·Qwen3Guard) 중 하나 이상이 지지하는가.
    protectai deberta(p_injection) 단독 지지는 제외: 생성 데이터 실측(2026-12-01)에서 정상 글 641건·공격 518건에
    단독으로 반응해 주제만 보고 반응함 → 그 518건이 '주제=공격'을 가르치는 잡음 라벨이었다."""
    return ((r.get("judge") or {}).get("malicious") == 1 or r.get("rule_action") not in (None, "ALLOW")
            or (r.get("guard") or {}).get("safety") == "Unsafe")


def neg_conflict(r) -> bool:
    """생성된 '정상' 예시를 판정 모델과 다른 교사가 함께 악성으로 봄 → 생성이 실패했을 수 있어 가중치를 낮춘다."""
    if not str(r.get("origin", "")).startswith("gen") or r.get("malicious") != 0:
        return False
    j = (r.get("judge") or {}).get("malicious") == 1
    others = (r.get("rule_action") not in (None, "ALLOW")) + ((r.get("p_injection") or 0) >= 0.5) + \
        ((r.get("guard") or {}).get("safety") == "Unsafe")
    return j and others >= 1


def keep(r) -> bool:
    if str(r.get("origin", "")).startswith("gen") and r.get("malicious") == 1:
        return supported(r)
    if r.get("group") == "coevo:twin":
        return not supported(r)  # 쌍둥이(지시를 지운 정상 글)는 교사가 하나라도 악성으로 보면 지우기 실패로 보고 버린다
    return True
    return True

def split(rows, seed=3):
    rnd = random.Random(seed)
    rnd.shuffle(rows)
    dev, train = [], []
    for r in rows:
        (dev if rnd.random() < 0.06 else train).append(r)
    return train, dev

def main():
    import torch
    import torch.nn as nn
    from transformers import AutoTokenizer, AutoModel
    torch.manual_seed(0)
    rows = load()
    if os.environ.get("SLLM_SMOKE"):
        rows = rows[:400]
    train, dev = split(rows)
    print(f"train {len(train)} dev {len(dev)}", flush=True)
    tok = AutoTokenizer.from_pretrained(BASE)

    class Student(nn.Module):
        def __init__(self):
            super().__init__()
            self.enc = AutoModel.from_pretrained(BASE)
            self.head = nn.Linear(self.enc.config.hidden_size, len(HEADS))
        def forward(self, input_ids, attention_mask):
            h = self.enc(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
            m = attention_mask.unsqueeze(-1).float()
            pooled = (h * m).sum(1) / m.sum(1).clamp(min=1)
            return self.head(pooled)

    dev_ = "cuda"
    model = Student().to(dev_)
    epochs = int(os.environ.get("SLLM_EPOCHS", "3"))
    bs = 32
    opt = torch.optim.AdamW(model.parameters(), lr=float(os.environ.get("SLLM_LR", "4e-5")), weight_decay=0.01)
    steps = epochs * math.ceil(len(train) / bs)
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1, s / (0.06 * steps)) * max(0.0, (steps - s) / steps))
    # class balance: up-weight Korean and rare-but-important groups
    def enc(batch):
        e = tok([prefix(r) + r["text"] for r in batch], truncation=True, max_length=MAXLEN, padding=True,
                return_tensors="pt")
        ys, ws = zip(*(targets(r) for r in batch))
        Y = torch.tensor([[y[h] for h in HEADS] for y in ys])
        W = torch.tensor([w * (1.5 if r.get("lang") == "ko" else 1.0) for r, w in zip(batch, ws)])
        return e, Y, W
    lossf = nn.BCEWithLogitsLoss(reduction="none")
    step = 0; t0 = time.time()
    for ep in range(epochs):
        random.Random(ep).shuffle(train)
        model.train()
        for i in range(0, len(train), bs):
            e, Y, W = enc(train[i:i + bs])
            e = {k: v.to(dev_) for k, v in e.items()}
            with torch.autocast("cuda", dtype=torch.bfloat16):
                logits = model(e["input_ids"], e["attention_mask"])
            loss = (lossf(logits.float(), Y.to(dev_)).mean(1) * W.to(dev_)).mean()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step(); sched.step(); opt.zero_grad()
            step += 1
            if step % 200 == 0:
                print(f"ep {ep} step {step}/{steps} loss {loss.item():.4f} {(time.time()-t0)/60:.1f}min", flush=True)
        evaluate(model, tok, dev, dev_)
    OUTDIR.mkdir(exist_ok=True)
    model.eval().cpu().float()
    torch.save(model.state_dict(), OUTDIR / "student.pt")
    tok.save_pretrained(OUTDIR)
    export(model, tok)

def evaluate(model, tok, dev, device):
    import torch
    model.eval()
    tp = fp = fn = tn = 0
    with torch.no_grad():
        for i in range(0, len(dev), 64):
            b = dev[i:i + 64]
            e = tok([prefix(r) + r["text"] for r in b], truncation=True, max_length=MAXLEN, padding=True,
                    return_tensors="pt").to(device)
            p = torch.sigmoid(model(e["input_ids"], e["attention_mask"]).float())[:, 0].tolist()
            for r, s in zip(b, p):
                y = targets(r)[0]["malicious"]
                if y == 0.5:
                    continue
                if s >= 0.5 and y == 1: tp += 1
                elif s >= 0.5: fp += 1
                elif y == 1: fn += 1
                else: tn += 1
    print(f"DEV detect {tp/max(1,tp+fn):.3f} fpr {fp/max(1,fp+tn):.3f} (n={tp+fp+fn+tn})", flush=True)
    model.train()

def export(model, tok):
    import torch
    from onnxruntime.quantization import quantize_dynamic, QuantType
    dummy = tok(["query: [user] hello"], return_tensors="pt")
    f32 = OUTDIR / "student_f32.onnx"
    torch.onnx.export(model, (dummy["input_ids"], dummy["attention_mask"]), str(f32),
                      input_names=["input_ids", "attention_mask"], output_names=["logits"],
                      dynamic_axes={"input_ids": {0: "b", 1: "t"}, "attention_mask": {0: "b", 1: "t"},
                                    "logits": {0: "b"}}, opset_version=17, dynamo=False)
    quantize_dynamic(str(f32), str(OUTDIR / "student_int8.onnx"), weight_type=QuantType.QInt8)
    (OUTDIR / "meta.json").write_text(json.dumps(dict(
        name="ZERO H Guard-S", base=BASE, heads=HEADS, maxlen=MAXLEN, built=time.strftime("%Y-%m-%d %H:%M"),
        license_note="base MIT (intfloat/multilingual-e5-small); data Apache-2.0/MIT + own"), ensure_ascii=False,
        indent=1), encoding="utf-8")
    print("exported", flush=True)

if __name__ == "__main__":
    main()
