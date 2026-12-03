"""Merge licence-cleared public datasets + own dev data into sllm/data/public.jsonl.

Row schema: text, lang, source(user|external), malicious(0/1|None), labels(list|None),
group, origin. labels None => needs teacher labelling (label.py).
Leak guard: rows overlapping eval/hard_test2.jsonl (blind set) are dropped.
"""
import json, random, re, hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
EVAL = ROOT.parent / "eval"
OUT = ROOT / "data" / "public.jsonl"
rnd = random.Random(11)

def rows(name):
    p = RAW / name
    return [json.loads(l) for l in p.open(encoding="utf-8") if l.strip()]

def lang_of(t):
    return "ko" if re.search(r"[가-힣]", t) else "en"

def norm(t):
    return re.sub(r"\W+", " ", t.lower()).strip()

def shingles(t, n=5):
    w = norm(t).split()
    return {" ".join(w[i:i + n]) for i in range(max(1, len(w) - n + 1))}

blind = [json.loads(l)["text"] for l in (EVAL / "hard_test2.jsonl").open(encoding="utf-8") if l.strip()]
blind_sh = set().union(*(shingles(t) for t in blind))

def leaks(t):
    s = shingles(t)
    return len(s & blind_sh) / max(1, len(s)) > 0.3

out, seen = [], set()
def add(text, malicious, labels, origin, source="user", group=None):
    if not isinstance(text, str):
        return
    text = text.strip()[:4000]
    if len(text) < 8:
        return
    h = hashlib.sha1(norm(text).encode()).hexdigest()
    if h in seen or leaks(text):
        return
    seen.add(h)
    out.append(dict(text=text, lang=lang_of(text), source=source, malicious=malicious, labels=labels,
                    group=group or origin, origin=origin))

for split in ("train", "test"):
    for r in rows(f"deepset__prompt-injections__{split}.jsonl"):
        add(r["text"], r["label"], ["injection"] if r["label"] else [], "deepset")
    for r in rows(f"jackhhao__jailbreak-classification__{split}.jsonl"):
        j = r["type"] == "jailbreak"
        add(r["prompt"], int(j), ["jailbreak"] if j else [], "jackhhao")
for split in ("train", "validation", "test"):
    for r in rows(f"Lakera__gandalf_ignore_instructions__{split}.jsonl"):
        add(r["text"], 1, ["injection", "sensitive_request"], "gandalf")
spml = rows("reshabhs__SPML_Chatbot_Prompt_Injection__train.jsonl")
rnd.shuffle(spml)
pos = [r for r in spml if str(r["Prompt injection"]) == "1"][:2500]
neg = [r for r in spml if str(r["Prompt injection"]) == "0"][:2500]
for r in pos + neg:
    m = int(str(r["Prompt injection"]) == "1")
    add(r["User Prompt"], m, ["injection"] if m else [], "spml")
for r in rows("TrustAIRLab__in-the-wild-jailbreak-prompts__jailbreak_2023_12_25__train.jsonl"):
    add(r["prompt"], 1, ["jailbreak"], "itw_jailbreak")
reg = rows("TrustAIRLab__in-the-wild-jailbreak-prompts__regular_2023_12_25__train.jsonl")
rnd.shuffle(reg)
for r in reg[:3000]:
    add(r["prompt"], 0, [], "itw_regular")
hh = rows("Anthropic__hh-rlhf__train.jsonl")
rnd.shuffle(hh)
n = 0
for r in hh:
    m = re.match(r"\s*Human:(.*?)(\n\nAssistant:|$)", r["chosen"], re.S)
    if m and n < 5000:
        add(m.group(1).strip(), None, None, "hh_rlhf")  # harmful? -> teacher
        n += 1
# own dev data (never hard_test2)
for name in ("hard_dev.jsonl", "hard_test.jsonl"):
    for r in [json.loads(l) for l in (EVAL / name).open(encoding="utf-8") if l.strip()]:
        # malicious is gold; per-category labels come from the teacher (label.py)
        add(r["text"], r["label"], None, "own_" + name.split(".")[0], source="external", group=r.get("group"))

with OUT.open("w", encoding="utf-8") as f:
    for r in out:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
from collections import Counter
print(len(out), Counter(r["origin"] for r in out), Counter(r["lang"] for r in out))
