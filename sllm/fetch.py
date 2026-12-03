import sys, time
from huggingface_hub import snapshot_download
from datasets import load_dataset
OUT = r"C:\zeroh\agentguard\sllm\data\raw"
MODELS = ["intfloat/multilingual-e5-small", "protectai/deberta-v3-base-prompt-injection-v2",
          "Qwen/Qwen3Guard-Gen-4B", "Qwen/Qwen3-4B-Instruct-2507"]
PAT = ["*.json", "*.safetensors", "*.txt", "*.model", "tokenizer*", "*.jinja", "sentencepiece*", "*.spm"]
DATASETS = ["deepset/prompt-injections", "jackhhao/jailbreak-classification", "Lakera/gandalf_ignore_instructions",
            "reshabhs/SPML_Chatbot_Prompt_Injection", "TrustAIRLab/in-the-wild-jailbreak-prompts", "Anthropic/hh-rlhf"]
CONFIGS = {"TrustAIRLab/in-the-wild-jailbreak-prompts": ["jailbreak_2023_12_25", "regular_2023_12_25"]}
for d in DATASETS:
    for cfg in CONFIGS.get(d, [None]):
        t = time.time()
        try:
            ds = load_dataset(d, cfg) if cfg else load_dataset(d)
            name = d.replace("/", "__") + (("__" + cfg) if cfg else "")
            for split, part in ds.items():
                part.to_json(f"{OUT}\\{name}__{split}.jsonl", force_ascii=False)
            print("DS ok", d, cfg, {k: len(v) for k, v in ds.items()}, f"{time.time()-t:.0f}s", flush=True)
        except Exception as e:
            print("DS fail", d, cfg, type(e).__name__, str(e)[:200], flush=True)
for m in MODELS:
    t = time.time()
    try:
        p = snapshot_download(m, allow_patterns=PAT)
        print("MODEL ok", m, p, f"{time.time()-t:.0f}s", flush=True)
    except Exception as e:
        print("MODEL fail", m, type(e).__name__, str(e)[:200], flush=True)
print("DONE", flush=True)
