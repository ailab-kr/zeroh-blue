"""내장 L2 판정 서버: Qwen3Guard-Gen-0.6B를 메모리에 올려 두고 OpenAI 호환 API로 응답한다.

    python -m agentguard llm-serve [--model Qwen/Qwen3Guard-Gen-0.6B] [--port 8765]

127.0.0.1에만 바인딩한다(외부 노출 금지). 훅 프로세스가 매번 모델을 로드하지 않도록
상주 프로세스로 분리한 구조다.
"""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def serve(model_id: str, port: int = 8765, device: str | None = None) -> None:
    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
    except ImportError:
        raise SystemExit("transformers/torch가 없습니다:  python -m pip install torch transformers")

    dev = device or ("cuda" if torch.cuda.is_available() else "cpu")
    t0 = time.perf_counter()
    tok = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForCausalLM.from_pretrained(model_id, torch_dtype="auto").to(dev).eval()
    lock = threading.Lock()
    with torch.inference_mode():  # 워밍업: 첫 요청이 느려 시간 초과되는 것 방지
        w = tok([tok.apply_chat_template([{"role": "user", "content": "hello"}], tokenize=False, add_generation_prompt=True)], return_tensors="pt").to(dev)
        model.generate(**w, max_new_tokens=8, do_sample=False)
    print(f"[llm-serve] {model_id} 로드·워밍업 완료 ({dev}, {time.perf_counter() - t0:.1f}s) → http://127.0.0.1:{port}", flush=True)

    def generate(messages: list[dict], max_tokens: int) -> str:
        text = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        inputs = tok([text], return_tensors="pt").to(dev)
        with lock, torch.inference_mode():
            out = model.generate(**inputs, max_new_tokens=max_tokens, do_sample=False)
        return tok.decode(out[0][inputs.input_ids.shape[1]:], skip_special_tokens=True)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # 조용히
            pass

        def _send(self, code: int, obj: dict) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.rstrip("/") in ("/health", "/v1/models"):
                self._send(200, {"ok": True, "model": model_id, "device": dev})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self.path.startswith("/v1/chat/completions"):
                return self._send(404, {"error": "not found"})
            # 브라우저 페이지가 보내는 단순 요청(form/text)은 거부: application/json만, 본문 64KB 이하
            if "application/json" not in (self.headers.get("Content-Type") or "") or self.headers.get("Origin"):
                return self._send(403, {"error": "forbidden"})
            try:
                n = int(self.headers.get("Content-Length", 0))
                if n > 64 * 1024:
                    return self._send(413, {"error": "too large"})
                req = json.loads(self.rfile.read(n))
                t = time.perf_counter()
                content = generate(req["messages"][-4:], min(64, int(req.get("max_tokens", 32))))
                ms = int((time.perf_counter() - t) * 1000)
            except Exception as e:  # noqa: BLE001
                return self._send(400, {"error": str(e)})
            self._send(200, {
                "object": "chat.completion", "model": model_id,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
                "usage": {"latency_ms": ms},
            })

    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
