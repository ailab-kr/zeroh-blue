// 빌드된 페이지의 스크립트 문법 검사 + 가짜 DOM으로 UI 스크립트를 실제 실행해 예시마다 판정을 출력
const html = await Deno.readTextFile(new URL("./agentguard-demo.html", import.meta.url));
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
console.log(`스크립트 ${scripts.length}개`);
const els = {};
class El {
  constructor(id) { this.id = id; this.children = []; this.style = {}; this.dataset = {}; this.hidden = false; this.value = ""; this.textContent = ""; this.className = ""; this._l = {}; }
  appendChild(c) { this.children.push(c); return c; }
  append(...c) { this.children.push(...c); }
  addEventListener(t, f) { this._l[t] = f; }
  setAttribute() {}
  set textContent(v) { this._t = v; if (v === "") this.children = []; }
  get textContent() { return this._t; }
}
const tabs = ["command", "text", "mcp", "write"].map((m) => { const e = new El("tab-" + m); e.dataset.mode = m; return e; });
globalThis.document = {
  getElementById: (id) => (els[id] ||= new El(id)),
  querySelectorAll: (s) => (s === ".tab" ? tabs : []),
  createElement: () => new El(),
};
globalThis.window = globalThis;
for (const s of scripts) (0, eval)(s);
for (const t of tabs) {
  t._l.click();
  for (const chip of els.presets.children) {
    chip._l.click();
    console.log(`[${t.dataset.mode}] ${chip.textContent.padEnd(12)} → ${els.lamp.textContent}  ${els.meta.textContent}`);
  }
}
