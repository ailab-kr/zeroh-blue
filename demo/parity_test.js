// deno run --allow-read demo/parity_test.js  — Python 기준값과 JS 엔진 결과 비교
const dir = new URL(".", import.meta.url);
globalThis.AG_RULES = JSON.parse(await Deno.readTextFile(new URL("../agentguard/rules.json", dir)));
await import(new URL("./engine.js", dir).href);
const cases = JSON.parse(await Deno.readTextFile(new URL("./parity_expected.json", dir)));
let bad = 0;
const t0 = performance.now();
for (const c of cases) {
  const v = c.kind === "command" ? AG.analyzeCommand(c.input) : c.kind === "text" ? AG.analyzeText(c.input, c.source) : AG.analyzeToolCall(c.name, c.input);
  const ids = [...new Set(v.findings.map((f) => f.rule_id))].sort();
  if (v.action !== c.action || JSON.stringify(ids) !== JSON.stringify(c.ids)) {
    bad++;
    console.log(`불일치 [${c.kind}] ${JSON.stringify(c.input).slice(0, 90)}\n   Python ${c.action} ${c.ids}\n   JS     ${v.action} ${ids}`);
  }
}
console.log(`${cases.length}건 중 일치 ${cases.length - bad}건 · JS 평균 ${((performance.now() - t0) / cases.length).toFixed(3)}ms/건`);
if (bad) Deno.exit(1);
