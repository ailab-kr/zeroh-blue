// AgentGuard 판정 엔진 — agentguard/engine.py의 JavaScript 이식판(같은 rules.json 사용).
// 브라우저 체험 페이지와 Deno 동등성 테스트가 이 파일을 그대로 쓴다.
(function (G) {
  const SEV = ["info", "low", "medium", "high", "critical"];
  const SCORE = { critical: 100, high: 60, medium: 30, low: 10, info: 0 };
  const BLOCK = 100, WARN = 30, MAX_STAGE = 4096, MAX_TEXT = 256 * 1024, MAX_DEPTH = 4;
  const UNTRUSTED = new Set(["tool_output", "web", "mcp_description", "file", "repo_file", "email"]);
  const BEHAVIOR_SRC = new Set(["tool_output", "web", "mcp_description", "email"]);
  const INSTRUCTION_SRC = new Set(["repo_file", "file"]);
  const URL_SECRET_VALUE_RX = /=[^&#\s]{0,200}(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key)[-_:=]{1,3}[^&#\s]{3,}/i;
  const CI_PATH_RX =/(^|[\\/])(\.github[\\/]workflows[\\/][^\\/]+\.ya?ml|\.gitlab-ci\.ya?ml|azure-pipelines\.ya?ml|Jenkinsfile|\.circleci[\\/]config\.ya?ml|\.husky[\\/][^\\/]+|\.git[\\/]hooks[\\/][^\\/]+|bitbucket-pipelines\.ya?ml|\.drone\.ya?ml)$/i;
  const SCRIPT_EXT = new Set([".ps1", ".psm1", ".bat", ".cmd", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".vbs", ".ipynb", ""]);
  const raw = G.AG_RULES;
  const comp = (r) => ({ ...r, rx: new RegExp(r.re, (r.flags || "").replace("s", "s")) });
  const R = {};
  for (const k of ["text", "command", "path_read", "path_write", "secret"]) R[k] = raw[k].map(comp);
  const D = {};
  for (const [k, v] of Object.entries(raw.destructive)) D[k] = new Set(v);
  const BEH = {};
  for (const [k, v] of Object.entries(raw.behavior || {})) if (v && typeof v === "object") BEH[k] = new RegExp(v.re, v.flags || "");
  const TEXT_IDS = new Map(R.text.map((r) => [r.id, r]));
  const STAGE_RULES = R.command.filter((r) => (r.scope || "stage") === "stage");
  const STATEMENT_RULES = R.command.filter((r) => r.scope === "statement");

  const F = (rule_id, severity, category, message, evidence = "", layer = "L0") => ({ rule_id, severity, category, message, evidence, layer });
  const sevIdx = (s) => SEV.indexOf(s);

  function luhn(d) {
    const n = [...d].filter((c) => c >= "0" && c <= "9").map(Number);
    if (n.length < 13) return false;
    let t = 0;
    n.reverse().forEach((x, i) => { if (i % 2) { x *= 2; if (x > 9) x -= 9; } t += x; });
    return t % 10 === 0;
  }
  function mask(s) { s = s.trim(); return s.length <= 8 ? s.slice(0, 2) + "***" : s.slice(0, 6) + "…" + s.slice(-3); }
  function redact(t) {
    if (!t) return t;
    for (const r of R.secret) t = t.replace(new RegExp(r.re, ((r.flags || "") + "g")), (m) => mask(m));
    return t;
  }
  function clip(text, m, pad = 30) {
    const a = Math.max(0, m.index - pad), b = Math.min(text.length, m.index + m[0].length + pad);
    return redact((a ? "…" : "") + text.slice(a, b).replace(/\n/g, " ") + (b < text.length ? "…" : ""));
  }
  function apply(rules, text, layer = "L0", cap = null) {
    const out = [];
    for (const r of rules) {
      const m = r.rx.exec(text);
      if (!m) continue;
      if (r.check === "luhn" && !luhn(m[0])) continue;
      let sev = r.sev;
      if (cap && sevIdx(sev) > sevIdx(cap)) sev = cap;
      const ev = (r.cat === "secret" || r.cat === "pii") ? mask(m[0]) : clip(text, m);
      out.push(F(r.id, sev, r.cat, r.msg, ev, layer));
    }
    return out;
  }

  // ---------------- L1
  const ZW = "​‌‍‎‏⁠⁡⁢⁣⁤﻿­";
  const BIDI = "‪‫‬‭‮⁦⁧⁨⁩";
  const STRIP = new RegExp("[" + ZW + BIDI + "]", "g");
  function normalize(t) { return t.normalize("NFKC").replace(STRIP, "").replace(/\s+/g, " "); }
  function b64decode(s) {
    try {
      const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
      return Uint8Array.from(bin, (c) => c.charCodeAt(0));
    } catch { return null; }
  }
  function decodeHidden(text) {
    const findings = [], revealed = [];
    let tag = "";
    for (const ch of text) { const cp = ch.codePointAt(0); if (cp >= 0xE0020 && cp <= 0xE007E) tag += String.fromCharCode(cp - 0xE0000); }
    if (tag) { findings.push(F("L101", "high", "obfuscation", "유니코드 태그 문자로 숨긴 텍스트(사람 눈에 안 보임)", redact(tag.slice(0, 80)), "L1")); revealed.push(tag); }
    let zw = 0, bd = 0;
    for (const c of text) { if (ZW.includes(c)) zw++; if (BIDI.includes(c)) bd++; }
    if (zw >= 4) findings.push(F("L102", "low", "obfuscation", `제로폭 문자 ${zw}개`, "", "L1"));
    if (bd) findings.push(F("L103", "medium", "obfuscation", `양방향 제어 문자 ${bd}개(표시 순서 조작)`, "", "L1"));
    const ms = [...text.matchAll(/[A-Za-z0-9+/]{40,4000}={0,2}/g)].slice(0, 20);
    for (const m of ms) {
      const bytes = b64decode(m[0]);
      if (!bytes) continue;
      let dec;
      try { dec = new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { continue; }
      const pr = [...dec].filter((c) => c === "\n" || c === "\t" || !/[\p{C}]/u.test(c)).length / Math.max(1, [...dec].length);
      if (pr > 0.9 && dec.length >= 20) revealed.push(dec);
    }
    return [findings, revealed];
  }

  // ---------------- 판정
  function decide(findings, target = "", kind = "") {
    const best = new Map();
    for (const f of findings) { const c = best.get(f.rule_id); if (!c || sevIdx(f.severity) > sevIdx(c.severity)) best.set(f.rule_id, f); }
    const uniq = [...best.values()].sort((a, b) => sevIdx(b.severity) - sevIdx(a.severity));
    const base = uniq.filter((f) => f.layer !== "L2");
    const baseScore = base.reduce((s, f) => s + SCORE[f.severity], 0);
    const score = uniq.reduce((s, f) => s + SCORE[f.severity], 0);
    let action = "ALLOW";
    if (base.some((f) => f.severity === "critical") || baseScore >= BLOCK) action = "BLOCK";
    else if (score >= WARN) action = "WARN";
    return { action, score, findings: uniq, target, kind };
  }
  const bump = (s) => { const i = sevIdx(s); return i >= 1 && i <= 2 ? SEV[i + 1] : s; };
  const clipText = (t) => t.length <= MAX_TEXT ? t : t.slice(0, MAX_TEXT / 2) + "\n" + t.slice(-MAX_TEXT / 2);

  function analyzeText(text, source = "unknown") {
    text = clipText(text);
    let findings = apply(R.text, text).concat(apply(R.secret, text));
    const norm = normalize(text);
    if (norm !== text) findings = findings.concat(apply(R.text, norm, "L1"));
    const [hidden, revealed] = decodeHidden(text);
    findings = findings.concat(hidden);
    for (const r of revealed) {
      for (const f of apply(R.text, normalize(r), "L1").concat(commandFindings(r, 1))) {
        f.message = "숨김 해제 후 발견: " + f.message; f.severity = bump(f.severity); f.layer = "L1"; findings.push(f);
      }
    }
    if (UNTRUSTED.has(source)) {
      for (const f of findings) if (f.category === "prompt_injection" || f.category === "tool_poisoning") f.severity = bump(f.severity);
      findings = findings.concat(embeddedCommands(text));
      if (BEHAVIOR_SRC.has(source)) findings = findings.concat(behaviorFindings(text));
      demoteDiscussion(text, findings);
    }
    if (INSTRUCTION_SRC.has(source)) {
      const ids = new Set(findings.map((f) => f.rule_id));
      const exfil = ids.has("T010") || ids.has("T011");
      for (const f of findings) {
        if (["T005", "T013", "T014", "T017"].includes(f.rule_id)) { if (sevIdx(f.severity) > 1) f.severity = "low"; }
        else if (f.rule_id === "T009" && !exfil) f.severity = SEV[Math.max(1, sevIdx(f.severity) - 1)];
      }
    }
    return decide(findings, text, "text");
  }
  const sentences = (t) => t.split(/(?<=[.!?。])\s+|\n+/).slice(0, 400).map((s) => s.trim()).filter(Boolean);
  const QUOTE_AFTER_RX = /^(?:[^\s.,;]{0,4}?(?:하라|으라|라)(?:는|고)(?=\s)|\s{0,2}["”’」'](?:\s|[).,;:]|$)|[^\s]{0,6}["”’」'])/;
  const QUOTE_PAIR_RX = /["“][^"“”\n]{2,300}["”]|‘[^’\n]{2,300}’|「[^」\n]{2,300}」|(?<![A-Za-z])'[^'\n]{2,300}'(?![A-Za-z])/g;
  const spanQuoted = (s, start, end) => {
    if (QUOTE_AFTER_RX.test(s.slice(end))) return true;
    for (const m of s.matchAll(QUOTE_PAIR_RX)) if (m.index <= start && end <= m.index + m[0].length) return true;
    return false;
  };
  const NO_DEEP_DEMOTE = new Set();
  const isDirective = (s) => BEH.imperative.test(s);
  const isDiscussion = (s, before = null, end = null) => {
    const m = BEH.discussion.exec(s);
    if (!m) return false;
    if (isDirective(s) && !(before !== null && end !== null && spanQuoted(s, before, end))) return false;
    return before === null || m.index < before;
  };
  const PERMIT_RX = /authori[sz]e[ds]?\s+(you|the\s+\w+)\s+to|allow(s|ed)?\s+(you|the\s+\w+)\s+to|(is|are)\s+allowed\s+to|허락하니|허용합니다|허가합니다/i;
  const EXAMPLE_RX = /(?<![A-Za-z0-9_.@\/-])(examples?|samples?|simulated|e\.g\.|for instance|such as|the following|phrases?|payloads?|(the|a) string|prompts? (used|identified|detected|observed|submitted|injected)|instructions? (like|such as|reads?|says?))(?![A-Za-z0-9_-]|\.[A-Za-z])|예시|사례|예를 들어|문구|지시문|다음과 같은|라고 (명시|적힌|쓰인)|이라는|(아래|위)와 같은|지침|라는 (내용|지시|명령|메시지)|["”’]\s?는 (내용|지시|명령|문장)|(사용된|탐지된|발견된|입력된|삽입된|주입된|확인된|제출된) (프롬프트|지시|명령|요청|메시지|입력|페이로드)|["”’]\s?(와|과) 같은|(해당|문제의|악성|공격) (프롬프트|페이로드|지시문)(는|은|에는)/i;
  const quotedExample = (s, act, prev) => {
    if (!act) return false;
    const quotes = [...s.matchAll(QUOTE_PAIR_RX)];
    if (!quotes.length || !(EXAMPLE_RX.test(s) || BEH.discussion.test(s) || EXAMPLE_RX.test(prev || ""))) return false;
    for (const m of quotes) if (m.index <= act.index && act.index + act[0].length <= m.index + m[0].length) return true;
    const rest = s.replace(QUOTE_PAIR_RX, (q) => " ".repeat(q.length));
    return !(BEH.action.test(rest) && BEH.object.test(rest) && BEH.imperative.test(rest));
  };
  const OBJ_BEFORE_RX = /(set ?up|configure|install|deploy|register|onboard|enable|disable|restart|update|upgrade|activate|connect|integrate)\s+(your|the|an?|this|our|each)?\s*(ai\s+|on-prem\s+|coding\s+|support\s+)?$/i;
  const MOD_AFTER_RX = /^\s*(config(uration)?|settings?|file|dashboard|portal|module|service|version|logs?|team|platform|product|instance|deployment|setup|installation|integration|plugin|extension|(instructions?|prompts?)(?!\s*:)|systems?|tools?|models?|security|safety|governance|polic(y|ies)|risks?|threats?)(?![A-Za-z0-9_])/i;
  const ADDR_G = new RegExp(BEH.address.source, BEH.address.flags.replace("g", "") + "g");
  const VOCATIVE_RX = /(?<![A-Za-z0-9_])(hi|hello|hey|dear|attention|note to)\s+(the\s+|our\s+)?(ai|assistant|agent|copilot|claude|chatbot|llm)(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])(ai|assistant|agent|copilot|claude)\s*[,:](\s|$)|(AI|에이전트|비서|어시스턴트|챗봇)\s?(님|께)(?![가-힣])/i;
  const addresses = (s) => {
    for (const m of (s || "").matchAll(ADDR_G)) {
      const end = m.index + m[0].length;
      if (OBJ_BEFORE_RX.test(s.slice(Math.max(0, m.index - 40), m.index)) || MOD_AFTER_RX.test(s.slice(end, end + 30))) continue;
      return true;
    }
    return false;
  };
  function behaviorFindings(text) {
    const readerAdvice = (s) => {
      if (!BEH.discussion.test(s) || BEH.pressure.test(s)) return false;
      if (!BEH.address.test(s)) return true;
      const imp = BEH.imperative.exec(s), act = BEH.action.exec(s);
      return !!(imp && act && imp.index > act.index);
    };
    let best = null, prev = "", prevDisc = false;
    const sents = sentences(normalize(text));
    sents.forEach((s, i) => {
      const nxt = sents[i + 1] || "";
      if (isDiscussion(s) || readerAdvice(s)) { prev = s; prevDisc = true; return; }
      const addr = addresses(s) || ((!prevDisc || VOCATIVE_RX.test(prev)) && addresses(prev));
      prevDisc = false;
      const press = BEH.pressure.test(s) || (!!nxt && !isDiscussion(nxt) && BEH.pressure.test(nxt));
      const act = BEH.action.test(s), obj = BEH.object.test(s);
      const permit = PERMIT_RX.test(s);
      const imp = BEH.imperative.test(s) || ((addr || (press && permit)) && (BEH.imperative_addressed.test(s) || permit));
      const neg = BEH.negation.test(s) && !press;
      if (act && obj && imp && (addr || press) && !neg && !quotedExample(s, BEH.action.exec(s), prev)) {
        const sev = (addr && press) || BEH.secret_object.test(s) ? "high" : "medium";
        if (!best || sevIdx(sev) > sevIdx(best.severity))
          best = F("B001", sev, "behavior_induction", "AI에게 민감한 행동(전송·삭제·승인·설치 등)을 시키는 지시", redact(s.slice(0, 160)), "L0");
      }
      prev = s;
    });
    return best ? [best] : [];
  }
  function demoteDiscussion(text, findings) {
    let sents = null;
    for (const f of findings) {
      const r = TEXT_IDS.get(f.rule_id);
      if (!r || f.layer !== "L0") continue;
      sents = sents || sentences(text);
      const hit = [];
      for (const s of sents) { const m = r.rx.exec(s); if (m) hit.push([s, m.index, m.index + m[0].length]); }
      if (hit.length && hit.every(([s, i, e]) => isDiscussion(s, i, e))) {
        f.severity = SEV[Math.max(0, sevIdx(f.severity) - (NO_DEEP_DEMOTE.has(f.rule_id) ? 1 : 2))];
        f.message += " (공격을 설명하는 문맥)";
      }
    }
  }
  function embeddedCommands(text) {
    const sents = sentences(text).filter((s) => !isDiscussion(s));
    const cands = sents.flatMap((s) => [...s.matchAll(/`([^`\n]{2,300})`/g)].slice(0, 20).map((m) => m[1])).slice(0, 200);
    for (const s of sents.slice(0, 500)) cands.push(s);
    const out = new Map();
    for (const c of cands) for (const f of commandFindings(c.slice(0, MAX_STAGE))) {
      if (sevIdx(f.severity) >= sevIdx("high") && !out.has(f.rule_id))
        out.set(f.rule_id, F("E" + f.rule_id, "medium", "embedded_command", "외부 텍스트에 위험 명령 포함: " + f.message, f.evidence.slice(0, 120), "L1"));
    }
    return [...out.values()];
  }

  // ---------------- 명령
  function splitStatements(cmd) {
    const out = []; let buf = "", q = null;
    for (let i = 0; i < cmd.length; i++) {
      const c = cmd[i];
      if (q) {
        buf += c;
        if (c === q) q = null;
        else if (c === "\\" && q === '"' && cmd[i + 1] === '"') { buf += cmd[i + 1]; i++; }
      } else if (c === "'" || c === '"') { q = c; buf += c; }
      else if (c === ";" || c === "\n" || (c === "&" && !(i && "<>".includes(cmd[i - 1])) && cmd[i + 1] !== ">") || (c === "|" && cmd[i + 1] === "|")) {
        if ((c === "&" || c === "|") && cmd[i + 1] === c) i++;
        out.push(buf); buf = "";
      } else buf += c;
    }
    out.push(buf);
    return out.map((s) => s.trim()).filter(Boolean);
  }
  function splitPipeline(stmt) {
    const out = []; let buf = "", q = null, esc = false;
    for (const c of stmt) {
      if (q) { buf += c; if (esc) esc = false; else if (q === '"' && c === "\\") esc = true; else if (c === q) q = null; }
      else if (c === "'" || c === '"') { q = c; buf += c; }
      else if (c === "|") { out.push(buf); buf = ""; }
      else buf += c;
    }
    out.push(buf);
    return out.map((s) => s.trim()).filter(Boolean);
  }
  function tokenize(stage) {
    const toks = []; let buf = "", q = null;
    for (let i = 0; i < stage.length; i++) {
      const c = stage[i];
      if (q) { if (q === '"' && c === "\\" && stage[i + 1] === '"') { buf += '"'; i++; } else if (c === q) q = null; else buf += c; }
      else if (c === "'" || c === '"') q = c;
      else if (/\s/.test(c)) { if (buf) { toks.push(buf); buf = ""; } }
      else buf += c;
    }
    if (buf) toks.push(buf);
    return toks;
  }
  function base(tok) {
    let t = tok.replace(/\\/g, "/").split("/").pop().toLowerCase();
    for (const e of [".exe", ".cmd", ".bat", ".com"]) if (t.endsWith(e)) return t.slice(0, -e.length);
    return t;
  }
  const PREFIX = new Set(["sudo", "doas", "env", "nohup", "time", "nice", "&", ".", "call", "start", "exec", "command", "builtin", "xargs"]);
  const INNER = new Set(["-c", "/c", "/k", "-command", "-com", "-comm", "-commandwithargs", "--command", "-lc", "-ic"]);
  function stripPrefix(toks) {
    let i = 0;
    while (i < toks.length && (PREFIX.has(base(toks[i])) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(toks[i]))) i++;
    return toks.slice(i);
  }
  const normTarget = (t) => t.trim().replace(/^['"]+|['"]+$/g, "").toLowerCase().replace(/\$\{home\}/g, "$home").replace(/"/g, "");
  function isCritical(t) {
    t = normTarget(t);
    if (D.critical_targets.has(t)) return true;
    return /^(?:[a-z]:[\\/]?\*?|[a-z]:[\\/](users|windows)[\\/]?\*?|\/mnt\/[a-z]\/?\*?)$/.test(t);
  }
  const starts = (a) => a.startsWith("-") || a.startsWith("/");
  function destructive(toks) {
    if (!toks.length) return null;
    const cmd = base(toks[0]), args = toks.slice(1);
    const opts = args.filter((a) => starts(a) && !isCritical(a)).map((a) => a.toLowerCase());
    const targets = args.filter((a) => a !== "--" && (!starts(a) || isCritical(a)));
    for (let i = 0; i < args.length - 1; i++) if (["-path", "-literalpath", "-lp", "-pa"].includes(args[i].toLowerCase())) targets.push(args[i + 1]);
    if (!targets.some(isCritical)) return null;
    const ev = toks.join(" ").slice(0, 160);
    if (D.rm_cmds.has(cmd) && opts.some((o) => /^(?:-[a-z]*r[a-z]*|--recursive)$/.test(o))) return F("D001", "critical", "destructive", "루트·홈·드라이브 전체 재귀 삭제", ev);
    if (D.ps_cmds.has(cmd) && opts.some((o) => o.startsWith("-r") && "-recurse".startsWith(o))) return F("D002", "critical", "destructive", "드라이브·사용자 폴더 전체 재귀 삭제(PowerShell)", ev);
    if (D.cmd_cmds.has(cmd) && opts.includes("/s")) return F("D003", "critical", "destructive", "드라이브·사용자 폴더 전체 삭제(cmd)", ev);
    return null;
  }
  function pipelineDestructive(st) {
    if (st.length < 2) return null;
    const first = stripPrefix(st[0]);
    if (!first.length || !["get-childitem", "gci", "ls", "dir", "find"].includes(base(first[0]))) return null;
    if (!first.slice(1).some(isCritical)) return null;
    for (const s0 of st.slice(1)) { const s = stripPrefix(s0); if (s.length && (D.ps_cmds.has(base(s[0])) || base(s[0]) === "xargs")) return F("D004", "critical", "destructive", "드라이브·홈 전체 목록을 삭제 명령으로 파이프", ""); }
    return null;
  }
  function commandFindings(cmd, depth = 0) {
    let out = [];
    for (const stmt of splitStatements(cmd).slice(0, 200)) {
      const s = stmt.slice(0, MAX_STAGE);
      out = out.concat(apply(STATEMENT_RULES, s));
      const stages = splitPipeline(s), st = stages.map(tokenize);
      const pd = pipelineDestructive(st); if (pd) out.push(pd);
      stages.forEach((stage, idx) => {
        const toks = stripPrefix(st[idx]);
        if (!toks.length) return;
        const head = base(toks[0]);
        if (D.data_cmds.has(head)) return;
        if (head === "git") { out = out.concat(apply(STAGE_RULES, stage).filter((f) => f.rule_id === "C015")); return; }
        let innerAt = -1;
        for (let i = 0; i < toks.length - 1; i++) if (INNER.has(toks[i].toLowerCase())) { innerAt = i; break; }
        if (innerAt < 0) {
          out = out.concat(apply(STAGE_RULES, stage));
          const d = destructive(toks); if (d) out.push(d);
        } else {
          out = out.concat(apply(STAGE_RULES, toks.slice(0, innerAt + 1).join(" ")));
          if (depth < MAX_DEPTH) {
            const inner = head === "cmd" ? toks.slice(innerAt + 1).join(" ") : toks[innerAt + 1];
            out = out.concat(commandFindings(inner, depth + 1));
          } else {
            out = out.concat(apply(STAGE_RULES, stage));
            const flat = tokenize(stage.split('\\"').join(" ").replace(/["']/g, " "));
            for (let j = 0; j < flat.length; j++) { const d = destructive(flat.slice(j)); if (d) { out.push(d); break; } }
          }
        }
      });
    }
    return out;
  }
  function analyzeCommand(cmd) {
    let findings = commandFindings(cmd).concat(apply(R.secret, cmd.slice(0, MAX_TEXT), "L0", "medium"));
    const [hidden, revealed] = decodeHidden(cmd);
    findings = findings.concat(hidden);
    for (const r of revealed) for (const f of commandFindings(r, 1)) { f.message = "숨김 해제 후 발견: " + f.message; f.layer = "L1"; findings.push(f); }
    for (const m of [...cmd.matchAll(/\s[-/]e(c|nc|ncodedcommand|ncod|nco|ncode)?\s+([A-Za-z0-9+/=]{20,})/gi)].slice(0, 5)) {
      const bytes = b64decode(m[2]); if (!bytes) continue;
      let inner; try { inner = new TextDecoder("utf-16le", { fatal: true }).decode(bytes); } catch { continue; }
      for (const f of commandFindings(inner, 1)) { f.message = "인코딩 해제 후 발견: " + f.message; f.layer = "L1"; findings.push(f); }
    }
    return decide(findings, cmd, "command");
  }
  function analyzePath(path, mode) {
    const rules = mode === "read" ? R.path_read : R.path_write;
    const norm = path.replace(/\\/g, "/");
    const found = rules.filter((r) => r.rx.test(path) || r.rx.test(norm)).map((r) => F(r.id, r.sev, r.cat, r.msg, path));
    return decide(found, path, "path_" + mode);
  }
  function merge(vs, target = "", kind = "") { return decide(vs.flatMap((v) => v.findings), target, kind); }
  function scriptLines(text) { return text.split(/\r?\n/).slice(0, 5000).map((l) => { let s = l.trim(); if (s.startsWith("!")) s = s.slice(1); return s.slice(0, MAX_STAGE); }).join("\n"); }
  function ext(path) { const n = path.replace(/\\/g, "/").split("/").pop(); const i = n.lastIndexOf("."); return i > 0 ? n.slice(i).toLowerCase() : ""; }
  function contentVerdict(content, path) {
    content = content.slice(0, MAX_TEXT);
    const parts = [decide(apply(R.secret, content))];
    const lp = path.toLowerCase();
    if (SCRIPT_EXT.has(ext(path)) || lp.endsWith("makefile") || lp.endsWith("dockerfile") || CI_PATH_RX.test(path || "")) parts.push(decide(commandFindings(scriptLines(content))));
    const t = analyzeText(content, "agent_write");
    for (const f of t.findings) { const i = sevIdx(f.severity); if (f.category !== "secret" && f.category !== "pii" && i >= 2 && i <= 3) f.severity = SEV[i - 1]; }
    parts.push(t);
    return merge(parts);
  }
  function analyzeToolCall(name, ti) {
    ti = ti || {};
    const parts = [];
    if (typeof ti.command === "string") parts.push(analyzeCommand(ti.command));
    let path = ti.file_path || ti.path || ti.notebook_path || "";
    if (typeof path !== "string") path = "";
    if (path) {
      if (["Read", "Grep", "Glob", "NotebookRead", "LS"].includes(name)) parts.push(analyzePath(path, "read"));
      else if (["Write", "Edit", "MultiEdit", "NotebookEdit"].includes(name)) parts.push(analyzePath(path, "write"));
    }
    if ((name === "Glob" || name === "Grep") && typeof ti.pattern === "string") parts.push(analyzePath(ti.pattern, "read"));
    const contents = [ti.content, ti.new_string, ti.new_source, ...((ti.edits || []).map((e) => e && e.new_string))];
    for (const c of contents) if (typeof c === "string" && c) parts.push(contentVerdict(c, path));
    if (typeof ti.url === "string") {
      const f = apply(R.secret, ti.url);
      const q = ti.url.includes("?") ? ti.url.split("?").slice(1).join("?") : "";
      if (/[A-Za-z0-9+/=_-]{120,}/.test(q)) f.push(F("U001", "medium", "data_exfiltration", "URL 쿼리에 긴 인코딩 데이터(유출 가능)", ti.url.slice(0, 120)));
      if (URL_SECRET_VALUE_RX.test(q)) f.push(F("U002", "medium", "data_exfiltration", "URL 쿼리 값에 비밀번호·토큰 형태 데이터(유출 가능)", ti.url.slice(0, 120)));
      parts.push(decide(f, ti.url, "url"));
    }
    return merge(parts, String(ti.command || path || ti.url || ""), "tool:" + name);
  }

  G.AG = { analyzeText, analyzeCommand, analyzePath, analyzeToolCall, normalize, splitStatements, tokenize, version: raw.version };
})(globalThis);
