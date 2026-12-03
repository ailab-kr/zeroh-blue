"""체험 페이지 빌드: template.html에 rules.json과 engine.js를 그대로 넣는다(프로그램과 같은 규칙 보장)."""
import json
from pathlib import Path

here = Path(__file__).resolve().parent
rules = json.loads((here.parent / "agentguard" / "rules.json").read_text(encoding="utf-8"))
html = (here / "template.html").read_text(encoding="utf-8")
engine = (here / "engine.js").read_text(encoding="utf-8")
rules_js = json.dumps(rules, ensure_ascii=False).replace("</", "<\\/")
html = html.replace("/*RULES*/", rules_js).replace("/*ENGINE*/", engine.replace("</script", "<\\/script"))
out = here / "agentguard-demo.html"
out.write_text(html, encoding="utf-8")
print(f"{out} ({out.stat().st_size // 1024}KB)")
