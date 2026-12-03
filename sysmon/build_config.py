"""SwiftOnSecurity 설정 + AgentGuard 추가 규칙 → agentguard-sysmon.xml

추가 규칙(랜섬웨어 '누가' 지목용, 사용자 문서 폴더로 범위 제한):
  FileCreate(EID 11)        : 문서·바탕화면·사진·다운로드 폴더의 파일 생성
"""
import xml.etree.ElementTree as ET
from pathlib import Path

here = Path(__file__).resolve().parent
src = (here / "sysmonconfig-swift.xml").read_text(encoding="utf-8")
ADD = """
    <!-- AgentGuard: 랜섬웨어 지목용(사용자 문서 폴더 한정) -->
    <RuleGroup name="AgentGuard-FileCreate" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="contains any">\\Documents\\;\\Desktop\\;\\Pictures\\;\\Downloads\\</TargetFilename>
      </FileCreate>
    </RuleGroup>
"""
# 참고: FileDeleteDetected(EID 26) 규칙을 넣으면 Sysmon 15.22가 설정 해석 중 충돌(0xC0000409)한다(2026-11-30 확인, bisect.py).
#       FileDelete(EID 23)는 삭제 파일을 디스크에 보관하므로 쓰지 않는다. 삭제 지목은 Sysmon 수정 후 재검토.
marker = "</EventFiltering>"
assert src.count(marker) == 1, "EventFiltering 종료 태그를 찾을 수 없음"
out = src.replace(marker, ADD + "  " + marker)
ET.fromstring(out.encode("utf-8"))  # 형식 검증
(here / "agentguard-sysmon.xml").write_text(out, encoding="utf-8")
root = ET.fromstring(out.encode("utf-8"))
kinds = {}
for g in root.iter("RuleGroup"):
    for c in g:
        kinds.setdefault(c.tag, set()).add(c.get("onmatch"))
print("schema", root.get("schemaversion"), "| 이벤트 종류:", ", ".join(f"{k}({'/'.join(sorted(v))})" for k, v in sorted(kinds.items())))
