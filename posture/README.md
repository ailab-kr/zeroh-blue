# posture: PC 점검 (읽기 전용)
1. `collect.ps1 > facts.json` 사실 수집(바꾸지 않음, 통신 없음)
2. `python osv_offline.py pypi.zip <site-packages>` 알려진 취약점 대조(목록을 받아 안에서 비교, PyPI만)
3. `python track.py run facts.json ledger.json [--osv pypi.zip 폴더] [--kev kev.json]` 장부: 열림 / 확인 못 함 / 고침 확인 / 재발 / 감수

시험: `python test_check.py`, `python test_track.py`. 자체 작성 시험이라 성능 증거가 아니다.
facts·ledger는 그 PC 밖으로 내보내지 않는다(.gitignore). 못 본 것은 '고침'으로 세지 않는다.
