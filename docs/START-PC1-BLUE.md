# PC1 시작 페이지 — BLUE(방어)

이 저장소는 ZERO H 방어 제품(파이썬 패키지 `agentguard`)입니다. BLUE 팀이 관리합니다.
**공격 자료·RED 도구는 여기 없습니다.** 공격 내용은 [zeroh-reports](https://github.com/ailab-kr/zeroh-reports)의 사후 보고로만 받습니다.

## 1. 받기·설치
```powershell
git clone https://github.com/ailab-kr/zeroh-blue
cd zeroh-blue
python -m pip install -e .
python -m unittest discover -s tests -q      # Windows에서 Linux 전용(fcntl) 시험은 건너뜀
```

## 2. 체험(아무것도 설치하지 않고 판정만 보기)
```powershell
python -m agentguard scan                    # AI 에이전트 설정 위생 점검
python -m agentguard check -f page.txt       # 글 속 숨은 지시·비밀정보 검사
python -m agentguard install-hook            # Claude Code 훅 설정 미리보기(적용은 --apply, 사람 확인 필요)
```
- 훅을 실제로 켜기 전에는 감사 모드(`AGENTGUARD_HOOK_MODE=audit`)로 먼저 기록만 해 보길 권합니다.
- 보호를 줄이는 명령(훅 제거·세션 초기화 등)은 터미널에서 사람이 4자리 확인 숫자를 입력해야 실행됩니다.

## 3. 새 판 배포 절차
1. 판을 고정: 파일 해시 목록(`baseline_vNN.sha256`)과 그 해시를 남긴다.
2. 태그: `vNN` 태그를 단다(RED는 태그만 설치해 공격).
3. [배포 알림](https://github.com/ailab-kr/zeroh-reports/blob/main/templates/release.md)을 zeroh-reports `releases/`에 올린다.
4. RED 관문(느슨해진 판정 0·정상 방해·독립 검토·봉인 채점) 결과를 기다린다.

## 포함하지 않은 것(용량·라이선스·보안)
- Guard-S 모델 가중치와 학습 자료, 합성 자료 생성기
- 제3자 규칙 묶음(Sigma·YARA)과 Sysmon 바이너리 — 각 배포처에서 받으세요
- 평가 자료(블라인드 세트 포함)

[← 전체 안내](https://github.com/ailab-kr/zeroh-reports)
