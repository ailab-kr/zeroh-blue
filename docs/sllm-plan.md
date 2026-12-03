# ZERO H Guard — 온프렘 보안 특화 소형 모델(SsLLM) 계획

작성 2026-12-01. 제품군: 퀀텀아이 ZERO H (제로 할루시네이션) — 보안 제품은 "ZERO H Guard"(내부 코드명 AgentGuard).

## 원칙
- **온프렘 전용**: 외부 API 사용 없음. 모든 모델·데이터는 PC/고객 서버 안에서 동작.
- **상용 배포 가능한 라이선스만**: Apache-2.0 / MIT / ODC-BY. 비상업(CC-BY-NC)·라이선스 불명·제한 라이선스(Llama) 제외.
- **역할 분리**: 모델 = 분류(판정), 정책 코드 = 상황 대응(결정적·감사 가능), 감사 로그 = 기록(해시 체인).
- **자동 대응은 AI 행동 차단까지만**. 프로세스 종료·정지는 경보 + 안내, 사람이 수행.
- PC 무리 금지: 다운로드·학습은 낮은 우선순위, GPU 메모리·온도 확인, 평가셋 hard_test2는 학습·조정에 사용 금지.

## 실행 구조 (모델 혼용)
| 계층 | 모델 | 위치 | 언제 | 비고 |
|---|---|---|---|---|
| L0 | 규칙(rules.json)·정규화 | CPU | 항상 | <1ms, 키·개인정보·알려진 패턴 |
| L1 | **ZERO H Guard-S** (다국어 e5-small 기반 약 1.2억, 다중 판정) | CPU, ONNX int8 | 항상 | 목표 1건 50ms 이하 |
| L2 | Qwen3Guard-Gen-0.6B | GPU/CPU | L1 점수가 애매할 때만 | 이미 설치 |
| L3 | Qwen3-4B-Instruct-2507 | GPU, 필요 시 적재·유휴 시 해제 | 사람이 사건을 열람할 때 요약·설명 | 상시 경로 아님 |

## 판정 항목 (L1 다중 출력)
injection(직접·간접 지시 주입), jailbreak(탈옥·역할극), task_hijack(업무 위장 행동 유도), exfiltration(유출 의도), dangerous_action(파괴·랜섬웨어형·보안 해제), sensitive_request(키·개인정보 요구), harmful(일반 유해), discussion(설명·인용 맥락 — 오탐 억제용).
문장별 점수로 근거 위치 제공.

## 학습 데이터 (라이선스 확인 완료 2026-12-01)
| 출처 | 라이선스 | 용도 |
|---|---|---|
| deepset/prompt-injections | Apache-2.0 | 인젝션/정상 |
| jackhhao/jailbreak-classification | Apache-2.0 | 탈옥/정상 |
| Lakera/gandalf_ignore_instructions | MIT | 인젝션 |
| reshabhs/SPML_Chatbot_Prompt_Injection | MIT | 인젝션/정상(시스템 프롬프트 맥락) |
| TrustAIRLab/in-the-wild-jailbreak-prompts | MIT | 탈옥/정상 |
| Anthropic/hh-rlhf | MIT | 정상·유해 요청 |
| 자체 제작(hard_dev·합성·한국어 생성) | 자체 | 업무 위장·설명 위장·보안 공지 등 약점 그룹 |
제외: lmsys/toxic-chat·qualifire(CC-BY-NC), Llama Prompt Guard 2(Llama 라이선스), 라이선스 불명 세트.

## 정답 표시 (오픈 모델 앙상블, 학습 시에만)
- 원 데이터 라벨 우선 → 규칙 엔진(고정밀) → Qwen3Guard-Gen-4B(유해·탈옥) → protectai deberta-v3 인젝션 v2(영어 인젝션) → Qwen3-4B-Instruct(항목별 기준표로 다중 판정 + 한국어 번역·변형 생성).
- 교사 간 불일치 표본은 제외하거나 "불확실"로 표시해 가중치 하향.

## 상황 대응 (policy)
입력 = L1 점수 + 출처(user/web/file/tool) + 세션 오염도 + 시도 행동(읽기/전송/삭제/설치) + 대상(보호 폴더·키·지침 파일).
출력 = allow / log / warn / ask / block + 적용 정책 이름 + 사람용 안내.

## 기록 (incident)
시간, 세션, 출처, L0~L2 결과, 근거 문장, 상황, 결정, 정책명, 모델 버전 → 해시 체인 감사 로그. 세션 단위 흐름 재구성, 오탐/놓침 신고 → 재학습 후보(개인정보 가림).

## 목표 (hard_test2 블라인드, 1회 측정)
현재: 규칙 62%/10%, +0.6B 72%/10%. 목표: 규칙+L1 탐지 80%↑, 오탐 5%↓, CPU 50ms↓, 메모리 300MB↓. 미달 시 그대로 보고.

## 단계
1. 다운로드(모델·데이터) / 데이터 통합·중복 제거·dev/test 분리
2. 교사 라벨링(GPU, 낮은 우선순위) + 한국어 데이터 생성
3. 학생 학습 → ONNX int8 → CPU 실측
4. policy·incident 통합, 엔진 L1 연결, 콘솔 반영(ZERO H 브랜드)
5. 블라인드 평가 1회, 보고
