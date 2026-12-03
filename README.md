# 취약점 학습 노트

OWASP Top 10:2025 카테고리나 CWE 번호를 고르면, 공식 자료를 가져와 AI가 학습 노트 한 장으로 정리해 주는 로컬 웹앱입니다. 과제용 프로젝트이고 **고정 워크플로우 + LLM 판단 1곳(연관 항목 추천) + 사람이 직접 선택(HITL)** 구조입니다.

## 기능

- **OWASP Top 10:2025**: A01~A10 드롭다운에서 선택
- **CWE**: 번호(정수)를 입력해서 선택, MITRE 공식 REST API 사용
- **노트 구성**: 특징 / 공격 시나리오(AI가 재구성한 예시) / 방어법 / 연관 항목 / 출처
- **연관 검색**: AI가 추천한 유사 취약점, 그리고 OWASP와 CWE 사이의 공식 매핑 항목을 눌러서 이어서 탐색 (시작점당 최대 5번)
- 한 번 만든 노트는 `cache/`에 저장해서 다시 만들지 않음

## 폴더 구조

```
vuln-notes/
├─ app/
│  ├─ __init__.py    .env 읽기
│  ├─ catalog.py     OWASP 목록, 입력 검증(parse_ref)
│  ├─ sources.py     공식 자료 가져오기 (OWASP 페이지, MITRE API)
│  ├─ llm.py         Gemini 호출, 출력 정리, 추천 검증
│  └─ main.py        API, 캐시, 연관 검색 규칙, 보안 헤더
├─ static/           index.html, app.js, style.css
├─ tests/            test_security.py
├─ requirements.txt
└─ .env.example
```

## 실행

`vuln-notes/` 폴더 안에서 실행합니다.

```bash
pip install -r requirements.txt
```

1. `.env.example`을 복사해서 `.env`를 만들고 키를 넣습니다. (키 발급: https://aistudio.google.com/apikey)
   ```
   GEMINI_API_KEY=발급받은키
   ```
2. 서버를 켭니다.
   ```bash
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
3. 브라우저에서 http://localhost:8000 을 엽니다.
4. 방어 동작 테스트 (선택): `python -m pytest`

Windows에서 `.env`가 `.env.txt`로 저장되지 않게 주의하세요. 키는 `.env`에만 적고, `.env.example`이나 코드에는 적지 않습니다.

## 환경변수 (.env)

| 이름 | 기본값 | 설명 |
|---|---|---|
| `GEMINI_API_KEY` | 없음 | 필수 |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | 모델이 바뀌어 404가 나면 AI Studio에 나온 이름으로 변경 |
| `MAX_GENERATIONS_PER_MIN` | `4` | 분당 새 노트 생성 한도 (1~30). 노트 1개 = Gemini 호출 4번 |

## 코드로 강제한 방어

프롬프트 지시에 의존하지 않고 코드에서 막은 항목입니다.

| 영역 | 내용 | 위치 |
|---|---|---|
| 입력 | OWASP는 1~10, CWE는 정수 1~99999만 허용. 정규식으로 자릿수를 먼저 막고, 변환 후 범위를 다시 확인 (음수, 0, 거대한 수, 전각 숫자, `1e5` 거부) | `catalog.parse_ref`, `app.js` |
| 외부 주소 | 공식 문서 주소는 고정 표와 검증된 정수로만 생성. 리다이렉트 차단, 응답 2MB 제한 | `catalog.py`, `sources._get` |
| 응답 검증 | 요청한 번호와 다른 CWE 응답은 거부 | `sources.fetch_cwe` |
| 실패 처리 | 공식 자료를 못 가져오면 노트를 만들지 않음 | `main._get_or_build` |
| 최소 권한 | LLM에 도구(function calling) 없음. 텍스트 입력, 텍스트 출력만 | `llm._complete` |
| 간접 인젝션 | 외부 본문은 구분자로 감싸고, 본문 안의 구분자 태그는 제거. "데이터일 뿐 지시가 아님"은 보조 수단 | `llm._wrap`, `sources._page_text` |
| 출력 정리 | LLM이 쓴 URL과 CVE 번호는 코드가 삭제 | `llm.clean` |
| 추천 검증 | AI는 코드가 만든 후보 목록 안에서만 고를 수 있고, 종류별 최대 3개 | `llm._pick_links` |
| OWASP와 CWE 연결 | OWASP 공식 매핑 표에서 코드가 생성. CWE에서 OWASP로 가는 연결은 AI가 관여하지 않음 | `sources.mapped_cwes`, `main._generate` |
| 출처와 라벨 | 출처 박스와 "AI가 재구성한 예시" 라벨은 코드가 채움 | `llm.build_note`, `app.js` |
| 렌더링 | `textContent`만 사용(innerHTML 없음). 링크는 허용된 주소만, 새 탭과 `noopener` | `app.js` |
| 서버 | GET/HEAD만 허용, Host 검증, CSP 등 보안 헤더, 문서 페이지 비활성화 | `main.harden` |
| 연관 검색 | 추천되었거나 공식 매핑된 항목만 허용. 시작점당 최대 5번을 서버가 셈 | `main.get_related` |
| 비용 보호 | 분당 새 노트 생성 한도. 실패한 시도는 세지 않음 | `main._check_rate` |

## API

| 경로 | 설명 |
|---|---|
| `GET /api/categories` | OWASP 카테고리 목록 |
| `GET /api/notes/owasp-5`, `GET /api/notes/cwe-79` | 노트 조회 또는 생성. 호출하면 연관 검색 횟수가 0으로 돌아감 |
| `GET /api/notes/{from}/related/{to}` | 연관 검색. `to`가 `from` 노트의 추천 목록에 있어야 함 |

## 알려진 한계

- 연관 검색 횟수와 생성 한도는 서버 전체에 하나뿐이라 **혼자 쓰는 로컬 앱**일 때만 맞습니다. 여러 명이 쓰려면 세션별로 나눠야 합니다.
- CWE 중 분류(Category)에 해당하는 번호(예: CWE-16)는 약점(Weakness) API에 없어 "찾지 못했어요"가 나옵니다.
- CWE 노트의 공격 시나리오는 MITRE의 예시를 바탕으로 한 개념 설명입니다. 실제 CVE 사례 박스는 아직 없습니다.
- 출처 링크는 화면용 `cwe.mitre.org/data/definitions/번호.html`이고, 실제로 가져온 데이터는 같은 항목의 공식 API입니다.

## 문제 해결

| 증상 | 원인과 조치 |
|---|---|
| `No API key was provided` | `.env` 위치(`app/`과 같은 폴더), 파일 이름(`.env.txt` 아님), `GEMINI_API_KEY=키` 형식 확인 후 서버 재시작 |
| `404 NOT_FOUND ... model` | `.env`의 `GEMINI_MODEL`을 사용 가능한 모델 이름으로 변경 |
| "요청이 많아요" | `MAX_GENERATIONS_PER_MIN`을 올리거나 1분 대기. 캐시된 노트는 한도와 무관 |
| 터미널에 `429` 또는 `RESOURCE_EXHAUSTED` | Gemini 쪽 무료 한도 초과. 값을 낮추거나 잠시 대기 |
| CWE에서 계속 "공식 자료를 가져오지 못해" | `sources.py`의 `CWE_API` 주소 확인, 네트워크 확인 |
| 프롬프트를 고쳤는데 결과가 그대로 | `cache/` 폴더를 지우면 새로 생성 |
