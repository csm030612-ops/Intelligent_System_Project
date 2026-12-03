# 취약점 학습 노트 (OWASP Top 10:2025 단계)

카테고리를 고르면 공식 문서를 가져와 AI가 노트로 정리합니다. 이번 단계는 OWASP 1~10만 구현했습니다.

## 실행
```bash
pip install -r requirements.txt
# .env.example을 .env로 복사하고 GEMINI_API_KEY=키 를 적는다 (키 발급: https://aistudio.google.com/apikey)
python -m pytest                    # 방어 동작 확인
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
http://localhost:8000 에서 확인합니다. 생성된 노트는 `cache/`에 저장됩니다.

## 코드로 강제한 방어
| 영역 | 구현 위치 |
|---|---|
| 입력은 1~10만 허용 (정규식, 변환 전 검증) | `catalog.parse_id` |
| 공식 문서 주소는 고정 표에서만 생성, 리다이렉트 차단, 크기 제한 | `catalog.py`, `sources.py` |
| 공식 문서를 못 가져오면 노트 생성 안 함 | `main.get_note` |
| LLM에 도구 없음, 본문은 구분자로 감싸고 지시와 분리 | `llm._complete`, `llm._wrap` |
| LLM 출력의 URL, CVE 번호 제거, 추천 번호는 고정 목록 검증 | `llm.clean`, `llm._pick_similar` |
| 출처 박스와 "AI가 재구성한 예시" 라벨은 코드가 채움 | `llm.build_note`, `app.js` |
| 출력은 textContent로만 렌더링, 링크 새 탭과 noopener | `static/app.js` |
| GET만 허용, Host 검증, CSP 등 보안 헤더, 생성 횟수 제한 | `main.py` |
| 연관 검색은 AI가 추천한 항목만 허용, 시작점당 최대 5번 | `main.get_related` |
| CWE 번호는 정수만 입력, 정규식으로 자릿수를 먼저 막고 변환 후 범위(1~99999) 재확인 | `catalog.parse_ref`, `app.js` |
| MITRE API 주소는 고정 접두사에서만 생성, 번호가 다른 응답은 거부 | `sources.fetch_cwe` |
| OWASP와 CWE 연결은 OWASP 공식 매핑에서 코드가 만들고, AI는 후보 안에서만 선택 | `sources.mapped_cwes`, `llm._pick_links`, `main._generate` |
