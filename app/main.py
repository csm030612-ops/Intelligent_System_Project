import asyncio
import json
import logging
import os
import time
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .catalog import BY_NUM, CATEGORIES, CweSubject, parse_ref
from .llm import build_note
from .sources import NotFoundError, SourceError, build_cwe_map, fetch_cwe, fetch_owasp

log = logging.getLogger("vuln-notes")
ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / "cache"

# 무료 티어 분당 한도 보호. 노트 1개를 새로 만들 때 Gemini 호출이 4번 나간다. .env에서 조절할 수 있다.
MAX_GENERATIONS_PER_MIN = max(1, min(30, int(os.getenv("MAX_GENERATIONS_PER_MIN", "4"))))
MAX_RELATED = 5
_recent: deque[float] = deque()
_locks: dict[tuple, asyncio.Lock] = {}
_memory: dict[str, dict] = {}
_cwe_map: dict | None = None
# 단일 사용자 로컬 앱 전제의 전역 카운터. 여러 사용자가 쓰게 되면 세션별로 나눠야 한다.
_chain = {"used": 0}

HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


@app.middleware("http")
async def harden(request: Request, call_next):
    # 읽기 전용 앱이라 GET/HEAD만 받는다. 요청 본문이 들어올 길이 없다.
    if request.method not in ("GET", "HEAD"):
        return JSONResponse({"detail": "허용되지 않는 요청이에요."}, status_code=405)
    resp = await call_next(request)
    resp.headers.update(HEADERS)
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def _path(kind: str, num: int) -> Path:
    # 파일 이름은 검증된 종류와 정수로만 만든다. OWASP는 예전 캐시 이름을 그대로 쓴다.
    return CACHE_DIR / (f"{num}.json" if kind == "owasp" else f"cwe-{num}.json")


def _load(kind: str, num: int) -> dict | None:
    key = f"{kind}-{num}"
    if key in _memory:
        return _memory[key]
    try:
        data = json.loads(_path(kind, num).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(data, dict) and data.get("num") == num and data.get("kind", "owasp") == kind:
        _memory[key] = data
        return data
    return None


def _write(path: Path, data: dict) -> None:
    try:
        CACHE_DIR.mkdir(exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    except OSError:
        log.warning("cache write failed: %s", path.name)


def _store(kind: str, num: int, note: dict) -> None:
    _memory[f"{kind}-{num}"] = note
    _write(_path(kind, num), note)


def _check_rate() -> float:
    now = time.monotonic()
    while _recent and now - _recent[0] > 60:
        _recent.popleft()
    if len(_recent) >= MAX_GENERATIONS_PER_MIN:
        raise HTTPException(429, "요청이 많아요. 잠시 뒤에 다시 시도해 주세요.")
    _recent.append(now)
    return now


def _cand(kind: str, num: int, name: str) -> dict:
    code = f"A{num:02d}" if kind == "owasp" else f"CWE-{num}"
    return {"kind": kind, "num": num, "code": code, "name": name}


async def _get_cwe_map() -> dict:
    global _cwe_map
    if _cwe_map is not None:
        return _cwe_map
    path = CACHE_DIR / "owasp_cwe_map.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data.get("owasp"), dict) and isinstance(data.get("names"), dict):
            _cwe_map = data
            return data
    except (OSError, ValueError, AttributeError):
        pass
    data, complete = await build_cwe_map()
    if complete:  # 일부 페이지를 못 가져왔으면 저장하지 않고 다음에 다시 만든다
        _cwe_map = data
        _write(path, data)
    return data


async def _generate(kind: str, num: int) -> dict:
    if kind == "owasp":
        cat = BY_NUM[num]
        text, mapped = await fetch_owasp(cat)
        cands = [_cand("owasp", c.num, c.name) for c in CATEGORIES if c.num != num]
        cands += [_cand("cwe", m["num"], m["name"]) for m in mapped]
        return await build_note(cat, text, cands)

    name, text, related = await fetch_cwe(num)
    cmap = await _get_cwe_map()
    cands = [_cand("cwe", n, cmap["names"].get(str(n), "")) for n in related]
    extra = [
        {**_cand("owasp", o, BY_NUM[o].name), "reason": "OWASP Top 10:2025가 이 CWE를 이 카테고리에 매핑해요."}
        for o in cmap["owasp"].get(str(num), [])
        if type(o) is int and o in BY_NUM
    ]
    return await build_note(CweSubject(num, name), text, cands, extra)


async def _get_or_build(kind: str, num: int) -> dict:
    if (note := _load(kind, num)) is not None:
        return note

    async with _locks.setdefault((kind, num), asyncio.Lock()):
        if (note := _load(kind, num)) is not None:
            return note
        stamp = _check_rate()
        try:
            note = await _generate(kind, num)
        except NotFoundError:
            _recent.remove(stamp)
            raise HTTPException(404, "MITRE에서 이 번호의 CWE 약점을 찾지 못했어요. 없는 번호이거나 분류(Category)일 수 있어요.")
        except SourceError:
            _recent.remove(stamp)  # 실패한 시도는 한도에 세지 않는다
            raise HTTPException(502, "공식 자료를 가져오지 못해 노트를 만들지 않았어요.")
        except Exception:
            _recent.remove(stamp)
            log.exception("note generation failed")
            raise HTTPException(502, "노트를 정리하는 중 문제가 생겼어요. 잠시 뒤 다시 시도해 주세요.")
        _store(kind, num, note)
        return note


def _parse(raw: str) -> tuple[str, int]:
    try:
        return parse_ref(raw)
    except ValueError:
        raise HTTPException(400, "OWASP는 1~10, CWE는 1~99999 사이의 정수 번호만 사용할 수 있어요.")


def _present(note: dict) -> dict:
    def link(s: dict) -> dict:
        kind = s.get("kind", "owasp")  # 예전 캐시에는 kind가 없다
        return {**s, "kind": kind, "ref": f"{kind}-{s['num']}"}

    kind = note.get("kind", "owasp")
    return {
        **note,
        "kind": kind,
        "ref": f"{kind}-{note['num']}",
        "similar": [link(s) for s in note.get("similar", []) if isinstance(s, dict) and "num" in s],
        "chain": {"used": _chain["used"], "max": MAX_RELATED},
    }


@app.get("/api/categories")
async def categories():
    return [{"num": c.num, "code": c.code, "name": c.name} for c in CATEGORIES]


@app.get("/api/notes/{raw_ref}")
async def get_note(raw_ref: str):
    kind, num = _parse(raw_ref)
    note = await _get_or_build(kind, num)
    _chain["used"] = 0  # 직접 새로 고른 항목은 새 탐색의 시작
    return _present(note)


@app.get("/api/notes/{raw_from}/related/{raw_to}")
async def get_related(raw_from: str, raw_to: str):
    (sk, sn), (dk, dn) = _parse(raw_from), _parse(raw_to)
    base = _load(sk, sn) or {}
    allowed = {(x.get("kind", "owasp"), x.get("num")) for x in base.get("similar", []) if isinstance(x, dict)}
    if (dk, dn) not in allowed:
        raise HTTPException(400, "AI가 추천했거나 공식 매핑으로 연결된 항목만 연관 검색할 수 있어요.")
    if _chain["used"] >= MAX_RELATED:
        raise HTTPException(429, f"연관 검색은 최대 {MAX_RELATED}번까지예요. 새로 골라 다시 시작해 주세요.")

    _chain["used"] += 1  # 동시 요청이 한도를 넘지 못하게 먼저 올리고, 실패하면 되돌린다
    try:
        note = await _get_or_build(dk, dn)
    except Exception:
        _chain["used"] -= 1
        raise
    return _present(note)


@app.get("/")
async def index():
    return FileResponse(ROOT / "static" / "index.html")


app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
