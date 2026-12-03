import asyncio
import json
import logging
import time
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .catalog import CATEGORIES, parse_id
from .llm import build_note
from .sources import SourceError, fetch_official_text

log = logging.getLogger("vuln-notes")
ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / "cache"

MAX_GENERATIONS_PER_MIN = 2  # 무료 티어 분당 한도 보호 (노트 1개 = 호출 4번)
_recent: deque[float] = deque()
_locks: dict[int, asyncio.Lock] = {}
_memory: dict[int, dict] = {}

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


def _load(num: int) -> dict | None:
    if num in _memory:
        return _memory[num]
    try:
        data = json.loads((CACHE_DIR / f"{num}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(data, dict) and data.get("num") == num:
        _memory[num] = data
        return data
    return None


def _store(num: int, note: dict) -> None:
    _memory[num] = note
    try:
        CACHE_DIR.mkdir(exist_ok=True)
        (CACHE_DIR / f"{num}.json").write_text(json.dumps(note, ensure_ascii=False), encoding="utf-8")
    except OSError:
        log.warning("cache write failed for %s", num)


def _check_rate() -> float:
    now = time.monotonic()
    while _recent and now - _recent[0] > 60:
        _recent.popleft()
    if len(_recent) >= MAX_GENERATIONS_PER_MIN:
        raise HTTPException(429, "요청이 많아요. 잠시 뒤에 다시 시도해 주세요.")
    _recent.append(now)
    return now


@app.get("/api/categories")
async def categories():
    return [{"num": c.num, "code": c.code, "name": c.name} for c in CATEGORIES]


@app.get("/api/notes/{raw_id}")
async def get_note(raw_id: str):
    try:
        cat = parse_id(raw_id)
    except ValueError:
        raise HTTPException(400, "1부터 10 사이의 카테고리 번호만 사용할 수 있어요.")

    if (note := _load(cat.num)) is not None:
        return note

    async with _locks.setdefault(cat.num, asyncio.Lock()):
        if (note := _load(cat.num)) is not None:
            return note
        stamp = _check_rate()
        try:
            text = await fetch_official_text(cat)
            note = await build_note(cat, text)
        except SourceError:
            _recent.remove(stamp)  # 실패한 시도는 한도에 세지 않는다
            raise HTTPException(502, "공식 자료를 가져오지 못해 노트를 만들지 않았어요.")
        except Exception:
            _recent.remove(stamp)
            log.exception("note generation failed")
            raise HTTPException(502, "노트를 정리하는 중 문제가 생겼어요. 잠시 뒤 다시 시도해 주세요.")
        _store(cat.num, note)
        return note


@app.get("/")
async def index():
    return FileResponse(ROOT / "static" / "index.html")


app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
