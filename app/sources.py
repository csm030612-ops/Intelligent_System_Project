import asyncio
import json
import re

import httpx
from bs4 import BeautifulSoup

from .catalog import BASE, CATEGORIES, Category

# MITRE 공식 REST API. 번호는 검증된 정수만 URL에 들어간다.
CWE_API = "https://cwe-api.mitre.org/api/v1/cwe/weakness/"
MAX_BYTES = 2_000_000
MAX_CHARS = 24_000
_CWE_KEYS = (
    "Name", "Description", "ExtendedDescription", "CommonConsequences",
    "PotentialMitigations", "DemonstrativeExamples", "ObservedExamples",
)
_SOURCE_TAG = re.compile(r"</?\s*source\s*>", re.I)
_CWE_LINE = re.compile(r"CWE-([1-9][0-9]{0,4})\s+(\S.{2,150})")


class SourceError(Exception):
    pass


class NotFoundError(SourceError):
    pass


async def _get(url: str, allowed_prefix: str, content_type: str) -> bytes:
    if not url.startswith(allowed_prefix):
        raise SourceError("허용되지 않은 주소")

    buf = bytearray()
    try:
        # 리다이렉트를 따라가면 화이트리스트 밖으로 나갈 수 있어서 끈다.
        async with httpx.AsyncClient(follow_redirects=False, timeout=10.0) as client:
            async with client.stream("GET", url) as resp:
                if resp.status_code == 404:
                    raise NotFoundError("404")
                if resp.status_code != 200:
                    raise SourceError(f"status {resp.status_code}")
                if content_type not in resp.headers.get("content-type", ""):
                    raise SourceError("예상 밖의 응답 형식")
                async for chunk in resp.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > MAX_BYTES:
                        raise SourceError("응답이 너무 큼")
    except httpx.HTTPError as exc:
        raise SourceError(str(exc)) from exc
    return bytes(buf)


def _page_text(html: bytes) -> str:
    soup = BeautifulSoup(html, "html.parser")
    root = soup.find("article") or soup.find("main")
    if root is None:
        raise SourceError("본문을 찾지 못함")
    for tag in root(["script", "style", "nav", "svg", "img", "button"]):
        tag.decompose()
    # 본문이 데이터 구분자를 닫고 지시문을 끼워 넣지 못하게 한다.
    text = _SOURCE_TAG.sub("", root.get_text("\n", strip=True))
    if len(text) < 500:
        raise SourceError("본문이 너무 짧음")
    return text


def mapped_cwes(text: str) -> list[dict]:
    """OWASP 페이지 끝의 'List of Mapped CWEs' 구간에서 CWE 번호와 이름을 뽑는다."""
    _, sep, tail = text.rpartition("List of Mapped CWEs")
    if not sep:
        return []
    out, seen = [], set()
    for line in tail.split("\n"):
        m = _CWE_LINE.fullmatch(line.strip())
        if m and int(m.group(1)) not in seen:
            seen.add(int(m.group(1)))
            out.append({"num": int(m.group(1)), "name": m.group(2)})
    return out


async def fetch_owasp(cat: Category) -> tuple[str, list[dict]]:
    text = _page_text(await _get(cat.url, BASE, "text/html"))
    mapped = mapped_cwes(text)  # 자르기 전에 뽑아야 끝부분 목록이 남는다
    return text[:MAX_CHARS], mapped


async def fetch_cwe(num: int) -> tuple[str, str, list[int]]:
    raw = await _get(f"{CWE_API}{num}", CWE_API, "json")
    try:
        found = json.loads(raw).get("Weaknesses") or []
    except (ValueError, AttributeError) as exc:
        raise SourceError("예상 밖의 응답") from exc
    if not found:
        raise NotFoundError("없는 번호")
    w = found[0]
    if not isinstance(w, dict) or str(w.get("ID")) != str(num):
        raise SourceError("요청한 번호와 다른 응답")

    name = re.sub(r"\s+", " ", str(w.get("Name", ""))).strip()[:150]
    text = _SOURCE_TAG.sub("", json.dumps({k: w[k] for k in _CWE_KEYS if k in w}, ensure_ascii=False))
    related, seen = [], {num}
    for r in w.get("RelatedWeaknesses") or []:
        cid = str(r.get("CweID", "")) if isinstance(r, dict) else ""
        if re.fullmatch(r"[1-9][0-9]{0,4}", cid) and int(cid) not in seen:
            seen.add(int(cid))
            related.append(int(cid))
    return name, text[:MAX_CHARS], related[:10]


async def build_cwe_map() -> tuple[dict, bool]:
    """OWASP 10개 페이지의 매핑을 뒤집어 CWE 번호 -> OWASP 카테고리 표를 만든다."""
    results = await asyncio.gather(*(fetch_owasp(c) for c in CATEGORIES), return_exceptions=True)
    owasp_of: dict[str, list[int]] = {}
    names: dict[str, str] = {}
    complete = True
    for cat, res in zip(CATEGORIES, results):
        if isinstance(res, BaseException):
            complete = False
            continue
        for item in res[1]:
            owasp_of.setdefault(str(item["num"]), []).append(cat.num)
            names.setdefault(str(item["num"]), item["name"])
    return {"owasp": owasp_of, "names": names}, complete
