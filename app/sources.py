import re

import httpx
from bs4 import BeautifulSoup

from .catalog import BASE, Category

MAX_BYTES = 2_000_000
MAX_CHARS = 24_000


class SourceError(Exception):
    pass


async def fetch_official_text(cat: Category) -> str:
    url = cat.url
    if not url.startswith(BASE):
        raise SourceError("허용되지 않은 주소")

    buf = bytearray()
    try:
        # 리다이렉트를 따라가면 화이트리스트 밖으로 나갈 수 있어서 끈다.
        async with httpx.AsyncClient(follow_redirects=False, timeout=10.0) as client:
            async with client.stream("GET", url) as resp:
                if resp.status_code != 200:
                    raise SourceError(f"status {resp.status_code}")
                if "text/html" not in resp.headers.get("content-type", ""):
                    raise SourceError("HTML이 아님")
                async for chunk in resp.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > MAX_BYTES:
                        raise SourceError("응답이 너무 큼")
    except httpx.HTTPError as exc:
        raise SourceError(str(exc)) from exc

    return extract_text(bytes(buf))


def extract_text(html: bytes) -> str:
    soup = BeautifulSoup(html, "html.parser")
    root = soup.find("article") or soup.find("main")
    if root is None:
        raise SourceError("본문을 찾지 못함")
    for tag in root(["script", "style", "nav", "svg", "img", "button"]):
        tag.decompose()
    text = root.get_text("\n", strip=True)
    # 본문이 데이터 구분자를 닫고 지시문을 끼워 넣지 못하게 한다.
    text = re.sub(r"</?\s*source\s*>", "", text, flags=re.I)
    if len(text) < 500:
        raise SourceError("본문이 너무 짧음")
    return text[:MAX_CHARS]
