import asyncio
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import main
from app.catalog import BASE, BY_NUM, CATEGORIES, parse_id
from app.llm import build_note, clean
from app.sources import SourceError


@pytest.mark.parametrize("raw", [
    "abc", "-1", "0", "11", "1e5", " 5", "5 ", "05", "５", "", "5\n",
    "<script>", "99999999999999999999", "5;DROP", "../5",
])
def test_bad_ids_rejected(raw):
    with pytest.raises(ValueError):
        parse_id(raw)


def test_valid_ids_accepted():
    assert [parse_id(str(n)).num for n in range(1, 11)] == list(range(1, 11))


def test_urls_only_from_official_base():
    assert len(CATEGORIES) == 10
    assert all(c.url.startswith(BASE) for c in CATEGORIES)
    assert BASE.startswith("https://top10.owasp.org/2025/")


def test_clean_strips_links_and_cve():
    out = clean("참고 https://evil.example/x 와 www.evil.example, CVE-2021-44228 사례")
    assert "http" not in out and "evil" not in out and "CVE-" not in out


class FakeClient:
    def __init__(self):
        self.calls = []
        self.aio = SimpleNamespace(models=self)

    async def generate_content(self, **kw):
        self.calls.append(kw)
        return SimpleNamespace(text="설명 https://evil.example/x CVE-2021-44228 입니다.")


def test_llm_gets_no_tools_and_output_is_cleaned():
    client = FakeClient()
    note = asyncio.run(build_note(BY_NUM[5], "자료 " * 200, client))
    assert client.calls and all(c["config"].tools is None for c in client.calls)
    for key in ("features", "scenario", "defense"):
        assert "http" not in note[key] and "CVE-" not in note[key]
    assert note["sources"] == [{"label": "OWASP", "title": "OWASP Top 10:2025 A05 Injection", "url": BY_NUM[5].url}]
    assert note["similar"] == []


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "CACHE_DIR", tmp_path)
    main._memory.clear()
    main._chain["used"] = 0
    return TestClient(main.app, base_url="http://localhost")


def test_api_rejects_bad_id(client):
    assert client.get("/api/notes/abc").status_code == 400
    assert client.get("/api/notes/11").status_code == 400


def test_api_rejects_non_get(client):
    assert client.post("/api/notes/5", content=b"x" * 10).status_code == 405


def test_api_rejects_foreign_host():
    assert TestClient(main.app, base_url="http://evil.example").get("/").status_code == 400


def test_no_note_when_official_fetch_fails(client, monkeypatch):
    async def boom(cat):
        raise SourceError("down")
    monkeypatch.setattr(main, "fetch_official_text", boom)
    resp = client.get("/api/notes/5")
    assert resp.status_code == 502 and "sources" not in resp.json()


def test_security_headers_present(client):
    resp = client.get("/")
    assert "script-src 'self'" in resp.headers["content-security-policy"]
    assert resp.headers["x-content-type-options"] == "nosniff"


def _seed():
    for n in range(1, 11):
        others = [m for m in range(1, 11) if m != n][:3]
        main._memory[n] = {
            "num": n, "code": f"A{n:02d}", "name": "x", "features": "f", "scenario": "s", "defense": "d",
            "similar": [{"num": m, "code": f"A{m:02d}", "name": "x", "reason": ""} for m in others],
            "sources": [],
        }


def test_related_only_recommended_and_capped_at_five(client):
    _seed()
    assert client.get("/api/notes/1/related/9").status_code == 400
    for i, (a, b) in enumerate([(1, 2), (2, 3), (3, 4), (4, 1), (1, 2)], 1):
        resp = client.get(f"/api/notes/{a}/related/{b}")
        assert resp.status_code == 200 and resp.json()["chain"]["used"] == i
    assert client.get("/api/notes/2/related/3").status_code == 429
    assert client.get("/api/notes/1").json()["chain"]["used"] == 0
    assert client.get("/api/notes/1/related/2").status_code == 200


def test_failed_related_does_not_use_up_chain(client, monkeypatch):
    _seed()
    del main._memory[2]

    async def boom(cat):
        raise SourceError("down")

    monkeypatch.setattr(main, "fetch_official_text", boom)
    assert client.get("/api/notes/1/related/2").status_code == 502
    assert main._chain["used"] == 0
