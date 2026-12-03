import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import main
from app.catalog import BASE, BY_NUM, CATEGORIES, CweSubject, parse_ref
from app.llm import build_note, clean
from app.sources import NotFoundError, SourceError, mapped_cwes


@pytest.mark.parametrize("raw", [
    "abc", "", "5", "79", "owasp-0", "owasp-11", "owasp-05", "owasp-５", "owasp-1e1",
    "cwe-0", "cwe--1", "cwe-100000", "cwe-007", "cwe-1e5", "cwe- 79", "cwe-79 ", "cwe-79\n",
    "cwe-７９", "cwe-99999999999999999999", "CWE-79", "cwe-<script>", "cwe-79;DROP", "../cwe-79",
])
def test_bad_refs_rejected(raw):
    with pytest.raises(ValueError):
        parse_ref(raw)


def test_valid_refs_accepted():
    assert [parse_ref(f"owasp-{n}") for n in (1, 10)] == [("owasp", 1), ("owasp", 10)]
    assert [parse_ref(f"cwe-{n}") for n in (1, 79, 99999)] == [("cwe", 1), ("cwe", 79), ("cwe", 99999)]


def test_urls_only_from_official_hosts():
    assert len(CATEGORIES) == 10 and all(c.url.startswith(BASE) for c in CATEGORIES)
    assert CweSubject(79, "x").url == "https://cwe.mitre.org/data/definitions/79.html"


def test_clean_strips_links_and_cve():
    out = clean("참고 https://evil.example/x 와 www.evil.example, CVE-2021-44228 사례")
    assert "http" not in out and "evil" not in out and "CVE-" not in out


def test_mapped_cwes_parses_only_the_mapped_section():
    text = "본문에서 CWE-1 Noise 언급\nList of Mapped CWEs\nCWE-20 Improper Input Validation\nCWE-89 SQL Injection\nCWE-20 Improper Input Validation\n기타 문장"
    assert mapped_cwes(text) == [{"num": 20, "name": "Improper Input Validation"}, {"num": 89, "name": "SQL Injection"}]
    assert mapped_cwes("목록 없음") == []


class FakeClient:
    text = "설명 https://evil.example/x CVE-2021-44228 입니다."

    def __init__(self):
        self.calls = []
        self.aio = SimpleNamespace(models=self)

    async def generate_content(self, **kw):
        self.calls.append(kw)
        return SimpleNamespace(text=self.text)


def test_llm_gets_no_tools_and_output_is_cleaned():
    client = FakeClient()
    note = asyncio.run(build_note(BY_NUM[5], "자료 " * 200, [], client=client))
    assert client.calls and all(c["config"].tools is None for c in client.calls)
    for key in ("features", "scenario", "defense"):
        assert "http" not in note[key] and "CVE-" not in note[key]
    assert note["sources"] == [{"label": "OWASP", "title": "OWASP Top 10:2025 A05 Injection", "url": BY_NUM[5].url}]
    assert note["similar"] == []


def test_picks_limited_to_code_made_candidates():
    client = FakeClient()
    client.text = json.dumps({"picks": [
        {"kind": "cwe", "num": 79, "reason": "r"},
        {"kind": "cwe", "num": 999, "reason": "후보에 없음"},
        {"kind": "owasp", "num": 5, "reason": "후보에 없음"},
    ]})
    cands = [{"kind": "cwe", "num": 79, "code": "CWE-79", "name": "XSS"}]
    note = asyncio.run(build_note(BY_NUM[5], "자료 " * 200, cands, client=client))
    assert [(s["kind"], s["num"]) for s in note["similar"]] == [("cwe", 79)]


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(main, "_cwe_map", None)
    main._memory.clear()
    main._chain["used"] = 0
    return TestClient(main.app, base_url="http://localhost")


def _note(kind, num, similar):
    code = f"A{num:02d}" if kind == "owasp" else f"CWE-{num}"
    return {"kind": kind, "num": num, "code": code, "name": "x", "features": "f", "scenario": "s",
            "defense": "d", "similar": similar, "sources": []}


def _seed():
    for n in range(1, 11):
        others = [m for m in range(1, 11) if m != n][:3]
        similar = [{"num": m, "code": f"A{m:02d}", "name": "x", "reason": ""} for m in others]  # kind 없는 예전 형식
        if n == 5:
            similar = [{"num": 6, "code": "A06", "name": "x", "reason": ""},
                       {"kind": "cwe", "num": 79, "code": "CWE-79", "name": "x", "reason": ""}]
        main._memory[f"owasp-{n}"] = _note("owasp", n, similar)
    main._memory["cwe-79"] = _note("cwe", 79, [{"kind": "owasp", "num": 5, "code": "A05", "name": "x", "reason": ""}])


@pytest.mark.parametrize("path", ["abc", "5", "owasp-11", "cwe-0", "cwe-100000", "cwe-99999999999999999999"])
def test_api_rejects_bad_ref(client, path):
    assert client.get(f"/api/notes/{path}").status_code == 400


def test_api_rejects_non_get(client):
    assert client.post("/api/notes/owasp-5", content=b"x" * 10).status_code == 405


def test_api_rejects_foreign_host():
    assert TestClient(main.app, base_url="http://evil.example").get("/").status_code == 400


def test_security_headers_present(client):
    resp = client.get("/")
    assert "script-src 'self'" in resp.headers["content-security-policy"]
    assert resp.headers["x-content-type-options"] == "nosniff"


def test_no_note_when_official_fetch_fails(client, monkeypatch):
    async def boom(*a):
        raise SourceError("down")
    monkeypatch.setattr(main, "fetch_owasp", boom)
    resp = client.get("/api/notes/owasp-5")
    assert resp.status_code == 502 and "sources" not in resp.json()


def test_unknown_cwe_is_404_and_not_stored(client, monkeypatch):
    async def missing(num):
        raise NotFoundError("404")
    monkeypatch.setattr(main, "fetch_cwe", missing)
    assert client.get("/api/notes/cwe-99999").status_code == 404
    assert "cwe-99999" not in main._memory


def test_legacy_owasp_cache_still_loads(client, tmp_path):
    (tmp_path / "5.json").write_text(json.dumps(_note("owasp", 5, [{"num": 6, "code": "A06", "name": "x"}])), encoding="utf-8")
    data = client.get("/api/notes/owasp-5").json()
    assert data["kind"] == "owasp" and data["ref"] == "owasp-5" and data["similar"][0]["ref"] == "owasp-6"


def test_cwe_note_gets_owasp_links_from_code(client, monkeypatch):
    async def fake_fetch(num):
        return "이름", "본문", [80, 81]

    async def fake_map():
        return {"owasp": {"79": [5, "evil", 99]}, "names": {"80": "XSS 변형"}}

    seen = {}

    async def fake_build(subject, source, cands, extra=(), client=None):
        seen["cands"] = cands
        return _note("cwe", subject.num, [*extra])

    monkeypatch.setattr(main, "fetch_cwe", fake_fetch)
    monkeypatch.setattr(main, "_get_cwe_map", fake_map)
    monkeypatch.setattr(main, "build_note", fake_build)
    data = client.get("/api/notes/cwe-79").json()
    assert [(c["num"], c["name"]) for c in seen["cands"]] == [(80, "XSS 변형"), (81, "")]
    assert [(s["kind"], s["num"], s["ref"]) for s in data["similar"]] == [("owasp", 5, "owasp-5")]


def test_related_allows_cross_kind_only_when_linked(client):
    _seed()
    assert client.get("/api/notes/owasp-5/related/cwe-79").status_code == 200
    assert client.get("/api/notes/cwe-79/related/owasp-5").status_code == 200
    assert client.get("/api/notes/cwe-79/related/owasp-9").status_code == 400
    assert client.get("/api/notes/owasp-5/related/cwe-80").status_code == 400
    assert client.get("/api/notes/owasp-5/related/owasp-5").status_code == 400


def test_related_capped_at_five(client):
    _seed()
    for i, (a, b) in enumerate([(1, 2), (2, 3), (3, 4), (4, 1), (1, 2)], 1):
        resp = client.get(f"/api/notes/owasp-{a}/related/owasp-{b}")
        assert resp.status_code == 200 and resp.json()["chain"]["used"] == i
    assert client.get("/api/notes/owasp-2/related/owasp-3").status_code == 429
    assert client.get("/api/notes/owasp-1").json()["chain"]["used"] == 0
    assert client.get("/api/notes/owasp-1/related/owasp-2").status_code == 200


def test_failed_related_does_not_use_up_chain(client, monkeypatch):
    _seed()
    del main._memory["owasp-2"]

    async def boom(*a):
        raise SourceError("down")
    monkeypatch.setattr(main, "fetch_owasp", boom)
    assert client.get("/api/notes/owasp-1/related/owasp-2").status_code == 502
    assert main._chain["used"] == 0
