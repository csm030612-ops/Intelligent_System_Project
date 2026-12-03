const ALLOWED_SOURCE_PREFIXES = ["https://top10.owasp.org/2025/", "https://cwe.mitre.org/data/definitions/"];
const kindRadios = document.querySelectorAll('input[name="kind"]');
const owaspField = document.querySelector("#owasp-field");
const cweField = document.querySelector("#cwe-field");
const select = document.querySelector("#category");
const cweInput = document.querySelector("#cwe-num");
const goBtn = document.querySelector("#go");
const statusEl = document.querySelector("#status");
const noteEl = document.querySelector("#note");

let trail = [];
let busy = false;

// LLM이 만든 문장은 textContent로만 넣는다. innerHTML은 쓰지 않는다.
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function richText(container, text) {
  let list = null;
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) { list = null; continue; }
    if (trimmed.startsWith("- ")) {
      if (!list) { list = el("ul"); container.append(list); }
      list.append(el("li", trimmed.slice(2)));
    } else {
      list = null;
      container.append(el("p", trimmed));
    }
  }
}

function box(title, text, generated) {
  const section = el("section", undefined, generated ? "box generated" : "box");
  section.append(el("h3", title));
  if (generated) section.append(el("span", "AI가 재구성한 예시", "tag"));
  richText(section, text);
  return section;
}

function linkBox(title, items, exhausted, note) {
  if (!items.length) return null;
  const section = el("section", undefined, "box");
  section.append(el("h3", title));
  const wrap = el("div", undefined, "similar");
  for (const s of items) {
    const b = el("button", `${s.code} ${s.name}`.trim());
    b.type = "button";
    b.disabled = exhausted;
    if (s.reason) b.append(el("span", s.reason));
    b.addEventListener("click", () => related(note.ref, s.ref));
    wrap.append(b);
  }
  section.append(wrap);
  return section;
}

function setStatus(message, isError = false) {
  statusEl.textContent = message;
  statusEl.className = isError ? "error" : "";
}

function currentKind() {
  return document.querySelector('input[name="kind"]:checked').value;
}

function setMode(kind) {
  for (const r of kindRadios) r.checked = r.value === kind;
  owaspField.hidden = kind !== "owasp";
  cweField.hidden = kind !== "cwe";
}

function lock(on) {
  goBtn.disabled = select.disabled = cweInput.disabled = on;
  for (const r of kindRadios) r.disabled = on;
}

function render(note) {
  noteEl.replaceChildren();

  const title = el("h2");
  title.tabIndex = -1;
  title.append(el("small", note.code), document.createTextNode(note.name));
  const path = trail.map((t) => `${t.code} ${t.name}`.trim()).join(" > ");
  noteEl.append(
    title,
    el("p", `탐색 경로: ${path}  |  연관 검색 ${note.chain.used}/${note.chain.max}`, "trail"),
    box("특징", note.features, false),
  );

  const pair = el("div", undefined, "grid two");
  pair.append(box("공격 시나리오", note.scenario, true), box("방어법", note.defense, false));
  noteEl.append(pair);

  const exhausted = note.chain.used >= note.chain.max;
  const sameKind = note.similar.filter((s) => s.kind === note.kind);
  const otherKind = note.similar.filter((s) => s.kind !== note.kind);
  const otherTitle = note.kind === "owasp" ? "연결된 CWE" : "연결된 OWASP 카테고리";
  const boxes = [linkBox("유사 취약점", sameKind, exhausted, note), linkBox(otherTitle, otherKind, exhausted, note)].filter(Boolean);
  noteEl.append(...boxes);
  if (exhausted && boxes.length) {
    boxes.at(-1).append(el("p", `연관 검색 한도(${note.chain.max}번)에 도달했어요. 위에서 새로 골라 다시 시작해 주세요.`, "limit"));
  }

  const sources = el("div", undefined, "sources");
  sources.append(el("span", "출처"));
  for (const src of note.sources) {
    if (!ALLOWED_SOURCE_PREFIXES.some((p) => src.url.startsWith(p))) continue;
    const a = el("a", `${src.label} · ${src.title}`);
    a.href = src.url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    sources.append(a);
  }
  noteEl.append(sources);

  noteEl.hidden = false;
  title.focus();
}

// 횟수 제한은 서버가 센다. 화면은 서버가 돌려준 chain 값을 보여주기만 한다.
async function run(url, nextTrail) {
  if (busy) return;
  busy = true;
  lock(true);
  setStatus("공식 자료를 가져와 정리하는 중이에요. 처음 한 번은 10초 정도 걸려요.");
  try {
    const resp = await fetch(url);
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "노트를 불러오지 못했어요.");
    trail = nextTrail(data);
    setMode(data.kind);
    if (data.kind === "owasp") select.value = String(data.num);
    else cweInput.value = String(data.num);
    render(data);
    setStatus("");
  } catch (err) {
    setStatus(err.message, true);
  } finally {
    busy = false;
    lock(false);
  }
}

function load() {
  if (currentKind() === "owasp") {
    if (!/^(10|[1-9])$/.test(select.value)) return;
    run(`/api/notes/owasp-${select.value}`, (n) => [n]);
    return;
  }
  // 서버와 같은 규칙으로 먼저 거른다. 최종 검증은 서버가 한다.
  if (!/^[1-9][0-9]{0,4}$/.test(cweInput.value)) {
    setStatus("CWE 번호는 1~99999 사이의 정수만 입력할 수 있어요.", true);
    return;
  }
  run(`/api/notes/cwe-${cweInput.value}`, (n) => [n]);
}

function related(fromRef, toRef) {
  run(`/api/notes/${fromRef}/related/${toRef}`, (n) => [...trail, n]);
}

async function init() {
  try {
    const resp = await fetch("/api/categories");
    for (const c of await resp.json()) {
      const opt = el("option", `${c.code} ${c.name}`);
      opt.value = String(c.num);
      select.append(opt);
    }
    lock(false);
  } catch {
    setStatus("카테고리 목록을 불러오지 못했어요. 서버가 켜져 있는지 확인해 주세요.", true);
  }
}

for (const r of kindRadios) r.addEventListener("change", () => { setMode(currentKind()); setStatus(""); });
cweInput.addEventListener("input", () => { cweInput.value = cweInput.value.replace(/[^0-9]/g, "").slice(0, 5); });
cweInput.addEventListener("keydown", (e) => { if (e.key === "Enter") load(); });
goBtn.addEventListener("click", load);
init();
