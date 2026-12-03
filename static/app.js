const OFFICIAL_PREFIX = "https://top10.owasp.org/2025/";
const select = document.querySelector("#category");
const goBtn = document.querySelector("#go");
const statusEl = document.querySelector("#status");
const noteEl = document.querySelector("#note");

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

function setStatus(message, isError = false) {
  statusEl.textContent = message;
  statusEl.className = isError ? "error" : "";
}

function render(note) {
  noteEl.replaceChildren();

  const title = el("h2");
  title.tabIndex = -1;
  title.append(el("small", note.code), document.createTextNode(note.name));
  noteEl.append(title, box("특징", note.features, false));

  const pair = el("div", undefined, "grid two");
  pair.append(box("공격 시나리오", note.scenario, true), box("방어법", note.defense, false));
  noteEl.append(pair);

  if (note.similar.length) {
    const section = el("section", undefined, "box");
    section.append(el("h3", "유사 취약점"));
    const wrap = el("div", undefined, "similar");
    for (const s of note.similar) {
      const b = el("button", `${s.code} ${s.name}`);
      b.type = "button";
      if (s.reason) b.append(el("span", s.reason));
      b.addEventListener("click", () => { select.value = String(s.num); load(); });
      wrap.append(b);
    }
    section.append(wrap);
    noteEl.append(section);
  }

  const sources = el("div", undefined, "sources");
  sources.append(el("span", "출처"));
  for (const src of note.sources) {
    if (!src.url.startsWith(OFFICIAL_PREFIX)) continue;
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

async function load() {
  const value = select.value;
  if (!/^(10|[1-9])$/.test(value)) return;
  goBtn.disabled = select.disabled = true;
  setStatus("공식 문서를 가져와 정리하는 중이에요. 처음 한 번은 10초 정도 걸려요.");
  try {
    const resp = await fetch(`/api/notes/${value}`);
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "노트를 불러오지 못했어요.");
    render(data);
    setStatus("");
  } catch (err) {
    setStatus(err.message, true);
  } finally {
    goBtn.disabled = select.disabled = false;
  }
}

async function init() {
  try {
    const resp = await fetch("/api/categories");
    for (const c of await resp.json()) {
      const opt = el("option", `${c.code} ${c.name}`);
      opt.value = String(c.num);
      select.append(opt);
    }
    select.disabled = goBtn.disabled = false;
  } catch {
    setStatus("카테고리 목록을 불러오지 못했어요. 서버가 켜져 있는지 확인해 주세요.", true);
  }
}

goBtn.addEventListener("click", load);
init();
