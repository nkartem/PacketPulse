"use strict";
// Граф связей (вкладка «Анализ»): программа → сайт → IP-адрес → владелец.
// Рисуем по тем же данным, что и таблица, новых запросов в интернет нет.

const GR_MAX = 40; // больше линий уже не прочитать
const GR_COLS = [["app", "Программа"], ["site", "Сайт"], ["addr", "IP-адрес"], ["owner", "Владелец"]];
const GR_ROW = 34;
const gr = { flows: [], picked: "", q: "" };

const grHit = (f) => {
  const text = [f.app, f.host, f.addr, f.asName, f.country].join(" ").toLowerCase();
  return gr.q.toLowerCase().split(/\s+/).every((w) => text.includes(w));
};

function graphData(flows) {
  const nodes = new Map(), links = new Map();
  const node = (col, name, own) => {
    const id = col + ":" + name;
    if (!nodes.has(id)) nodes.set(id, { id, col, name, own, bytes: 0, flows: new Set() });
    return nodes.get(id);
  };
  flows.forEach((f, i) => {
    const bytes = f.rx + f.tx;
    const path = [node(0, f.app || "Не определена", !f.app)];
    if (f.host) path.push(node(1, f.host));
    path.push(node(2, f.addr));
    path.push(f.scope === "lan" ? node(3, "Локальная сеть", true) : f.asName ? node(3, f.asName) : node(3, "Не определён", true));
    path.forEach((n) => { n.bytes += bytes; n.flows.add(i); });
    for (let k = 1; k < path.length; k++) {
      const id = path[k - 1].id + "\n" + path[k].id;
      if (!links.has(id)) links.set(id, { a: path[k - 1], b: path[k], bytes: 0, flows: new Set(), label: "" });
      const l = links.get(id);
      l.bytes += bytes;
      l.flows.add(i);
      if (f.label === "suspicious" || (f.label === "standard" && !l.label)) l.label = f.label;
    }
  });
  // Ставим узел напротив тех, с кем он связан: линии меньше пересекаются.
  const cols = GR_COLS.map((_, c) => [...nodes.values()].filter((n) => n.col === c));
  const rows = Math.max(...cols.map((c) => c.length), 1);
  cols.forEach((col, c) => {
    for (const n of col) {
      const from = c ? [...links.values()].filter((l) => l.b === n) : [];
      n.at = from.length ? from.reduce((s, l) => s + l.a.y, 0) / from.length : -n.bytes;
    }
    col.sort((x, y) => x.at - y.at || y.bytes - x.bytes);
    col.forEach((n, i) => { n.y = ((i + 0.5) * rows) / col.length; });
  });
  return { cols, rows, links: [...links.values()] };
}

function graphHTML() {
  const found = gr.flows.filter(grHit), flows = found.slice(0, GR_MAX);
  if (!flows.length) return `<div class="panel empty">Ничего не найдено</div>`;
  const g = graphData(flows), h = g.rows * GR_ROW;
  const picked = g.cols.flat().find((n) => n.id === gr.picked);
  const lit = (x) => !picked || [...x.flows].some((i) => picked.flows.has(i));
  const max = Math.max(...g.links.map((l) => l.bytes), 1);
  // Колонка занимает 19% ширины, между колонками 8%.
  const left = (c) => c * 27, W = 19;
  const lines = g.links.map((l) => {
    const x1 = left(l.a.col) + W, x2 = left(l.b.col), y1 = l.a.y * GR_ROW, y2 = l.b.y * GR_ROW, m = (x1 + x2) / 2;
    return `<path class="${l.label} ${lit(l) ? "" : "dim"}" stroke-width="${(1.2 + 8 * Math.sqrt(l.bytes / max)).toFixed(1)}" d="M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}"/>`;
  }).join("");
  const boxes = g.cols.flat().map((n) => `<button class="gr-node c${n.col} ${lit(n) ? "" : "dim"}" data-gr="${esc(n.id)}" aria-pressed="${n === picked}"
      style="left:${left(n.col)}%;width:${W}%;top:${(n.y * GR_ROW - 13).toFixed(1)}px" title="${esc(n.name)} · ${fmtBytes(n.bytes)}"${n.own ? "" : ` translate="no"`}>${esc(n.name)}</button>`).join("");
  return `<p class="muted small gr-info" aria-live="polite">${picked ? pickedHTML(picked, flows) : "Нажмите на узел, чтобы увидеть только его связи. Толщина линии показывает объём, цвет: жёлтый требует внимания, красный подозрительный."}</p>
    <div class="gr-scroll"><div class="gr-heads">${GR_COLS.map(([, t], c) => `<b style="left:${left(c)}%">${t}</b>`).join("")}</div>
    <div class="gr" style="height:${h}px"><svg viewBox="0 0 100 ${h}" preserveAspectRatio="none" aria-hidden="true">${lines}</svg>${boxes}</div></div>
    ${found.length > flows.length ? `<p class="muted small">Показаны самые крупные связи: ${flows.length} из ${found.length}. Поиск найдёт остальные.</p>` : ""}`;
}

function pickedHTML(n, flows) {
  const mine = [...n.flows].map((i) => flows[i]);
  const sum = (k) => mine.reduce((s, f) => s + f[k], 0);
  const count = (k) => new Set(mine.map((f) => f[k]).filter(Boolean)).size;
  const who = n.col === 2 ? ` · <a href="#" class="ip" data-ip="${esc(n.name)}">Кому принадлежит этот адрес</a>` : "";
  return `<b class="gr-name">${esc(n.name)}</b> · получено ${fmtBytes(sum("rx"))}, отправлено ${fmtBytes(sum("tx"))} · программ: ${count("app")} · сайтов: ${count("host")} · адресов: ${count("addr")}${who}`;
}

function openGraph() {
  gr.flows = [...(an.data?.flows || [])].sort((a, b) => b.rx + b.tx - a.rx - a.tx);
  gr.picked = "";
  gr.q = an.q;
  if (!gr.flows.length) { openModal("Граф связей", `<div class="empty">За этот отрезок соединений не было.</div>`); return; }
  const body = openModal("Граф связей", `<input type="search" id="grSearch" class="ws-input" placeholder="Программа, сайт, адрес или владелец" aria-label="Программа, сайт, адрес или владелец" value="${esc(gr.q)}">
    <div id="grBox"></div>`, true);
  const box = body.querySelector("#grBox"), draw = () => { box.innerHTML = graphHTML(); };
  body.querySelector("#grSearch").addEventListener("input", (e) => { gr.q = e.target.value.trim(); gr.picked = ""; draw(); });
  box.addEventListener("click", (e) => {
    const b = e.target.closest("[data-gr]");
    if (!b) return;
    const id = b.dataset.gr, at = box.querySelector(".gr-scroll").scrollLeft;
    gr.picked = gr.picked === id ? "" : id;
    draw();
    box.querySelector(".gr-scroll").scrollLeft = at;
    [...box.querySelectorAll("[data-gr]")].find((x) => x.dataset.gr === id)?.focus({ preventScroll: true });
  });
  draw();
}

$("anGraph").addEventListener("click", openGraph);
