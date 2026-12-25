"use strict";
// Граф связей (вкладка «Анализ»): программа → сервис → сайт (или
// IP-адрес, если имени нет) → владелец адреса.
// Рисуем по тем же данным, что и таблица, новых запросов в интернет нет.
// Находки (маяки, признаки атак, автозапуск, уязвимости) в оценку добавляет
// агент: internal/server/signs.go.

const GR_MAX = 40; // больше линий уже не прочитать
const GR_COLS = [["app", "Программа"], ["brand", "Сервис"], ["site", "Сайт или IP-адрес"], ["owner", "Владелец"]];
const GR_ROW = 34;
const gr = { flows: [], picked: "", q: "", pick: {}, loading: false };

// Фильтры по данным: из чего строится список и как подписать то, чего нет.
const GR_PICKS = {
  app: { all: "Все программы", label: "Программа", of: (f) => f.app, none: "Не определена" },
  brand: { all: "Все сервисы", label: "Сервис", of: (f) => f.scope === "lan" ? GR_LAN : grBrand(f), none: "Не определён" },
  country: { all: "Все страны", label: "Страна", of: (f) => f.scope === "lan" ? GR_LAN : f.country || "", none: "Не определена", name: (c) => grCountry(c) },
  owner: { all: "Все владельцы", label: "Владелец", of: (f) => f.scope === "lan" ? GR_LAN : f.asName || "", none: "Не определён" },
};
// Название из обратного DNS не проверено: в узел сервиса его не складываем.
const grBrand = (f) => f.brandBy === "ptr" ? "" : f.brand || "";
const GR_LAN = "\nlan"; // перевода строки в настоящих названиях нет

const grRegions = new Intl.DisplayNames([LOCALE], { type: "region", fallback: "code" });
function grCountry(code) {
  try { return grRegions.of(code); } catch { return code; } // не код страны
}

const grHit = (f) => {
  if (gr.pick.label && f.label !== gr.pick.label) return false;
  for (const k in GR_PICKS) if (gr.pick[k] !== undefined && GR_PICKS[k].of(f) !== gr.pick[k]) return false;
  const text = [f.app, f.brand, tr(f.brand), f.host, f.addr, f.asName, f.country, f.country && grCountry(f.country)].join(" ").toLowerCase();
  return gr.q.toLowerCase().split(/\s+/).every((w) => text.includes(w));
};

// Значения списков идут по объёму. Номер вместо самого значения: оно пришло из сети.
function grValues(k) {
  const sum = new Map();
  for (const f of gr.flows) sum.set(GR_PICKS[k].of(f), (sum.get(GR_PICKS[k].of(f)) || 0) + f.rx + f.tx);
  return [...sum].sort((a, b) => b[1] - a[1]).map(([v]) => v);
}

function grFilters() {
  const opt = (v, text, on, raw) => `<option value="${esc(v)}" ${on ? "selected" : ""}${raw ? ` translate="no"` : ""}>${esc(text)}</option>`;
  const list = (k) => {
    const p = GR_PICKS[k];
    return `<select data-gr-pick="${k}" aria-label="${p.label}">${opt("", p.all)}${grValues(k).map((v, i) => {
      const own = v === GR_LAN ? "Локальная сеть" : v ? "" : p.none;
      return opt(i, own || (p.name ? p.name(v) : v), gr.pick[k] === v, !own);
    }).join("")}</select>`;
  };
  const range = { hour: "Час", day: "День", week: "Неделя" };
  const label = { suspicious: "Подозрительные", standard: "Требуют внимания", normal: "Обычные" };
  return `<select data-gr-pick="device" aria-label="Чей трафик">${opt("", "Этот Mac", !an.device)}${an.devices.map((d) => opt(d.mac, d.name || d.ip || d.mac, d.mac === an.device, true)).join("")}</select>
    <select data-gr-pick="range" aria-label="Период">${Object.entries(range).map(([k, t]) => opt(k, t, k === an.range)).join("")}</select>
    ${an.device ? "" : list("app")}${list("brand")}${list("country")}${list("owner")}
    <select data-gr-pick="label" aria-label="Оценка">${opt("", "Любая оценка")}${Object.entries(label).map(([k, t]) => opt(k, t, k === gr.pick.label)).join("")}</select>
    <button class="btn2" data-gr-reset ${Object.keys(gr.pick).length || gr.q ? "" : "hidden"}>Сбросить фильтры</button>`;
}

// layoutGraph раскладывает связи по колонкам. Связь это путь из узлов
// [колонка, имя, свой ли текст], её толщина weight и оценка label.
// bad: в каких колонках узлы такой связи красные. Нужна и окну «Анализ пакетов» устройства (lan-analyze.js).
function layoutGraph(items, bad = [1, 2]) {
  const nodes = new Map(), links = new Map();
  const node = ([col, name, own]) => {
    const id = col + ":" + name;
    if (!nodes.has(id)) nodes.set(id, { id, col, name, own, bytes: 0, flows: new Set(), risk: false, bad: false });
    return nodes.get(id);
  };
  items.forEach((it, i) => {
    const path = it.path.map(node);
    path.forEach((n) => { n.bytes += it.weight; n.flows.add(i); });
    // Крайние узлы обычно общие с безобидными связями: их не помечаем.
    if (it.label === "suspicious") path.forEach((n) => { n.risk = true; n.bad ||= bad.includes(n.col); });
    for (let k = 1; k < path.length; k++) {
      const id = path[k - 1].id + "\n" + path[k].id;
      if (!links.has(id)) links.set(id, { a: path[k - 1], b: path[k], bytes: 0, flows: new Set(), label: "" });
      const l = links.get(id);
      l.bytes += it.weight;
      l.flows.add(i);
      if (it.label === "suspicious" || (it.label === "standard" && !l.label)) l.label = it.label;
    }
  });
  // Ставим узел напротив тех, с кем он связан: линии меньше пересекаются.
  // Подозрительное сверху, чтобы его не искать прокруткой.
  const cols = GR_COLS.map((_, c) => [...nodes.values()].filter((n) => n.col === c));
  const rows = Math.max(...cols.map((c) => c.length), 1);
  cols.forEach((col, c) => {
    for (const n of col) {
      const from = c ? [...links.values()].filter((l) => l.b === n) : [];
      n.at = from.length ? from.reduce((s, l) => s + l.a.y, 0) / from.length : -n.bytes;
    }
    col.sort((x, y) => (c ? 0 : y.risk - x.risk) || x.at - y.at || y.risk - x.risk || y.bytes - x.bytes);
    col.forEach((n, i) => { n.y = ((i + 0.5) * rows) / col.length; });
  });
  return { cols, rows, links: [...links.values()] };
}

// drawGraph рисует раскладку. heads: заголовки колонок, tip: подсказка узла.
function drawGraph(g, heads, pickedId, tip) {
  const h = g.rows * GR_ROW;
  const picked = g.cols.flat().find((n) => n.id === pickedId);
  const lit = (x) => !picked || [...x.flows].some((i) => picked.flows.has(i));
  const max = Math.max(...g.links.map((l) => l.bytes), 1);
  // Колонка занимает 19% ширины, между колонками 8%.
  const left = (c) => c * 27, W = 19;
  const lines = g.links.map((l) => {
    const x1 = left(l.a.col) + W, x2 = left(l.b.col), y1 = l.a.y * GR_ROW, y2 = l.b.y * GR_ROW, m = (x1 + x2) / 2;
    return `<path class="${l.label} ${lit(l) ? "" : "dim"}" stroke-width="${(1.2 + 8 * Math.sqrt(l.bytes / max)).toFixed(1)}" d="M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}"/>`;
  }).join("");
  const boxes = g.cols.flat().map((n) => `<button class="gr-node c${n.col} ${n.bad ? "bad" : ""} ${lit(n) ? "" : "dim"}" data-gr="${esc(n.id)}" aria-pressed="${n === picked}"
      style="left:${left(n.col)}%;width:${W}%;top:${(n.y * GR_ROW - 13).toFixed(1)}px" title="${esc(tip(n))}"${n.own ? "" : ` translate="no"`}>${n.bad ? "⚠ " : ""}${esc(n.name)}</button>`).join("");
  return `<div class="gr-scroll"><div class="gr-heads">${heads.map((t, c) => `<b style="left:${left(c)}%">${t}</b>`).join("")}</div>
    <div class="gr" style="height:${h}px"><svg viewBox="0 0 100 ${h}" preserveAspectRatio="none" aria-hidden="true">${lines}</svg>${boxes}</div></div>`;
}

const grSite = (f) => f.host || f.addr;

function graphData(flows) {
  return layoutGraph(flows.map((f) => {
    const path = [[0, f.app || "Не определена", !f.app]];
    if (grBrand(f)) path.push([1, grBrand(f)]);
    path.push([2, grSite(f)], f.scope === "lan" ? [3, "Локальная сеть", true] : f.asName ? [3, f.asName] : [3, "Не определён", true]);
    return { path, weight: f.rx + f.tx, label: f.label };
  }), [2]); // сервис общий с безобидными связями
}

function graphHTML() {
  const found = gr.flows.filter(grHit), flows = found.slice(0, GR_MAX);
  if (gr.loading) return `<div class="empty">Собираю трафик…</div>`;
  if (an.error) return `<div class="banner inline err">${esc(an.error)}</div>`;
  if (!gr.flows.length) return `<div class="empty">За этот отрезок соединений не было.</div>`;
  if (!flows.length) return `<div class="panel empty">Ничего не найдено</div>`;
  const g = graphData(flows);
  const picked = g.cols.flat().find((n) => n.id === gr.picked);
  return `${alertsHTML(flows)}<p class="muted small gr-info" aria-live="polite">${picked ? pickedHTML(picked, flows) : "Нажмите на узел, чтобы увидеть только его связи. Толщина линии показывает объём, цвет: жёлтый требует внимания, красный подозрительный."}</p>
    ${drawGraph(g, GR_COLS.map(([, t]) => t), gr.picked, (n) => `${n.name} · ${fmtBytes(n.bytes)}${n.bad ? " · подозрительная связь" : ""}`)}
    ${found.length > flows.length ? `<p class="muted small">Показаны подозрительные и самые крупные связи: ${flows.length} из ${found.length}. Остальные найдут поиск и фильтры.</p>` : ""}`;
}

const grWhy = (list) => list.filter((r) => r.code !== "ok").map((r) => `<span class="an-why">${esc(r.text)}</span>`).join("");

// Подозрительные связи списком: на картинке не видно, почему линия красная.
function alertsHTML(flows) {
  const bad = flows.filter((f) => f.label === "suspicious");
  if (!bad.length) return `<p class="small gr-calm">Среди этих связей подозрительных нет.</p>`;
  return `<div class="gr-alerts"><b>Подозрительные связи: ${fmtNum(bad.length)}</b><ul>${bad.map((f) => {
    const id = "2:" + grSite(f);
    return `<li><button data-gr="${esc(id)}" aria-pressed="${gr.picked === id}" title="Показать на графе">${f.app ? `<span translate="no">${esc(f.app)}</span>` : "Не определена"} → <span translate="no">${esc(f.host || f.addr)}${f.port ? ":" + esc(f.port) : ""}</span></button><div>${grWhy(f.reasons)}</div></li>`;
  }).join("")}</ul></div>`;
}

function pickedHTML(n, flows) {
  const mine = [...n.flows].map((i) => flows[i]);
  const sum = (k) => mine.reduce((s, f) => s + f[k], 0);
  const count = (k) => new Set(mine.map((f) => f[k]).filter(Boolean)).size;
  // Причины подозрительных связей уже есть в списке над графом.
  const why = grWhy([...new Map(mine.filter((f) => f.label !== "suspicious").flatMap((f) => f.reasons).map((r) => [r.text, r])).values()].slice(0, 6));
  const ips = n.col === 2 ? [...new Set(mine.map((f) => f.addr))] : [];
  const who = ips.length ? `<br>Кому принадлежит адрес: ${ips.slice(0, 5).map((ip) => `<a href="#" class="ip mono" data-ip="${esc(ip)}">${esc(ip)}</a>`).join(", ")}${ips.length > 5 ? "…" : ""}` : "";
  return `<b class="gr-name">${esc(n.name)}</b> · получено ${fmtBytes(sum("rx"))}, отправлено ${fmtBytes(sum("tx"))} · программ: ${count("app")} · сайтов: ${count("host")} · адресов: ${count("addr")}${who}${why ? `<br>${why}` : ""}`;
}

// Подозрительные впереди: иначе маленькие связи не попали бы на картинку.
function grTake() {
  const bad = (f) => f.label === "suspicious";
  gr.flows = [...(an.data?.flows || [])].sort((a, b) => bad(b) - bad(a) || b.rx + b.tx - a.rx - a.tx);
  gr.loading = !an.data && !an.error;
  for (const k in GR_PICKS) if (gr.pick[k] !== undefined && !gr.flows.some((f) => GR_PICKS[k].of(f) === gr.pick[k])) delete gr.pick[k];
}

function openGraph() {
  gr.picked = "";
  gr.q = an.q;
  gr.pick = an.label ? { label: an.label } : {};
  grTake();
  const body = openModal("Граф связей", `<div class="filters" id="grFilters"></div>
    <input type="search" id="grSearch" class="ws-input" placeholder="Программа, сайт, адрес или владелец" aria-label="Программа, сайт, адрес или владелец" value="${esc(gr.q)}">
    <div id="grBox"></div>`, true);
  const box = body.querySelector("#grBox"), bar = body.querySelector("#grFilters"), search = body.querySelector("#grSearch");
  const draw = () => { box.innerHTML = graphHTML(); };
  const drawAll = () => {
    const at = document.activeElement?.dataset?.grPick;
    bar.innerHTML = grFilters();
    if (at) bar.querySelector(`[data-gr-pick="${at}"]`)?.focus();
    draw();
  };
  // Период и устройство общие со вкладкой: граф и таблица показывают одно и то же.
  const reload = async () => {
    an.data = null;
    an.error = "";
    saveAnPick();
    renderAnalysis();
    grTake();
    drawAll();
    await pollAnalysis();
    if (!box.isConnected) return;
    grTake();
    drawAll();
  };
  search.addEventListener("input", () => { gr.q = search.value.trim(); gr.picked = ""; drawAll(); });
  bar.addEventListener("change", (e) => {
    const k = e.target.dataset.grPick, v = e.target.value;
    gr.picked = "";
    if (k === "device" || k === "range") { an[k] = v; return reload(); }
    if (v === "") delete gr.pick[k];
    else gr.pick[k] = k === "label" ? v : grValues(k)[v];
    drawAll();
  });
  bar.addEventListener("click", (e) => {
    if (!e.target.closest("[data-gr-reset]")) return;
    gr.pick = {};
    gr.q = search.value = gr.picked = "";
    drawAll();
    search.focus();
  });
  box.addEventListener("click", (e) => {
    const b = e.target.closest("[data-gr]");
    if (!b) return;
    const id = b.dataset.gr, inList = !!b.closest(".gr-alerts"), at = box.querySelector(".gr-scroll").scrollLeft, top = box.querySelector(".gr-alerts ul")?.scrollTop;
    gr.picked = gr.picked === id ? "" : id;
    draw();
    box.querySelector(".gr-scroll").scrollLeft = at;
    if (top) box.querySelector(".gr-alerts ul").scrollTop = top;
    [...box.querySelectorAll(inList ? ".gr-alerts [data-gr]" : ".gr [data-gr]")].find((x) => x.dataset.gr === id)?.focus({ preventScroll: true });
  });
  drawAll();
}

$("anGraph").addEventListener("click", openGraph);
