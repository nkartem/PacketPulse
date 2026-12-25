"use strict";
// Окно «Анализ» вкладки «Пакеты»: выводы и статистика, а рядом граф, кто с кем
// обменивается. Считает агент (internal/wire/review.go) по пакетам, которые
// видны с текущим фильтром. Рисование общее с «Графом связей» (graph.js).
// Функции rv* до раздела «окно» не трогают страницу: их проверяет test/review.test.js.

const RV_MAX = 40;    // больше линий уже не прочитать
const RV_ROWS = 100;  // строк в таблице под графом
const RV_RATE = { suspicious: "Подозрительные", standard: "Требуют внимания", normal: "Обычные" };

const rvBytes = (f) => f.up + f.down;

// rvWho: как назвать участника. name(ip) это имя устройства из локальной сети.
// Второе значение: свой ли это текст, его можно переводить.
function rvWho(f, side, name) {
  if (side === "client") return f.clientSelf ? ["Этот Mac", true] : [name(f.client) || f.client || "Неизвестно", !f.client];
  if (f.addrs) return ["Много адресов", true];
  if (f.serverSelf) return ["Этот Mac", true];
  if (f.cast) return [f.server ? "Всем в сети · " + f.server : "Всем в сети", true];
  return [f.host || name(f.server) || f.server || "Неизвестно", !f.host && !f.server];
}

function rvPort(f) {
  if (f.ports) return ["Много портов", true];
  return f.port ? [`${f.l4} ${f.port}`, false] : ["Без порта", true];
}

// rvPath: путь связи на графе. by: что в первой колонке, адрес или программа.
function rvPath(f, by, name) {
  const first = by === "proc" ? [f.proc || "Не определена", !f.proc] : rvWho(f, "client", name);
  return [[0, ...first], [1, f.app, false], [2, ...rvPort(f)], [3, ...(f.brand && !f.addrs ? [f.brand, false] : rvWho(f, "server", name))]];
}

function rvHit(f, pick, name) {
  if (pick.app && f.app !== pick.app) return false;
  if (pick.label && f.label !== pick.label) return false;
  const q = (pick.q || "").trim().toLowerCase();
  return !q || [f.client, f.server, f.host, f.brand, f.proc, f.app, rvPort(f)[0], rvWho(f, "client", name)[0], rvWho(f, "server", name)[0]]
    .some((s) => s && (s.toLowerCase().includes(q) || tr(s).toLowerCase().includes(q)));
}

// ---------- окно ----------

function rvOwnText([text, own]) {
  return own ? esc(text) : `<span translate="no">${esc(text)}</span>`;
}

const rvShow = (filter, text = "Показать пакеты") => filter ? `<button class="btn2" data-rv-filter="${esc(filter)}" title="${esc(filter)}">${text}</button>` : "";

function rvFindMore(f) {
  const act = f.kind === "attacks" ? `<button class="btn2" data-rv-attacks>Показать запросы</button>` : rvShow(f.filter);
  return `${f.who ? `<div class="mono rv-who" translate="no">${esc(f.who)}</div>` : ""}${act ? `<div class="rv-act">${act}</div>` : ""}`;
}

function rvSharesHTML(title, list, label) {
  if (!list.length) return "";
  const max = list[0].bytes || 1;
  const row = (x, inner) => x.filter ? `<button class="rv-share" data-rv-filter="${esc(x.filter)}" title="Показать эти пакеты в списке">${inner}</button>` : `<div class="rv-share off">${inner}</div>`;
  return `<div class="panel"><div class="label muted small">${title}</div>
    ${list.map((x) => row(x, `<span class="ell">${label(x)}</span>
      <span class="la-bar"><i style="width:${((100 * x.bytes) / max).toFixed(0)}%"></i></span><span class="num muted">${fmtBytes(x.bytes)}</span>`)).join("")}</div>`;
}

function rvAnalysisHTML(r, name) {
  if (!r.packets) return laVerdictHTML("", `<div class="empty">${ws.applied ? "Ни один пакет не подходит под фильтр" : "Пакетов пока нет. Начните захват или откройте файл."}</div>`, []);
  const tile = (label, v) => `<div><div class="label muted small">${label}</div><div class="value">${v}</div></div>`;
  const from = Date.parse(r.start), sec = r.duration;
  const host = (x) => {
    const n = x.host || name(x.name);
    return x.self ? `Этот Mac <span class="muted" translate="no">${esc(x.name)}</span>` : `<span translate="no">${n ? `${esc(n)} <span class="muted">${esc(x.name)}</span>` : esc(x.name)}</span>`;
  };
  const plain = (x) => `<span translate="no">${esc(x.name)}</span>`;
  return `${laVerdictHTML(r.level, `<p class="muted small">Это подсказки по видимым пакетам, а не приговор: содержимое HTTPS зашифровано, а медленный перебор портов можно не заметить.${ws.status?.source === "file" ? "" : " Обычно здесь виден только трафик этого Mac и общие рассылки, а не вся сеть."}</p>`, r.findings, rvFindMore)}
    <h3>Статистика</h3>
    <div class="panel"><div class="rv-tiles">${tile("Пакетов", fmtNum(r.packets))}${tile("Объём", fmtBytes(r.bytes))}${tile("Длительность", sec.toFixed(1) + " с")}${tile("Средняя скорость", fmtRate(r.bytes / Math.max(sec, 1)))}${tile("Связей", fmtNum(r.flowCount))}</div>
      <div class="label muted small" style="margin-top:12px">Пакеты по времени: ${clock(from)} – ${clock(from + sec * 1000)}</div>${sparkSVG(r.bars, 600, 46)}</div>
    <div class="grid2" style="margin-top:12px">${rvSharesHTML("Протоколы", r.protos, plain)}${rvSharesHTML("Сервисы", r.brands || [], (x) => esc(x.name))}${rvSharesHTML("Самые активные адреса", r.hosts, host)}${rvSharesHTML("Программы", r.procs, plain)}</div>
    <p class="muted small">Нажмите на строку, чтобы увидеть эти пакеты в списке. Подробные таблицы есть в окне «Статистика».</p>`;
}

function rvLinksHTML(flows, name) {
  const top = flows.slice(0, RV_ROWS);
  return `<div class="table-wrap rv-links"><table class="lanpk"><thead><tr><th>Кто начал</th><th>С кем</th><th>Протокол</th><th class="num">Пакетов</th><th class="num">Отправил</th><th class="num">Получил</th><th>Оценка</th><th></th></tr></thead>
    <tbody>${top.map((f) => `<tr><td>${rvOwnText(rvWho(f, "client", name))}${f.proc ? `<div class="muted small" translate="no">${esc(f.proc)}</div>` : ""}</td>
      <td>${brandTag(f.brand)}${f.brand ? " " : ""}${rvOwnText(rvWho(f, "server", name))}${f.server && !f.cast && rvWho(f, "server", name)[0] !== f.server ? `<div class="muted small mono" translate="no">${esc(f.server)}</div>` : ""}</td>
      <td><span translate="no">${esc(f.app)}</span><div class="muted small">${rvOwnText(rvPort(f))}${f.ports ? ": " + fmtNum(f.ports) : f.addrs ? ` · адресов: ${fmtNum(f.addrs)}` : ""}</div></td>
      <td class="num">${fmtNum(f.packets)}</td><td class="num">${fmtBytes(f.up)}</td><td class="num">${fmtBytes(f.down)}</td>
      <td class="wrap">${levelTag(AN_LABEL[f.label]?.c || "", AN_LABEL[f.label]?.t || f.label)} ${(f.reasons || []).map((t) => `<span class="an-why">${esc(t)}</span>`).join("")}</td>
      <td>${rvShow(f.filter, "Показать")}</td></tr>`).join("")}</tbody></table></div>
    ${top.length < flows.length ? `<p class="muted small">Показано: ${top.length} из ${fmtNum(flows.length)}</p>` : ""}`;
}

function rvGraphHTML(r, pick, name) {
  if (!r.packets) return rvAnalysisHTML(r, name);
  const found = r.flows.filter((f) => rvHit(f, pick, name)), flows = found.slice(0, RV_MAX);
  if (!flows.length) return `<div class="panel empty">Ничего не найдено</div>`;
  const g = layoutGraph(flows.map((f) => ({ path: rvPath(f, pick.by, name), weight: rvBytes(f), label: f.label })));
  const picked = g.cols.flat().find((n) => n.id === pick.node);
  const mine = picked ? [...picked.flows].map((i) => flows[i]) : found;
  const heads = [pick.by === "proc" ? "Программа" : "Кто начал", "Протокол", "Порт", "С кем"];
  return `<p class="muted small gr-info" aria-live="polite">${picked
      ? `<b class="gr-name"${picked.own ? "" : ` translate="no"`}>${esc(picked.name)}</b> · связей: ${fmtNum(mine.length)} · пакетов: ${fmtNum(mine.reduce((s, f) => s + f.packets, 0))} · ${fmtBytes(picked.bytes)}`
      : "Нажмите на узел, чтобы увидеть только его связи. Толщина линии показывает объём, цвет: жёлтый требует внимания, красный подозрительный."}</p>
    ${drawGraph(g, heads, pick.node, (n) => `${n.name} · ${fmtBytes(n.bytes)}`)}
    ${found.length > flows.length ? `<p class="muted small">На картинке подозрительные и самые крупные связи: ${flows.length} из ${fmtNum(found.length)}. Остальные найдут поиск и фильтры.</p>` : ""}
    ${r.flowCount > r.flows.length ? `<p class="muted small">Связей слишком много, агент прислал самые важные: ${fmtNum(r.flows.length)} из ${fmtNum(r.flowCount)}. Сузьте фильтр на вкладке.</p>` : ""}
    <h3>Связи</h3>${rvLinksHTML(mine, name)}`;
}

function rvBarHTML(r, pick) {
  const opt = (v, text, on, raw) => `<option value="${esc(v)}"${on ? " selected" : ""}${raw ? ` translate="no"` : ""}>${esc(text)}</option>`;
  const apps = [...new Set(r.flows.map((f) => f.app))].sort();
  return `<input type="search" class="ws-input" data-rv-pick="q" placeholder="Адрес, сайт, программа или порт" aria-label="Адрес, сайт, программа или порт" value="${esc(pick.q)}">
    ${r.flows.some((f) => f.proc) ? `<select data-rv-pick="by" aria-label="Первая колонка">${opt("addr", "Слева адреса", pick.by === "addr")}${opt("proc", "Слева программы", pick.by === "proc")}</select>` : ""}
    <select data-rv-pick="app" aria-label="Протокол">${opt("", "Все протоколы", !pick.app)}${apps.map((a) => opt(a, a, a === pick.app, true)).join("")}</select>
    <select data-rv-pick="label" aria-label="Оценка">${opt("", "Любая оценка", !pick.label)}${Object.entries(RV_RATE).map(([k, t]) => opt(k, t, k === pick.label)).join("")}</select>`;
}

async function openReview(view) {
  const body = openModal(tr("Анализ пакетов") + (ws.applied ? " · " + ws.applied : ""), `<div class="pk-head">
      <div class="tabs seg"><button data-rv-view="analysis">Выводы и статистика</button><button data-rv-view="graph">Граф</button></div>
      <button class="btn2" data-rv-reload>Обновить</button></div>
    <div class="filters" id="rvBar" hidden></div><div id="rvBox"></div>`, true);
  const bar = body.querySelector("#rvBar"), box = body.querySelector("#rvBox"), reload = body.querySelector("[data-rv-reload]");
  const filter = ws.applied;
  const pick = { by: "addr", q: "", app: "", label: "", node: "" };
  let r = null;
  // В открытом файле чужая сеть: имена своих устройств к ней не относятся.
  const name = (ip) => {
    const d = r?.source !== "file" && ip ? devByIP(ip) : null;
    return d ? devTitle(d) : r?.source !== "file" ? shareName(ip) : "";
  };
  const draw = () => {
    body.querySelectorAll("[data-rv-view]").forEach((b) => {
      b.classList.toggle("active", b.dataset.rvView === view);
      b.setAttribute("aria-pressed", b.dataset.rvView === view);
    });
    bar.hidden = view !== "graph" || !r?.packets;
    if (r) box.innerHTML = view === "graph" ? rvGraphHTML(r, pick, name) : rvAnalysisHTML(r, name);
  };
  // Окно само не обновляется: иначе картинка менялась бы, пока её изучают.
  const load = async () => {
    reload.disabled = true;
    r = null;
    draw();
    box.innerHTML = `<div class="empty">Разбираю пакеты…</div>`;
    try {
      const res = await getJSON("api/wire/review?filter=" + encodeURIComponent(filter));
      if (!body.isConnected) return;
      r = res;
      if (!r.flows.some((f) => f.app === pick.app)) pick.app = "";
      if (!r.flows.some((f) => f.proc)) pick.by = "addr";
      pick.node = "";
      bar.innerHTML = rvBarHTML(r, pick);
      draw();
    } catch (e) {
      // Страница новее агента: он ещё не знает этого запроса.
      const text = e.message === "Not Found" ? "Агент запущен старой версии и анализ пакетов не умеет. Перезапустите его: make agent-sudo" : e.message;
      if (body.isConnected) box.innerHTML = `<div class="banner inline err">${esc(text)}</div>`;
    }
    reload.disabled = false;
  };

  const onPick = (e) => {
    const k = e.target.dataset.rvPick;
    if (!k || !r) return;
    pick[k] = e.target.value;
    pick.node = "";
    draw();
  };
  bar.addEventListener("input", onPick);
  body.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    if (b.dataset.rvView) { view = b.dataset.rvView; draw(); body.scrollTop = 0; return; }
    if (b.dataset.rvReload !== undefined) { load(); return; }
    if (b.dataset.rvAttacks !== undefined) { openAttacks(); return; }
    if (b.dataset.rvFilter) { closeModal(); applyFilter(b.dataset.rvFilter); return; }
    const id = b.dataset.gr;
    if (id === undefined) return;
    const at = box.querySelector(".gr-scroll").scrollLeft;
    pick.node = pick.node === id ? "" : id;
    draw();
    box.querySelector(".gr-scroll").scrollLeft = at;
    [...box.querySelectorAll("[data-gr]")].find((x) => x.dataset.gr === id)?.focus({ preventScroll: true });
  });
  await load();
}

$("wsReview").addEventListener("click", () => openReview("analysis"));
$("wsGraph").addEventListener("click", () => openReview("graph"));
