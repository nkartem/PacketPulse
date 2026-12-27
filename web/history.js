"use strict";
// Вкладки «История» и «Журнал», список уведомлений. Данные хранит агент.

const hist = { range: "hour", data: null, error: "" };
const jour = { rows: [], more: false, paged: false, loaded: false, error: "", q: "", f: {} };
const RANGES = { hour: "Час", day: "День", week: "Неделя" };

// ---------- история трафика ----------

let histTimer = null;
async function pollHistory() {
  clearTimeout(histTimer);
  if (state.tab !== "history") return;
  const range = hist.range;
  try {
    const data = await getJSON("api/history?range=" + range);
    if (range !== hist.range) return; // пока грузили, выбрали другой отрезок
    hist.data = data;
    hist.error = "";
  } catch (e) {
    hist.error = e.message;
  }
  if (!document.querySelector("#history .chart-tip:not([hidden])")) renderHistory(); // не сбиваем подсказку под курсором
  clearTimeout(histTimer);
  histTimer = setTimeout(pollHistory, 10000);
}

const total = (x) => x.rx + x.tx;

function bucketLabel(b, long, range = hist.range, stepSec = hist.data?.stepSec) {
  const t = new Date(b.time);
  const time = (d) => d.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
  const day = t.toLocaleDateString(LOCALE, { weekday: "short", day: "numeric", month: "short" });
  if (!long) return range === "week" ? day : time(t);
  const end = new Date(+t + stepSec * 1000);
  return `${range === "hour" ? "" : day + ", "}${time(t)}–${time(end)}`;
}

// niceMax округляет верх шкалы: 1, 2 или 5 на степень двойки/тысячи байт.
function niceMax(v) {
  let unit = 1;
  while (v / unit >= 1024) unit *= 1024;
  const n = v / unit;
  return unit * [1, 2, 5, 10, 20, 50, 100, 200, 500, 1024].find((s) => s >= n);
}

function chartSVG(buckets, w) {
  const h = 230, L = 64, R = 8, T = 10, B = 26;
  const max = niceMax(Math.max(1024, ...buckets.map(total)));
  const iw = (w - L - R) / buckets.length, bw = Math.max(2, Math.min(24, iw - 2));
  const y = (v) => T + (h - T - B) * (1 - v / max);
  const grid = [0, 0.5, 1].map((k) => `<line x1="${L}" x2="${w - R}" y1="${y(max * k)}" y2="${y(max * k)}" class="grid"/>
    <text x="${L - 8}" y="${y(max * k) + 4}" text-anchor="end">${fmtBytes(max * k)}</text>`).join("");
  // Подписи времени: не чаще, чем помещаются, а для недели по одной на день.
  const every = hist.range === "week" ? 8 : Math.ceil(70 / iw / 5) * 5;
  const bars = buckets.map((b, i) => {
    const x = L + i * iw + (iw - bw) / 2;
    const hr = (b.rx / max) * (h - T - B), ht = (b.tx / max) * (h - T - B);
    const gap = hr > 3 && ht > 3 ? 2 : 0;
    const midnight = hist.range === "week" ? new Date(b.time).getHours() < hist.data.stepSec / 3600 : i % every === 0;
    return `${b.rx ? `<rect x="${x}" y="${y(b.rx)}" width="${bw}" height="${Math.max(1, hr)}" class="b-rx"/>` : ""}
      ${b.tx ? `<rect x="${x}" y="${y(b.rx) - gap - Math.max(1, ht - gap)}" width="${bw}" height="${Math.max(1, ht - gap)}" class="b-tx"/>` : ""}
      ${midnight ? `<text x="${x}" y="${h - 8}">${esc(bucketLabel(b))}</text>` : ""}
      <rect x="${L + i * iw}" y="${T}" width="${iw}" height="${h - T - B}" class="hit" data-i="${i}"/>`;
  }).join("");
  return `<svg class="hchart" width="${w}" height="${h}" role="img" aria-label="Трафик по времени">${grid}${bars}</svg>`;
}

function renderHistory() {
  document.querySelectorAll("#histRange button").forEach((b) => b.classList.toggle("active", b.dataset.range === hist.range));
  const root = $("history"), d = hist.data;
  if (hist.error) { setHTML(root, `<div class="banner inline err">${esc(hist.error)}</div>`); return; }
  if (!d) { setHTML(root, `<div class="empty">Загружаю историю…</div>`); return; }
  const sum = d.apps.reduce((s, a) => ({ rx: s.rx + a.rx, tx: s.tx + a.tx }), { rx: 0, tx: 0 });
  if (!total(sum)) {
    setHTML(root, `<div class="panel empty">За это время трафика пока нет. Агент записывает его, пока запущен.</div>`);
    return;
  }
  const top = d.apps[0], share = (a) => (total(a) / total(sum)) * 100;
  setHTML(root, `
    <div class="stats hstats">
      <div><div class="label">Больше всего расходует</div><div class="value ell">${esc(top.app)}</div><div class="label">${fmtBytes(total(top))} · ${share(top).toFixed(0)}%</div></div>
      <div><div class="label">Всего</div><div class="value">${fmtBytes(total(sum))}</div></div>
      <div><div class="label">↓ Принято</div><div class="value">${fmtBytes(sum.rx)}</div></div>
      <div><div class="label">↑ Отправлено</div><div class="value">${fmtBytes(sum.tx)}</div></div>
    </div>
    <div class="panel chart-box">
      <div class="legend"><span><i class="k-rx"></i>Принято</span><span><i class="k-tx"></i>Отправлено</span>
        ${d.since ? `<span class="muted since">Данные с ${esc(new Date(d.since).toLocaleString(LOCALE, { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" }))}</span>` : ""}</div>
      <div id="chart"></div><div class="chart-tip" hidden></div>
    </div>
    <div class="table-wrap"><table class="static">
      <thead><tr><th>Программа</th><th>Доля</th><th class="num">↓ Принято</th><th class="num">↑ Отправлено</th><th class="num">Всего</th></tr></thead>
      <tbody>${d.apps.map((a) => `<tr ${a.app ? `class="hist-app" data-app="${esc(a.app)}"` : ""}><td>${a.app ? `<button title="Пакеты, анализ и граф этой программы">${esc(a.app)}</button>` : ""}</td>
        <td><span class="share"><span style="width:${(total(a) / total(top)) * 100}%"></span></span> ${share(a) < 1 ? "<1" : share(a).toFixed(0)}%</td>
        <td class="num">${fmtBytes(a.rx)}</td><td class="num">${fmtBytes(a.tx)}</td><td class="num">${fmtBytes(total(a))}</td></tr>`).join("")}</tbody>
    </table></div>
    <p class="muted small">Нажмите на программу, чтобы увидеть её пакеты, анализ и граф.</p>
    <p class="muted small">Считаются интернет и локальная сеть, обмен внутри компьютера не учитывается. При включённом VPN один и тот же трафик может попасть в счёт дважды: у программы и у самого VPN.</p>`);
  if ($("chart")) setHTML($("chart"), chartSVG(d.buckets, Math.max(320, $("chart").clientWidth)));
}

$("history").addEventListener("pointermove", (e) => {
  const tip = document.querySelector("#history .chart-tip");
  if (!tip) return;
  const hit = e.target.closest(".hit");
  tip.hidden = !hit;
  if (!hit) return;
  const b = hist.data.buckets[+hit.dataset.i];
  tip.innerHTML = `<b>${esc(bucketLabel(b, true))}</b><br><i class="k-rx"></i>Принято ${fmtBytes(b.rx)}<br><i class="k-tx"></i>Отправлено ${fmtBytes(b.tx)}`;
  const box = tip.parentElement.getBoundingClientRect();
  tip.style.left = Math.min(e.clientX - box.left + 14, box.width - tip.offsetWidth - 8) + "px";
  tip.style.top = e.clientY - box.top + 14 + "px";
});
$("history").addEventListener("pointerleave", () => {
  const tip = document.querySelector("#history .chart-tip");
  if (tip) tip.hidden = true;
});
$("history").addEventListener("click", (e) => {
  const row = e.target.closest("[data-app]");
  if (row && !textSelected(row)) openAppTraffic(row.dataset.app, hist.range);
});
$("histRange").addEventListener("click", (e) => {
  const r = e.target.closest("[data-range]");
  if (!r) return;
  hist.range = r.dataset.range;
  hist.data = null;
  renderHistory();
  pollHistory();
});

$("histCSV").addEventListener("click", (e) => saveFile("api/export/history.csv?range=" + hist.range, e.target));

// ---------- журнал соединений ----------

let jourTimer = null;
async function pollJournal() {
  clearTimeout(jourTimer);
  if (state.tab !== "journal") return;
  if (!jour.paged) await loadJournal(0); // открыты старые страницы: не сбиваем прокрутку
  clearTimeout(jourTimer);
  jourTimer = setTimeout(pollJournal, 5000);
}

const jourParams = () => new URLSearchParams({ q: jour.q, ...jour.f }).toString();
const jourFiltered = () => Object.keys(jour.f).length > 0;

async function loadJournal(before) {
  const params = jourParams();
  try {
    const d = await getJSON("api/journal?" + params + "&before=" + before);
    if (params !== jourParams()) return; // пока грузили, выбрали другое
    jour.rows = before ? jour.rows.concat(d.connections) : d.connections;
    jour.more = d.more;
    jour.paged = before > 0;
    jour.error = "";
  } catch (e) {
    jour.error = e.message;
  }
  jour.loaded = true;
  renderJournal();
}

function fmtDuration(ms) {
  const s = Math.round(ms / 1000);
  if (s < 1) return "<1 сек";
  if (s < 60) return s + " сек";
  if (s < 3600) return Math.floor(s / 60) + " мин";
  return Math.floor(s / 3600) + " ч " + Math.floor((s % 3600) / 60) + " мин";
}

function renderJournal() {
  const root = $("journal");
  if (jour.error) { setHTML(root, `<div class="banner inline err">${esc(jour.error)}</div>`); return; }
  if (!jour.loaded) { setHTML(root, `<div class="empty">Загружаю журнал…</div>`); return; }
  const note = state.snap && !state.snap.agentRoot && !onLinux(state.snap)
    ? `<div class="banner inline">Агент запущен без прав администратора: вместо имён сайтов видны технические имена серверов, а очень короткие соединения могут не попасть в журнал. Чтобы видеть всё, запустите <code>make agent-sudo</code>.</div>` : "";
  const today = new Date().toDateString();
  const when = (s) => { const t = new Date(s); return (t.toDateString() === today ? "" : t.toLocaleDateString(LOCALE, { day: "numeric", month: "short" }) + " ") + t.toLocaleTimeString(LOCALE); };
  setHTML(root, note + (jour.rows.length ? `<div class="table-wrap"><table class="static conns">
    <thead><tr><th>Начало</th><th>Программа</th><th>Куда</th><th>Протокол</th><th class="num">Длилось</th><th class="num">↓ Принято</th><th class="num">↑ Отправлено</th><th>Состояние</th></tr></thead>
    <tbody>${jour.rows.map((c) => {
      const name = c.site || c.host;
      const addr = `<a href="#" class="ip mono" data-ip="${esc(c.remoteAddr)}" title="Кому принадлежит этот адрес">${esc(c.remoteAddr)}</a><span class="mono">:${esc(c.remotePort)}</span>`;
      return `<tr><td class="mono">${esc(when(c.first))}</td>
        <td>${c.app ? esc(c.app) : `<span class="muted" title="Соединение закрылось раньше, чем удалось узнать программу">не определена</span>`}${c.process && c.process !== c.app ? `<div class="muted small">${esc(c.process)}</div>` : ""}</td>
        <td>${brandTag(c.brand, c.brandBy)}${name ? `<div class="${c.site ? "site" : ""}">${esc(name)}</div>` : ""}${addr}</td>
        <td>${esc(c.proto.toUpperCase())}</td>
        <td class="num">${fmtDuration(new Date(c.last) - new Date(c.first))}</td>
        <td class="num">${fmtBytes(c.rx)}</td><td class="num">${fmtBytes(c.tx)}</td>
        <td>${c.open ? `<span class="pill good">открыто</span>` : `<span class="muted">закрыто</span>`}</td></tr>`;
    }).join("")}</tbody></table></div>
    ${jour.more ? `<button class="btn2 more" id="jourMore">Показать ещё</button>` : ""}`
    : `<div class="panel empty">${jour.q || jourFiltered() ? "Ничего не найдено" : "Пока ни одного соединения"}</div>`));
}

$("journal").addEventListener("click", (e) => {
  if (e.target.id === "jourMore") return loadJournal(jour.rows.at(-1).id);
  const a = e.target.closest("a.ip");
  if (!a) return;
  e.preventDefault();
  showIP(a.dataset.ip);
});
let jourTyping = null;
$("jourSearch").addEventListener("input", () => {
  clearTimeout(jourTyping);
  jourTyping = setTimeout(() => {
    jour.q = $("jourSearch").value.trim();
    loadJournal(0);
  }, 250);
});

const jourInputs = [...document.querySelectorAll("#jourFilters [data-f]")];
function readJourFilters() {
  jour.f = {};
  for (const el of jourInputs) {
    const v = el.type === "checkbox" ? (el.checked ? "1" : "") : el.value;
    if (v) jour.f[el.dataset.f] = v;
  }
  $("jourReset").hidden = !jourFiltered();
  loadJournal(0);
}
$("jourFilters").addEventListener("change", readJourFilters);
$("jourReset").addEventListener("click", () => {
  for (const el of jourInputs) if (el.type === "checkbox") el.checked = false; else el.value = "";
  readJourFilters();
});

$("jourCSV").addEventListener("click", (e) => saveFile("api/export/journal.csv?" + jourParams(), e.target));
$("allPcap").addEventListener("click", (e) => saveFile("api/export/packets", e.target));

// ---------- уведомления ----------

const EVENT_ICON = {
  device: `<rect x="6" y="2.500" width="8" height="15" rx="2"/><path d="M9 15h2"/>`, upload: `<path d="M10 16.500v-12M5 9l5-5 5 5"/>`,
  vuln: `<path d="M10 2.500 16.500 5v5c0 4-3 6.500-6.500 7.500C6.500 16.500 3.500 14 3.500 10V5zM10 6.500v4M10 13v.500"/>`,
  blocked: `<circle cx="10" cy="10" r="7"/><path d="M10 6v5M10 13.500v.500"/>`,
  network: `<path d="M3 8a10 10 0 0 1 14 0M5.500 11a6.500 6.500 0 0 1 9 0M8 14a3 3 0 0 1 4 0"/>`,
  portclosed: `<rect x="3" y="4" width="14" height="12" rx="2"/><path d="m7.500 7.500 5 5M12.500 7.500l-5 5"/>`,
  record: `<circle cx="10" cy="10" r="7"/><circle cx="10" cy="10" r="2.500"/>`,
  port: `<rect x="3" y="4" width="14" height="12" rx="2"/><path d="M6.500 12.500v-3h7v3"/>`,
  camera: `<rect x="2.500" y="5.500" width="10.500" height="9" rx="2"/><path d="m13 9 4.500-2.500v7L13 11"/>`,
  mic: `<rect x="7.500" y="2.500" width="5" height="9" rx="2.500"/><path d="M4.500 9.500a5.500 5.500 0 0 0 11 0M10 15v2.500"/>`,
  stream: `<path d="M3 10h2l2-5 3 10 3-8 2 3h2"/>`,
  autostart: `<path d="M10 2.500v7M6 5.200a6.500 6.500 0 1 0 8 0"/>`,
  digest: `<rect x="4" y="2.500" width="12" height="15" rx="2"/><path d="M7 7h6M7 10h6M7 13h3.500"/>`,
  suspicious: `<path d="M10 3 17.500 16.500h-15zM10 8v4M10 14v.500"/>`,
  offline: `<circle cx="10" cy="10" r="7"/><path d="m5 5 10 10"/>`, online: `<circle cx="10" cy="10" r="7"/><path d="m6.800 10.200 2.200 2.200 4.200-4.600"/>`,
};

async function pollEvents() {
  try {
    const d = await getJSON("api/events");
    $("bellCount").hidden = !d.unread;
    $("bellCount").textContent = d.unread > 99 ? "99+" : d.unread;
  } catch { /* о потере связи с агентом уже пишет баннер */ }
  setTimeout(pollEvents, 10000);
}

document.addEventListener("click", (e) => { if (e.target.id === "bellAll") { closeModal(); setTab("events"); } });

$("bell").addEventListener("click", openBell);
async function openBell() {
  const body = openModal("Уведомления", `<div class="empty">Загружаю…</div>`);
  try {
    const d = await getJSON("api/events");
    body.innerHTML = d.events.length ? `<p><button class="btn2" id="bellAll">Все события, поиск и отчёт</button></p><div class="events">${d.events.map((e) => `
      <div class="event ${e.read ? "" : "unread"}" data-ev="${e.id}"><svg viewBox="0 0 20 20" class="ui-ico event-ico e-${esc(e.kind)}" aria-hidden="true">${EVENT_ICON[e.kind] || ""}</svg>
        <div><div class="event-title">${evOpen(e)}</div><div class="muted">${esc(e.text)}</div>${e.kind === "digest" ? `<button class="btn2" data-digest-at="${Date.parse(e.time) / 1000}">Открыть сводку</button>` : ""}</div>
        <span class="muted small">${esc(new Date(e.time).toLocaleString(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }))}</span></div>`).join("")}</div>`
      : `<div class="empty">Пока ничего не случилось. Здесь появятся новые устройства в сети, подозрительные соединения, необычно большая отправка данных, пропажа интернета, опасные уязвимости устройств, открывшиеся порты, включение камеры и микрофона и звонки.</div>`;
    await postJSON("api/events/read", {});
    $("bellCount").hidden = true;
  } catch (e) {
    body.innerHTML = `<div class="banner inline err">${esc(e.message)}</div>`;
  }
}

document.addEventListener("DOMContentLoaded", pollEvents);
