"use strict";
// Вкладка «Анализ»: показывает, куда ходит этот Mac за выбранный отрезок,
// и помечает каждый поток как обычный, требующий внимания или подозрительный
// с понятной причиной. Правила объяснимые — пользователь видит, почему.

const an = { range: "day", device: "", devices: [], data: null, error: "", q: "", label: "", beacons: null };
let anTimer = null;

// Выбор на вкладке (устройство, период, оценка) помним в браузере.
function saveAnPick() {
  localStorage.setItem("ppAnalysis", JSON.stringify({ range: an.range, device: an.device, label: an.label }));
}
function loadAnPick() {
  let p;
  try { p = JSON.parse(localStorage.getItem("ppAnalysis")); } catch { /* испорченная запись: остаёмся на обычном выборе */ }
  if (!p) return;
  if (["hour", "day", "week"].includes(p.range)) an.range = p.range;
  if (Object.hasOwn(AN_LABEL, p.label)) an.label = p.label;
  if (typeof p.device === "string") an.device = p.device;
}

const AN_LABEL = {
  suspicious: { t: "Подозрительный", c: "bad" },
  standard: { t: "Требует внимания", c: "warn" },
  normal: { t: "Обычный", c: "ok" },
};

function deviceSelector() {
  const opts = [`<option value="">Этот Mac</option>`].concat(
    an.devices.map((d) => `<option value="${esc(d.mac)}" ${d.mac === an.device ? "selected" : ""}>${esc(d.name || d.ip || d.mac)}</option>`)
  ).join("");
  return `<div class="an-pick"><label>Смотрим трафик: <select id="anDevice">${opts}</select></label>${an.device ? `<span class="muted small">Адресаты этого устройства сохраняются в базе 7 дней (как журнал) и копятся, пока включён «Смотреть трафик».</span>` : ``}</div>`;
}

// Все слова поиска должны найтись в строке: программа, адресат, порт, страна.
// Страну и подписи ищем и на языке страницы.
function anMatch(f) {
  if (an.label && f.label !== an.label) return false;
  const where = f.scope === "lan" ? "локальная сеть" : "интернет";
  const text = [f.app, f.brand, tr(f.brand), f.host, f.addr, ":" + f.port, f.proto, f.country, f.asName, where, tr(where)].join(" ").toLowerCase();
  return an.q.toLowerCase().split(/\s+/).every((w) => text.includes(w));
}

function renderAnalysis() {
  const box = $("analysis");
  if (!box) return;
  document.querySelectorAll("#anRange button").forEach((b) => b.classList.toggle("active", b.dataset.range === an.range));
  const pick = deviceSelector();
  if (an.error) { setHTML(box, pick + `<div class="empty">Не удалось разобрать трафик: ${esc(an.error)}</div>`); return; }
  const a = an.data;
  if (!a) { setHTML(box, pick + `<div class="empty">Собираю трафик…</div>`); return; }
  if (!a.flows.length) {
    const msg = an.device
      ? "По этому устройству пока нет сохранённого трафика. Откройте его окно и включите «Смотреть трафик», тогда адресаты запишутся сюда."
      : "За этот отрезок соединений не было. Нужно, чтобы агент поработал и записал историю (вкладка «Журнал»).";
    setHTML(box, pick + `<div class="empty">${msg}</div>`); return;
  }

  const c = a.counts;
  const total = c.normal + c.standard + c.suspicious;
  const summary = `<div class="an-cards">
    ${anCard("suspicious", c.suspicious, "Подозрительные")}
    ${anCard("standard", c.standard, "Требуют внимания")}
    ${anCard("normal", c.normal, "Обычные")}
    <div class="an-card"><div class="an-num">${fmtBytes(a.totalRx + a.totalTx)}</div><div class="muted small">Всего за отрезок · получено ${fmtBytes(a.totalRx)}, отправлено ${fmtBytes(a.totalTx)}</div></div>
  </div>`;

  const charts = `<div class="an-charts">
    ${barChart("Программы по объёму", a.apps, fmtBytes)}
    ${a.brands?.length ? barChart("Сервисы по объёму", a.brands, fmtBytes) : ""}
    ${a.countries.length ? barChart("Куда уходит трафик (страны)", a.countries, fmtBytes) : ""}
  </div>`;

  const shown = a.flows.filter(anMatch);
  const rows = shown.map((f) => {
    const L = AN_LABEL[f.label];
    const where = f.scope === "lan" ? "локальная сеть" : (f.country ? esc(f.country) : "интернет");
    const reasons = (f.reasons || []).map((r) => `<span class="an-why ${r.code === "ok" ? "ok" : ""}">${esc(r.text)}</span>`).join("");
    return `<tr>
      <td><span class="tag ${L.c}">${L.t}</span></td>
      <td>${brandTag(f.brand, f.brandBy)}${f.host ? `<div>${esc(f.host)}</div><div class="muted small mono">${esc(f.addr)}</div>` : `<span class="mono">${esc(f.addr)}</span>`}
          ${f.asName ? `<div class="muted small">${esc(f.asName)}</div>` : ""}</td>
      <td>${esc(f.app)}</td>
      <td>${esc([f.proto, f.port].filter(Boolean).join(" "))} · ${where}</td>
      <td class="num">${fmtBytes(f.rx + f.tx)}</td>
      <td class="why-cell">${reasons}</td>
    </tr>`;
  }).join("");

  const table = `<div class="table-wrap"><table class="lanpk an-table">
    <thead><tr><th>Оценка</th><th>Адресат</th><th>Программа</th><th>Протокол · где</th><th class="num">Объём</th><th>Почему</th></tr></thead>
    <tbody>${rows}</tbody></table></div>`;
  const found = shown.length < a.flows.length ? `<div class="muted small an-found">Показано ${shown.length} из ${a.flows.length}</div>` : "";

  setHTML(box, pick + summary + charts + beaconsHTML(a.beacons || []) +
    `<div class="an-note muted small">Оценка по простым правилам: новый адресат, необычный или небезопасный порт, крупная отправка, частые повторяющиеся соединения. Учитываем и другие находки: связь через равные промежутки, признаки атак, автозапуск и уязвимости устройств. Это подсказка, а не приговор — смотрите на причину.</div>` +
    found + (shown.length ? table : `<div class="panel empty">Ничего не найдено</div>`));
}

const fmtEvery = (s) => {
  if (s < 90) return `${s} сек`;
  const m = Math.round(s / 60);
  return m < 60 ? `${m} мин` : `${Math.floor(m / 60)} ч${m % 60 ? ` ${m % 60} мин` : ""}`;
};

// Связь через равные промежутки: сначала необычные порты в интернете.
function beaconsHTML(list) {
  if (!list.length) return "";
  const rows = list.slice(0, 50).map((b) => `<tr>
    <td><b translate="no">${esc(b.app || "?")}</b>${b.odd ? ` <span class="tag warn">проверьте</span>` : ""}</td>
    <td class="obj-name"><span translate="no">${esc(b.host || b.addr)}</span><span class="muted">:${esc(b.port)}</span>${b.scope === "lan" ? `<div class="muted small">локальная сеть</div>` : ""}</td>
    <td>${fmtEvery(b.every)}</td><td class="num">${fmtNum(b.count)}</td><td class="num">${fmtBytes(b.rx + b.tx)}</td></tr>`).join("");
  return `<details class="an-beacons" ${an.beacons ?? list.some((b) => b.odd) ? "open" : ""}><summary>Связь через равные промежутки: ${fmtNum(list.length)}</summary>
    <p class="muted small">Так программы проверяют почту и обновления, но так же ждут команд и вредоносные. Посмотрите, знакома ли вам программа.</p>
    <div class="table-wrap"><table class="static"><thead><tr><th>Программа</th><th>Адресат</th><th>Каждые</th><th class="num">Раз</th><th class="num">Объём</th></tr></thead><tbody>${rows}</tbody></table></div></details>`;
}

function anCard(kind, n, label) {
  const L = AN_LABEL[kind];
  return `<div class="an-card ${L.c}"><div class="an-num">${fmtNum(n)}</div><div class="muted small">${label}</div></div>`;
}

function barChart(title, items, fmt) {
  const max = items.reduce((m, x) => Math.max(m, x.bytes), 1);
  const rows = items.map((x) => `<div class="bar-row">
    <div class="bar-name" title="${esc(x.name)}">${esc(x.name)}</div>
    <div class="bar-track"><div class="bar-fill" style="width:${Math.max(2, (x.bytes / max) * 100)}%"></div></div>
    <div class="bar-val">${fmt(x.bytes)}</div></div>`).join("");
  return `<div class="an-chart"><h3>${title}</h3>${rows}</div>`;
}

async function pollAnalysis() {
  clearTimeout(anTimer);
  if (state.tab !== "analysis") return;
  const range = an.range, device = an.device;
  try {
    const [data, devs] = await Promise.all([
      getJSON("api/analysis?range=" + range + (device ? "&device=" + encodeURIComponent(device) : "")),
      getJSON("api/analysis/devices").catch(() => null),
    ]);
    if (range !== an.range || device !== an.device) return;
    if (Array.isArray(devs)) an.devices = devs;
    // Данные запомненного устройства уже удалены: возвращаемся к этому Mac.
    if (device && Array.isArray(devs) && !devs.some((d) => d.mac === device)) {
      an.device = "";
      an.data = null;
      saveAnPick();
      return pollAnalysis();
    }
    an.data = data;
    an.error = "";
  } catch (e) {
    an.error = e.message;
  }
  renderAnalysis();
  clearTimeout(anTimer);
  anTimer = setTimeout(pollAnalysis, 15000);
}

// Список обновляется сам: помним, раскрыл его человек или свернул.
document.addEventListener("click", (e) => {
  const s = e.target.closest(".an-beacons summary");
  if (s) an.beacons = !s.parentElement.open;
});

loadAnPick();
$("anLabel").value = an.label;
$("anSearch").addEventListener("input", (e) => { an.q = e.target.value.trim(); renderAnalysis(); });

document.addEventListener("change", (e) => {
  if (e.target.id === "anLabel") { an.label = e.target.value; saveAnPick(); renderAnalysis(); return; }
  if (e.target.id !== "anDevice") return;
  an.device = e.target.value;
  saveAnPick();
  an.data = null;
  renderAnalysis();
  pollAnalysis();
});

document.addEventListener("click", (e) => {
  const b = e.target.closest("#anRange button");
  if (!b) return;
  an.range = b.dataset.range;
  saveAnPick();
  an.data = null;
  renderAnalysis();
  pollAnalysis();
});
