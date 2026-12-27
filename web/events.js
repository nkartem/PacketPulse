"use strict";
// Вкладка «События»: единая лента «что менялось в сети» с поиском, фильтрами
// и отчётом в HTML и PDF. События хранит агент, а ищет и собирает отчёт
// страница: в английском режиме текст событий переводится только здесь.
// evFilter и evReport не трогают страницу: их проверяет test/events.test.js.

const EV_PAGE = 200; // строк за раз
const EV_GROUPS = {
  devices: ["Устройства", ["device", "blocked", "network"]],
  ports: ["Порты и уязвимости", ["port", "portclosed", "vuln"]],
  danger: ["Подозрительное", ["suspicious", "upload"]],
  autostart: ["Автозапуск", ["autostart"]],
  net: ["Интернет", ["offline", "online"]],
  media: ["Камера, микрофон и звонки", ["camera", "mic", "stream"]],
  digest: ["Сводки", ["digest"]],
  other: ["Прочее", []],
};
const EV_DAYS = { 1: "За сутки", 7: "За 7 дней", 31: "За 31 день" };
const MARKS = { trusted: ["Доверенное", "good"], blocked: ["Нежелательное", "bad"] };
const markTag = (m) => MARKS[m] ? ` <span class="mark-tag ${MARKS[m][1]}">${MARKS[m][0]}</span>` : "";

const evt = { days: 7, rows: [], devices: {}, max: 0, loaded: false, error: "", show: EV_PAGE, f: { q: "", group: "", alien: false } };

const evGroup = (kind) => Object.keys(EV_GROUPS).find((g) => EV_GROUPS[g][1].includes(kind)) || "other";

// evFilter оставляет события, в которых есть все слова поиска. Ищет и по
// русскому тексту, и по тому, что видно на странице.
function evFilter(rows, f, devices) {
  const words = f.q.toLowerCase().split(/\s+/).filter(Boolean);
  return rows.filter((e) => {
    const d = devices[e.mac] || {};
    if (f.group && evGroup(e.kind) !== f.group) return false;
    if (f.alien && d.mark === "trusted") return false;
    if (!words.length) return true;
    e._find ??= `${e.title} ${e.text} ${tr(e.title)} ${tr(e.text)}`.toLowerCase();
    const text = `${e._find} ${(d.name || "").toLowerCase()} ${e.mac || ""}`;
    return words.every((w) => text.includes(w));
  });
}

const evDay = (t) => new Date(t).toLocaleDateString(LOCALE, { weekday: "long", day: "numeric", month: "long", year: "numeric" });
const evTime = (t) => new Date(t).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });

// evDays делит список на дни: [[день, события]…], порядок сохраняется.
function evDays(rows) {
  const res = [];
  for (const e of rows) {
    const day = evDay(e.time);
    if (res.at(-1)?.[0] !== day) res.push([day, []]);
    res.at(-1)[1].push(e);
  }
  return res;
}

// ---------- лента ----------

let evTimer = null;
async function pollEventLog() {
  clearTimeout(evTimer);
  if (state.tab !== "events") return;
  const days = evt.days, after = evt.loaded && !evt.error ? evt.rows[0]?.id || 0 : 0;
  try {
    const d = await getJSON(`api/events/log?days=${days}&after=${after}`);
    if (days !== evt.days) return; // пока грузили, выбрали другой период
    // Ответ мог прийти дважды: берём только то, чего ещё нет.
    const top = after ? evt.rows[0]?.id || 0 : 0;
    evt.rows = after ? d.events.filter((e) => e.id > top).concat(evt.rows) : d.events;
    evt.devices = d.devices;
    evt.max = d.max;
    evt.error = "";
  } catch (e) {
    evt.error = agentError(e);
  }
  evt.loaded = true;
  renderEventLog();
  clearTimeout(evTimer);
  evTimer = setTimeout(pollEventLog, 10000);
}

function evRow(e) {
  const d = evt.devices[e.mac] || {};
  const known = d.name && !e.text.includes(d.name) ? `<span translate="no">${esc(d.name)}</span> · ` : "";
  const ask = e.kind === "device" && e.mac && !d.mark;
  return `<div class="event" data-ev="${e.id}"><svg viewBox="0 0 20 20" class="ui-ico event-ico e-${esc(e.kind)}" aria-hidden="true">${EVENT_ICON[e.kind] || ""}</svg>
    <div><div class="event-title">${evOpen(e)}${markTag(d.mark)}</div><div class="muted ev-text">${known}${esc(e.text)}</div>
      ${e.kind === "digest" ? `<button class="btn2" data-digest-at="${Date.parse(e.time) / 1000}">Открыть сводку</button>` : ""}
      ${ask ? `<div class="ev-ask"><button class="btn2" data-mark="trusted" data-mac="${esc(e.mac)}">Доверять</button><button class="btn2" data-mark="blocked" data-mac="${esc(e.mac)}">Нежелательное</button></div>` : ""}</div>
    <span class="muted small">${evTime(e.time)}</span></div>`;
}

function renderEventLog() {
  const root = $("eventLog");
  document.querySelectorAll("#evDays button").forEach((b) => b.classList.toggle("active", +b.dataset.days === evt.days));
  $("evReset").hidden = !(evt.f.q || evt.f.group || evt.f.alien);
  if (evt.error) { setHTML(root, `<div class="banner inline err">${esc(evt.error)}</div>`); return; }
  if (!evt.loaded) { setHTML(root, `<div class="empty">Загружаю события…</div>`); return; }
  const rows = evFilter(evt.rows, evt.f, evt.devices);
  $("evHTML").disabled = $("evPDF").disabled = !rows.length;
  if (!rows.length) {
    setHTML(root, `<div class="panel empty">${evt.rows.length ? "Ничего не найдено" : "За это время ничего не случилось. Агент записывает события, пока запущен."}</div>`);
    return;
  }
  setHTML(root, `<p class="muted small">Событий: ${fmtNum(rows.length)}${evt.rows.length >= evt.max ? `. Показаны только последние ${fmtNum(evt.max)}` : ""}</p>
    ${evDays(rows.slice(0, evt.show)).map(([day, list]) => `<h3 class="ev-day">${esc(day)}</h3><div class="events">${list.map(evRow).join("")}</div>`).join("")}
    ${rows.length > evt.show ? `<button class="btn2 more" id="evMore">Показать ещё</button>` : ""}`);
}

function evRefilter() {
  evt.show = EV_PAGE;
  evt.f = { q: $("evSearch").value.trim(), group: $("evGroup").value, alien: $("evAlien").checked };
  renderEventLog();
}
$("evGroup").innerHTML = `<option value="">Все события</option>` + Object.entries(EV_GROUPS).map(([k, [name]]) => `<option value="${k}">${name}</option>`).join("");
let evTyping = null;
$("evSearch").addEventListener("input", () => { clearTimeout(evTyping); evTyping = setTimeout(evRefilter, 200); });
$("evGroup").addEventListener("change", evRefilter);
$("evAlien").addEventListener("change", evRefilter);
$("evReset").addEventListener("click", () => {
  $("evSearch").value = $("evGroup").value = "";
  $("evAlien").checked = false;
  evRefilter();
});
$("evDays").addEventListener("click", (e) => {
  const b = e.target.closest("[data-days]");
  if (!b) return;
  Object.assign(evt, { days: +b.dataset.days, rows: [], loaded: false, error: "", show: EV_PAGE });
  renderEventLog();
  pollEventLog();
});
$("eventLog").addEventListener("click", (e) => {
  if (e.target.id !== "evMore") return;
  evt.show += EV_PAGE;
  renderEventLog();
});

// ---------- пометка устройства ----------

async function setMark(mac, mark) {
  await postJSON("api/lan/mark", { mac, mark });
  if (state.tab === "events") await pollEventLog();
  else if (state.tab === "home") { home.at.events = 0; await pollHome(); }
  else if (state.tab === "scheme") await pollLAN();
}

document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-mark]");
  if (!b) return;
  b.disabled = true;
  try {
    await setMark(b.dataset.mac, b.dataset.mark);
    if ($("modal")?.contains(b)) b.parentElement.outerHTML = `<div class="muted small">Сохранено: ${MARKS[b.dataset.mark][0]}</div>`;
  } catch (err) {
    b.disabled = false;
    alert(tr(agentError(err)));
  }
});

// ---------- отчёт ----------

// evReport собирает отдельную страницу: её можно открыть без PacketPulse,
// отправить или напечатать. Скриптов и ссылок на интернет в ней нет, а цвета
// свои: переменных style.css в отдельном файле нет.
function evReport(rows, devices, meta) {
  const t = (s) => esc(tr(s));
  const counts = Object.entries(EV_GROUPS).map(([k, [name]]) => [name, rows.filter((e) => evGroup(e.kind) === k).length]).filter((x) => x[1]);
  const filters = [meta.q && `${t("Поиск")}: «${esc(meta.q)}»`, meta.group && t(EV_GROUPS[meta.group][0]), meta.alien && t("без доверенных устройств")].filter(Boolean);
  const when = (d) => new Date(d).toLocaleString(LOCALE, { day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const row = (e) => {
    const d = devices[e.mac] || {};
    const name = d.name && !e.text.includes(d.name) ? esc(d.name) + " · " : "";
    return `<tr><td class="t">${evTime(e.time)}</td><td><b>${t(e.title)}</b>${MARKS[d.mark] ? ` <i class="${MARKS[d.mark][1]}">${t(MARKS[d.mark][0])}</i>` : ""}<div>${name}${t(e.text)}</div></td></tr>`;
  };
  return `<!DOCTYPE html>
<html lang="${LANG}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>${t("PacketPulse: журнал событий")}</title>
<style>
body{font:14px/1.45 -apple-system,"Segoe UI",Roboto,sans-serif;color:#14212c;background:#fff;max-width:820px;margin:32px auto;padding:0 20px}
h1{font-size:22px;margin:0 0 6px}h2{font-size:15px;margin:24px 0 6px;break-after:avoid}p{margin:4px 0;color:#52677a}
ul{display:flex;flex-wrap:wrap;gap:8px;list-style:none;padding:0;margin:16px 0}li{border:1px solid #cbd7e0;border-radius:8px;padding:6px 12px}li b{font-size:17px;margin-right:6px}
table{width:100%;border-collapse:collapse}td{border-top:1px solid #cbd7e0;padding:7px 8px 7px 0;vertical-align:top;overflow-wrap:anywhere}td div{color:#52677a}tr{break-inside:avoid}.t{width:60px;color:#52677a;font-variant-numeric:tabular-nums}
i{font-style:normal;font-size:12px;border:1px solid;border-radius:8px;padding:0 6px}.good{color:#1a7f37}.bad{color:#c62f28}
@media print{body{margin:0;max-width:none;padding:0}}
</style></head><body>
<h1>${t("Журнал событий сети")}</h1>
<p>${t("Период")}: ${esc(when(meta.from))} – ${esc(when(meta.to))}</p>
${filters.length ? `<p>${t("Фильтры")}: ${filters.join(", ")}</p>` : ""}
<p>${t("В отчёте есть имена и адреса ваших устройств: не отправляйте его незнакомым.")}</p>
<ul>${counts.map(([name, n]) => `<li><b>${fmtNum(n)}</b>${t(name)}</li>`).join("")}</ul>
${evDays(rows).map(([day, list]) => `<h2>${esc(day)}</h2><table>${list.map(row).join("")}</table>`).join("\n")}
</body></html>`;
}

function evReportNow() {
  const to = new Date();
  return evReport(evFilter(evt.rows, evt.f, evt.devices), evt.devices, { ...evt.f, from: new Date(to - evt.days * 86400000), to });
}

$("evHTML").addEventListener("click", () => {
  const a = document.createElement("a"), d = new Date(), two = (n) => String(n).padStart(2, "0");
  a.href = URL.createObjectURL(new Blob([evReportNow()], { type: "text/html" }));
  a.download = `packetpulse-events-${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}-${two(d.getHours())}${two(d.getMinutes())}.html`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
});

// PDF делает сам браузер: в окне печати есть «Сохранить как PDF».
$("evPDF").addEventListener("click", () => {
  $("evPrint")?.remove();
  const f = document.createElement("iframe");
  f.id = "evPrint";
  f.setAttribute("sandbox", "allow-same-origin allow-modals"); // скрипты в отчёте не выполнятся
  f.setAttribute("aria-hidden", "true");
  f.tabIndex = -1;
  f.onload = () => { f.contentWindow.focus(); f.contentWindow.print(); };
  f.srcdoc = evReportNow();
  document.body.appendChild(f);
});
