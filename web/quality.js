"use strict";
// Вкладка «Связь»: задержка и потери до роутера и интернета.

const qual = { range: "hour", data: null, error: "" };
const VERDICT = { good: "good", wait: "", unknown: "warn", wifi: "warn", provider: "warn", down: "bad" };
const VERDICT_ICON = { good: "✓", wait: "…", unknown: "?", wifi: "!", provider: "!", down: "✕" };
const TARGETS = [["router", "Роутер"], ["internet", "Интернет (1.1.1.1)"]];

let qualTimer = null;
async function pollQuality() {
  clearTimeout(qualTimer);
  if (state.tab !== "quality") return;
  const range = qual.range;
  try {
    const data = await getJSON("api/quality?range=" + range);
    if (range !== qual.range) return;
    qual.data = data;
    qual.error = "";
  } catch (e) {
    qual.error = e.message;
  }
  if (!document.querySelector("#quality .chart-tip:not([hidden])")) renderQuality();
  clearTimeout(qualTimer);
  qualTimer = setTimeout(pollQuality, 10000);
}

const fmtMs = (v) => (v == null ? "—" : v < 10 ? v.toFixed(1) + " мс" : Math.round(v) + " мс");
const lossPct = (p) => (p.sent ? (p.lost / p.sent) * 100 : 0);
const fmtPct = (v) => (v > 0 && v < 1 ? "<1" : Math.round(v)) + "%";

// qualChart рисует линии по столбикам времени; value(ping) возвращает число
// или null: там, где данных нет, линия прерывается.
function qualChart(buckets, w, value, max, fmt, label) {
  const h = 190, L = 64, R = 12, T = 10, B = 26;
  const iw = (w - L - R) / buckets.length;
  const x = (i) => L + (i + 0.5) * iw, y = (v) => T + (h - T - B) * (1 - v / max);
  const grid = [0, 0.5, 1].map((k) => `<line x1="${L}" x2="${w - R}" y1="${y(max * k)}" y2="${y(max * k)}" class="grid"/>
    <text x="${L - 8}" y="${y(max * k) + 4}" text-anchor="end">${fmt(max * k)}</text>`).join("");
  const every = qual.range === "week" ? 8 : Math.ceil(70 / iw / 5) * 5;
  const ticks = buckets.map((b, i) => {
    const show = qual.range === "week" ? new Date(b.time).getHours() < qual.data.stepSec / 3600 : i % every === 0;
    return show ? `<text x="${L + i * iw}" y="${h - 8}">${esc(bucketLabel(b, false, qual.range))}</text>` : "";
  }).join("");
  const lines = TARGETS.map(([key]) => {
    let d = "", dots = "", prev = false;
    buckets.forEach((b, i) => {
      const v = value(b[key]);
      if (v == null) { prev = false; return; }
      const next = i + 1 < buckets.length && value(buckets[i + 1][key]) != null;
      d += `${prev ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`;
      if (!prev && !next) dots += `<circle cx="${x(i)}" cy="${y(v)}" r="3" class="q-${key} dot"/>`; // одиночная точка
      prev = true;
    });
    return `<path d="${d}" class="q-${key}"/>${dots}`;
  }).join("");
  const hits = buckets.map((b, i) => `<rect x="${L + i * iw}" y="${T}" width="${iw}" height="${h - T - B}" class="hit" data-i="${i}"/>`).join("");
  return `<svg class="hchart" width="${w}" height="${h}" role="img" aria-label="${label}">${grid}${ticks}${lines}${hits}</svg>`;
}

function renderQuality() {
  document.querySelectorAll("#qualRange button").forEach((b) => b.classList.toggle("active", b.dataset.range === qual.range));
  const root = $("quality"), d = qual.data;
  if (qual.error) { setHTML(root, `<div class="banner inline err">${esc(qual.error)}</div>`); return; }
  if (!d) { setHTML(root, `<div class="empty">Загружаю данные о связи…</div>`); return; }
  const now = (key, name) => {
    const p = d.recent[key];
    const value = !p.sent ? "—" : p.lost === p.sent ? "не отвечает на ping" : fmtMs(p.avgMs);
    return `<div><div class="label"><i class="k-${key}"></i>${name}</div><div class="value">${value}</div>
      <div class="label">${p.sent ? `потеряно ${fmtPct(lossPct(p))} · худшая задержка ${fmtMs(p.maxMs || null)}` : "нет данных"}</div></div>`;
  };
  const legend = TARGETS.map(([k, n]) => `<span><i class="k-${k}"></i>${n}</span>`).join("");
  setHTML(root, `
    <div class="panel verdict ${VERDICT[d.verdict.level] || ""}"><span class="v-ico">${VERDICT_ICON[d.verdict.level] || "?"}</span>
      <div><div class="event-title">${esc(d.verdict.text)}</div><div class="muted small">Вывод по последним 5 минутам</div></div></div>
    <div class="stats hstats">${TARGETS.map(([k, n]) => now(k, n)).join("")}</div>
    <div class="panel chart-box">
      <div class="legend"><b>Задержка</b>${legend}</div><div id="qLat"></div>
      <div class="legend q-second"><b>Потери</b>${legend}</div><div id="qLoss"></div>
      <div class="chart-tip" hidden></div>
    </div>
    <p class="muted small">Раз в 3 секунды агент шлёт по одному ping роутеру и серверу 1.1.1.1 (Cloudflare). Чем меньше задержка, тем быстрее отклик. Потери больше 5% уже заметны в звонках и играх. Разрыв линии означает, что агент не работал, Mac спал, сеть была выключена или ответов не было.</p>`);
  if (!$("qLat")) return; // обновление отложено: на странице выделен текст
  const w = Math.max(320, $("qLat").clientWidth);
  const all = d.buckets.flatMap((b) => TARGETS.map(([k]) => b[k]));
  const top = niceStep(Math.max(10, ...all.map((p) => p.avgMs ?? 0)));
  const loss = Math.max(10, ...all.map(lossPct)) > 10 ? 100 : 10;
  setHTML($("qLat"), qualChart(d.buckets, w, (p) => p.avgMs, top, (v) => v + " мс", "Задержка по времени"));
  setHTML($("qLoss"), qualChart(d.buckets, w, (p) => (p.sent ? lossPct(p) : null), loss, (v) => v + "%", "Потери по времени"));
}

// niceStep округляет верх шкалы до 1, 2 или 5 на степень десяти.
function niceStep(v) {
  const p = 10 ** Math.floor(Math.log10(v));
  return p * [1, 2, 5, 10].find((s) => s * p >= v);
}

$("quality").addEventListener("pointermove", (e) => {
  const tip = document.querySelector("#quality .chart-tip");
  if (!tip) return;
  const hit = e.target.closest(".hit");
  tip.hidden = !hit;
  if (!hit) return;
  const b = qual.data.buckets[+hit.dataset.i];
  tip.innerHTML = `<b>${esc(bucketLabel(b, true, qual.range, qual.data.stepSec))}</b>` + TARGETS.map(([k, n]) => {
    const p = b[k];
    const text = !p.sent ? "нет данных" : p.lost === p.sent ? "нет ответа" : `${fmtMs(p.avgMs)}, потеряно ${fmtPct(lossPct(p))}`;
    return `<br><i class="k-${k}"></i>${n}: ${text}`;
  }).join("");
  const box = tip.parentElement.getBoundingClientRect();
  tip.style.left = Math.min(e.clientX - box.left + 14, box.width - tip.offsetWidth - 8) + "px";
  tip.style.top = e.clientY - box.top + 14 + "px";
});
$("quality").addEventListener("pointerleave", () => {
  const tip = document.querySelector("#quality .chart-tip");
  if (tip) tip.hidden = true;
});
$("qualRange").addEventListener("click", (e) => {
  const r = e.target.closest("[data-range]");
  if (!r) return;
  qual.range = r.dataset.range;
  qual.data = null;
  renderQuality();
  pollQuality();
});
