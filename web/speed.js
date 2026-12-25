"use strict";
// Тест скорости на вкладке «Связь»: кнопка, ход теста, график и прошлые тесты.
// Измеряет агент (internal/collector/speed.go).

const spd = { data: null, error: "" };
const SPEED_PHASE = { ping: "Проверяю задержку…", down: "Измеряю приём…", up: "Измеряю отправку…" };
const SPEED_EVERY = { 0: "только по кнопке", 6: "каждые 6 часов", 12: "каждые 12 часов", 24: "раз в сутки" };
const SPEED_LINES = [["down", "rx", "Приём"], ["up", "tx", "Отправка"]];

const fmtMbps = (v) => (v < 10 ? v.toFixed(1) : Math.round(v)) + " Мбит/с";
const speedDate = (t) => new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

let speedTimer = null;
async function pollSpeed() {
  clearTimeout(speedTimer);
  if (state.tab !== "quality") return;
  try {
    spd.data = await getJSON("api/speed");
    spd.error = "";
  } catch (e) {
    spd.error = agentError(e);
  }
  if (!document.querySelector("#speedTest .chart-tip:not([hidden])")) renderSpeedTest();
  clearTimeout(speedTimer);
  speedTimer = setTimeout(pollSpeed, spd.data?.status.running ? 700 : 30000);
}

// speedChart: приём и отправка по времени. tests: старые слева. Место точки
// задаёт время теста, а не номер: пропуски видны.
function speedChart(tests, w) {
  const h = 190, L = 64, R = 14, T = 10, B = 26;
  const at = tests.map((t) => +new Date(t.at)), from = at[0], span = Math.max(1, at.at(-1) - from);
  const max = niceStep(Math.max(1, ...tests.flatMap((t) => [t.down, t.up])));
  const x = (i) => L + ((w - L - R) * (at[i] - from)) / span, y = (v) => T + (h - T - B) * (1 - v / max);
  const grid = [0, 0.5, 1].map((k) => `<line x1="${L}" x2="${w - R}" y1="${y(max * k)}" y2="${y(max * k)}" class="grid"/>
    <text x="${L - 8}" y="${y(max * k) + 4}" text-anchor="end">${+(max * k).toFixed(1)}</text>`).join("");
  const lines = SPEED_LINES.map(([key, cls]) => `<path class="s-${cls}" d="${tests.map((t, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(t[key]).toFixed(1)).join("")}"/>
    ${tests.map((t, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(t[key]).toFixed(1)}" r="3" class="b-${cls}"/>`).join("")}`).join("");
  const hits = tests.map((t, i) => {
    const a = i ? (x(i - 1) + x(i)) / 2 : L - 6, b = i + 1 < tests.length ? (x(i) + x(i + 1)) / 2 : w - R + 6;
    return `<rect x="${a.toFixed(1)}" y="${T}" width="${Math.max(1, b - a).toFixed(1)}" height="${h - T - B}" class="hit" data-i="${i}"/>`;
  }).join("");
  return `<svg class="hchart" width="${w}" height="${h}" role="img" aria-label="Скорость по времени">${grid}${lines}
    <text x="${L}" y="${h - 8}">${esc(speedDate(from))}</text><text x="${w - R}" y="${h - 8}" text-anchor="end">${esc(speedDate(at.at(-1)))}</text>${hits}</svg>`;
}

function renderSpeedTest() {
  const root = $("speedTest"), d = spd.data;
  if (spd.error) { setHTML(root, `<h2>Скорость интернета</h2><div class="banner inline err">${esc(spd.error)}</div>`); return; }
  if (!d) { setHTML(root, ""); return; }
  const s = d.status, last = d.tests[0];
  const cell = (name, value, note) => `<div><div class="label">${name}</div><div class="value">${value}</div><div class="label">${note || ""}</div></div>`;
  const ms = (v) => (v ? fmtMs(v) : "—");
  const now = s.running
    ? `<div class="panel spd-run" role="status"><div>${SPEED_PHASE[s.phase] || ""}</div><div class="value">${s.phase === "ping" ? "" : fmtMbps(s.mbps)}</div></div>`
    : last ? `<div class="stats hstats">
        ${cell("↓ Приём", fmtMbps(last.down))}${cell("↑ Отправка", fmtMbps(last.up))}
        ${cell("Задержка", ms(last.ping), "пока сеть свободна")}${cell("Задержка под нагрузкой", ms(last.loaded), "пока идёт тест")}</div>
      <p class="muted small">Измерено: ${esc(speedDate(last.at))}</p>`
    : `<div class="panel empty">Скорость ещё не измеряли</div>`;
  setHTML(root, `<div class="section-head"><h2>Скорость интернета</h2>
      <button class="btn2" id="speedRun" ${s.running ? "disabled" : ""}>Измерить скорость</button></div>
    ${s.error ? `<div class="banner inline err">${esc(s.error)}</div>` : ""}${now}
    ${d.tests.length > 1 ? `<div class="panel chart-box"><div class="legend"><b>Мбит/с</b>${SPEED_LINES.map(([, c, n]) => `<span><i class="k-${c}"></i>${n}</span>`).join("")}</div>
      <div id="speedChart"></div><div class="chart-tip" hidden></div></div>
      <details class="spd-list"><summary>Прошлые тесты</summary><div class="table-wrap"><table class="static">
        <thead><tr><th>Когда</th><th class="num">↓ Приём</th><th class="num">↑ Отправка</th><th class="num">Задержка</th><th class="num">Под нагрузкой</th><th>Запуск</th></tr></thead>
        <tbody>${d.tests.map((t) => `<tr><td>${esc(speedDate(t.at))}</td><td class="num">${fmtMbps(t.down)}</td><td class="num">${fmtMbps(t.up)}</td>
          <td class="num">${ms(t.ping)}</td><td class="num">${ms(t.loaded)}</td><td>${t.auto ? "по расписанию" : "по кнопке"}</td></tr>`).join("")}</tbody></table></div></details>` : ""}
    <p class="muted small">Агент около 20 секунд скачивает и отправляет ничего не значащие данные через сервер Cloudflare (speed.cloudflare.com). Один тест расходует до ${d.maxMB} МБ. При включённом VPN измеряется скорость через VPN. Другие загрузки в это время занижают результат.</p>
    <p class="muted small">Запуск: ${SPEED_EVERY[d.every] || ""}${d.next ? `, следующий тест: ${esc(speedDate(d.next))}` : ""}. <button class="link-btn" id="speedSet">Изменить расписание</button></p>`);
  const box = $("speedChart");
  if (box) setHTML(box, speedChart([...d.tests].reverse(), Math.max(300, box.clientWidth)));
}

$("speedTest").addEventListener("click", async (e) => {
  if (e.target.id === "speedSet") return openSettings();
  if (e.target.id !== "speedRun") return;
  e.target.disabled = true;
  try {
    spd.data = await postJSON("api/speed/run", {});
    spd.error = "";
  } catch (err) {
    spd.error = agentError(err);
  }
  renderSpeedTest();
  clearTimeout(speedTimer);
  speedTimer = setTimeout(pollSpeed, 700);
});
$("speedTest").addEventListener("pointermove", (e) => {
  const tip = document.querySelector("#speedTest .chart-tip");
  if (!tip) return;
  const hit = e.target.closest(".hit");
  tip.hidden = !hit;
  if (!hit) return;
  const t = [...spd.data.tests].reverse()[+hit.dataset.i];
  if (!t) return;
  tip.innerHTML = `<b>${esc(speedDate(t.at))}</b>` + SPEED_LINES.map(([k, c, n]) => `<br><i class="k-${c}"></i>${n}: ${fmtMbps(t[k])}`).join("");
  const box = tip.parentElement.getBoundingClientRect();
  tip.style.left = Math.max(0, Math.min(e.clientX - box.left + 14, box.width - tip.offsetWidth - 8)) + "px";
  tip.style.top = e.clientY - box.top + 14 + "px";
});
$("speedTest").addEventListener("pointerleave", () => {
  const tip = document.querySelector("#speedTest .chart-tip");
  if (tip) tip.hidden = true;
});
