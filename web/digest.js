"use strict";
// Ежедневная сводка: настройка в окне «Настройки» и само окно со сводкой.
// Собирает агент (internal/server/digest.go) из того, что уже есть в базе.
// dgHTML не трогает страницу: её проверяет test/digest.test.js.

const DG_OLD_AGENT = "Агент запущен старой версии и сводок не умеет. Перезапустите его: make agent-sudo";
const dgError = (e) => `<div class="banner inline err">${esc(e.message === "Not Found" ? DG_OLD_AGENT : e.message)}</div>`;
const dgTime = (s) => new Date(s * 1000).toLocaleString(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

// ---------- настройка ----------

async function loadDigestSettings() {
  const box = $("setDigest");
  const draw = (d) => {
    box.innerHTML = `<fieldset class="set-row"><legend>Ежедневная сводка</legend>
        <label class="toggle"><input type="checkbox" id="dgOn" ${d.on ? "checked" : ""}> присылать каждый день в</label>
        <input type="time" id="dgTime" class="ws-input" aria-label="Время сводки" value="${esc(d.time)}" required>
        <button class="btn2" id="dgShow">Показать сводку</button></fieldset>
      <p class="muted small" id="dgNote" role="status">Новые устройства, открывшиеся порты, изменения автозапуска и подозрительные связи одним уведомлением macOS. Если Mac в это время спит, сводка придёт, когда он проснётся.</p>`;
  };
  try {
    draw(await getJSON("api/digest"));
  } catch (e) {
    box.innerHTML = dgError(e);
    return;
  }
  box.addEventListener("change", async () => {
    const on = $("dgOn").checked, time = $("dgTime").value;
    if (!time) return; // время ещё не дописали
    try {
      const d = await postJSON("api/digest", { on, time });
      // Поля не перерисовываем: человек мог ещё не закончить ввод.
      $("dgNote").textContent = d.on ? "Сохранено. Следующая сводка придёт в " + d.time : "Сохранено. Сводка выключена";
    } catch (e) {
      $("dgNote").innerHTML = dgError(e);
    }
  });
  box.addEventListener("click", (e) => { if (e.target.id === "dgShow") openDigest(); });
}

// ---------- окно сводки ----------

function dgHTML(d) {
  const list = (title, key, rows, row) => {
    const n = d.counts[key] || 0;
    if (!n) return "";
    return `<h3>${title}: ${fmtNum(n)}</h3><ul class="dg-list">${rows.map(row).join("")}</ul>
      ${rows.length < n ? `<p class="muted small">Показано: ${rows.length} из ${fmtNum(n)}</p>` : ""}`;
  };
  const item = (x) => `<li><span class="muted small">${esc(dgTime(x.time))}</span><div><b>${esc(x.title)}</b><div class="dg-text">${esc(x.text)}</div></div></li>`;
  const link = (x) => `<li><span class="num muted small">${fmtBytes(x.bytes)}</span><div><b>${x.app ? `<span translate="no">${esc(x.app)}</span>` : "Не определена"}</b> → ${brandTag(x.brand, x.brandBy)} <span class="dg-text" translate="no">${esc(x.host || x.addr)}:${esc(x.port)}</span>
    <div>${x.reasons.filter((r) => r.code !== "ok").map((r) => `<span class="an-why">${esc(r.text)}</span>`).join("")}</div></div></li>`;
  const body = list("Новые устройства", "devices", d.devices, item) + list("Открывшиеся порты", "ports", d.ports, item) +
    list("Изменения автозапуска", "autostart", d.autostart, item) + list("Предупреждения", "alerts", d.alerts, item) +
    list("Подозрительные связи", "links", d.links, link);
  return `<p class="muted small">За период: ${esc(dgTime(d.from))} – ${esc(dgTime(d.to))} · получено ${fmtBytes(d.rx)}, отправлено ${fmtBytes(d.tx)}${d.offline ? ` · интернет пропадал, раз: ${fmtNum(d.offline)}` : ""}</p>
    ${body || `<div class="panel empty">Ничего нового: сеть работала как обычно</div>`}
    ${d.counts.links ? `<p class="muted small">Оценка связей та же, что на вкладке «Анализ»: это подсказка, а не приговор.</p>` : ""}`;
}

// openDigest показывает сводку за последние сутки или ту, что пришла в момент at.
async function openDigest(at) {
  const body = openModal("Ежедневная сводка", `<div class="empty">Собираю сводку…</div>`);
  try {
    const { list } = await getJSON("api/digest");
    const first = at ? list.find((x) => x.at === at)?.id ?? null : "";
    if (!body.isConnected) return;
    body.innerHTML = `<div class="filters"><select id="dgPick" aria-label="Какая сводка"><option value="">Последние 24 часа</option>${list.map((x) =>
      `<option value="${x.id}" ${x.id === first ? "selected" : ""}>${esc(dgTime(x.at))}</option>`).join("")}</select></div><div id="dgBox"></div>`;
    const pick = body.querySelector("#dgPick"), box = body.querySelector("#dgBox");
    const show = async () => {
      const id = pick.value;
      box.innerHTML = `<div class="empty">Собираю сводку…</div>`;
      let html;
      try { html = dgHTML(await getJSON("api/digest/show" + (id ? "?id=" + id : ""))); } catch (e) { html = dgError(e); }
      if (id === pick.value) box.innerHTML = html;
    };
    pick.addEventListener("change", show);
    if (first === null) box.innerHTML = `<div class="banner inline">Этой сводки уже нет в базе. Выберите другую.</div>`;
    else await show();
  } catch (e) {
    if (body.isConnected) body.innerHTML = dgError(e);
  }
}

document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-digest-at]");
  if (b) openDigest(+b.dataset.digestAt);
});
