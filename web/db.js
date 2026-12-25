"use strict";
// Шестерёнка в шапке: меню настроек и окно «Управление БД» (размер базы,
// её структура и очистка ненужных данных).

const GEAR_MENU = [{ id: "settings", text: "Настройки", open: () => openSettings() },
  { id: "db", text: "Управление БД", open: () => openDB() }, { id: "password", text: "Проверка пароля", open: () => openPassword() },
  { id: "domain", text: "Проверка домена", open: () => openDomain() }];

function closeGearMenu() {
  $("gearMenu")?.remove();
  $("gear").setAttribute("aria-expanded", "false");
}

$("gear").addEventListener("click", (e) => {
  e.stopPropagation();
  if ($("gearMenu")) return closeGearMenu();
  const m = document.createElement("div");
  m.id = "gearMenu";
  m.className = "gear-menu";
  m.setAttribute("role", "menu");
  m.innerHTML = GEAR_MENU.map((i) => `<button role="menuitem" data-id="${i.id}">${esc(i.text)}</button>`).join("");
  m.addEventListener("click", (ev) => {
    const b = ev.target.closest("button");
    if (!b) return;
    closeGearMenu();
    GEAR_MENU.find((i) => i.id === b.dataset.id)?.open();
  });
  $("gear").after(m);
  $("gear").setAttribute("aria-expanded", "true");
  m.querySelector("button").focus();
});
document.addEventListener("click", (e) => { if ($("gearMenu") && !e.target.closest("#gearMenu")) closeGearMenu(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && $("gearMenu")) { closeGearMenu(); $("gear").focus(); } });

// ---------- окно «Управление БД» ----------

const dbState = { info: null, days: 7, tables: new Set(), vacuum: true, busy: false, plan: null, result: null };
const DB_PERIODS = [[1, "старше 1 дня"], [7, "старше 7 дней"], [30, "старше 30 дней"], [0, "все записи, даже свежие"]];

async function openDB() {
  openModal("Управление БД", `<div class="empty">Читаю базу…</div>`, true);
  await loadDB();
}

async function loadDB() {
  try {
    dbState.info = await getJSON("api/db");
  } catch (e) {
    const body = modalBody();
    if (body) body.innerHTML = `<div class="panel empty">${esc(e.message)}</div>`;
    return;
  }
  const known = new Set(dbState.info.tables.filter((t) => t.cleanable).map((t) => t.name));
  for (const t of dbState.tables) if (!known.has(t)) dbState.tables.delete(t);
  renderDB();
  planDB();
}

const fmtDay = (s) => (s ? new Date(s).toLocaleDateString(LOCALE, { day: "numeric", month: "short", year: "numeric" }) : "—");
const dbTitle = (t) => t.title || t.name;

function renderDB() {
  const body = modalBody();
  const d = dbState.info;
  if (!body || !d) return;
  const free = d.freePages * d.pageSize;
  const rows = d.tables.reduce((n, t) => n + t.rows, 0);
  const biggest = Math.max(1, ...d.tables.map((t) => t.bytes));

  const where = `<div class="panel db-where">
      <h3>Где лежит база</h3>
      <div class="mono db-path">${esc(d.path)}</div>
      <p class="hint">База SQLite лежит на этом компьютере, в папке агента, а не в Docker-контейнере. В контейнере работает только страница: она пересылает запросы агенту. Поэтому <code>make down</code>, <code>make up</code> и пересборка образа историю не трогают. Её удаляет только очистка здесь или удаление этого файла.</p>
    </div>`;

  const stats = `<div class="stats db-stats">
      <div><div class="label">На диске всего</div><div class="value">${fmtBytes(d.fileBytes + d.walBytes + d.shmBytes)}</div></div>
      <div><div class="label">Файл базы</div><div class="value">${fmtBytes(d.fileBytes)}</div></div>
      <div title="Свежие изменения, которые SQLite ещё не перенёс в файл базы"><div class="label">Журнал WAL</div><div class="value">${fmtBytes(d.walBytes)}</div></div>
      <div title="Место от удалённых записей. Файл станет меньше после сжатия (VACUUM)"><div class="label">Пустое место</div><div class="value">${fmtBytes(free)}</div></div>
      <div><div class="label">Таблиц</div><div class="value">${fmtNum(d.tables.length)}</div></div>
      <div><div class="label">Записей</div><div class="value">${fmtNum(rows)}</div></div>
    </div>`;

  const sizes = `<h3>Размер по таблицам</h3>
    <div class="table-wrap"><table class="static db-tables">
      <thead><tr><th>Что хранится</th><th class="num">Записей</th><th class="num">Размер</th><th>Период</th><th>Хранится</th></tr></thead>
      <tbody>${d.tables.map((t) => `<tr>
        <td>${esc(dbTitle(t))}<div class="muted small mono">${esc(t.name)}</div></td>
        <td class="num">${fmtNum(t.rows)}</td>
        <td class="num"><span class="bar" style="width:${Math.max(2, Math.round((t.bytes / biggest) * 60))}px;background:var(--tx)"></span>${fmtBytes(t.bytes)}</td>
        <td class="mono small">${t.oldest ? `${esc(fmtDay(t.oldest))} — ${esc(fmtDay(t.newest))}` : `<span class="muted">—</span>`}</td>
        <td class="small">${t.cleanable ? `${t.keepDays} дн., потом агент удаляет сам` : `<span class="muted">пока вы не удалите</span>`}</td>
      </tr>`).join("")}</tbody></table></div>`;

  const structure = `<h3>Структура</h3>
    <div class="db-structure">${d.tables.map((t) => `<details>
      <summary><span class="mono">${esc(t.name)}</span> <span class="muted small">· ${esc(dbTitle(t))} · колонок: ${t.columns.length}</span></summary>
      <table class="static db-cols"><thead><tr><th>Название колонки</th><th>Тип</th><th>Свойства</th></tr></thead>
        <tbody>${t.columns.map((c) => `<tr><td class="mono">${esc(c.name)}</td><td class="mono">${esc(c.type || "—")}</td>
          <td class="small">${[c.pk ? "первичный ключ" : "", c.notNull ? "NOT NULL" : ""].filter(Boolean).join(", ") || `<span class="muted">—</span>`}</td></tr>`).join("")}</tbody></table>
      ${t.indexes.length ? `<div class="muted small">Индексы: <span class="mono">${t.indexes.map(esc).join(", ")}</span></div>` : ""}
    </details>`).join("")}</div>`;

  const cleanable = d.tables.filter((t) => t.cleanable);
  const clean = `<h3>Очистка</h3>
    <div class="panel db-clean">
      <p class="hint">Выберите, какие данные удалить и за какой срок. Ваши имена, типы и модели устройств и список известных устройств очистка не трогает.</p>
      <div class="db-kinds">${cleanable.map((t) => `<label class="toggle"><input type="checkbox" data-table="${esc(t.name)}" ${dbState.tables.has(t.name) ? "checked" : ""}>
        ${esc(dbTitle(t))} <span class="muted small">· ${fmtNum(t.rows)} · ${fmtBytes(t.bytes)}</span></label>`).join("")}</div>
      <div class="controls db-opts">
        <label class="toggle">Удалить записи
          <select id="dbDays">${DB_PERIODS.map(([v, s]) => `<option value="${v}" ${v === dbState.days ? "selected" : ""}>${esc(s)}</option>`).join("")}</select></label>
        <label class="toggle" title="Без сжатия SQLite только помечает место свободным, и файл не уменьшается"><input type="checkbox" id="dbVacuum" ${dbState.vacuum ? "checked" : ""}> сжать файл после удаления (VACUUM)</label>
      </div>
      <div class="db-plan" id="dbPlan" aria-live="polite"></div>
      <div class="controls">
        <button class="btn2 danger" id="dbClean" disabled>Удалить…</button>
        <button class="btn2" id="dbVacuumNow" title="Переписать файл без пустого места. Данные не удаляются">Сжать сейчас (VACUUM)</button>
      </div>
      <div id="dbResult" aria-live="polite"></div>
    </div>`;

  body.innerHTML = where + stats + clean + sizes + structure;
  renderPlan();
  renderResult();
}

function renderPlan() {
  const el = $("dbPlan"), btn = $("dbClean");
  if (!el) return;
  const p = dbState.plan;
  btn.disabled = dbState.busy || !p || !p.rows;
  if (!dbState.tables.size) { el.innerHTML = `<span class="muted">Отметьте хотя бы один тип данных.</span>`; return; }
  if (!p) { el.innerHTML = `<span class="muted">Считаю…</span>`; return; }
  if (p.error) { el.innerHTML = `<span class="bad">${esc(p.error)}</span>`; return; }
  if (!p.rows) { el.innerHTML = `<span class="muted">Под условие не попала ни одна запись.</span>`; return; }
  el.innerHTML = `Будет удалено записей: <b>${fmtNum(p.rows)}</b>, освободится примерно <b>${fmtBytes(p.bytes)}</b>.`;
}

function renderResult() {
  const el = $("dbResult"), r = dbState.result;
  if (!el || !r) return;
  if (r.error) { el.innerHTML = `<p class="bad">${esc(r.error)}</p>`; return; }
  const parts = [];
  if (r.rows !== undefined) parts.push(`Удалено записей: <b>${fmtNum(r.rows)}</b>.`);
  parts.push(`Размер базы: ${fmtBytes(r.sizeBefore)} → <b>${fmtBytes(r.sizeAfter)}</b>.`);
  if (r.rows !== undefined && !r.vacuumed) parts.push(`Файл не сжимали: место освободится для новых записей, а сам файл станет меньше после сжатия (VACUUM).`);
  el.innerHTML = `<p class="good-note">${parts.join(" ")}</p>`;
}

let dbPlanSeq = 0;
async function planDB() {
  const seq = ++dbPlanSeq;
  dbState.plan = null;
  renderPlan();
  if (!dbState.tables.size) return;
  let p;
  try {
    p = await getJSON(`api/db/clean?tables=${encodeURIComponent([...dbState.tables].join(","))}&days=${dbState.days}`);
  } catch (e) {
    p = { error: e.message };
  }
  if (seq !== dbPlanSeq) return; // пока считали, выбор уже поменяли
  dbState.plan = p;
  renderPlan();
}

document.addEventListener("change", (e) => {
  if (!e.target.closest("#modal .db-clean")) return;
  if (e.target.dataset.table) {
    if (e.target.checked) dbState.tables.add(e.target.dataset.table); else dbState.tables.delete(e.target.dataset.table);
  } else if (e.target.id === "dbDays") {
    dbState.days = Number(e.target.value);
  } else if (e.target.id === "dbVacuum") {
    dbState.vacuum = e.target.checked;
    return;
  } else return;
  dbState.result = null;
  renderResult();
  planDB();
});

document.addEventListener("click", async (e) => {
  const b = e.target.closest("#dbClean, #dbVacuumNow");
  if (!b || dbState.busy) return;
  let req;
  if (b.id === "dbClean") {
    const p = dbState.plan;
    if (!p?.rows) return;
    const names = dbState.info.tables.filter((t) => dbState.tables.has(t.name)).map((t) => tr(dbTitle(t))).join(", ");
    const period = tr(DB_PERIODS.find(([v]) => v === dbState.days)[1]);
    const msg = tr("Удалить записей:") + ` ${fmtNum(p.rows)} (~${fmtBytes(p.bytes)}).\n` + tr("Что:") + ` ${names}.\n` + tr("Какие:") + ` ${period}.\n\n` + tr("Отменить удаление будет нельзя.");
    if (!confirm(msg)) return;
    req = postJSON("api/db/clean", { tables: [...dbState.tables], days: dbState.days, vacuum: dbState.vacuum, confirm: true });
  } else {
    req = postJSON("api/db/vacuum", {});
  }
  dbState.busy = true;
  b.disabled = true;
  const label = b.textContent;
  b.textContent = tr(b.id === "dbClean" ? "Удаляю…" : "Сжимаю…");
  try {
    dbState.result = await req;
  } catch (err) {
    dbState.result = { error: err.message };
  }
  dbState.busy = false;
  b.textContent = label;
  if (dbState.result.error) { renderResult(); renderPlan(); $("dbVacuumNow").disabled = false; return; }
  const result = dbState.result;
  await loadDB(); // показать новые размеры
  dbState.result = result;
  renderResult();
});
