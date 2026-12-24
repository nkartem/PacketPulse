"use strict";
// Окно «Автозапуск»: что стартует само. Список и замечания составляет агент
// (internal/collector/autostart.go), страница ничего не выключает.

const AUTO_KIND = { agent: "при входе", daemon: "служба Mac", cron: "cron" };

async function openAutostart() {
  const body = openModal("Автозапуск", `<div class="empty">Смотрю, что запускается само…</div>`, true);
  let r;
  try { r = await getJSON("api/autostart"); } catch (e) {
    body.innerHTML = `<div class="banner inline err">${esc(e.message)}</div>`;
    return;
  }
  if (!body.isConnected) return;
  if (!r.supported) {
    body.innerHTML = `<div class="empty">Автозапуск агент умеет читать только на macOS.</div>`;
    return;
  }
  body.innerHTML = `<p class="muted small">Программы, которые macOS запускает сама. Сначала те, на которые стоит посмотреть. Агент только показывает список и ничего не выключает.
      О новой записи придёт уведомление.</p>
    ${r.items.length ? `<div class="check-list">${r.items.map(autoRow).join("")}</div>` : `<div class="check-empty">Записей автозапуска нет.</div>`}
    ${r.failed.length ? `<details class="small"><summary>Не удалось прочитать файлов: ${r.failed.length}</summary><p class="muted">Обычно их может читать только администратор.</p><div class="mono" translate="no">${r.failed.map(esc).join("<br>")}</div></details>` : ""}
    <p class="muted small">Здесь нет объектов входа и фоновых помощников внутри программ: их macOS показывает только в Системных настройках, раздел «Основные» → «Объекты входа и расширения». Там же можно выключить лишнее.</p>`;
}

function autoRow(a) {
  const every = a.every ? ` <span class="muted small">${a.every % 3600 === 0 ? `${a.every / 3600} ч` : a.every % 60 === 0 ? `${a.every / 60} мин` : `${a.every} сек`}</span>` : "";
  return `<div class="check-row auto-row">
    <div class="check-key small">${esc(AUTO_KIND[a.kind] || a.kind)}</div>
    <div><div><b translate="no">${esc(a.label)}</b> ${a.disabled ? levelTag("", "выключена") : ""} ${a.script || !a.program ? "" : signHTML(a.sign)}</div>
      ${a.program ? `<div class="mono small" translate="no">${esc(a.script || a.program)}</div>` : ""}
      <div class="small muted">${a.when.map((w) => `<span>${esc(w)}</span>`).join(", ")}${every}${a.root ? ` · <span>права администратора</span>` : ""}</div>
      ${notesHTML(a.notes)}
      ${a.file ? `<div class="small muted">Файл записи: <span class="mono" translate="no">${esc(a.file)}</span></div>` : ""}</div>
  </div>`;
}

$("autostart").addEventListener("click", openAutostart);
