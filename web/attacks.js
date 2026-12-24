"use strict";
// Признаки атак в HTTP без шифрования (вкладка «Пакеты»). Ищет агент
// (internal/wire/attacks.go), здесь только список: текст прислал кто угодно.

const ATK_SHOWN = 300;
const ATK_WHERE = { address: "в адресе", body: "в теле запроса", header: "в заголовке" };

$("wsAttacks").addEventListener("click", openAttacks);

async function openAttacks() {
  const body = openModal(tr("Признаки атак") + (ws.applied ? " · " + ws.applied : ""), `<div class="empty">Проверяю запросы…</div>`, true);
  let r;
  try {
    r = await getJSON("api/wire/attacks?filter=" + encodeURIComponent(ws.applied));
  } catch (e) {
    body.innerHTML = `<div class="banner inline err">${esc(e.message)}</div>`;
    return;
  }
  if (!body.isConnected) return;
  let all = false;
  const draw = () => {
    const shown = all ? r.items : r.items.slice(0, ATK_SHOWN);
    body.innerHTML = `<p class="muted small">Ищем в запросах HTTP то, чем взламывают сайты: SQL-инъекции, запуск команд, выход из папки сайта. Видны только запросы без шифрования.
        Совпадение не значит, что атака удалась, а обычный запрос иногда похож на атаку.</p>
      ${r.pending ? `<div class="banner inline">Фильтр ещё проверяет пакеты, откройте снова</div>` : ""}
      <p class="small">Проверено запросов: ${fmtNum(r.requests)} · Признаков: ${fmtNum(r.items.length)}${r.more ? "+" : ""}</p>
      ${shown.length ? `<div class="table-wrap flat"><table class="static obj-table"><thead><tr><th>Признак</th><th>Запрос HTTP</th><th>От кого и кому</th><th>Ответ</th><th class="num">Пакет</th></tr></thead>
        <tbody>${shown.map(attackRow).join("")}</tbody></table></div>`
      : `<div class="empty">${r.requests ? "Признаков атак не нашли" : "Запросов HTTP без шифрования в этих пакетах нет"}</div>`}
      ${shown.length < r.items.length ? `<button class="btn2 more" data-atk-all>Показать все</button>` : ""}`;
  };
  draw();
  body.addEventListener("click", (e) => {
    if (e.target.closest("[data-atk-all]")) { all = true; return draw(); }
    const go = e.target.closest("[data-atk-no]");
    if (!go) return;
    closeModal();
    applyFilter("tcp.stream == " + go.dataset.stream);
    selectPacket(+go.dataset.atkNo);
  });
}

function attackRow(a) {
  return `<tr><td><span class="tag bad">${esc(a.title)}</span>
      <div class="muted small">${ATK_WHERE[a.where] || ""}${a.name ? `: <span translate="no">${esc(a.name)}</span>` : ""}</div></td>
    <td class="obj-name"><span class="mono small" translate="no">${esc(a.method)} ${esc(a.host)}${esc(a.path)}</span>
      <div class="mono small atk-sample" translate="no">${esc(a.sample)}</div></td>
    <td class="mono small" translate="no">${esc(a.client)}<br>→ ${esc(a.server)}${a.proc ? `<div class="muted">${esc(a.proc)}</div>` : ""}</td>
    <td>${a.status ? a.status : `<span class="muted">не видно</span>`}</td>
    <td class="num"><button class="btn2" data-atk-no="${a.no}" data-stream="${a.stream}" title="Показать это соединение в списке пакетов">${a.no}</button></td></tr>`;
}
