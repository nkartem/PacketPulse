"use strict";
// Файлы из трафика (вкладка «Пакеты»): что передали по HTTP и FTP без
// шифрования. Ищет агент (internal/wire/objects.go). Содержимое файлов
// страница не открывает, только сохраняет: прислать его мог кто угодно.

const OBJ_SHOWN = 300;

$("wsObjects").addEventListener("click", openObjects);

async function openObjects() {
  const body = openModal(tr("Файлы из трафика") + (ws.applied ? " · " + ws.applied : ""), `<div class="empty">Собираю файлы…</div>`, true);
  let r;
  try {
    r = await getJSON("api/wire/objects?filter=" + encodeURIComponent(ws.applied));
  } catch (e) {
    body.innerHTML = `<div class="banner inline err">${esc(e.message)}</div>`;
    return;
  }
  if (!body.isConnected) return;
  const v = { q: "", all: false };
  body.innerHTML = `<p class="muted small">Видны только файлы, переданные без шифрования: HTTP и FTP. Из HTTPS файлы достать нельзя.
      Не открывайте незнакомые файлы: в них может быть что угодно.</p>
    ${r.pending ? `<div class="banner inline">Фильтр ещё проверяет пакеты, откройте снова</div>` : ""}
    ${r.objects.length ? `<div class="ws-follow-bar"><input type="search" id="objSearch" class="ws-input obj-search" placeholder="Поиск по имени, сайту или типу" aria-label="Поиск по имени, сайту или типу">
      <span class="muted small" id="objCount"></span>
      <button class="btn2" id="objZip" title="Все файлы из этого списка одним архивом">⤓ Скачать все (.zip)</button></div>` : ""}
    <div id="objList"></div>`;
  const draw = () => drawObjects(body, r, v);
  draw();
  body.addEventListener("input", (e) => { if (e.target.id === "objSearch") { v.q = e.target.value.trim().toLowerCase(); draw(); } });
  body.addEventListener("click", (e) => {
    const save = e.target.closest("[data-obj]");
    if (save) return saveFile("api/wire/object?id=" + encodeURIComponent(save.dataset.obj), save, save.dataset.name);
    const look = e.target.closest("[data-obj-look]");
    if (look) return analyzeObject(look.dataset.objLook, look.dataset.name);
    const zip = e.target.closest("#objZip");
    if (zip) return saveFile("api/wire/objects.zip?filter=" + encodeURIComponent(ws.applied), zip);
    if (e.target.closest("[data-obj-all]")) { v.all = true; return draw(); }
    const go = e.target.closest("[data-obj-no]");
    if (go) {
      closeModal();
      applyFilter("tcp.stream == " + go.dataset.stream);
      selectPacket(+go.dataset.objNo);
    }
  });
}

function drawObjects(body, r, v) {
  const box = body.querySelector("#objList");
  if (!r.objects.length) {
    box.innerHTML = `<div class="empty">Файлов не нашли. Почти все сайты шифруют передачу, а захват должен застать файл с самого начала.</div>`;
    return;
  }
  const list = v.q ? r.objects.filter((o) => [o.name, o.host, o.type, o.url].join(" ").toLowerCase().includes(v.q)) : r.objects;
  const shown = v.all ? list : list.slice(0, OBJ_SHOWN);
  body.querySelector("#objCount").textContent = `Файлов: ${fmtNum(list.length)}${r.more ? "+" : ""} · ${fmtBytes(list.reduce((n, o) => n + o.size, 0))}`;
  box.innerHTML = shown.length ? `<div class="table-wrap flat"><table class="static obj-table"><thead><tr><th></th><th>Файл</th><th>Сервер</th><th>Тип</th><th class="num">Размер</th><th class="num">Пакет</th></tr></thead>
    <tbody>${shown.map(objectRow).join("")}</tbody></table></div>
    ${shown.length < list.length ? `<button class="btn2 more" data-obj-all>Показать все</button>` : ""}` : `<div class="empty">Ничего не нашли</div>`;
}

function objectNotes(o) {
  const res = [];
  if (o.upload) res.push(["", "отправлен", "Этот файл ушёл на сервер, а не пришёл с него"]);
  if (o.status >= 400) res.push(["", "ошибка " + o.status, "Сервер ответил ошибкой: это страница с её описанием"]);
  if (o.lost) res.push(["bad", "повреждён", `Не попало в захват: ${fmtBytes(o.lost)}`]);
  if (o.open) res.push(["warn", "не до конца", "Конца файла в захвате нет"]);
  if (o.partial) res.push(["warn", "часть файла", "Сервер прислал только часть файла: так докачивают файлы и смотрят видео"]);
  if (o.encoding) res.push(["warn", "сжат: " + o.encoding, "Распаковать не вышло, файл сохранится сжатым"]);
  return res;
}

function objectRow(o) {
  const stream = o.id.split("-")[1];
  return `<tr><td><button class="btn2" data-obj="${esc(o.id)}" data-name="${esc(o.name)}" title="Скачать файл" aria-label="Скачать файл">⤓</button>
      <button class="btn2" data-obj-look="${esc(o.id)}" data-name="${esc(o.name)}" title="Узнать, что это за файл на самом деле и что внутри">Разобрать</button></td>
    <td class="obj-name"><b translate="no">${esc(o.name)}</b>
      ${objectNotes(o).map(([cls, text, hint]) => `<span class="${cls ? "tag " + cls : "kind"}" title="${esc(hint)}">${esc(text)}</span>`).join(" ")}
      ${o.url ? `<div class="muted small mono obj-url" title="${esc(o.url)}" translate="no">${esc(o.url)}</div>` : ""}</td>
    <td><span translate="no">${esc(o.host)}</span><div class="muted small">${esc(o.proto)}${o.proc ? " · " + esc(o.proc) : ""}</div></td>
    <td class="mono small">${esc(o.type || "—")}</td><td class="num">${fmtBytes(o.size)}</td>
    <td class="num"><button class="btn2" data-obj-no="${o.no}" data-stream="${esc(stream)}" title="Показать это соединение в списке пакетов">${o.no}</button></td></tr>`;
}
