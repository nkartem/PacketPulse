"use strict";
// Разбор одного файла (вкладка «Пакеты»): что это на самом деле, что спрятано
// внутри, насколько случайны байты. Разбирает агент (internal/carve). Файл
// только читается, страница его не открывает и не показывает.

const MAX_ANALYZE = 100 * 1024 * 1024;

$("wsAnalyze").addEventListener("click", () => $("wsAnalyzeFile").click());
$("wsAnalyzeFile").addEventListener("change", () => {
  const f = $("wsAnalyzeFile").files[0];
  $("wsAnalyzeFile").value = "";
  if (f) analyzeFile(f);
});

const analyzeFile = (f) => openReport(f.name, "name=" + encodeURIComponent(f.name), f);
const analyzeObject = (id, name) => openReport(name, "object=" + encodeURIComponent(id), null, true);

async function openReport(name, query, file, fromTraffic) {
  const body = openModal("", `<div class="empty">Разбираю файл…</div>`, true);
  // Имя файла не переводим, даже если в нём есть слова из словаря.
  document.querySelector("#modal h2").innerHTML = `Разбор файла · <span translate="no">${esc(name)}</span>`;
  const back = fromTraffic ? `<p><button class="btn2" data-file-back>← К файлам из трафика</button></p>` : "";
  body.addEventListener("click", (e) => { if (e.target.closest("[data-file-back]")) openObjects(); });
  let r;
  try {
    if (file && file.size > MAX_ANALYZE) throw new Error("файл больше 100 МБ");
    const res = await fetch("api/file/analyze?" + query, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: file });
    r = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(r.error || res.statusText);
  } catch (e) {
    body.innerHTML = `${back}<div class="banner inline err">${esc(e.message)}</div>`;
    return;
  }
  if (!body.isConnected) return;
  body.innerHTML = back + reportHTML(r);
  const base = r.name.replace(/\.[^.]*$/, "") || "file";
  body.addEventListener("click", (e) => {
    const b = e.target.closest("[data-part]");
    if (b) saveFile(`api/file/part?id=${encodeURIComponent(r.id)}&off=${b.dataset.part}`, b, `${base}-${hexOff(+b.dataset.part)}${b.dataset.ext}`);
  });
}

const hexOff = (n) => "0x" + n.toString(16);

function reportHTML(r) {
  const kind = r.kind ? esc(r.kind.name) + (r.kind.note ? ` <span class="muted">${esc(r.kind.note)}</span>` : "") : r.text ? "Обычный текст" : "Формат незнаком";
  return `${r.warnings.map((w) => `<div class="banner inline ${w.level === "bad" ? "err" : ""}">${esc(w.text)}</div>`).join("")}
    <dl class="file-facts">
      <dt>Что это</dt><dd><b>${kind}</b></dd>
      <dt>Размер</dt><dd>${fmtBytes(r.size)}</dd>
      <dt>SHA-256</dt><dd class="mono small" translate="no">${esc(r.sha256)}</dd>
    </dl>
    ${entropyHTML(r)}
    <h3>Что внутри</h3>
    ${r.found.length ? foundHTML(r) : r.more ? "" : `<p class="muted">Других файлов внутри не нашли.</p>`}
    ${r.files ? entriesHTML(r) : ""}
    ${r.urls ? `<details class="file-more"><summary>Адреса внутри файла: ${r.urls.length}</summary>
      <ul class="mono small file-urls" translate="no">${r.urls.map((u) => `<li>${esc(u)}</li>`).join("")}</ul></details>` : ""}`;
}

// Энтропия: 0 — одинаковые байты, 8 — полностью случайные.
function entropyHTML(r) {
  const word = r.entropy > 7.5 ? "сжато или зашифровано" : r.entropy > 5.5 ? "программа или смесь данных" : "текст или простые данные";
  return `<h3>Случайность байтов</h3>
    <p class="muted small">В среднем <b>${r.entropy.toFixed(2)}</b> из 8: ${word}. Высокие столбики это сжатое или зашифрованное, низкие это текст и пустые места.</p>
    <div class="ent" role="img" aria-label="Случайность байтов">${r.blocks.map((v, i) =>
      `<i title="${hexOff(i * r.block)}: ${v.toFixed(2)}"><b style="height:${(v / 8 * 100).toFixed(1)}%"></b></i>`).join("")}</div>
    <div class="ent-axis muted small"><span>начало файла</span><span>конец файла</span></div>`;
}

function foundHTML(r) {
  return `<div class="table-wrap flat"><table class="static obj-table"><thead><tr><th></th><th>Что найдено</th><th class="num">Место</th><th class="num">Размер</th></tr></thead>
    <tbody>${r.found.map((f) => `<tr><td><button class="btn2" data-part="${f.off}" data-ext="${esc(f.ext)}" title="Скачать эту часть" aria-label="Скачать эту часть">⤓</button></td>
      <td>${esc(f.name)}${f.note ? ` <span class="muted">${esc(f.note)}</span>` : ""}</td>
      <td class="num mono">${hexOff(f.off)}</td>
      <td class="num">${f.size ? fmtBytes(f.size) : `<span class="muted" title="Конец не определить: сохранится всё до следующей находки">неизвестен</span>`}</td></tr>`).join("")}</tbody></table></div>
    ${r.more ? `<p class="muted small">Находок слишком много, показаны первые.</p>` : ""}`;
}

function entriesHTML(r) {
  return `<details class="file-more" open><summary>Файлы в архиве: ${fmtNum(r.files)}</summary>
    <div class="table-wrap flat"><table class="static obj-table"><thead><tr><th>Файл</th><th class="num">Размер</th></tr></thead>
    <tbody>${r.entries.map((e) => `<tr><td class="obj-name"><span class="mono small" translate="no">${esc(e.name)}</span>${e.encrypted ? ` <span class="tag warn">под паролем</span>` : ""}</td>
      <td class="num">${fmtBytes(e.size)}</td></tr>`).join("")}</tbody></table></div>
    ${r.files > r.entries.length ? `<p class="muted small">Показаны первые ${r.entries.length}.</p>` : ""}</details>`;
}
