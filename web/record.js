"use strict";
// Долгая запись трафика на диск (вкладка «Пакеты»). Пишет агент
// (internal/wire/record.go), здесь настройки, ход записи и список файлов.
// Карты и фильтр захвата берутся с вкладки.

const REC_MS = 2000;
const REC_SIZES = [500, 1024, 2048, 5120, 10240, 20480, 51200, 102400];
const REC_HOURS = [[0, "без ограничения"], [1, "1 час"], [6, "6 часов"], [12, "12 часов"], [24, "сутки"], [168, "неделя"]];

let recTimer = 0;

$("wsRecord").addEventListener("click", openRecord);

const recSize = (mb) => (mb >= 1024 ? mb / 1024 + " ГБ" : mb + " МБ");

function recSelect(name, list, def) {
  const saved = localStorage.getItem("pp-rec-" + name) ?? String(def);
  return `<select data-rec="${name}">${list.map(([v, t]) => `<option value="${v}"${String(v) === saved ? " selected" : ""}>${t}</option>`).join("")}</select>`;
}

function openRecord() {
  const body = openModal(tr("Долгая запись трафика"), `<div id="recTop"><div class="empty">Загружаю…</div></div><div id="recFiles"></div>`, true);
  body.addEventListener("change", (e) => {
    if (e.target.dataset.rec) localStorage.setItem("pp-rec-" + e.target.dataset.rec, e.target.value);
  });
  body.addEventListener("click", recClick);
  pollRecord();
}

async function pollRecord() {
  clearTimeout(recTimer);
  if (!$("recTop")) return;
  try {
    drawRecord(await getJSON("api/record"));
  } catch (e) {
    if ($("recTop")) setHTML($("recTop"), `<div class="banner inline err">${esc(e.message)}</div>`);
  }
  recTimer = setTimeout(pollRecord, REC_MS);
}

function drawRecord(st) {
  if (!$("recTop")) return;
  setHTML($("recTop"), st.running ? recRunning(st) : recForm(st));
  setHTML($("recFiles"), recFiles(st));
}

function recForm(st) {
  const last = st.reason ? `<div class="banner inline ${st.failed ? "err" : ""}">${esc(st.reason)}</div>` : "";
  if (!st.supported) return last + `<div class="banner inline">Записывать трафик агент пока умеет только на macOS.</div>`;
  const ifs = selectedIfaces();
  const bpf = $("wsBPF").value.trim();
  return `${last}
    <p class="muted small">Агент пишет пакеты в файлы .pcapng на этом Mac, даже когда страница закрыта. Запись идёт, пока работает агент, и после его перезапуска сама не начинается.</p>
    <div class="rec-form">
      <span>Карты</span><span class="mono" translate="no">${esc(ifs.join(", ") || "—")}</span>
      <span>Фильтр захвата</span><span class="mono" translate="no">${esc(bpf || "—")}</span>
      <label>Занять на диске не больше</label>${recSelect("size", REC_SIZES.map((m) => [m, recSize(m)]), 2048)}
      <label>Когда место кончится</label>${recSelect("full", [["ring", "удалять самые старые файлы записи"], ["stop", "остановить запись"]], "ring")}
      <label>Сколько писать</label>${recSelect("hours", REC_HOURS, 0)}
      <label>Что сохранять</label>${recSelect("what", [["all", "пакеты целиком"], ["headers", "только начало: 128 байт от пакета"]], "all")}
    </div>
    <p class="muted small">Карты и фильтр меняются на самой вкладке «Пакеты». В файлах будет содержимое пакетов, в том числе личное: не отправляйте их незнакомым.</p>
    <button class="btn2 ws-start" data-rec-start>● Начать запись</button>`;
}

function recRunning(st) {
  const o = st.options, limit = o.limitMB * 1048576;
  const pct = Math.min(100, (st.bytes / limit) * 100);
  return `<div class="rec-now"><b class="ws-live">● Идёт запись</b> <span>${fmtDuration(Date.now() - new Date(st.started))}</span></div>
    <div class="meter rec-meter"><span style="width:${pct.toFixed(1)}%"></span></div>
    <p class="small"><span>${fmtBytes(st.bytes)}</span> из <span>${recSize(o.limitMB)}</span> · <span>пакетов: ${fmtNum(st.packets)}</span>${st.dropped ? ` · <span class="rec-lost">не успели записать: ${fmtNum(st.dropped)}</span>` : ""}${st.removed ? ` · <span>старых файлов удалено: ${fmtNum(st.removed)}</span>` : ""}</p>
    <p class="muted small"><span class="mono" translate="no">${esc([o.ifaces.join(", "), o.filter].filter(Boolean).join(" · "))}</span> · <span>${o.ring ? "когда место кончится, старые файлы удаляются" : "когда место кончится, запись остановится"}</span></p>
    <button class="btn2" data-rec-stop>■ Остановить запись</button>`;
}

function recFiles(st) {
  if (st.error) return `<div class="banner inline err">${esc(st.error)}</div>`;
  if (!st.files.length) return "";
  return `<h3 class="rec-h">Файлы записи <span class="muted small">(${st.files.length} · ${fmtBytes(st.total)})</span></h3>
    <div class="table-wrap flat"><table class="static"><thead><tr><th>Файл</th><th>Последний пакет</th><th class="num">Размер</th><th></th></tr></thead>
    <tbody>${st.files.map((f) => `<tr>
      <td class="mono small rec-name" translate="no">${esc(f.name)}</td>
      <td class="small">${f.current ? `<span class="ws-live">пишется сейчас</span>` : new Date(f.time).toLocaleString(LOCALE)}</td>
      <td class="num">${fmtBytes(f.size)}</td>
      <td class="rec-act"><button class="btn2" data-rec-open="${esc(f.name)}" title="Показать пакеты из этого файла на вкладке">Открыть</button>
        <button class="btn2" data-rec-get="${esc(f.name)}" title="Скачать файл" aria-label="Скачать файл">⤓</button>
        ${f.current ? "" : `<button class="btn2 danger" data-rec-del="${esc(f.name)}" title="Удалить файл" aria-label="Удалить файл">✕</button>`}</td></tr>`).join("")}</tbody></table></div>
    <p class="muted small">Папка: <span class="mono" translate="no">${esc(st.dir)}</span></p>`;
}

async function recClick(e) {
  const b = e.target.closest("button");
  if (!b) return;
  const d = b.dataset, val = (n) => document.querySelector(`[data-rec="${n}"]`).value;
  try {
    if ("recStart" in d) {
      const ifaces = selectedIfaces();
      if (!ifaces.length) throw new Error("Выберите хотя бы одну сетевую карту");
      b.disabled = true;
      drawRecord(await postJSON("api/record/start", { ifaces, filter: $("wsBPF").value.trim(), promisc: $("wsPromisc").checked, pktap: $("wsPktap").checked,
        limitMB: +val("size"), hours: +val("hours"), ring: val("full") === "ring", headers: val("what") === "headers" }));
    } else if ("recStop" in d) {
      b.disabled = true;
      drawRecord(await postJSON("api/record/stop", {}));
    } else if (d.recGet) {
      return saveFile("api/record/file?name=" + encodeURIComponent(d.recGet), b, d.recGet);
    } else if (d.recDel) {
      if (confirm(tr("Удалить файл записи?") + "\n" + d.recDel)) drawRecord(await postJSON("api/record/delete", { name: d.recDel }));
    } else if (d.recOpen) {
      b.disabled = true;
      await postJSON("api/record/open", { name: d.recOpen });
      closeModal();
      selectPacket(0);
      $("wsScroll").scrollTop = 0;
    }
  } catch (err) {
    b.disabled = false;
    alert(tr(String(err.message)));
  }
  pollWire();
}
