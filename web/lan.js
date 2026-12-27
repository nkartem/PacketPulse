"use strict";

// ---------- Локальная сеть: живой список устройств и их пакеты ----------
// Агент сам ищет устройства (опрашивает подсеть раз в 5 минут, пока открыта
// схема) и, если запущен через sudo, слушает ARP, mDNS и пакеты от соседей.

const LAN_POLL_MS = 3000;
state.lanShowOffline = localStorage.getItem("ppShowOffline") !== "0";
state.devModal = null; // IP устройства в открытом окне

let lanTimer = null;
async function pollLAN() {
  clearTimeout(lanTimer);
  if (state.tab !== "scheme") return;
  const [lan, feed] = await Promise.all([
    getJSON("api/lan").catch(() => null),
    getJSON("api/lan/packets").catch(() => null),
  ]);
  if (lan) { state.lan = lan; state.lanAt = Date.now(); }
  if (feed) state.lanFeed = feed;
  renderLAN();
  refreshDeviceModal();
  lanTimer = setTimeout(pollLAN, lan && lan.scanning ? 1000 : LAN_POLL_MS);
}

async function startScan() {
  try {
    const r = await postJSON("api/lan/scan", {});
    if (r.lan) state.lan = r.lan;
  } catch (e) { /* покажем при следующем опросе */ }
  renderLAN();
  pollLAN();
}

// ---------- мелочи ----------

function ago(t) {
  if (!t) return "";
  const s = Math.max(0, Math.round((Date.now() - new Date(t).getTime()) / 1000));
  if (s < 2) return "только что";
  if (s < 60) return `${s} с назад`;
  if (s < 3600) return `${Math.floor(s / 60)} мин назад`;
  if (s < 86400) return `${Math.floor(s / 3600)} ч ${Math.floor((s % 3600) / 60)} мин назад`;
  return new Date(t).toLocaleString(LOCALE);
}
const agoSpan = (t) => t ? `<span data-ago="${esc(new Date(t).toISOString())}">${ago(t)}</span>` : "—";
setInterval(() => document.querySelectorAll("[data-ago]").forEach((e) => { if (!textBusy(e)) e.textContent = ago(e.dataset.ago); }), 1000);

const clock = (t) => new Date(t).toLocaleTimeString(LOCALE);
const secsSince = (t) => (t ? (Date.now() - new Date(t).getTime()) / 1000 : Infinity);

function devTitle(d) {
  if (d.isSelf) return d.custom || "Этот Mac";
  return d.custom || d.name || d.hostname || d.fp?.model || (d.isRouter ? "Роутер" : d.vendor || "Устройство");
}
function devByIP(ip) { return (state.lan?.devices || []).find((d) => d.ip === ip); }

function sparkSVG(arr, w = 150, h = 26) {
  if (!arr || !arr.length) return "";
  const max = Math.max(1, ...arr), bw = w / arr.length;
  const bars = arr.map((v, i) => v ? `<rect x="${(i * bw).toFixed(1)}" y="${(h - (v / max) * h).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${((v / max) * h).toFixed(1)}" rx="1"/>` : "").join("");
  return `<svg class="dspark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><line x1="0" y1="${h - 0.5}" x2="${w}" y2="${h - 0.5}" class="base"/>${bars}</svg>`;
}

const DIR = {
  in: { arrow: "→ Mac", cls: "in", text: "устройство → этот Mac" },
  out: { arrow: "Mac →", cls: "out", text: "этот Mac → устройство" },
  bcast: { arrow: "⇶ всем", cls: "bcast", text: "устройство → всем в сети (Mac тоже получил)" },
};
const SOURCES = { arp: "ARP-таблица Mac", capture: "слышали его пакеты", mdns: "имя из Bonjour (mDNS)", self: "этот компьютер" };

// ---------- список ----------

function renderLAN() {
  const el = $("lan");
  const lan = state.lan;
  if (!lan) { setHTML(el, ""); return; }
  const devs = (lan.devices || []).filter((d) => !d.isSelf && !d.isRouter); // Mac и роутер уже есть на карте выше
  const shown = state.lanShowOffline ? devs : devs.filter((d) => d.online);
  const offline = devs.filter((d) => !d.online).length;

  const scan = lan.scanning
    ? `<div class="scan"><div class="scanbar"><span style="width:${lan.scanTotal ? Math.round((100 * lan.scanSent) / lan.scanTotal) : 0}%"></span></div>
        <span class="muted small">Ищу устройства: ${lan.scanSent} из ${lan.scanTotal}</span></div>`
    : `<button class="btn2" data-act="scan" title="Постучаться на каждый адрес подсети: все включённые устройства ответят">Найти устройства</button>`;

  setHTML(el, `
    <div class="lan-head">
      <div>
        <h2>Другие устройства в вашей сети</h2>
        <div class="muted small">${esc(lan.subnet || "")}${lan.lastScan ? `, последний поиск ${agoSpan(lan.lastScan)}` : ""}</div>
      </div>
      <div class="lan-tools">
        ${offline ? `<label class="small muted"><input type="checkbox" data-act="offline" ${state.lanShowOffline ? "checked" : ""}> показывать не в сети (${offline})</label>` : ""}
        ${lan.autoCheckCan ? `<label class="small muted" title="Раз в сутки агент сам проверяет порты и уязвимости каждого устройства в этой сети"><input type="checkbox" data-act="autocheck" ${lan.autoCheck ? "checked" : ""}> проверять устройства автоматически</label>` : ""}
        <button class="btn2" data-act="fixes" title="Самое важное из проверок всех устройств: опасные уязвимости и открытые порты">Что исправить первым</button>
        ${scan}
      </div>
    </div>
    ${lan.error ? `<div class="banner inline">${esc(lan.error)}</div>` : ""}
    <div class="devices">${shown.map(deviceCard).join("") || `<div class="empty">Пока никого не нашли</div>`}</div>
    ${lan.passive || onLinux(state.snap) || localStorage.getItem("ppHideSudo") ? "" : `<div class="note"><span>Агент запущен без <code>sudo</code>: устройства видно, а пакеты от них нет.
      Чтобы видеть, кто и какие пакеты шлёт на этот Mac, остановите агента (Ctrl+C) и запустите <code>make agent-sudo</code>.</span>
      <button class="btn2" data-act="hide-note">Скрыть</button></div>`}`);
  setHTML($("feed"), feedHTML());
}

function deviceCard(d) {
  const t = d.traffic;
  const hot = t && secsSince(t.lastIn) < 4;
  const act = t && (t.inPkts || t.outPkts || t.bcastPkts)
    ? `<div class="dev-act"><span class="rx" title="пакетов от устройства этому Mac (и всем)">↓ ${fmtNum(t.inPkts + t.bcastPkts)}</span>
         <span class="tx" title="пакетов от Mac устройству">↑ ${fmtNum(t.outPkts)}</span>
         <span class="muted">${t.lastIn ? agoSpan(t.lastIn) : ""}</span></div>
       ${sparkSVG(t.spark)}
       <div class="dev-kinds">${(t.top || []).slice(0, 3).map((k) => `<span class="kind">${esc(k)}</span>`).join("")}</div>`
    : !d.online && d.lastSeen ? `<div class="muted small">не в сети · был ${agoSpan(d.lastSeen)}</div>` : "";
  return `
    <div role="button" class="device ${d.isRouter ? "is-router" : ""} ${d.isSelf ? "is-self" : ""} ${d.online ? "" : "offline"} ${hot ? "hot" : ""}" data-dev="${esc(d.ip)}" tabindex="0">
      <div class="dev-left">${deviceIcon(d)}<span class="status ${d.online ? "on" : ""}" title="${d.online ? "в сети" : "не в сети"}"></span></div>
      <div class="dev-text">
        <div class="dev-name"><span class="ell" title="${esc(devTitle(d))}">${esc(devTitle(d))}</span>${d.new ? ` <span class="new">новое</span>` : ""}${markTag(d.mark)}${camTag(d)}</div>
        <div class="mono">${esc(d.ip)}</div>
        <div class="muted small ell">${esc(d.isSelf ? d.hostname || "" : d.vendor && d.vendor !== devTitle(d) ? shortVendor(d.vendor) : d.randomMac ? "частный MAC" : d.mac || "")}</div>
        ${passLine(d)}
        ${checkLine(d)}
        ${act}
      </div>
    </div>`;
}

// ---------- пометка «камера» ----------

const CAM_LEVEL = { likely: "Похоже на камеру", possible: "Может быть камерой" };

// camTag: метка на карточке. Подсказка при наведении: за что пометили.
function camTag(d) {
  const c = d.camera;
  if (!c) return "";
  return ` <span class="cam-tag ${c.level === "likely" ? "likely" : ""}" title="${esc(CAM_LEVEL[c.level] + ": " + (c.reasons || []).join("; "))}">${c.level === "likely" ? "камера" : "камера?"}</span>`;
}

// camStream: поток, который этот Mac прямо сейчас получает от устройства.
function camStream(d) {
  return (state.media?.streams || []).find((s) => s.remoteAddr === d.ip);
}

function cameraPanel(d) {
  const c = d.camera;
  if (!c || d.isSelf) return "";
  const live = camStream(d);
  return `<div class="panel cam-panel"><h3>${CAM_LEVEL[c.level] || CAM_LEVEL.possible}</h3>
    <div class="label muted small">Почему так решили</div>
    <ul class="cam-why">${(c.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
    ${live ? `<div class="banner inline">Сейчас этот Mac получает от него поток: ${esc(live.app || live.process || live.protocol)}.</div>` : ""}
    <div class="muted small">Это значит только, что устройство умеет снимать и отдавать видео. Идёт ли поток прямо сейчас, отсюда не видно: камеры соседей обычно шлют видео на свой регистратор или в облако, мимо этого Mac. PacketPulse не подбирает пароли и не открывает видео, а смотрит только открытые порты и то, что устройство само сообщает соседям по сети.</div>
  </div>`;
}

// Короткая строка паспорта на карточке: тип и ОС, если уже определили.
function passLine(d) {
  const fp = d.fp;
  if (!fp || !fp.type && !fp.os) return "";
  const parts = [fp.typeLabel, fp.os].filter(Boolean);
  const svc = (fp.services || []).length;
  return `<div class="dev-pass">${esc(parts.join(" · "))}${svc ? ` <span class="muted">· ${svc} ${svc === 1 ? "сервис" : "сервисов"}</span>` : ""}</div>`;
}

function feedHTML() {
  const f = state.lanFeed;
  if (!f || !f.capture) return "";
  const rows = (f.packets || []).slice(0, 60).map((p) => {
    const d = devByIP(p.device);
    const dir = DIR[p.dir] || DIR.in;
    return `<div class="feed-row ${dir.cls}" data-dev="${esc(p.device)}" title="${esc(p.src)} → ${esc(p.dst)} · ${p.size} байт">
      <span class="t mono">${clock(p.time)}</span>
      <span class="who ell">${esc(d ? devTitle(d) : p.device)}</span>
      <span class="arrow">${dir.arrow}</span>
      <span class="kind">${esc(p.kind)}</span>
      <span class="sum ell">${esc(p.summary)}</span>
    </div>`;
  }).join("");
  return `<aside class="feed">
    <h3>Пакеты в локальной сети <span class="live-dot"></span></h3>
    <div class="muted small">Кто из соседей и что шлёт этому Mac. Нажмите на строку, чтобы открыть устройство.</div>
    <div class="feed-list">${rows || `<div class="empty">Тишина: соседи пока ничего не прислали</div>`}</div>
  </aside>`;
}

// ---------- окно устройства ----------

const devModalTitle = (d) => (d.isSelf && !d.custom ? "Этот Mac" : devTitle(d) + " · " + d.ip);

function deviceModal(d) {
  if (!d) return;
  openModal(devModalTitle(d), `${d.mac ? `
    <form id="dev-name" class="dev-rename" data-mac="${esc(d.mac)}">
      <label for="dev-name-in">Своё имя</label>
      <input id="dev-name-in" maxlength="64" value="${esc(d.custom || "")}" placeholder="${esc(devTitle({ ...d, custom: "" }))}" autocomplete="off">
      <button class="btn2">Сохранить</button>
      <label for="dev-type" class="dev-type-lbl">Тип</label>
      <select id="dev-type" data-mac="${esc(d.mac)}">${typeOptions(d)}</select>
      ${d.isSelf ? "" : `<label for="dev-mark" class="dev-type-lbl">Пометка</label>
      <select id="dev-mark" data-mac="${esc(d.mac)}" title="О доверенном агент сообщает тихо, о нежелательном каждый раз, когда оно появляется в сети">${[["", "Обычное"], ["trusted", "Доверенное"], ["blocked", "Нежелательное"]].map(([k, n]) =>
        `<option value="${k}" ${k === (d.mark || "") ? "selected" : ""}>${n}</option>`).join("")}</select>`}
      <span class="muted small" id="dev-name-note">${d.randomMac ? "MAC у этого устройства случайный: если оно его сменит, имя придётся дать заново" : "Пустое имя вернёт прежнее"}</span>
    </form>` : ""}<div id="dev-info"></div>${d.isSelf ? "" : checkPanel(d)}<div id="dev-watch"></div><div id="dev-pkts"></div>`, true);
  state.checkAll = false;
  state.portLog = false;
  state.checkTab = "ports";
  state.devModal = d.ip; // после openModal: он закрывает прошлое окно и сбрасывает devModal
  refreshDeviceModal();
}
function onModalClose() { state.devModal = null; stopWatchPoll(); stopCheckPoll(); }

async function refreshDeviceModal() {
  if (!state.devModal) return;
  const d = devByIP(state.devModal);
  const info = $("dev-info");
  if (!d || !info) return;
  const t = d.traffic;
  setHTML(info, `
    ${d.randomMac ? `<div class="banner inline">У устройства <b>частный (случайный) MAC-адрес</b>. Так делают iPhone, Android, macOS и Windows для приватности: такой адрес не принадлежит производителю, поэтому по нему нельзя узнать, что это за устройство. Имя из Bonjour (если есть) подскажет лучше.</div>` : ""}
    <div class="grid2">
      <div class="panel">${kv([
        ["Состояние", d.online ? `<span class="rx">● в сети</span>` : `<span class="muted">○ не в сети</span>`, true],
        ["IP-адрес", d.ip],
        ["MAC-адрес", d.mac],
        ["Производитель", d.vendor || (d.randomMac ? "неизвестен (частный MAC)" : "не найден")],
        ["Имя (из сети)", d.name || "не объявлял", false, "mDNS/Bonjour или DHCP"],
        ["Имя (обратный DNS)", d.hostname || "не отвечает"],
        ["Роль", d.isRouter ? "роутер (шлюз по умолчанию)" : d.isSelf ? "этот компьютер" : "устройство в локальной сети"],
        ["Впервые замечен", d.firstSeen && !d.firstSeen.startsWith("0001") ? agoSpan(d.firstSeen) : "—", true],
        ["Последний раз", d.lastSeen && !d.lastSeen.startsWith("0001") ? agoSpan(d.lastSeen) : "—", true],
        ["Как нашли", (d.sources || []).map((s) => SOURCES[s] || s).join(", ")],
      ])}</div>
      <div class="panel">${t ? `
        <div class="dev-stats">
          <div><div class="label">Прислал этому Mac</div><div class="value rx">${fmtNum(t.inPkts)}</div><div class="muted small">${fmtBytes(t.inBytes)}</div></div>
          <div><div class="label">Рассылки всем</div><div class="value">${fmtNum(t.bcastPkts)}</div><div class="muted small">mDNS, SSDP, ARP…</div></div>
          <div><div class="label">Mac отправил ему</div><div class="value tx">${fmtNum(t.outPkts)}</div><div class="muted small">${fmtBytes(t.outBytes)}</div></div>
        </div>
        <div class="label muted small" style="margin-top:12px">Пакетов в секунду за последнюю минуту</div>
        ${sparkSVG(t.spark, 300, 46)}
        ${kv([["Последний пакет от него", t.lastIn ? agoSpan(t.lastIn) : "—", true], ["Последний пакет ему", t.lastOut ? agoSpan(t.lastOut) : "—", true], ["Чаще всего", (t.top || []).join(", ")]])}`
      : `<div class="empty">${state.lan?.passive ? "Пакетов от этого устройства пока не было." : onLinux(state.snap) ? "Пакеты устройств агент на Linux пока не читает." : "Чтобы видеть пакеты устройства, запустите агента через sudo: <code>make agent-sudo</code>."}</div>`}
      </div>
    </div>${cameraPanel(d)}${passportPanel(d)}`);
  renderCheck(d);
  renderWatch(d);

  if (!state.lan?.passive) return;
  let res;
  try { res = await getJSON("api/lan/packets?ip=" + encodeURIComponent(d.ip)); } catch (e) { return; }
  const box = $("dev-pkts");
  if (!box || state.devModal !== d.ip) return;
  setHTML(box, `<div class="pk-head"><h3>Последние пакеты (${res.packets.length})</h3>
      ${res.packets.length ? `<button class="btn2" data-pk-analyze="${esc(d.ip)}" title="Граф, статистика и выводы по этим пакетам">Анализ</button>` : ""}</div>
    ${lanPacketsTable(res.packets)}`);
}

// Таблица пакетов: в окне устройства и в окне «Анализ пакетов».
function lanPacketsTable(packets) {
  return `<div class="table-wrap"><table class="lanpk">
      <thead><tr><th>Время</th><th>Куда</th><th>Протокол</th><th>Откуда → куда</th><th class="num">Размер</th><th>Что это</th></tr></thead>
      <tbody>${packets.map((p) => {
        const dir = DIR[p.dir] || DIR.in;
        return `<tr class="${dir.cls}"><td class="mono">${clock(p.time)}</td><td title="${esc(dir.text)}"><span class="arrow">${dir.arrow}</span></td>
          <td><span class="kind">${esc(p.kind)}</span> <span class="muted small">${esc(p.proto)}</span></td>
          <td class="mono">${esc(p.src)} → ${esc(p.dst)}</td><td class="num">${p.size} Б</td><td class="wrap">${esc(p.summary)}</td></tr>`;
      }).join("") || `<tr><td colspan="6" class="empty">Пакетов пока не было</td></tr>`}</tbody></table></div>`;
}

document.addEventListener("submit", async (e) => {
  if (e.target.id !== "dev-name") return;
  e.preventDefault();
  const note = $("dev-name-note");
  try {
    const res = await fetch("api/lan/name", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mac: e.target.dataset.mac, name: $("dev-name-in").value }),
    });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || res.statusText);
    note.textContent = "Сохранено";
    await pollLAN();
    const d = devByIP(state.devModal), head = document.querySelector("#modal .modal-head h2");
    if (d && head) head.textContent = devModalTitle(d);
  } catch (err) {
    note.textContent = err.message;
  }
});

// ---------- события ----------

$("lan").addEventListener("click", (e) => {
  const a = e.target.closest("[data-act]");
  if (a?.dataset.act === "scan") { startScan(); return; }
  if (a?.dataset.act === "hide-note") { localStorage.setItem("ppHideSudo", "1"); renderLAN(); return; }
  if (a?.dataset.act === "offline") {
    state.lanShowOffline = a.checked;
    localStorage.setItem("ppShowOffline", a.checked ? "1" : "0");
    renderLAN();
  }
});
$("lan").addEventListener("keydown", (e) => {
  const d = e.target.closest("[data-dev]");
  if (d && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); schemeAction(d); }
});

// ---------- паспорт устройства ----------

function passportPanel(d) {
  const fp = d.fp;
  if (d.isSelf) return "";
  if (!fp) return `<div class="panel pass"><h3>Что это за устройство</h3><div class="muted">Собираю сведения об устройстве… Откройте «Схему» на несколько секунд.</div></div>`;
  const svc = (fp.services || []).map((x) => `<span class="chip on" title="порт ${x.port}">${esc(x.name)}<small>${x.port}</small></span>`).join("");
  const rows = [
    ["Тип", fp.typeLabel ? fp.typeLabel + (fp.confidence ? ` <span class="muted small">(${esc(fp.confidence)})</span>` : "") : "не определён", true],
    ["Операционная система", fp.os || "не определена"],
    ["Модель", fp.model || ""],
    ["Имена", (fp.names || []).map(esc).join(", ")],
  ].filter((r) => r[1]);
  const randHint = d.randomMac && !fp.type
    ? `<div class="muted small" style="margin-top:8px">У устройства случайный (частный) MAC-адрес, по нему производителя не узнать, а открытых сервисов нет. Включите «Смотреть трафик» ниже — тип и бренд часто видно по доменам, к которым оно ходит.</div>`
    : "";
  return `<div class="panel pass"><h3>Что это за устройство</h3>
    ${kv(rows)}
    ${svc ? `<div class="label muted small" style="margin-top:10px">Открытые сервисы</div><div class="chips">${svc}</div>` : `<div class="muted small" style="margin-top:8px">Открытых сетевых сервисов не нашли.</div>`}
    ${randHint}
    ${(fp.why || []).length ? `<div class="muted small" style="margin-top:10px">Как определили: ${fp.why.map(esc).join("; ")}.</div>` : ""}
    ${fp.probed ? `<div class="muted small">Проверено ${agoSpan(fp.probed)}.</div>` : ""}</div>`;
}

// ---------- перехват трафика устройства (вариант B) ----------

let watchTimer = null;
function stopWatchPoll() { clearTimeout(watchTimer); watchTimer = null; }

async function renderWatch(d) {
  const box = $("dev-watch");
  if (!box || d.isSelf || d.isRouter) { if (box) setHTML(box, ""); return; }
  let st;
  try { st = await getJSON("api/lan/watch?ip=" + encodeURIComponent(d.ip)); } catch (e) { return; }
  if (!box.isConnected || state.devModal !== d.ip) return;
  drawWatch(d, st);
  if (st.active) {
    stopWatchPoll();
    watchTimer = setTimeout(() => renderWatch(d), 2500); // пока идёт перехват, обновляем чаще
  }
}

function drawWatch(d, st) {
  const box = $("dev-watch");
  if (!box || !st.supported) { if (box) setHTML(box, ""); return; }
  if (!st.root && !st.active) {
    setHTML(box, `<div class="panel pass"><h3>Куда ходит это устройство</h3>
      <div class="muted small">Чтобы это увидеть, запустите агента через <code>make agent-sudo</code>.</div></div>`);
    return;
  }
  if (!st.active) {
    setHTML(box, `<div class="panel pass"><h3>Куда ходит это устройство</h3>
      <div class="banner inline warn">Обычно трафик других устройств не виден. Чтобы его увидеть, этот Mac на время станет
        <b>посредником</b> между устройством и роутером (ARP). Это вмешательство: у устройства возможны короткие перебои связи,
        работает только в вашей домашней сети. При остановке всё восстанавливается, сам перехват выключится через 10 минут.</div>
      <button class="btn2 danger" data-watch="on" data-ip="${esc(d.ip)}">Смотреть трафик этого устройства</button></div>`);
    return;
  }
  const dests = st.dests || [];
  const left = st.stopsAt ? Math.max(0, Math.round((new Date(st.stopsAt) - Date.now()) / 60000)) : null;
  setHTML(box, `<div class="panel pass"><h3>Куда ходит это устройство <span class="live-dot"></span></h3>
    <div class="watch-head">
      <span class="muted small">Перехват идёт${left != null ? `, остановится через ${left} мин` : ""}. Адресатов: ${dests.length}.</span>
      <button class="btn2" data-watch="off" data-ip="${esc(d.ip)}">Остановить</button>
    </div>
    ${dests.length ? `<div class="table-wrap"><table class="lanpk">
      <thead><tr><th>Адресат</th><th>Сервис</th><th>Где</th><th class="num">Пакетов</th><th class="num">Объём</th></tr></thead>
      <tbody>${dests.map((e) => `<tr>
        <td>${brandTag(e.brand)}${e.host ? `<div>${esc(e.host)}</div><div class="muted small mono">${esc(e.addr)}</div>` : `<span class="mono">${esc(e.addr)}</span>`}</td>
        <td>${esc(e.service || "")}</td>
        <td>${e.scope === "lan" ? "локальная сеть" : "интернет"}</td>
        <td class="num">${fmtNum(e.packets)}</td><td class="num">${fmtBytes(e.bytes)}</td></tr>`).join("")}</tbody>
    </table></div>` : `<div class="empty">Пока ничего не поймали. Как только устройство что-то запросит, появятся адресаты.</div>`}</div>`);
}

document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-watch]");
  if (!b) return;
  const ip = b.dataset.ip, on = b.dataset.watch === "on";
  b.disabled = true;
  b.textContent = on ? "Включаю…" : "Останавливаю…";
  try {
    const st = await fetch("api/lan/watch", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, on }),
    }).then((r) => r.json());
    const d = devByIP(ip);
    if (d && state.devModal === ip) {
      $("dev-watch")._html = null; // на кнопке «Включаю…», блок надо нарисовать заново
      if (st.error) { drawWatch(d, { supported: true, root: true, active: false }); $("dev-watch").insertAdjacentHTML("beforeend", `<div class="banner inline err">${esc(st.error)}</div>`); }
      else renderWatch(d);
    }
  } catch (err) {
    b.disabled = false;
    b.textContent = on ? "Смотреть трафик этого устройства" : "Остановить";
  }
});


// ---------- пометка устройства ----------

const MARK_NOTE = {
  trusted: "Сохранено. Об этом устройстве агент сообщает тихо, без всплывающих уведомлений. Об опасном предупредит всё равно",
  blocked: "Сохранено. Агент предупредит, когда устройство появится в сети. Отключить его может только роутер: запретите там этот MAC и смените пароль Wi-Fi",
  "": "Сохранено. Пометки нет",
};
document.addEventListener("change", async (e) => {
  if (e.target.id !== "dev-mark") return;
  const note = $("dev-name-note"), mark = e.target.value;
  try {
    await setMark(e.target.dataset.mac, mark);
    note.textContent = MARK_NOTE[mark];
  } catch (err) {
    note.textContent = agentError(err);
    e.target.value = devByIP(state.devModal)?.mark || "";
  }
});

// ---------- ручной тип устройства ----------

const DEV_TYPES = [
  ["", "— определять самому —"],
  ["phone", "Телефон или планшет"], ["computer", "Компьютер"], ["tv", "ТВ или приставка"],
  ["speaker", "Колонка"], ["printer", "Принтер"], ["camera", "Камера"],
  ["nas", "Сетевое хранилище"], ["router", "Роутер или точка доступа"], ["iot", "Умное устройство"],
];

function currentManualType(d) {
  return d.fp && d.fp.confidence === "вручную" ? d.fp.type || "" : "";
}

function typeOptions(d) {
  const cur = currentManualType(d);
  return DEV_TYPES.map(([k, label]) => `<option value="${k}" ${k === cur ? "selected" : ""}>${esc(label)}</option>`).join("");
}

document.addEventListener("change", async (e) => {
  const sel = e.target.closest("#dev-type");
  if (!sel) return;
  const mac = sel.dataset.mac, type = sel.value;
  try {
    await fetch("api/lan/type", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mac, type }),
    });
    pollLAN();
    refreshDeviceModal();
  } catch (err) { /* тип не сохранился — покажется прежний при обновлении */ }
});
