"use strict";
// Окно одной программы: её соединения, владельцы адресов и пакеты.

const POLL_MS = 2000;
const params = new URLSearchParams(location.search);
const pids = (params.get("pid") || "").split(",").map(Number).filter((n) => n > 0);
const name = params.get("name") || "Программа";

const st = { conns: [], capture: null, packetView: null, openPacket: new Set() };

const SCOPES = {
  internet: ["Интернет", "sc-net"], lan: ["Локальная сеть", "sc-lan"],
  local: ["Этот Mac", "sc-local"], multicast: ["Multicast", "sc-multi"], any: ["Слушает", "sc-any"],
};
const scope = (s) => `<span class="scope ${SCOPES[s]?.[1] || ""}">${SCOPES[s]?.[0] || esc(s)}</span>`;
const ipLink = (ip, label) => (ip && ip !== "*"
  ? `<a href="#" class="ip" data-ip="${esc(ip)}" title="Кому принадлежит этот адрес">${esc(label || ip)}</a>` : esc(ip || ""));

document.title = name + " · PacketPulse";
$("title").textContent = name;
$("subtitle").textContent = "PID " + pids.join(", ");

// ---------- загрузка ----------

async function poll() {
  try {
    const data = await getJSON("api/connections?pid=" + pids.join(","));
    st.conns = data.connections || [];
    st.error = data.error;
    $("pulse").className = "pulse ok";
    render();
  } catch (e) {
    $("pulse").className = "pulse err";
    showBanner("Нет связи с агентом: " + e.message, true);
  } finally {
    setTimeout(poll, POLL_MS);
  }
}

async function loadCaptureStatus() {
  try {
    st.capture = await getJSON("api/packets");
  } catch {
    st.capture = null;
  }
  if (st.capture && st.capture.supported && !st.capture.enabled) {
    showBanner(`Просмотр отдельных пакетов выключен: агенту не хватает прав. macOS даёт читать пакеты (устройства /dev/bpf) только администратору.
      Остановите агента и запустите его так: <code>make agent-sudo</code>. Подробнее в README.`, false, true);
  }
}

function showBanner(text, err, html) {
  const b = $("banner");
  b.hidden = false;
  b.className = "banner" + (err ? " err" : "");
  if (html) b.innerHTML = text; else b.textContent = text;
}

// ---------- отрисовка ----------

function render() {
  const conns = st.conns;
  if (st.error && !conns.length) {
    showBanner(st.error, true);
  }

  // Сводка по адресатам
  const dest = new Map();
  for (const c of conns) {
    if (c.scope === "any") continue;
    const e = dest.get(c.remoteAddr) || { addr: c.remoteAddr, host: c.remoteHost, scope: c.scope, bytesIn: 0, bytesOut: 0, rx: 0, tx: 0, n: 0, services: new Set() };
    e.bytesIn += c.bytesIn; e.bytesOut += c.bytesOut; e.rx += c.rxBps; e.tx += c.txBps; e.n++;
    if (c.remoteHost) e.host = c.remoteHost;
    if (c.service) e.services.add(c.service);
    dest.set(c.remoteAddr, e);
  }
  const dests = [...dest.values()].sort((a, b) => (b.rx + b.tx) - (a.rx + a.tx) || (b.bytesIn + b.bytesOut) - (a.bytesIn + a.bytesOut));
  const maxB = Math.max(1, ...dests.map((e) => e.bytesIn + e.bytesOut));
  const tot = conns.reduce((t, c) => ({ i: t.i + c.bytesIn, o: t.o + c.bytesOut, r: t.r + c.rxBps, x: t.x + c.txBps, pi: t.pi + c.packetsIn, po: t.po + c.packetsOut }),
    { i: 0, o: 0, r: 0, x: 0, pi: 0, po: 0 });

  $("stats").innerHTML = `
    <div><div class="label">Соединений</div><div class="value">${conns.length}</div></div>
    <div><div class="label">Адресатов</div><div class="value">${dests.length}</div></div>
    <div><div class="label">↓ сейчас</div><div class="value rx">${fmtRate(tot.r)}</div></div>
    <div><div class="label">↑ сейчас</div><div class="value tx">${fmtRate(tot.x)}</div></div>
    <div><div class="label">Принято</div><div class="value">${fmtBytes(tot.i)}</div><div class="label">${fmtNum(tot.pi)} пак.</div></div>
    <div><div class="label">Отправлено</div><div class="value">${fmtBytes(tot.o)}</div><div class="label">${fmtNum(tot.po)} пак.</div></div>`;

  $("dests").innerHTML = dests.map((e) => `
    <div class="dest">
      <div class="dest-name">${e.host ? `${ipLink(e.addr, e.host)} <span class="muted">${esc(e.addr)}</span>` : ipLink(e.addr)}</div>
      <div class="dest-meta">${scope(e.scope)} ${[...e.services].map((s) => `<span class="svc">${esc(s)}</span>`).join("")}
        <span class="muted">${e.n} соед.</span></div>
      <div class="dest-bar"><span class="in" style="width:${(e.bytesIn / maxB) * 100}%"></span><span class="out" style="width:${(e.bytesOut / maxB) * 100}%"></span></div>
      <div class="dest-num"><span class="rx">↓ ${fmtBytes(e.bytesIn)}</span> <span class="tx">↑ ${fmtBytes(e.bytesOut)}</span>
        ${e.rx + e.tx > 0 ? `<span class="muted">· сейчас ${fmtRate(e.rx + e.tx)}</span>` : ""}</div>
    </div>`).join("") || `<div class="muted">Нет внешних адресатов</div>`;

  $("conns").innerHTML = conns.map((c, i) => `<tr>
    <td>${esc(c.proto.toUpperCase())}</td>
    <td>${c.remoteHost ? `<div>${esc(c.remoteHost)}</div>` : ""}<span class="mono">${ipLink(c.remoteAddr)}${c.remotePort && c.remotePort !== "*" ? ":" + esc(c.remotePort) : ""}</span> ${scope(c.scope)}</td>
    <td>${esc(c.service || "")}</td>
    <td class="mono">${esc(c.localAddr)}:${esc(c.localPort)}</td>
    <td>${esc(c.interface || "")}</td>
    <td><span class="state" title="${esc(stateHint(c.state))}">${esc(c.state || "UDP")}<span class="qmark">?</span></span>
      ${STATE_RU[c.state] ? `<div class="muted small">${STATE_RU[c.state]}</div>` : ""}</td>
    <td class="num ${c.rxBps > 0 ? "rx" : "idle"}">${fmtRate(c.rxBps)}</td>
    <td class="num ${c.txBps > 0 ? "tx" : "idle"}">${fmtRate(c.txBps)}</td>
    <td class="num">${fmtBytes(c.bytesIn)}</td>
    <td class="num">${fmtBytes(c.bytesOut)}</td>
    <td class="num"><a href="#" class="pk rx" data-i="${i}" data-dir="in" title="Показать входящие пакеты">${fmtNum(c.packetsIn)}</a> /
      <a href="#" class="pk tx" data-i="${i}" data-dir="out" title="Показать исходящие пакеты">${fmtNum(c.packetsOut)}</a></td>
    <td class="num">${c.rttMs ? c.rttMs.toFixed(0) + " ms" : ""}</td>
  </tr>`).join("");
  $("connsEmpty").hidden = conns.length > 0;
  $("connsEmpty").textContent = "Сейчас у программы нет открытых соединений. Трафик мог быть от соединений, которые уже закрылись.";
}

// ---------- кому принадлежит IP ----------

async function showIP(ip) {
  openModal("Адрес " + ip, `<div class="empty">Запрашиваю реестры (RDAP, ASN, DNS)…</div>`);
  let info;
  try {
    info = await getJSON("api/ipinfo?ip=" + encodeURIComponent(ip));
  } catch (e) {
    info = { error: e.message };
  }
  const body = modalBody();
  if (!body) return;
  const kv = (rows) => `<dl class="kv">${rows.filter((r) => r[1]).map(([k, v, raw]) => `<dt>${esc(k)}</dt><dd>${raw ? v : esc(v)}</dd>`).join("")}</dl>`;
  const owner = (info.contacts || []).find((c) => (c.roles || []).includes("registrant")) || (info.contacts || [])[0];
  const date = (d) => (d ? new Date(d).toLocaleString("ru-RU") : "");
  const roleRU = { registrant: "владелец", abuse: "жалобы (abuse)", administrative: "администратор", technical: "технический", noc: "NOC", routing: "маршрутизация", dns: "DNS" };

  body.innerHTML = `
    ${info.note ? `<div class="banner inline">${esc(info.note)}</div>` : ""}
    ${info.error ? `<div class="banner inline err">${esc(info.error)}</div>` : ""}
    ${owner || info.asName ? `<div class="owner"><div class="label">Кому принадлежит</div>
      <div class="owner-name">${esc(owner?.org || owner?.name || info.asName)}</div>
      ${owner?.address ? `<div class="muted">${esc(owner.address)}</div>` : ""}</div>` : ""}
    <div class="grid2">
      <div class="panel"><h3>Адрес</h3>${kv([
        ["IP", info.ip],
        ["Тип", SCOPES[info.scope]?.[0] || info.scope],
        ["Имя (обратный DNS)", (info.hostnames || []).join(", ") || "нет"],
      ])}</div>
      <div class="panel"><h3>Автономная система</h3>${kv([
        ["ASN", info.asn ? "AS" + info.asn : ""],
        ["Название", info.asName],
        ["Префикс в BGP", info.bgpPrefix],
        ["Страна", info.asCountry],
        ["Регистратор", info.registry],
      ]) || `<div class="muted">нет данных</div>`}</div>
      <div class="panel"><h3>Сеть в реестре</h3>${kv([
        ["Название", info.netName],
        ["Идентификатор", info.netHandle],
        ["Диапазон", info.range],
        ["CIDR", (info.cidr || []).join(", ")],
        ["Тип выделения", info.netType],
        ["Страна", info.country],
        ["Статус", (info.status || []).join(", ")],
        ["Зарегистрирована", date(info.registered)],
        ["Изменена", date(info.lastChanged)],
        ["WHOIS-сервер", info.whoisServer],
        ["Источник", info.rdapUrl ? `<a href="${esc(info.rdapUrl)}" target="_blank" rel="noopener">RDAP</a>` : "", true],
      ]) || `<div class="muted">нет данных</div>`}</div>
      ${(info.remarks || []).length ? `<div class="panel"><h3>Примечания реестра</h3>${info.remarks.map((r) => `<div class="small">${esc(r)}</div>`).join("")}</div>` : ""}
    </div>
    ${(info.contacts || []).length ? `<h3>Контакты</h3><div class="dests">${info.contacts.map((c) => `
      <div class="dest">
        <div class="dest-name">${esc(c.org && c.org !== c.name ? c.org + " · " + c.name : c.name)}</div>
        <div class="dest-meta">${(c.roles || []).map((r) => `<span class="svc">${esc(roleRU[r] || r)}</span>`).join("")} <span class="muted">${esc(c.handle || "")}</span></div>
        ${c.address ? `<div class="small muted" style="margin-top:6px">${esc(c.address)}</div>` : ""}
        ${(c.email || []).length ? `<div class="small" style="margin-top:4px">${c.email.map(esc).join(", ")}</div>` : ""}
        ${(c.phone || []).length ? `<div class="small muted">${c.phone.map(esc).join(", ")}</div>` : ""}
      </div>`).join("")}</div>` : ""}`;
}

// ---------- пакеты соединения ----------

function openPackets(conn, dir) {
  const arrow = dir === "in" ? "Входящие" : "Исходящие";
  openModal(`${arrow} пакеты · ${conn.proto.toUpperCase()} ${conn.remoteAddr}:${conn.remotePort}`, `<div class="empty">Загружаю пакеты…</div>`, true);
  st.packetView = { conn, dir };
  st.openPacket = new Set();
  pollPackets();
}

let pktTimer = null;
function onModalClose() {
  st.packetView = null;
  clearTimeout(pktTimer);
}

async function pollPackets() {
  clearTimeout(pktTimer);
  const v = st.packetView;
  if (!v) return;
  const c = v.conn;
  const q = new URLSearchParams({ proto: c.proto, laddr: c.localAddr, lport: c.localPort, raddr: c.remoteAddr, rport: c.remotePort, dir: v.dir });
  let data;
  try {
    data = await getJSON("api/packets?" + q);
  } catch (e) {
    data = { error: e.message, packets: [] };
  }
  if (st.packetView !== v) return;
  renderPackets(v, data);
  pktTimer = setTimeout(pollPackets, POLL_MS);
}

function hexDump(hex) {
  const bytes = hex.match(/../g) || [];
  let out = "";
  for (let off = 0; off < bytes.length; off += 16) {
    const row = bytes.slice(off, off + 16);
    const ascii = row.map((b) => { const n = parseInt(b, 16); return n >= 32 && n < 127 ? String.fromCharCode(n) : "."; }).join("");
    out += off.toString(16).padStart(4, "0") + "  " + row.join(" ").padEnd(48) + "  " + ascii + "\n";
  }
  return out;
}

function renderPackets(v, data) {
  const body = modalBody();
  if (!body) return;
  const c = v.conn;
  const counted = v.dir === "in" ? c.packetsIn : c.packetsOut;
  if (!data.supported || !data.enabled) {
    body.innerHTML = `<div class="banner inline">
      <b>Чтобы видеть каждый пакет, агенту нужны права администратора.</b><br>
      Счётчик ${fmtNum(counted)} берётся из статистики macOS (nettop): он знает, сколько пакетов было, но не их содержимое.
      Чтобы увидеть сами пакеты (откуда, куда, флаги TCP, размер, к какому сайту подключение, байты), агент перехватывает их через libpcap,
      а macOS даёт это делать только администратору.<br><br>
      Остановите агента (Ctrl+C) и запустите так:<pre>make agent-sudo</pre>
      Агент по-прежнему будет слушать только 127.0.0.1, то есть снаружи он недоступен.
      ${data.error ? `<div class="small muted" style="margin-top:6px">Ошибка: ${esc(data.error)}</div>` : ""}
    </div>`;
    return;
  }
  const pkts = data.packets || [];
  const since = data.since ? new Date(data.since).toLocaleTimeString("ru-RU") : "";
  const time = (t) => { const d = new Date(t); return d.toLocaleTimeString("ru-RU") + "." + String(d.getMilliseconds()).padStart(3, "0"); };

  // Сохраняем прокрутку, чтобы окно не прыгало при обновлении
  const scroll = body.scrollTop;
  body.innerHTML = `
    <div class="muted small" style="margin-bottom:10px">
      macOS насчитала ${fmtNum(counted)} пак. с начала соединения. Перехвачено с момента запуска агента (${since}):
      ${fmtNum(v.dir === "in" ? data.seenIn : data.seenOut)}, показаны последние ${pkts.length}. Нажмите на пакет, чтобы раскрыть его.
    </div>
    ${pkts.length ? "" : `<div class="empty">Пока ни одного пакета. Они появятся, как только программа что-то ${v.dir === "in" ? "получит" : "отправит"} по этому соединению.</div>`}
    <div class="packets">${pkts.slice().reverse().map((p) => {
      const open = st.openPacket.has(p.id);
      return `<div class="pkt ${open ? "open" : ""}" data-id="${p.id}">
        <div class="pkt-row">
          <span class="mono muted">${time(p.time)}</span>
          <span class="${p.dir === "in" ? "rx" : "tx"}">${p.dir === "in" ? "↓" : "↑"}</span>
          <span class="mono">${esc(p.src)} → ${esc(p.dst)}</span>
          <span class="pkt-sum">${esc(p.summary)}</span>
          <span class="mono muted">${p.length} B</span>
        </div>
        ${open ? `<div class="pkt-detail">
          ${(p.layers || []).map((l) => `<div class="layer"><div class="layer-name">${esc(l.name)}</div>
            <dl class="kv">${l.fields.filter((f) => f.value).map((f) => `<dt>${esc(f.name)}</dt><dd>${esc(f.value)}${f.hint ? ` <span class="muted small">· ${esc(f.hint)}</span>` : ""}</dd>`).join("")}</dl></div>`).join("")}
          <div class="layer"><div class="layer-name">Байты пакета (первые ${p.hex.length / 2} из ${p.length})</div><pre class="hex">${esc(hexDump(p.hex))}</pre></div>
        </div>` : ""}
      </div>`;
    }).join("")}</div>`;
  body.scrollTop = scroll;
}

// ---------- события ----------

document.addEventListener("click", (e) => {
  const ip = e.target.closest("a.ip");
  if (ip) { e.preventDefault(); showIP(ip.dataset.ip); return; }
  const pk = e.target.closest("a.pk");
  if (pk) { e.preventDefault(); openPackets(st.conns[+pk.dataset.i], pk.dataset.dir); return; }
  const row = e.target.closest(".pkt-row");
  if (row) {
    const id = +row.parentElement.dataset.id;
    st.openPacket.has(id) ? st.openPacket.delete(id) : st.openPacket.add(id);
    pollPackets();
  }
});
$("closeWin").addEventListener("click", () => {
  window.close();
  // Если окно открыто не скриптом, браузер его не закроет: возвращаемся на главную.
  setTimeout(() => (location.href = "./#computer"), 150);
});

if (!pids.length) {
  showBanner("Не указан PID программы.", true);
} else {
  loadCaptureStatus();
  poll();
}
