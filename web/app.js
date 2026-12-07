"use strict";

const POLL_MS = 2000;
const WIFI_POLL_MS = 5000;
const HISTORY = 60; // точек на графике у каждой карты

const state = {
  tab: "scheme",
  snap: null,
  wifi: null,
  history: {},            // имя карты -> [{rx, tx}]
  sort: { key: "rxBps", dir: -1 },
  expanded: new Set(),    // раскрытые группы приложений
  drawer: null,           // { title, pids, data }
};

const $ = (id) => document.getElementById(id);

// ---------- форматирование ----------

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(1)) + " " + u[i];
}
const fmtRate = (n) => (n > 0 ? fmtBytes(n) + "/s" : "—");
const fmtNum = (n) => (n || 0).toLocaleString("ru-RU");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const hidden = (v) => !v || v === "<redacted>";

// ---------- вкладки ----------

function setTab(tab) {
  if (!["scheme", "wifi", "computer"].includes(tab)) tab = "scheme";
  state.tab = tab;
  if (location.hash !== "#" + tab) history.replaceState(null, "", "#" + tab);
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab").forEach((s) => (s.hidden = s.id !== "tab-" + tab));
  render();
  if (tab !== "computer") pollWiFi(true);
}

// ---------- загрузка данных ----------

async function getJSON(url) {
  const res = await fetch(url, { cache: "no-store" });
  const data = await res.json().catch(() => ({ error: res.statusText }));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

async function poll() {
  try {
    const data = await getJSON("api/snapshot");
    state.snap = data;
    for (const it of data.interfaces) {
      const h = (state.history[it.name] ||= []);
      h.push({ rx: it.rxBps, tx: it.txBps });
      if (h.length > HISTORY) h.shift();
    }
    setStatus(true, data);
    render();
  } catch (e) {
    setStatus(false, null, e.message);
  } finally {
    setTimeout(poll, POLL_MS);
  }
}

let wifiTimer = null;
async function pollWiFi(now) {
  clearTimeout(wifiTimer);
  if (state.tab === "computer") return;
  if (!now || !state.wifi) {
    try {
      state.wifi = await getJSON("api/wifi");
    } catch (e) {
      state.wifi = { supported: false, error: e.message };
    }
    render();
  }
  wifiTimer = setTimeout(() => pollWiFi(false), WIFI_POLL_MS);
}

function setStatus(ok, snap, err) {
  $("pulse").className = "pulse " + (ok ? "ok" : "err");
  const banner = $("banner");
  if (ok) {
    $("host").textContent = `${snap.hostname} · ${snap.os} · ${new Date(snap.time).toLocaleTimeString("ru-RU")}`;
    if (!snap.processesSupported) {
      banner.hidden = false;
      banner.className = "banner";
      banner.textContent = "Трафик по приложениям для этой ОС пока не поддерживается. Сетевые карты показываются.";
    } else if (snap.error) {
      banner.hidden = false;
      banner.className = "banner";
      banner.textContent = "Предупреждение агента: " + snap.error;
    } else {
      banner.hidden = true;
    }
  } else {
    $("host").textContent = "нет связи с агентом";
    banner.hidden = false;
    banner.className = "banner err";
    banner.textContent = "Не удаётся получить данные: " + err + ". Проверьте, что агент PacketPulse запущен на компьютере (см. README).";
  }
}

// ---------- иконки ----------

const ICONS = {
  laptop: `<svg viewBox="0 0 120 80" class="ico"><rect x="18" y="6" width="84" height="56" rx="5" class="ico-frame"/>
    <rect x="23" y="11" width="74" height="46" rx="2" class="ico-screen"/>
    <path d="M6 64h108l-6 9H12z" class="ico-frame"/><rect x="50" y="64" width="20" height="3" rx="1.5" class="ico-notch"/></svg>`,
  router: `<svg viewBox="0 0 120 80" class="ico"><path d="M34 40 L28 12 M86 40 L92 12" class="ico-line"/>
    <rect x="14" y="40" width="92" height="26" rx="6" class="ico-frame"/>
    <circle cx="30" cy="53" r="3" class="ico-led"/><circle cx="42" cy="53" r="3" class="ico-led"/><circle cx="54" cy="53" r="3" class="ico-led"/></svg>`,
  globe: `<svg viewBox="0 0 120 80" class="ico"><circle cx="60" cy="40" r="30" class="ico-frame"/>
    <ellipse cx="60" cy="40" rx="13" ry="30" class="ico-line"/><path d="M30 40h60M35 24h50M35 56h50" class="ico-line"/></svg>`,
  cable: `<svg viewBox="0 0 120 80" class="ico"><rect x="40" y="14" width="40" height="36" rx="4" class="ico-frame"/>
    <path d="M48 50v10h24V50M60 60v14" class="ico-line"/><path d="M50 24h4M58 24h4M66 24h4" class="ico-line"/></svg>`,
};

// Значок Wi-Fi: горят дуги в зависимости от качества сигнала.
function wifiSVG(quality, off) {
  const lit = off ? 0 : quality == null ? 3 : quality > 66 ? 3 : quality > 33 ? 2 : 1;
  const radii = [18, 34, 50];
  const arcs = radii.map((r, i) => {
    const a = Math.PI / 4;
    const x1 = 60 - r * Math.cos(a), y1 = 66 - r * Math.sin(a);
    const x2 = 60 + r * Math.cos(a);
    return `<path d="M${x1.toFixed(1)} ${y1.toFixed(1)} A ${r} ${r} 0 0 1 ${x2.toFixed(1)} ${y1.toFixed(1)}" class="ico-arc ${i < lit ? "on" : ""}"/>`;
  }).join("");
  return `<svg viewBox="0 0 120 80" class="ico">${arcs}<circle cx="60" cy="66" r="6" class="ico-dot ${lit ? "on" : ""}"/></svg>`;
}

// ---------- вкладка "Схема" ----------

function renderScheme() {
  const s = state.snap, w = state.wifi;
  if (!s) return;
  const net = s.network || {};
  const def = s.interfaces.find((i) => i.name === net.defaultInterface);
  const isWiFi = net.defaultPort === "Wi-Fi" || (w && w.interface && w.interface === net.defaultInterface);
  const ipv4 = def ? def.addrs.filter((a) => a.includes(".")).map((a) => a.split("/")[0]) : [];

  const linkLabel = isWiFi
    ? (w && w.connected
        ? `${hidden(w.ssid) ? "Сеть Wi-Fi" : esc(w.ssid)}<br><span class="muted">${esc(w.band)} · канал ${esc(w.channel)} · ${w.rssi ?? "?"} dBm</span>`
        : w ? "Wi-Fi не подключён" : "Wi-Fi…")
    : def ? esc(net.defaultPort || def.name) : "нет подключения";

  const node = (id, icon, title, sub, clickable) => `
    <div class="node ${clickable ? "clickable" : ""}" ${clickable ? `data-go="${id}" tabindex="0"` : ""}>
      <div class="node-icon">${icon}</div>
      <div class="node-title">${title}</div>
      <div class="node-sub">${sub}</div>
    </div>`;
  const link = (rx, tx, active) => `
    <div class="link ${active ? "active" : ""}">
      <div class="wire"><span></span></div>
      ${rx != null ? `<div class="link-rates"><span class="rx">↓ ${fmtRate(rx)}</span><span class="tx">↑ ${fmtRate(tx)}</span></div>` : ""}
    </div>`;

  const active = def && (def.rxBps > 0 || def.txBps > 0);
  $("scheme").innerHTML =
    node("computer", ICONS.laptop, esc(s.hostname), `${ipv4.map(esc).join("<br>") || "нет IP"}<br><span class="muted">${esc(net.defaultInterface || "")}</span>`, true) +
    link(def?.rxBps, def?.txBps, active) +
    node(isWiFi ? "wifi" : "computer", isWiFi ? wifiSVG(w?.quality, w && !w.connected) : ICONS.cable, isWiFi ? "Wi-Fi" : "Кабель", linkLabel, true) +
    link(null, null, active) +
    node("", ICONS.router, "Роутер", esc(net.gateway || "—"), false) +
    link(null, null, active) +
    node("", ICONS.globe, "Интернет", "", false);
}

// ---------- вкладка "Wi-Fi" ----------

function kv(rows) {
  return `<dl class="kv">${rows.filter((r) => r && r[1] !== undefined && r[1] !== null && r[1] !== "")
    .map(([k, v, raw]) => `<dt>${esc(k)}</dt><dd>${raw ? v : esc(v)}</dd>`).join("")}</dl>`;
}

function signalWord(q) {
  if (q == null) return "";
  return q > 80 ? "отличный" : q > 60 ? "хороший" : q > 40 ? "средний" : q > 20 ? "слабый" : "очень слабый";
}

function renderWiFi() {
  const w = state.wifi;
  const root = $("wifi");
  if (!w) return;
  if (!w.supported) {
    root.innerHTML = `<div class="empty">${esc(w.error || "Сведения о Wi-Fi недоступны")}</div>`;
    return;
  }
  const red = (v) => (hidden(v) ? `<span class="muted">скрыто macOS</span>` : esc(v));
  const quality = w.quality != null
    ? `<div class="meter"><span style="width:${w.quality}%"></span></div> ${w.quality}% · ${signalWord(w.quality)}` : null;

  const nearby = (w.nearby || []).slice().sort((a, b) => (b.rssi ?? -200) - (a.rssi ?? -200));

  root.innerHTML = `
    <div class="wifi-hero">
      <div class="wifi-hero-icon">${wifiSVG(w.quality, !w.connected)}</div>
      <div>
        <div class="wifi-hero-title">${w.connected ? (hidden(w.ssid) ? "Подключено к Wi-Fi" : esc(w.ssid)) : w.powerOn ? "Wi-Fi включён, но не подключён" : "Wi-Fi выключен"}</div>
        <div class="muted">${esc(w.interface)} · ${esc([w.phyMode, w.band, w.width && "ширина " + w.width, w.channel && "канал " + w.channel].filter(Boolean).join(" · "))}</div>
        <div class="rates"><span class="rx">↓ ${fmtRate(w.rxBps)}</span><span class="tx">↑ ${fmtRate(w.txBps)}</span></div>
      </div>
    </div>
    ${w.redacted ? `<div class="banner inline">macOS скрывает имя сети (SSID) и BSSID от программ без доступа к геолокации. Остальные данные показаны полностью.</div>` : ""}
    <div class="grid2">
      <div class="panel"><h3>Подключение</h3>${kv([
        ["Состояние", w.connected ? "подключено" : w.status || "—"],
        ["Питание Wi-Fi", w.powerOn ? "включено" : "выключено"],
        ["Сеть (SSID)", red(w.ssid), true],
        ["Точка доступа (BSSID)", red(w.bssid), true],
        ["Защита", w.security],
        ["Стандарт", w.phyMode],
        ["Диапазон", w.band],
        ["Канал", w.channel],
        ["Ширина канала", w.width],
        ["Страна сети", w.netCountry],
      ])}</div>
      <div class="panel"><h3>Сигнал</h3>${kv([
        ["Уровень сигнала (RSSI)", w.rssi != null ? w.rssi + " dBm" : ""],
        ["Шум", w.noise != null ? w.noise + " dBm" : ""],
        ["Сигнал/шум (SNR)", w.snr != null ? w.snr + " dB" : ""],
        ["Качество", quality, true],
        ["Скорость соединения", w.txRateMbps ? w.txRateMbps + " Мбит/с" : ""],
        ["MCS-индекс", w.mcs],
        ["Сейчас принимает", fmtRate(w.rxBps)],
        ["Сейчас отправляет", fmtRate(w.txBps)],
      ])}</div>
      <div class="panel"><h3>IP-настройки</h3>${kv([
        ["Настройка", w.configMethod],
        ["IPv4", (w.ipv4 || []).join(", ")],
        ["Маска подсети", w.subnetMask],
        ["Роутер", w.router],
        ["DNS", (w.dns || []).join(", ")],
        ["DHCP-сервер", w.dhcpServer],
        ["Аренда выдана", w.leaseStart],
        ["Аренда до", w.leaseEnd],
        ["IPv6", (w.ipv6 || []).join("<br>"), true],
      ])}</div>
      <div class="panel"><h3>Адаптер</h3>${kv([
        ["Интерфейс", w.interface],
        ["Аппаратный MAC", w.hardwareMac],
        ["Текущий MAC", w.currentMac && w.currentMac !== w.hardwareMac ? w.currentMac + " (частный адрес)" : w.currentMac],
        ["Производитель чипа", w.vendor],
        ["Тип карты", w.cardType],
        ["Поддерживает", w.supportedPhyModes],
        ["Возможности", (w.capabilities || []).join(", ")],
        ["Страна адаптера", w.countryCode],
        ["Регион", w.locale],
        ["Прошивка", (w.firmware || "").replace(/\n/g, "<br>"), true],
        ["Версия CoreWLAN", w.coreWlanVersion],
      ])}</div>
    </div>
    <div class="panel"><h3>Поддерживаемые каналы <span class="muted small">(${(w.supportedChannels || []).length})</span></h3>
      <div class="chips">${(w.supportedChannels || []).map((c) => {
        const [ch, band] = c.replace(")", "").split(" (");
        return `<span class="chip ${ch === w.channel && band === w.band ? "on" : ""} b${esc((band || "").replace("GHz", ""))}">${esc(ch)}<small>${esc(band || "")}</small></span>`;
      }).join("")}</div>
    </div>
    <div class="panel"><h3>Сети рядом <span class="muted small">(${nearby.length})</span></h3>
      <div class="table-wrap flat"><table>
        <thead><tr><th>Сеть</th><th>Диапазон</th><th class="num">Канал</th><th>Ширина</th><th>Стандарт</th><th>Защита</th><th class="num">Сигнал</th></tr></thead>
        <tbody>${nearby.map((n) => `<tr>
          <td>${red(n.ssid)}</td><td>${esc(n.band)}</td><td class="num">${esc(n.channel)}</td><td>${esc(n.width)}</td>
          <td>${esc(n.phyMode)}</td><td>${esc(n.security)}</td><td class="num">${n.rssi != null ? n.rssi + " dBm" : "—"}</td></tr>`).join("")}
        </tbody></table></div>
    </div>
    <div class="muted small" style="margin-top:8px">Обновлено ${new Date(w.updatedAt).toLocaleTimeString("ru-RU")}</div>`;
}

// ---------- вкладка "Компьютер": сетевые карты ----------

function renderInterfaces() {
  const showDown = $("showDown").checked;
  const list = state.snap.interfaces
    .filter((it) => showDown || it.up)
    .sort((a, b) => (b.default - a.default) || (b.up - a.up) || (b.bytesRecv + b.bytesSent) - (a.bytesRecv + a.bytesSent));

  const root = $("ifaces");
  root.innerHTML = list.map((it) => `
    <div class="card ${it.up ? "" : "down"} ${it.default ? "default" : ""}">
      <div class="card-top">
        <span class="card-name">${esc(it.name)}${it.hardwarePort ? `<span class="sub">${esc(it.hardwarePort)}</span>` : ""}</span>
        <span class="badge ${it.up ? "up" : ""}">${it.default ? "основная · " : ""}${it.loopback ? "loopback · " : ""}${it.up ? "активна" : "выключена"}</span>
      </div>
      <div class="meta">
        ${it.mac ? "MAC " + esc(it.mac) + "<br>" : ""}
        ${it.addrs.length ? it.addrs.map(esc).join("<br>") + "<br>" : "нет IP-адресов<br>"}
        MTU ${it.mtu}${it.errIn || it.errOut ? ` · ошибки ${fmtNum(it.errIn)} / ${fmtNum(it.errOut)}` : ""}
      </div>
      <div class="rates2">
        <div class="rate rx"><div class="label">↓ приём</div><div class="value">${fmtRate(it.rxBps)}</div>
          <div class="total">${fmtBytes(it.bytesRecv)} · ${fmtNum(it.packetsRecv)} пак.</div></div>
        <div class="rate tx"><div class="label">↑ отправка</div><div class="value">${fmtRate(it.txBps)}</div>
          <div class="total">${fmtBytes(it.bytesSent)} · ${fmtNum(it.packetsSent)} пак.</div></div>
      </div>
      <canvas class="spark" data-name="${esc(it.name)}"></canvas>
    </div>`).join("");

  root.querySelectorAll("canvas.spark").forEach((cv) => drawSpark(cv, state.history[cv.dataset.name] || []));
}

function drawSpark(cv, pts) {
  const dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth, h = cv.clientHeight;
  cv.width = w * dpr; cv.height = h * dpr;
  const ctx = cv.getContext("2d");
  ctx.scale(dpr, dpr);
  const max = Math.max(1, ...pts.map((p) => Math.max(p.rx, p.tx)));
  const step = w / (HISTORY - 1);
  const offset = (HISTORY - pts.length) * step;
  for (const [key, color] of [["rx", "#3fb950"], ["tx", "#58a6ff"]]) {
    ctx.beginPath();
    pts.forEach((p, i) => {
      const x = offset + i * step, y = h - 2 - (p[key] / max) * (h - 4);
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = color; ctx.lineWidth = 1.5; ctx.stroke();
  }
}

// ---------- вкладка "Компьютер": программы ----------

function buildRows() {
  const q = $("filter").value.trim().toLowerCase();
  const onlyActive = $("onlyActive").checked;
  const procs = state.snap.processes.filter((p) =>
    (!q || p.name.toLowerCase().includes(q) || p.app.toLowerCase().includes(q) || String(p.pid) === q) &&
    (!onlyActive || p.rxBps > 0 || p.txBps > 0));

  if (!$("groupApp").checked) return procs.map((p) => ({ ...p, kind: "proc" }));

  const groups = new Map();
  for (const p of procs) {
    const g = groups.get(p.app) || { kind: "group", name: p.app, app: p.app, children: [],
      rxBps: 0, txBps: 0, bytesIn: 0, bytesOut: 0, packetsIn: 0, packetsOut: 0 };
    for (const k of ["rxBps", "txBps", "bytesIn", "bytesOut", "packetsIn", "packetsOut"]) g[k] += p[k];
    g.children.push({ ...p, kind: "child" });
    groups.set(p.app, g);
  }
  return [...groups.values()].map((g) => (g.children.length === 1 ? { ...g.children[0], kind: "proc" } : g));
}

function sortRows(rows) {
  const { key, dir } = state.sort;
  const val = (r) => key === "packets" ? r.packetsIn + r.packetsOut
    : key === "name" ? (r.name || "").toLowerCase()
    : key === "pid" ? (r.pid ?? -1) : r[key];
  const cmp = (a, b) => {
    const va = val(a), vb = val(b);
    if (va < vb) return -dir;
    if (va > vb) return dir;
    return (b.bytesIn + b.bytesOut) - (a.bytesIn + a.bytesOut);
  };
  rows.sort(cmp);
  rows.forEach((r) => r.children && r.children.sort(cmp));
  return rows;
}

function rowHTML(r, maxRate) {
  const rate = (v, cls) => `<td class="num ${v > 0 ? cls : "idle"}">${v > 0
    ? `<span class="bar" style="width:${Math.max(2, (v / maxRate) * 50)}px;background:var(--${cls})"></span>` : ""}${fmtRate(v)}</td>`;
  const isGroup = r.kind === "group";
  const open = isGroup && state.expanded.has(r.app);
  const title = isGroup
    ? `<span class="caret" data-toggle="${esc(r.app)}">${open ? "▾" : "▸"}</span>${esc(r.name)}<span class="sub">${r.children.length} проц.</span>`
    : r.kind === "child" ? esc(r.name)
    : `${esc(r.app && r.app !== r.name ? r.app : r.name)}${r.app && r.app !== r.name ? `<span class="sub">${esc(r.name)}</span>` : ""}`;
  const pids = isGroup ? r.children.map((c) => c.pid).join(",") : r.pid;
  const label = isGroup ? r.name : r.kind === "child" ? r.name : (r.app && r.app !== r.name ? `${r.app} · ${r.name}` : r.name);
  return `<tr class="${r.kind}" data-pids="${pids}" data-label="${esc(label)}" title="${esc(r.path || "")}">
    <td>${title}</td>
    <td class="num">${isGroup ? "" : r.pid}</td>
    ${rate(r.rxBps, "rx")}${rate(r.txBps, "tx")}
    <td class="num">${fmtBytes(r.bytesIn)}</td>
    <td class="num">${fmtBytes(r.bytesOut)}</td>
    <td class="num">${fmtNum(r.packetsIn)} / ${fmtNum(r.packetsOut)}</td>
  </tr>`;
}

function renderProcesses() {
  const tbody = document.querySelector("#procs tbody");
  const empty = $("procsEmpty");
  const rows = sortRows(buildRows());
  const maxRate = Math.max(1, ...rows.flatMap((r) => [r.rxBps, r.txBps]));

  let html = "";
  for (const r of rows) {
    html += rowHTML(r, maxRate);
    if (r.kind === "group" && state.expanded.has(r.app)) html += r.children.map((c) => rowHTML(c, maxRate)).join("");
  }
  tbody.innerHTML = html;

  empty.hidden = rows.length > 0;
  empty.textContent = state.snap.processesSupported ? "Нет процессов под выбранные фильтры" : "Нет данных о процессах для этой ОС";

  document.querySelectorAll("#procs th").forEach((th) => {
    th.classList.toggle("sorted", th.dataset.sort === state.sort.key);
    th.classList.toggle("asc", state.sort.dir === 1);
  });
}

// ---------- панель "куда уходят пакеты" ----------

const SCOPES = {
  internet: ["Интернет", "sc-net"], lan: ["Локальная сеть", "sc-lan"],
  local: ["Этот Mac", "sc-local"], multicast: ["Multicast", "sc-multi"], any: ["Слушает", "sc-any"],
};

let drawerTimer = null;
function openDrawer(label, pids) {
  state.drawer = { label, pids, data: null };
  $("drawer").hidden = false;
  $("drawerBackdrop").hidden = false;
  $("drawerTitle").textContent = label;
  $("drawerSub").textContent = "PID " + pids.join(", ");
  $("drawerBody").innerHTML = `<div class="empty">Загружаю соединения…</div>`;
  pollDrawer();
}
function closeDrawer() {
  state.drawer = null;
  clearTimeout(drawerTimer);
  $("drawer").hidden = true;
  $("drawerBackdrop").hidden = true;
}
async function pollDrawer() {
  clearTimeout(drawerTimer);
  const d = state.drawer;
  if (!d) return;
  try {
    d.data = await getJSON("api/connections?pid=" + d.pids.join(","));
  } catch (e) {
    d.data = { error: e.message, connections: [] };
  }
  if (state.drawer !== d) return;
  renderDrawer();
  drawerTimer = setTimeout(pollDrawer, POLL_MS);
}

function renderDrawer() {
  const d = state.drawer;
  if (!d || !d.data) return;
  const conns = d.data.connections || [];
  const body = $("drawerBody");
  if (d.data.error && !conns.length) {
    body.innerHTML = `<div class="empty">${esc(d.data.error)}</div>`;
    return;
  }
  if (!conns.length) {
    body.innerHTML = `<div class="empty">Сейчас у программы нет открытых соединений. Трафик в таблице мог быть от соединений, которые уже закрылись.</div>`;
    return;
  }

  // Сводка по адресатам: куда ушло больше всего
  const dest = new Map();
  for (const c of conns) {
    if (c.scope === "any") continue;
    const key = c.remoteHost || c.remoteAddr;
    const e = dest.get(key) || { key, addr: c.remoteAddr, host: c.remoteHost, scope: c.scope, bytesIn: 0, bytesOut: 0, rx: 0, tx: 0, n: 0, services: new Set() };
    e.bytesIn += c.bytesIn; e.bytesOut += c.bytesOut; e.rx += c.rxBps; e.tx += c.txBps; e.n++;
    if (c.service) e.services.add(c.service);
    dest.set(key, e);
  }
  const dests = [...dest.values()].sort((a, b) => (b.rx + b.tx) - (a.rx + a.tx) || (b.bytesIn + b.bytesOut) - (a.bytesIn + a.bytesOut));
  const maxB = Math.max(1, ...dests.map((e) => e.bytesIn + e.bytesOut));
  const tot = conns.reduce((t, c) => ({ i: t.i + c.bytesIn, o: t.o + c.bytesOut, r: t.r + c.rxBps, x: t.x + c.txBps }), { i: 0, o: 0, r: 0, x: 0 });
  const scope = (s) => `<span class="scope ${SCOPES[s]?.[1] || ""}">${SCOPES[s]?.[0] || esc(s)}</span>`;

  body.innerHTML = `
    <div class="stats">
      <div><div class="label">Соединений</div><div class="value">${conns.length}</div></div>
      <div><div class="label">Адресатов</div><div class="value">${dests.length}</div></div>
      <div><div class="label">↓ сейчас</div><div class="value rx">${fmtRate(tot.r)}</div></div>
      <div><div class="label">↑ сейчас</div><div class="value tx">${fmtRate(tot.x)}</div></div>
      <div><div class="label">Принято</div><div class="value">${fmtBytes(tot.i)}</div></div>
      <div><div class="label">Отправлено</div><div class="value">${fmtBytes(tot.o)}</div></div>
    </div>

    <h3>Куда уходят пакеты</h3>
    <div class="dests">${dests.map((e) => `
      <div class="dest">
        <div class="dest-name">${e.host ? `${esc(e.host)} <span class="muted">${esc(e.addr)}</span>` : esc(e.addr)}</div>
        <div class="dest-meta">${scope(e.scope)} ${[...e.services].map((s) => `<span class="svc">${esc(s)}</span>`).join("")}
          <span class="muted">${e.n} соед.</span></div>
        <div class="dest-bar"><span class="in" style="width:${(e.bytesIn / maxB) * 100}%"></span><span class="out" style="width:${(e.bytesOut / maxB) * 100}%"></span></div>
        <div class="dest-num"><span class="rx">↓ ${fmtBytes(e.bytesIn)}</span> <span class="tx">↑ ${fmtBytes(e.bytesOut)}</span>
          ${e.rx + e.tx > 0 ? `<span class="muted">· сейчас ${fmtRate(e.rx + e.tx)}</span>` : ""}</div>
      </div>`).join("") || `<div class="muted">Нет внешних адресатов</div>`}
    </div>

    <h3>Все соединения</h3>
    <div class="table-wrap flat"><table class="conns">
      <thead><tr><th>Протокол</th><th>Куда</th><th>Сервис</th><th>Откуда (локально)</th><th>Карта</th><th>Состояние</th>
        <th class="num">↓/с</th><th class="num">↑/с</th><th class="num">Принято</th><th class="num">Отправлено</th><th class="num">Пакеты ↓/↑</th><th class="num">RTT</th></tr></thead>
      <tbody>${conns.map((c) => `<tr>
        <td>${esc(c.proto.toUpperCase())}</td>
        <td>${c.remoteHost ? `<div>${esc(c.remoteHost)}</div>` : ""}<span class="mono">${esc(c.remoteAddr)}${c.remotePort && c.remotePort !== "*" ? ":" + esc(c.remotePort) : ""}</span> ${scope(c.scope)}</td>
        <td>${esc(c.service || "")}</td>
        <td class="mono">${esc(c.localAddr)}:${esc(c.localPort)}</td>
        <td>${esc(c.interface || "")}</td>
        <td>${esc(c.state || "")}</td>
        <td class="num ${c.rxBps > 0 ? "rx" : "idle"}">${fmtRate(c.rxBps)}</td>
        <td class="num ${c.txBps > 0 ? "tx" : "idle"}">${fmtRate(c.txBps)}</td>
        <td class="num">${fmtBytes(c.bytesIn)}</td>
        <td class="num">${fmtBytes(c.bytesOut)}</td>
        <td class="num">${fmtNum(c.packetsIn)} / ${fmtNum(c.packetsOut)}</td>
        <td class="num">${c.rttMs ? c.rttMs.toFixed(0) + " ms" : ""}</td>
      </tr>`).join("")}</tbody>
    </table></div>`;
}

// ---------- общий рендер ----------

function render() {
  if (state.tab === "wifi") renderWiFi();
  if (!state.snap) return;
  if (state.tab === "scheme") renderScheme();
  if (state.tab === "computer") {
    renderInterfaces();
    renderProcesses();
  }
}

// ---------- события ----------

document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => setTab(b.dataset.tab)));
window.addEventListener("hashchange", () => setTab(location.hash.slice(1)));

$("scheme").addEventListener("click", (e) => {
  const n = e.target.closest("[data-go]");
  if (n) setTab(n.dataset.go);
});
$("scheme").addEventListener("keydown", (e) => {
  const n = e.target.closest("[data-go]");
  if (n && (e.key === "Enter" || e.key === " ")) setTab(n.dataset.go);
});

document.querySelectorAll("#procs th").forEach((th) => th.addEventListener("click", () => {
  const key = th.dataset.sort;
  state.sort = state.sort.key === key ? { key, dir: -state.sort.dir } : { key, dir: key === "name" ? 1 : -1 };
  render();
}));
document.querySelector("#procs tbody").addEventListener("click", (e) => {
  const toggle = e.target.closest("[data-toggle]");
  if (toggle) {
    const app = toggle.dataset.toggle;
    state.expanded.has(app) ? state.expanded.delete(app) : state.expanded.add(app);
    render();
    return;
  }
  const tr = e.target.closest("tr[data-pids]");
  if (tr) openDrawer(tr.dataset.label, tr.dataset.pids.split(",").map(Number));
});
for (const id of ["showDown", "groupApp", "onlyActive"]) $(id).addEventListener("change", render);
$("filter").addEventListener("input", render);
$("drawerClose").addEventListener("click", closeDrawer);
$("drawerBackdrop").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => e.key === "Escape" && closeDrawer());
window.addEventListener("resize", render);

setTab(location.hash.slice(1) || "scheme");
poll();
