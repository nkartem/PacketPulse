"use strict";

const POLL_MS = 2000;
const HISTORY = 60; // точек на графике у каждой карты

const state = {
  snap: null,
  history: {},            // имя карты -> [{rx, tx}]
  sort: { key: "rxBps", dir: -1 },
  expanded: new Set(),    // раскрытые группы приложений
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

// ---------- загрузка данных ----------

async function poll() {
  try {
    const res = await fetch("api/snapshot", { cache: "no-store" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || res.statusText);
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

function setStatus(ok, snap, err) {
  $("pulse").className = "pulse " + (ok ? "ok" : "err");
  const banner = $("banner");
  if (ok) {
    $("host").textContent = `${snap.hostname} · ${snap.os} · обновлено ${new Date(snap.time).toLocaleTimeString("ru-RU")}`;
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

// ---------- сетевые карты ----------

function renderInterfaces() {
  const showDown = $("showDown").checked;
  const list = state.snap.interfaces
    .filter((it) => showDown || it.up)
    .sort((a, b) => (b.up - a.up) || (b.bytesRecv + b.bytesSent) - (a.bytesRecv + a.bytesSent));

  const root = $("ifaces");
  root.innerHTML = list.map((it) => `
    <div class="card ${it.up ? "" : "down"}">
      <div class="card-top">
        <span class="card-name">${esc(it.name)}</span>
        <span class="badge ${it.up ? "up" : ""}">${it.loopback ? "loopback · " : ""}${it.up ? "активна" : "выключена"}</span>
      </div>
      <div class="meta">
        ${it.mac ? "MAC " + esc(it.mac) + "<br>" : ""}
        ${it.addrs.length ? it.addrs.map(esc).join("<br>") + "<br>" : "нет IP-адресов<br>"}
        MTU ${it.mtu}${it.errIn || it.errOut ? ` · ошибки ${fmtNum(it.errIn)} / ${fmtNum(it.errOut)}` : ""}
      </div>
      <div class="rates">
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

// ---------- приложения ----------

function buildRows() {
  const q = $("filter").value.trim().toLowerCase();
  const onlyActive = $("onlyActive").checked;
  let procs = state.snap.processes.filter((p) =>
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
    ? `<span class="caret">${open ? "▾" : "▸"}</span>${esc(r.name)}<span class="sub">${r.children.length} проц.</span>`
    : r.kind === "child" ? esc(r.name)
    : `${esc(r.app && r.app !== r.name ? r.app : r.name)}${r.app && r.app !== r.name ? `<span class="sub">${esc(r.name)}</span>` : ""}`;
  return `<tr class="${r.kind}" ${isGroup ? `data-app="${esc(r.app)}"` : ""} title="${esc(r.path || "")}">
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

function render() {
  if (!state.snap) return;
  renderInterfaces();
  renderProcesses();
}

// ---------- события ----------

document.querySelectorAll("#procs th").forEach((th) => th.addEventListener("click", () => {
  const key = th.dataset.sort;
  state.sort = state.sort.key === key ? { key, dir: -state.sort.dir } : { key, dir: key === "name" ? 1 : -1 };
  render();
}));
document.querySelector("#procs tbody").addEventListener("click", (e) => {
  const tr = e.target.closest("tr.group");
  if (!tr) return;
  const app = tr.dataset.app;
  state.expanded.has(app) ? state.expanded.delete(app) : state.expanded.add(app);
  render();
});
for (const id of ["showDown", "groupApp", "onlyActive"]) $(id).addEventListener("change", render);
$("filter").addEventListener("input", render);
window.addEventListener("resize", render);

poll();
