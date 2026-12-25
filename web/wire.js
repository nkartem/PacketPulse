"use strict";
// Вкладка «Пакеты»: анализатор в духе Wireshark. Захват по выбранным картам
// с фильтром BPF, список пакетов с цветами, дерево разбора, hex, фильтры
// отображения, Follow Stream, статистика, открытие и сохранение .pcapng.
// Всё считает агент (internal/wire), страница только показывает.

const WS_ROW_H = 22;      // высота строки списка, px
const WS_POLL_MS = 1000;
const WS_HEX_MAX = 16384; // больше байт в hex не рисуем

const ws = {
  inited: false,
  status: null,
  ifaces: [],
  fields: [],
  applied: localStorage.getItem("pp-ws-filter") || "",
  key: "",              // сессия + фильтр: при смене сбрасываем кэш строк
  rows: new Map(),      // позиция среди подходящих → строка
  matched: 0,
  pending: false,
  sel: 0,               // номер выбранного пакета
  detail: null,
  flat: [],             // все строки дерева: {n, parent}
  selNode: -1,
  open: new Set(JSON.parse(localStorage.getItem("pp-ws-open") || "[]")),
  timer: null,
  busy: false,
  scrollRAF: 0,
};

const WS_PRESETS = [
  ["dns", "Запросы имён (DNS)"],
  ["tls.handshake.type == 1", "Начало защищённых соединений: имена сайтов"],
  ["http", "Веб без шифрования (HTTP)"],
  ["tcp.flags.syn == 1 && tcp.flags.ack == 0", "Попытки открыть TCP-соединение"],
  ["tcp.flags.reset == 1", "Разрывы соединений (RST)"],
  ["icmp || icmpv6", "Ping и ошибки доставки"],
  ["arp || dhcp", "Устройства в локальной сети: ARP и DHCP"],
  ["!(arp || mdns || ssdp || llmnr)", "Без служебного шума локальной сети"],
  ["quic", "QUIC (HTTP/3)"],
  ["frame.len > 1000", "Большие пакеты"],
  ["_ws.malformed", "Повреждённые пакеты"],
];

const wsSourceName = { live: "Захват", file: "Файл", memory: "Память агента" };

// ---------- подсказка «что здесь видно» ----------

// Файл мог быть записан где угодно, поэтому о нём подсказка молчит.
function renderScope() {
  const file = ws.status?.source === "file", off = localStorage.getItem("pp-ws-scope") === "0";
  $("wsScope").hidden = file || off;
  $("wsScopeShow").hidden = file || !off;
}

function setScope(show) {
  localStorage.setItem("pp-ws-scope", show ? "1" : "0");
  $("wsScope").open = show;
  renderScope();
  (show ? $("wsScope").querySelector("summary") : $("wsScopeShow")).focus();
}

// ---------- вход на вкладку ----------

function openWire() {
  if (!ws.inited) initWire();
  loadIfaces();
  loadShare();
  pollWire();
}

function leaveWire() {
  clearTimeout(ws.timer);
  ws.timer = null;
}

function initWire() {
  ws.inited = true;
  $("wsFilter").value = ws.applied;
  for (const id of ["wsPromisc", "wsPktap", "wsColors", "wsAuto"]) {
    const v = localStorage.getItem("pp-" + id);
    if (v !== null) $(id).checked = v === "1";
    $(id).addEventListener("change", () => {
      localStorage.setItem("pp-" + id, $(id).checked ? "1" : "0");
      if (id === "wsColors") $("wsList").classList.toggle("nocolor", !$(id).checked);
      if (id === "wsAuto" && $(id).checked) pollWire();
    });
  }
  $("wsList").classList.toggle("nocolor", !$("wsColors").checked);
  $("wsBPF").value = localStorage.getItem("pp-ws-bpf") || "";

  renderScope();
  $("wsScopeHide").addEventListener("click", () => setScope(false));
  $("wsScopeShow").addEventListener("click", () => setScope(true));

  $("wsStart").addEventListener("click", startCapture);
  $("wsStop").addEventListener("click", () => wsAction("api/wire/stop"));
  $("wsClear").addEventListener("click", () => {
    if (confirm(tr("Удалить все пакеты этой вкладки из памяти?"))) wsAction("api/wire/clear");
  });
  $("wsMemory").addEventListener("click", () => wsAction("api/wire/memory"));
  $("wsOpen").addEventListener("click", () => $("wsFile").click());
  $("wsFile").addEventListener("change", openCaptureFile);
  $("wsSave").addEventListener("click", (e) => saveFile("api/wire/save?filter=" + encodeURIComponent(ws.applied), e.currentTarget));
  $("wsSavePcap").addEventListener("click", (e) => saveFile("api/wire/save?format=pcap&filter=" + encodeURIComponent(ws.applied), e.currentTarget));
  $("wsStats").addEventListener("click", () => openStats("protocols"));

  // карты
  $("wsIfBtn").addEventListener("click", (e) => { e.stopPropagation(); toggleMenu("wsIfMenu", "wsIfBtn"); });
  $("wsIfMenu").addEventListener("change", () => {
    const sel = [...$("wsIfMenu").querySelectorAll("input:checked")].map((i) => i.value);
    localStorage.setItem("pp-ws-ifaces", JSON.stringify(sel));
    renderIfNames();
  });
  $("wsPresetBtn").addEventListener("click", (e) => { e.stopPropagation(); toggleMenu("wsPresets", "wsPresetBtn"); });
  $("wsPresets").innerHTML = WS_PRESETS.map(([f, d]) => `<button data-f="${esc(f)}"><span class="mono">${esc(f)}</span><span class="muted">${esc(d)}</span></button>`).join("");
  $("wsPresets").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-f]");
    if (!b) return;
    closeMenus();
    applyFilter(b.dataset.f);
  });
  document.addEventListener("click", (e) => { if (!e.target.closest(".ws-drop")) closeMenus(); if (!e.target.closest(".ws-fwrap")) hideSuggest(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeMenus(); hideSuggest(); } });

  // фильтр захвата: проверяем, пока набирают
  let bpfTimer = 0;
  $("wsBPF").addEventListener("input", () => {
    clearTimeout(bpfTimer);
    bpfTimer = setTimeout(checkBPF, 300);
  });
  $("wsBPF").addEventListener("keydown", (e) => { if (e.key === "Enter") startCapture(); });
  checkBPF();

  // фильтр отображения
  let fTimer = 0;
  $("wsFilter").addEventListener("input", () => {
    clearTimeout(fTimer);
    fTimer = setTimeout(checkFilter, 250);
    suggest();
  });
  $("wsFilter").addEventListener("keydown", filterKeys);
  $("wsApply").addEventListener("click", () => applyFilter($("wsFilter").value));
  $("wsReset").addEventListener("click", () => applyFilter(""));
  $("wsSuggest").addEventListener("mousedown", (e) => {
    const b = e.target.closest("[data-f]");
    if (b) { e.preventDefault(); takeSuggest(b.dataset.f); }
  });
  checkFilter();
  getJSON("api/wire/fields").then((f) => (ws.fields = f)).catch(() => {});

  // список
  $("wsScroll").addEventListener("scroll", () => {
    const s = $("wsScroll");
    // прокрутили вверх сами — перестаём догонять новые пакеты
    if ($("wsAuto").checked && ws.status?.running && s.scrollTop + s.clientHeight < s.scrollHeight - WS_ROW_H * 2 && ws.userScroll) {
      $("wsAuto").checked = false;
      localStorage.setItem("pp-wsAuto", "0");
    }
    cancelAnimationFrame(ws.scrollRAF);
    ws.scrollRAF = requestAnimationFrame(() => { renderRows(); fetchVisible(); });
  });
  $("wsScroll").addEventListener("wheel", () => (ws.userScroll = true), { passive: true });
  $("wsScroll").addEventListener("pointerdown", () => (ws.userScroll = true));
  $("wsRows").addEventListener("click", (e) => {
    const r = e.target.closest("[data-no]");
    if (r && !textSelected(r)) selectPacket(+r.dataset.no);
  });
  $("wsRows").addEventListener("dblclick", (e) => {
    const r = e.target.closest("[data-no]");
    if (r) openFollow(+r.dataset.no);
  });
  $("wsList").addEventListener("keydown", listKeys);

  // дерево и hex
  $("wsTree").addEventListener("click", (e) => {
    const n = e.target.closest("[data-n]");
    if (!n) return;
    const i = +n.dataset.n;
    if (e.target.closest(".tw") || ws.selNode === i) toggleNode(i);
    selectNode(i);
  });
  $("wsTree").addEventListener("keydown", treeKeys);
  $("wsHex").addEventListener("click", (e) => {
    const b = e.target.closest("[data-b]");
    if (b) selectByte(+b.dataset.b);
  });
  $("wsFieldBar").addEventListener("click", (e) => {
    const b = e.target.closest("[data-act]");
    if (!b) return;
    const expr = b.dataset.expr;
    if (b.dataset.act === "follow") return openFollow(ws.sel);
    const cur = ws.applied.trim();
    const wrap = (s) => (/\|\||&&| or | and /.test(s) ? "(" + s + ")" : s);
    const next = { set: expr, and: cur ? wrap(cur) + " && " + expr : expr, or: cur ? wrap(cur) + " || " + expr : expr, not: cur ? wrap(cur) + " && !(" + expr + ")" : "!(" + expr + ")" }[b.dataset.act];
    applyFilter(next);
  });
}

function toggleMenu(menu, btn) {
  const open = $(menu).hidden;
  closeMenus();
  $(menu).hidden = !open;
  $(btn).setAttribute("aria-expanded", open ? "true" : "false");
}
function closeMenus() {
  for (const [m, b] of [["wsIfMenu", "wsIfBtn"], ["wsPresets", "wsPresetBtn"]]) {
    if ($(m)) $(m).hidden = true;
    $(b)?.setAttribute("aria-expanded", "false");
  }
}

// ---------- карты и захват ----------

async function loadIfaces() {
  let res;
  try {
    res = await getJSON("api/wire/ifaces");
  } catch (e) {
    return;
  }
  $("wsLive").hidden = $("wsLiveOpts").hidden = !res.liveSupported;
  ws.ifaces = res.ifaces || [];
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem("pp-ws-ifaces")); } catch { /* пусто */ }
  if (!Array.isArray(saved) || !saved.some((n) => ws.ifaces.some((i) => i.name === n))) {
    // по умолчанию: работающие карты с адресами, кроме внутренней
    saved = ws.ifaces.filter((i) => i.up && !i.loopback && i.addrs.length > 0 && !/^(utun|awdl|llw|bridge|anpi|ap)\d/.test(i.name)).map((i) => i.name).slice(0, 2);
  }
  if (res.error) {
    $("wsIfMenu").innerHTML = `<div class="empty small">${esc(res.error)}</div>`;
  } else {
    const sorted = [...ws.ifaces].sort((a, b) => (b.addrs.length > 0) - (a.addrs.length > 0) || (b.up - a.up) || a.name.localeCompare(b.name));
    $("wsIfMenu").innerHTML = sorted.map((i) => `<label class="ws-if${i.up ? "" : " down"}"><input type="checkbox" value="${esc(i.name)}"${saved.includes(i.name) ? " checked" : ""}>
      <span class="mono">${esc(i.name)}</span><span class="muted small">${i.name === shareState.info?.iface ? "раздача интернета, трафик подключённых устройств · " : ""}${esc([i.desc, ...i.addrs.slice(0, 2)].filter(Boolean).join(" · ") || (i.up ? "" : "выключена"))}</span></label>`).join("");
  }
  renderIfNames();
}

function selectedIfaces() {
  return [...$("wsIfMenu").querySelectorAll("input:checked")].map((i) => i.value);
}

function renderIfNames() {
  const s = selectedIfaces();
  $("wsIfNames").textContent = s.length ? s.join(", ") : "—";
}

async function checkBPF() {
  const v = $("wsBPF").value.trim();
  localStorage.setItem("pp-ws-bpf", v);
  const el = $("wsBPF");
  if (!v) { el.classList.remove("ok", "bad"); el.title = ""; return true; }
  try {
    const r = await getJSON("api/wire/bpf?expr=" + encodeURIComponent(v));
    el.classList.toggle("ok", r.ok);
    el.classList.toggle("bad", !r.ok);
    el.title = r.ok ? "" : r.error;
    return r.ok;
  } catch {
    return true;
  }
}

async function startCapture() {
  const ifaces = selectedIfaces();
  if (!ifaces.length) { alert(tr("Выберите хотя бы одну сетевую карту")); return; }
  if (!(await checkBPF())) { alert(tr("Фильтр захвата с ошибкой: ") + $("wsBPF").title); return; }
  $("wsAuto").checked = true;
  ws.userScroll = false;
  await wsAction("api/wire/start", { ifaces, filter: $("wsBPF").value.trim(), promisc: $("wsPromisc").checked, pktap: $("wsPktap").checked });
}

async function wsAction(url, body) {
  try {
    ws.status = await postJSON(url, body || {});
  } catch (e) {
    alert(tr(e.message));
  }
  pollWire();
}

async function openCaptureFile() {
  const f = $("wsFile").files[0];
  $("wsFile").value = "";
  if (!f) return;
  $("wsStatus").textContent = tr("Открываю ") + f.name + "…";
  try {
    const res = await fetch("api/wire/open?name=" + encodeURIComponent(f.name), { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: f });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || res.statusText);
  } catch (e) {
    alert(tr(e.message));
  }
  selectPacket(0);
  $("wsScroll").scrollTop = 0;
  pollWire();
}

// ---------- список пакетов ----------

function visibleRange() {
  const s = $("wsScroll");
  const first = Math.max(0, Math.floor(s.scrollTop / WS_ROW_H));
  const n = Math.ceil(s.clientHeight / WS_ROW_H) + 1;
  return [first, Math.min(ws.matched, first + n)];
}

async function pollWire() {
  clearTimeout(ws.timer);
  if (state.tab !== "packets") return;
  await fetchVisible(true);
  const fast = ws.status?.running || ws.pending;
  ws.timer = setTimeout(pollWire, fast ? WS_POLL_MS : WS_POLL_MS * 3);
}

async function fetchVisible(poll) {
  if (ws.busy) return;
  ws.busy = true;
  try {
    const follow = $("wsAuto").checked && ws.status?.running;
    let [first, last] = visibleRange();
    const n = Math.max(last - first, 30);
    let from = follow ? -1 : Math.max(0, first - 40);
    let count = n + 80;
    // всё видимое уже есть — при прокрутке не спрашиваем агента
    if (!poll && !follow && [...Array(last - first).keys()].every((k) => ws.rows.has(first + k))) return;
    const r = await getJSON(`api/wire/list?filter=${encodeURIComponent(ws.applied)}&from=${from}&count=${count}`);
    const key = (r.status.started || "") + "|" + ws.applied;
    if (key !== ws.key) {
      ws.key = key;
      ws.rows.clear();
      if (ws.sel && (ws.sel > r.total)) selectPacket(0);
    }
    if (ws.rows.size > 20000) ws.rows.clear();
    r.rows.forEach((row, i) => ws.rows.set(r.from + i, row));
    ws.status = r.status;
    ws.matched = r.matched;
    ws.pending = r.pending;
    showFilterError(r.filterError);
    renderStatus(r);
    $("wsSpacer").style.height = ws.matched * WS_ROW_H + "px";
    if (follow && ws.matched > 0) {
      const s = $("wsScroll");
      s.scrollTop = s.scrollHeight;
    }
    renderRows();
  } catch (e) {
    $("wsStatus").textContent = tr(e.message);
  } finally {
    ws.busy = false;
  }
}

function renderStatus(r) {
  const st = r.status;
  renderScope();
  $("wsStart").hidden = st.running;
  $("wsStop").hidden = !st.running;
  $("wsRecord").classList.toggle("rec-on", !!st.recording);
  $("wsList").classList.toggle("has-proc", !!st.procs);
  const parts = [];
  if (st.source) {
    let src = wsSourceName[st.source] || st.source;
    if (st.name) src += ": " + st.name;
    parts.push(`<span class="${st.running ? "ws-live" : ""}">${st.running ? "● " : ""}${esc(src)}</span>`);
    if (st.filter) parts.push(`<span class="mono">${esc(st.filter)}</span>`);
    parts.push(`${fmtNum(st.frames)} пак. · ${fmtBytes(st.bytes)}`);
    if (ws.applied) parts.push(`видно ${fmtNum(r.matched)}${r.pending ? "…" : ""}`);
  }
  if (st.error) parts.push(`<span class="bad">${esc(st.error)}</span>`);
  setHTML($("wsStatus"), parts.join(" · "));
  const empty = $("wsEmpty");
  empty.hidden = ws.matched > 0;
  if (!empty.hidden) {
    empty.innerHTML = st.frames > 0
      ? (r.pending ? "Проверяю пакеты по фильтру…" : "Ни один пакет не подходит под фильтр")
      : st.running ? "Жду пакеты…"
        : "Пакетов пока нет. Выберите сетевые карты и нажмите «Начать захват», откройте файл .pcap или .pcapng или возьмите пакеты из памяти агента.";
  }
}

function fmtT(t) {
  return t.toFixed(6);
}

function renderRows() {
  const [first, last] = visibleRange();
  const out = [];
  for (let i = Math.max(0, first - 5); i < Math.min(ws.matched, last + 5); i++) {
    const r = ws.rows.get(i);
    const top = i * WS_ROW_H;
    if (!r) { out.push(`<div class="ws-row ws-cols loading" style="top:${top}px"><span>…</span></div>`); continue; }
    out.push(`<div class="ws-row ws-cols c-${r.c}${r.no === ws.sel ? " sel" : ""}" data-no="${r.no}" style="top:${top}px">` +
      `<span class="num">${r.no}</span><span class="num">${fmtT(r.t)}</span><span>${esc(r.src)}</span><span>${esc(r.dst)}</span>` +
      `<span>${esc(r.proto)}</span><span class="num">${r.len}</span><span class="ws-pcol">${esc(r.p || "")}</span><span class="info">${esc(r.info)}</span></div>`);
  }
  setHTML($("wsRows"), out.join(""));
}

function listKeys(e) {
  if (!["ArrowDown", "ArrowUp", "Home", "End", "PageDown", "PageUp"].includes(e.key)) return;
  if (e.target.closest("input")) return;
  e.preventDefault();
  ws.userScroll = true;
  // позиция выбранного среди подходящих
  let pos = -1;
  for (const [i, r] of ws.rows) if (r.no === ws.sel) { pos = i; break; }
  const page = Math.floor($("wsScroll").clientHeight / WS_ROW_H) - 1;
  const step = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page, Home: -Infinity, End: Infinity }[e.key];
  pos = Math.max(0, Math.min(ws.matched - 1, pos < 0 ? 0 : pos + step));
  const s = $("wsScroll");
  if (pos * WS_ROW_H < s.scrollTop) s.scrollTop = pos * WS_ROW_H;
  if ((pos + 1) * WS_ROW_H > s.scrollTop + s.clientHeight) s.scrollTop = (pos + 1) * WS_ROW_H - s.clientHeight;
  const r = ws.rows.get(pos);
  if (r) selectPacket(r.no);
  else fetchVisible().then(() => { const r2 = ws.rows.get(pos); if (r2) selectPacket(r2.no); });
}

// ---------- фильтр отображения ----------

function applyFilter(f) {
  f = f.trim();
  $("wsFilter").value = f;
  hideSuggest();
  ws.applied = f;
  localStorage.setItem("pp-ws-filter", f);
  ws.rows.clear();
  ws.key = "";
  $("wsScroll").scrollTop = 0;
  checkFilter();
  pollWire();
}

async function checkFilter() {
  const v = $("wsFilter").value.trim();
  const el = $("wsFilter");
  el.classList.toggle("changed", v !== ws.applied);
  if (!v) { el.classList.remove("ok", "bad"); showFilterError(null); return; }
  try {
    const r = await getJSON("api/wire/filter?expr=" + encodeURIComponent(v));
    if ($("wsFilter").value.trim() !== v) return;
    el.classList.toggle("ok", r.ok);
    el.classList.toggle("bad", !r.ok);
    showFilterError(r.ok ? null : r);
  } catch { /* агент недоступен: покажет статус */ }
}

function showFilterError(fe) {
  $("wsFErr").hidden = !fe;
  if (fe) $("wsFErr").textContent = fe.error;
}

// подсказка: поля, которые начинаются с набранного слова
function currentWord() {
  const el = $("wsFilter");
  const pos = el.selectionStart ?? el.value.length;
  const before = el.value.slice(0, pos);
  const m = /[a-z0-9_.]*$/i.exec(before);
  return { start: pos - m[0].length, end: pos, word: m[0] };
}

function suggest() {
  const { word } = currentWord();
  const box = $("wsSuggest");
  if (word.length < 1 || !ws.fields.length) { hideSuggest(); return; }
  const w = word.toLowerCase();
  const list = ws.fields.filter((f) => f.name.startsWith(w) && f.name !== w).slice(0, 12);
  if (!list.length) { hideSuggest(); return; }
  ws.sugIdx = 0;
  ws.sugMoved = false;
  box.innerHTML = list.map((f, i) => `<div class="ws-sug${i === 0 ? " sel" : ""}" data-f="${esc(f.name)}"><span class="mono">${esc(f.name)}</span><span class="muted">${esc(f.desc)}</span></div>`).join("");
  box.hidden = false;
}

function hideSuggest() { if ($("wsSuggest")) $("wsSuggest").hidden = true; }

function takeSuggest(name) {
  const el = $("wsFilter");
  const { start, end } = currentWord();
  el.value = el.value.slice(0, start) + name + el.value.slice(end);
  const p = start + name.length;
  el.setSelectionRange(p, p);
  el.focus();
  hideSuggest();
  checkFilter();
}

function filterKeys(e) {
  const box = $("wsSuggest");
  const items = [...box.querySelectorAll(".ws-sug")];
  if (!box.hidden && items.length) {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      ws.sugIdx = (ws.sugIdx + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
      items.forEach((it, i) => it.classList.toggle("sel", i === ws.sugIdx));
      ws.sugMoved = true;
      return;
    }
    // Enter применяет фильтр, а подсказку берёт, только если её выбрали стрелками
    if (e.key === "Tab" || e.key === "Enter" && ws.sugMoved) {
      e.preventDefault();
      takeSuggest(items[ws.sugIdx].dataset.f);
      return;
    }
  }
  if (e.key === "Enter") applyFilter($("wsFilter").value);
}

// ---------- пакет: дерево и hex ----------

async function selectPacket(no) {
  ws.sel = no;
  renderRows();
  if (!no) {
    ws.detail = null;
    $("wsTree").innerHTML = `<div class="empty">Выберите пакет в списке</div>`;
    $("wsHex").innerHTML = "";
    $("wsFieldBar").hidden = true;
    return;
  }
  let d;
  try {
    d = await getJSON("api/wire/packet?no=" + no);
  } catch (e) {
    $("wsTree").innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    return;
  }
  if (ws.sel !== no) return;
  ws.detail = d;
  const bin = atob(d.data || "");
  ws.bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  ws.flat = [];
  const walk = (nodes, parent) => nodes.forEach((n) => { const i = ws.flat.push({ n, parent }) - 1; walk(n.k || [], i); });
  walk(d.tree || [], -1);
  // выбранное поле ищем в новом пакете по имени, как Wireshark
  const prev = ws.selField;
  ws.selNode = prev ? ws.flat.findIndex((x) => (x.n.f || x.n.t) === prev) : -1;
  renderTree();
  renderHex();
  renderFieldBar();
}

const nodeKey = (n) => n.f || n.t.replace(/\d+/g, "#");

function renderTree() {
  const html = [];
  const draw = (i, depth) => {
    const { n } = ws.flat[i];
    const kids = [];
    for (let j = i + 1; j < ws.flat.length; j++) if (ws.flat[j].parent === i) kids.push(j);
    const open = kids.length > 0 && ws.open.has(nodeKey(n));
    html.push(`<div class="ws-node${n.w ? " warn" : ""}${i === ws.selNode ? " sel" : ""}" data-n="${i}" role="treeitem" tabindex="-1"${kids.length ? ` aria-expanded="${open}"` : ""} style="padding-left:${depth * 16 + 4}px">` +
      `<span class="tw">${kids.length ? (open ? "▾" : "▸") : ""}</span><span class="lbl">${esc(n.t)}</span>${n.v ? `<span class="sep">: </span><span class="val">${esc(n.v)}</span>` : ""}</div>`);
    if (open) kids.forEach((k) => draw(k, depth + 1));
  };
  ws.flat.forEach((x, i) => { if (x.parent === -1) draw(i, 0); });
  $("wsTree").innerHTML = html.join("") || `<div class="empty">Пустой пакет</div>`;
  $("wsTree").setAttribute("role", "tree");
}

function toggleNode(i) {
  const k = nodeKey(ws.flat[i].n);
  ws.open.has(k) ? ws.open.delete(k) : ws.open.add(k);
  localStorage.setItem("pp-ws-open", JSON.stringify([...ws.open].slice(-200)));
  renderTree();
}

function selectNode(i) {
  ws.selNode = i;
  ws.selField = i >= 0 ? (ws.flat[i].n.f || ws.flat[i].n.t) : null;
  $("wsTree").querySelectorAll(".ws-node.sel").forEach((e) => e.classList.remove("sel"));
  const el = $("wsTree").querySelector(`[data-n="${i}"]`);
  el?.classList.add("sel");
  el?.focus({ preventScroll: true });
  el?.scrollIntoView({ block: "nearest" });
  renderHex();
  renderFieldBar();
}

function treeKeys(e) {
  if (ws.selNode < 0) return;
  const nodes = [...$("wsTree").querySelectorAll("[data-n]")];
  const cur = nodes.findIndex((x) => +x.dataset.n === ws.selNode);
  const n = ws.flat[ws.selNode].n;
  const hasKids = (n.k || []).length > 0;
  if (e.key === "ArrowDown" && cur < nodes.length - 1) selectNode(+nodes[cur + 1].dataset.n);
  else if (e.key === "ArrowUp" && cur > 0) selectNode(+nodes[cur - 1].dataset.n);
  else if (e.key === "ArrowRight" && hasKids && !ws.open.has(nodeKey(n))) { toggleNode(ws.selNode); selectNode(ws.selNode); }
  else if (e.key === "ArrowLeft" && hasKids && ws.open.has(nodeKey(n))) { toggleNode(ws.selNode); selectNode(ws.selNode); }
  else if (e.key === "ArrowLeft" && ws.flat[ws.selNode].parent >= 0) selectNode(ws.flat[ws.selNode].parent);
  else return;
  e.preventDefault();
}

// щелчок по байту: самое узкое поле, в которое он входит
function selectByte(b) {
  let best = -1;
  ws.flat.forEach((x, i) => {
    const n = x.n;
    if (n.l > 0 && b >= n.o && b < n.o + n.l && (best < 0 || n.l <= ws.flat[best].n.l)) best = i;
  });
  if (best < 0) return;
  for (let p = ws.flat[best].parent; p >= 0; p = ws.flat[p].parent) ws.open.add(nodeKey(ws.flat[p].n));
  renderTree();
  selectNode(best);
}

function renderHex() {
  const b = ws.bytes || new Uint8Array();
  const n = ws.selNode >= 0 ? ws.flat[ws.selNode].n : null;
  const lo = n ? n.o : -1, hi = n ? n.o + n.l : -1;
  const len = Math.min(b.length, WS_HEX_MAX);
  const rows = [];
  for (let off = 0; off < len; off += 16) {
    let hx = "", asc = "";
    for (let i = off; i < off + 16; i++) {
      if (i >= len) { hx += "   "; continue; }
      const c = b[i];
      const cls = i >= lo && i < hi ? ' class="hl"' : "";
      hx += `<span data-b="${i}"${cls}>${c.toString(16).padStart(2, "0")}</span>${i % 16 === 7 ? "  " : " "}`;
      asc += `<span data-b="${i}"${cls}>${c >= 32 && c < 127 ? esc(String.fromCharCode(c)) : "."}</span>`;
    }
    rows.push(`<div><span class="off">${off.toString(16).padStart(4, "0")}</span>  ${hx} ${asc}</div>`);
  }
  if (b.length > len) rows.push(`<div class="muted">… ещё ${fmtNum(b.length - len)} байт</div>`);
  $("wsHex").innerHTML = rows.join("");
  $("wsHex").querySelector(".hl")?.scrollIntoView({ block: "nearest" });
}

function renderFieldBar() {
  const bar = $("wsFieldBar");
  const d = ws.detail;
  const n = ws.selNode >= 0 ? ws.flat[ws.selNode].n : null;
  const expr = n?.f ? (n.r !== undefined && n.r !== "" ? `${n.f} == ${n.r}` : n.f) : "";
  const parts = [];
  if (expr) {
    parts.push(`<span class="mono ws-expr">${esc(expr)}</span>`,
      `<button class="btn2" data-act="set" data-expr="${esc(expr)}" title="Показать только пакеты, где это поле такое же">Фильтр</button>`,
      `<button class="btn2" data-act="and" data-expr="${esc(expr)}" title="Добавить к текущему фильтру через «и»">…и</button>`,
      `<button class="btn2" data-act="or" data-expr="${esc(expr)}" title="Добавить к текущему фильтру через «или»">…или</button>`,
      `<button class="btn2" data-act="not" data-expr="${esc(expr)}" title="Скрыть пакеты, где это поле такое же">Скрыть такие</button>`);
  }
  if (d && d.stream >= 0) parts.push(`<button class="btn2" data-act="follow" title="Собрать весь разговор этого соединения (двойной щелчок по пакету)">Поток ${esc(d.l4.toUpperCase())} ${d.stream}</button>`);
  bar.hidden = parts.length === 0;
  bar.innerHTML = parts.join("");
}

// ---------- Follow stream ----------

async function openFollow(no) {
  if (!no) return;
  const body = openModal(tr("Поток"), `<div class="empty">Собираю поток…</div>`, true);
  let st;
  try {
    st = await getJSON("api/wire/follow?no=" + no);
  } catch (e) {
    body.innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    return;
  }
  document.querySelector("#modal h2").textContent = `${st.l4.toUpperCase()} ${tr("поток")} ${st.index}: ${st.client} ⇄ ${st.server}`;
  const view = { dir: "both", fmt: "ascii" };
  const draw = () => {
    const out = [];
    for (const c of st.chunks) {
      if (view.dir !== "both" && String(c.d) !== view.dir) continue;
      if (c.gap) { out.push(`<div class="ws-gap">[не попало в захват: ${fmtNum(c.gap)} байт]</div>`); continue; }
      const bytes = Uint8Array.from(atob(c.b || ""), (x) => x.charCodeAt(0));
      out.push(`<div class="ws-chunk d${c.d}" title="${tr("пакет")} ${c.no}">${esc(fmtChunk(bytes, view.fmt))}</div>`);
    }
    body.querySelector(".ws-follow").innerHTML = out.join("") || `<div class="empty">В этом потоке нет данных: только служебные пакеты</div>`;
  };
  body.innerHTML = `<div class="ws-follow-bar">
      <span class="ws-chunk d0 small">${esc(st.client)} → ${esc(st.server)}: ${fmtBytes(st.bytes[0])}</span>
      <span class="ws-chunk d1 small">${esc(st.server)} → ${esc(st.client)}: ${fmtBytes(st.bytes[1])}</span>
      <span class="muted small">${fmtNum(st.packets)} пак.${st.truncated ? " · показаны первые 8 МБ" : ""}</span>
    </div>
    <div class="ws-follow-bar">
      <div class="tabs seg" data-k="dir"><button data-v="both" class="active">Весь разговор</button><button data-v="0">Только от клиента</button><button data-v="1">Только от сервера</button></div>
      <div class="tabs seg" data-k="fmt"><button data-v="ascii" class="active">Текст</button><button data-v="hex">Hex</button></div>
      <button class="btn2" id="wsFollowFilter" title="Показать в списке только пакеты этого потока">Фильтр: ${esc(st.filter)}</button>
    </div>
    <pre class="ws-follow mono"></pre>`;
  body.addEventListener("click", (e) => {
    const b = e.target.closest(".seg button");
    if (b) {
      const k = b.parentElement.dataset.k;
      view[k] = b.dataset.v;
      b.parentElement.querySelectorAll("button").forEach((x) => x.classList.toggle("active", x === b));
      draw();
    }
    if (e.target.closest("#wsFollowFilter")) { closeModal(); applyFilter(st.filter); }
  });
  draw();
}

function fmtChunk(b, fmt) {
  if (fmt === "hex") {
    const lines = [];
    for (let i = 0; i < b.length; i += 16) {
      const s = b.slice(i, i + 16);
      const hx = [...s].map((c) => c.toString(16).padStart(2, "0")).join(" ");
      lines.push(i.toString(16).padStart(8, "0") + "  " + hx.padEnd(48) + "  " + [...s].map((c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : ".")).join(""));
    }
    return lines.join("\n");
  }
  // текст: печатные символы как есть, переводы строк сохраняем
  let s = "";
  for (const c of b) s += c === 10 || c === 13 || c === 9 || (c >= 32 && c < 127) ? String.fromCharCode(c) : ".";
  return s;
}

// ---------- статистика ----------

const WS_STATS = [
  ["protocols", "Протоколы"], ["conv-ip", "Разговоры IP"], ["conv-tcp", "Разговоры TCP"], ["conv-udp", "Разговоры UDP"],
  ["end-ip", "Узлы IP"], ["end-tcp", "Узлы TCP"], ["end-udp", "Узлы UDP"], ["io", "График"],
];

async function openStats(kind) {
  const body = openModal(tr("Статистика") + (ws.applied ? " · " + ws.applied : ""), "", true);
  body.innerHTML = `<div class="tabs seg ws-stat-tabs">${WS_STATS.map(([k, t]) => `<button data-k="${k}"${k === kind ? ' class="active"' : ""}>${esc(t)}</button>`).join("")}</div><div class="ws-stat"></div>`;
  body.addEventListener("click", (e) => {
    const t = e.target.closest(".ws-stat-tabs button");
    if (t) {
      body.querySelectorAll(".ws-stat-tabs button").forEach((x) => x.classList.toggle("active", x === t));
      loadStats(body, t.dataset.k, 0);
    }
    const f = e.target.closest("[data-filter]");
    if (f && !textSelected(f)) { closeModal(); applyFilter(f.dataset.filter); }
    const iv = e.target.closest("[data-iv]");
    if (iv) loadStats(body, "io", +iv.dataset.iv);
  });
  loadStats(body, kind, 0);
}

async function loadStats(body, kind, interval) {
  const box = body.querySelector(".ws-stat");
  box.innerHTML = `<div class="empty">Считаю…</div>`;
  let s;
  try {
    s = await getJSON(`api/wire/stats?kind=${kind}&filter=${encodeURIComponent(ws.applied)}&interval=${interval || 0}`);
  } catch (e) {
    box.innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    return;
  }
  if (s.filterError) { box.innerHTML = `<div class="empty">${esc(s.filterError.error)}</div>`; return; }
  const head = `<p class="muted small">${fmtNum(s.packets)} пак. · ${fmtBytes(s.bytes)} · ${s.duration.toFixed(1)} с${s.pending ? " · фильтр ещё проверяет пакеты, откройте снова" : ""}</p>`;
  if (!s.packets) { box.innerHTML = head + `<div class="empty">Нет пакетов</div>`; return; }
  const pct = (n, of) => (of ? (100 * n / of).toFixed(1) : "0") + "%";
  if (kind === "protocols") {
    const rows = [];
    const walk = (n, depth) => {
      for (const k of n.kids || []) {
        rows.push(`<tr data-filter="${esc(k.name)}" title="Показать только этот протокол"><td style="padding-left:${12 + depth * 16}px" class="mono">${esc(k.name)}</td>
          <td class="num">${pct(k.packets, s.packets)}</td><td class="num">${fmtNum(k.packets)}</td><td class="num">${fmtBytes(k.bytes)}</td>
          <td><div class="ws-bar-cell"><i style="width:${pct(k.packets, s.packets)}"></i></div></td></tr>`);
        walk(k, depth + 1);
      }
    };
    walk(s.protocols, 0);
    box.innerHTML = head + `<div class="table-wrap flat"><table class="static"><thead><tr><th>Протокол</th><th class="num">Доля пакетов</th><th class="num">Пакетов</th><th class="num">Байт</th><th></th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
  } else if (kind.startsWith("conv-")) {
    const rows = (s.convs || []).map((c) => `<tr data-filter="${esc(c.filter)}" title="${esc(c.filter)}"><td class="mono">${esc(c.a)}</td><td class="mono">${esc(c.b)}</td>
      <td class="num">${fmtNum(c.pktsAB + c.pktsBA)}</td><td class="num">${fmtBytes(c.bytesAB + c.bytesBA)}</td><td class="num tx">${fmtBytes(c.bytesAB)}</td><td class="num rx">${fmtBytes(c.bytesBA)}</td>
      <td class="num">${c.start.toFixed(3)}</td><td class="num">${c.dur.toFixed(3)}</td></tr>`);
    box.innerHTML = head + `<p class="muted small">Нажмите на строку, чтобы показать в списке только этот разговор.</p><div class="table-wrap flat"><table class="static"><thead><tr><th>Адрес A</th><th>Адрес B</th><th class="num">Пакетов</th><th class="num">Байт</th><th class="num">A → B</th><th class="num">B → A</th><th class="num">Начало, с</th><th class="num">Длительность, с</th></tr></thead><tbody>${rows.join("") || `<tr><td colspan="8" class="empty">Нет таких разговоров</td></tr>`}</tbody></table></div>`;
  } else if (kind.startsWith("end-")) {
    const rows = (s.endpoints || []).map((e) => `<tr data-filter="${esc(e.filter)}" title="${esc(e.filter)}"><td class="mono">${esc(e.addr)}</td>
      <td class="num">${fmtNum(e.packets)}</td><td class="num">${fmtBytes(e.bytes)}</td><td class="num tx">${fmtNum(e.txPkts)} / ${fmtBytes(e.txBytes)}</td><td class="num rx">${fmtNum(e.rxPkts)} / ${fmtBytes(e.rxBytes)}</td></tr>`);
    box.innerHTML = head + `<div class="table-wrap flat"><table class="static"><thead><tr><th>Адрес</th><th class="num">Пакетов</th><th class="num">Байт</th><th class="num">Отправил</th><th class="num">Получил</th></tr></thead><tbody>${rows.join("") || `<tr><td colspan="5" class="empty">Нет таких узлов</td></tr>`}</tbody></table></div>`;
  } else if (kind === "io") {
    box.innerHTML = head + ioChart(s);
  }
}

function ioChart(s) {
  const io = s.io || [];
  const W = 900, H = 220, P = 36;
  const maxP = Math.max(1, ...io.map((b) => b.packets));
  const bw = (W - P) / Math.max(io.length, 1);
  const bars = io.map((b, i) => {
    const h = (b.packets / maxP) * (H - 24);
    return `<rect x="${(P + i * bw).toFixed(1)}" y="${(H - h).toFixed(1)}" width="${Math.max(bw - 1, 1).toFixed(1)}" height="${h.toFixed(1)}"><title>${b.t.toFixed(3)} с: ${b.packets} пак., ${fmtBytes(b.bytes)}</title></rect>`;
  }).join("");
  const ivs = [0.01, 0.1, 1, 10, 60].map((v) => `<button data-iv="${v}"${Math.abs(v - s.interval) < 1e-9 ? ' class="active"' : ""}>${v < 1 ? v * 1000 + " мс" : v + " с"}</button>`).join("");
  return `<div class="ws-follow-bar"><span class="muted small">Пакетов за каждые ${s.interval < 1 ? Math.round(s.interval * 1000) + " мс" : s.interval + " с"}</span><div class="tabs seg">${ivs}</div></div>
    <svg class="ws-io" viewBox="0 0 ${W} ${H + 18}" preserveAspectRatio="none" role="img" aria-label="График пакетов">
      <text x="2" y="12" class="axis">${fmtNum(maxP)}</text><text x="2" y="${H}" class="axis">0</text>
      <line x1="${P}" y1="${H}" x2="${W}" y2="${H}" class="axis-line"/>${bars}
      <text x="${P}" y="${H + 14}" class="axis">${io.length ? io[0].t.toFixed(1) : 0} с</text><text x="${W}" y="${H + 14}" class="axis" text-anchor="end">${io.length ? io[io.length - 1].t.toFixed(1) : 0} с</text>
    </svg>`;
}
