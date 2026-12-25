"use strict";
// Вкладка «Схема»: стандартная карта сети (Mac → роутер → провайдер → интернет, под
// роутером соседи по сети; полная схема в route.js), скорость за 2 минуты и самые активные программы.

// ---------- рисунки ----------

const svg = (w, h, cls, body) => `<svg viewBox="0 0 ${w} ${h}" class="${cls}" aria-hidden="true">${body}</svg>`;

// На экране ноутбука живой график: то же, что ниже, но маленький.
function laptopSVG(points) {
  const max = Math.max(1, ...points.flatMap((p) => [p.rx, p.tx]));
  const line = (key) => points.map((p, i) => `${(24 + (i / Math.max(1, points.length - 1)) * 72).toFixed(1)},${(53 - (p[key] / max) * 36).toFixed(1)}`).join(" ");
  return svg(120, 84, "ico", `<rect x="17" y="5" width="86" height="58" rx="6" class="i-body"/><rect x="22" y="10" width="76" height="48" rx="2.5" class="i-screen"/>
    ${points.length > 1 ? `<polyline points="${line("rx")}" class="i-rx"/><polyline points="${line("tx")}" class="i-tx"/>` : ""}
    <path d="M5 66h110l-5 9a4 4 0 0 1-3 1.500H13a4 4 0 0 1-3-1.500z" class="i-body"/><path d="M50 66h20v2.500a1 1 0 0 1-1 1H51a1 1 0 0 1-1-1z" class="i-detail"/>`);
}
const NODE_ICONS = {
  router: svg(120, 84, "ico", `<path d="M30 42 24 10M90 42l6-32M60 42V16" class="i-line"/><rect x="10" y="42" width="100" height="30" rx="8" class="i-body"/>
    <circle cx="26" cy="57" r="3" class="i-led"/><circle cx="37" cy="57" r="3" class="i-led"/><circle cx="48" cy="57" r="3" class="i-led"/><path d="M76 57h20" class="i-line"/>`),
  isp: svg(120, 84, "ico", `<path d="M60 22v54M44 76l16-50 16 50M50 58h20M54 44h12" class="i-line"/><circle cx="60" cy="18" r="5" class="i-led"/>
    <path d="M46 30a19 19 0 0 1 0-24M74 30a19 19 0 0 0 0-24M37 36a31 31 0 0 1 0-36M83 36a31 31 0 0 0 0-36" class="i-wave"/>`),
  globe: svg(120, 84, "ico", `<circle cx="60" cy="42" r="34" class="i-body"/><ellipse cx="60" cy="42" rx="15" ry="34" class="i-line"/><path d="M26 42h68M31 24h58M31 60h58" class="i-line"/>`),
};

const DEV_ICONS = {
  phone: `<rect x="12" y="4" width="16" height="32" rx="4" class="i-body"/><path d="M18 31.500h4" class="i-line"/>`,
  computer: `<rect x="7" y="8" width="26" height="18" rx="2.500" class="i-body"/><path d="M3 29h34" class="i-line"/>`,
  tv: `<rect x="4" y="8" width="32" height="20" rx="2.500" class="i-body"/><path d="M14 33h12" class="i-line"/>`,
  printer: `<path d="M12 14V5h16v9" class="i-line"/><rect x="6" y="14" width="28" height="13" rx="3" class="i-body"/><path d="M12 23h16v11H12z" class="i-body"/>`,
  speaker: `<rect x="11" y="4" width="18" height="32" rx="5" class="i-body"/><circle cx="20" cy="24" r="5" class="i-line"/><circle cx="20" cy="12" r="1.800" class="i-led"/>`,
  camera: `<path d="M20 26v6M12 35h16" class="i-line"/><rect x="6" y="6" width="28" height="20" rx="7" class="i-body"/><circle cx="20" cy="16" r="5.500" class="i-line"/><circle cx="20" cy="16" r="1.800" class="i-led"/>`,
  router: `<path d="M12 20 10 8M28 20l2-12" class="i-line"/><rect x="5" y="20" width="30" height="12" rx="3.500" class="i-body"/><circle cx="12" cy="26" r="1.800" class="i-led"/>`,
  other: `<rect x="8" y="8" width="24" height="24" rx="6" class="i-body"/><circle cx="20" cy="20" r="3" class="i-led"/>`,
};

// Что это за устройство, угадываем по имени и производителю.
const KIND_WORDS = [
  ["printer", /print|laserjet|epson|canon|brother|xerox|принтер/i],
  ["tv", /\btv\b|bravia|roku|chromecast|webos|телевизор|приставк/i],
  ["speaker", /homepod|sonos|echo|speaker|колонк|алис/i],
  ["phone", /iphone|ipad|android|galaxy|pixel|redmi|xiaomi|huawei|телефон|планшет/i],
  ["computer", /mac|laptop|desktop|\bpc\b|windows|thinkpad|ноутбук|компьютер/i],
  ["router", /router|tp-?link|asus|keenetic|mikrotik|роутер|точка доступа/i],
];
function deviceIcon(d) {
  const text = [d.custom, d.name, d.hostname, d.vendor].filter(Boolean).join(" ");
  const fpKind = { tv: "tv", printer: "printer", camera: "camera", speaker: "speaker", phone: "phone", computer: "computer", router: "router", nas: "other", iot: "other" }[d.fp?.type];
  const kind = d.isSelf ? "computer" : d.isRouter ? "router" : fpKind || KIND_WORDS.find(([, re]) => re.test(text))?.[0] || (d.randomMac ? "phone" : "other");
  return svg(40, 40, "dev-ico", DEV_ICONS[kind]);
}

// «TP-LINK TECHNOLOGIES CO.,LTD.» → «TP-LINK»
const shortVendor = (v) => (v || "").replace(/[\s,]+(technolog(y|ies)|corporate|corporation|corp|co|inc|ltd|llc|gmbh|limited|electronics|communications?)\b.*$/i, "") || v || "";

// ---------- карта ----------

const LINKS = ["wifi", "isp", "internet"];

function buildPath() {
  const node = (id, go) => `<button class="node" data-go="${go}" id="n-${id}"><span class="node-icon"></span><span class="node-text"><span class="node-title"></span><span class="node-sub"></span></span></button>`;
  const link = (id, go) => `<div class="link" id="l-${id}"><i class="lane tx"></i><i class="lane rx"></i>${go ? `<button class="link-label" data-go="${go}"></button>` : `<span class="link-label"></span>`}</div>`;
  $("netPath").innerHTML = node("mac", "computer") + link("wifi", "wifi") + node("router", "router") + link("isp") + node("isp", "isp") + link("internet", "quality") + node("net", "quality");
}

function setNode(id, icon, title, sub) {
  const n = $("n-" + id);
  setHTML(n.querySelector(".node-icon"), icon);
  setHTML(n.querySelector(".node-title"), title);
  setHTML(n.querySelector(".node-sub"), sub.filter(Boolean).map((s) => `<span>${s}</span>`).join(""));
}

// Чем больше трафик, тем быстрее бегут штрихи. Ступени, а не точное число:
// иначе анимация дёргалась бы при каждом замере.
const flowSpeed = (bps) => (!bps ? 0 : bps > 1e6 ? 0.35 : bps > 1e5 ? 0.6 : bps > 1e4 ? 1 : 1.8);

// Цвет линии показывает, где проблема.
const badLinks = () => ({ wifi: ["wifi"], provider: ["isp", "internet"], down: LINKS, unknown: ["internet"] })[state.quality?.verdict.level] || [];

function paintLink(l, def, bad) {
  l.classList.toggle("bad", bad);
  l.classList.toggle("off", !def);
  for (const [cls, v] of [["rx", def?.rxBps], ["tx", def?.txBps]]) {
    const lane = l.querySelector(".lane." + cls), sp = flowSpeed(v);
    lane.classList.toggle("run", sp > 0);
    if (sp) lane.style.setProperty("--dur", sp + "s");
  }
}

function renderScheme() {
  const s = state.snap, w = state.wifi;
  if (!s) return;
  if (!$("n-mac")) buildPath();
  const net = s.network || {};
  const def = s.interfaces.find((i) => i.name === net.defaultInterface);
  const isWiFi = net.defaultPort === "Wi-Fi" || (w && w.interface && w.interface === net.defaultInterface);
  const ipv4 = def ? def.addrs.filter((a) => a.includes(".")).map((a) => a.split("/")[0]) : [];
  const isp = state.isp, q = state.quality;
  const routerDev = (state.lan?.devices || []).find((d) => d.isRouter);
  const points = state.history[net.defaultInterface] || [];
  const ms = (p) => (p?.avgMs != null ? `отклик ${fmtMs(p.avgMs)}` : "");

  setNode("mac", laptopSVG(points.slice(-30)), esc(s.hostname), [esc(ipv4[0] || "нет IP")]);
  setNode("router", NODE_ICONS.router, esc(routerDev?.custom || "Роутер"),
    [esc(net.gateway || "—"), esc(shortVendor(state.router?.vendor || routerDev?.vendor)), ms(q?.recent.router)]);
  setNode("isp", NODE_ICONS.isp, "Провайдер", isp
    ? (isp.publicIp ? [esc(ispName(isp)), esc(isp.publicIp)] : [esc(isp.error || "нет данных")]) : ["определяю…"]);
  setNode("net", NODE_ICONS.globe, "Интернет", [ms(q?.recent.internet)]);

  const bad = badLinks();
  for (const id of LINKS) paintLink($("l-" + id), def, bad.includes(id));
  const label = $("l-wifi").querySelector(".link-label");
  label.dataset.go = isWiFi ? "wifi" : "computer";
  setHTML(label, isWiFi
    ? `${wifiSVG(w?.quality, w && !w.connected)}<span>${w?.connected ? (hidden(w.ssid) ? "Сеть Wi-Fi" : esc(w.ssid)) : w ? "Wi-Fi не подключён" : "Wi-Fi…"}</span>
       ${w?.connected && w.quality != null ? `<small>сигнал ${signalWord(w.quality)}</small>` : ""}`
    : `<span>${def ? esc(net.defaultPort || def.name) : "нет подключения"}</span>`);

  if (schemeFull()) renderRoute(s, def);
  renderNow(def);
  renderSpeed(points);
  renderTopApps(s);
}

// ---------- итог одной строкой ----------

function renderNow(def) {
  const q = state.quality, level = q?.verdict.level || "wait";
  const net = q?.recent.internet;
  const title = level === "good" ? "Интернет работает хорошо" : q?.verdict.text || "Проверяю связь…";
  const loss = net?.sent ? (net.lost ? `потеряно ${fmtPct(lossPct(net))}` : "потерь нет") : "";
  setHTML($("now"), `
    <button class="now-state ${VERDICT[level] || ""}" data-go="quality"><i class="now-dot"></i><span><b>${esc(title)}</b>
      ${net?.avgMs != null ? `<small>отклик ${fmtMs(net.avgMs)}, ${loss}</small>` : ""}</span></button>
    <div class="now-rates"><span><i class="k-rx"></i>Принимает<b>${fmtRate(def?.rxBps)}</b></span><span><i class="k-tx"></i>Отправляет<b>${fmtRate(def?.txBps)}</b></span></div>`);
}

let schemeQualityTimer = null;
async function pollSchemeQuality() {
  clearTimeout(schemeQualityTimer);
  if (state.tab !== "scheme") return;
  state.quality = await getJSON("api/quality?range=hour").catch(() => null);
  render();
  clearTimeout(schemeQualityTimer);
  schemeQualityTimer = setTimeout(pollSchemeQuality, 10000);
}

// ---------- скорость за 2 минуты ----------

function renderSpeed(points) {
  const box = $("speed"), w = Math.max(260, box.clientWidth), h = 190;
  const L = 66, R = 8, T = 10, B = 24, iw = (w - L - R) / (HISTORY - 1);
  const max = niceMax(Math.max(1024, ...points.flatMap((p) => [p.rx, p.tx])));
  const x = (i) => L + (HISTORY - points.length + i) * iw, y = (v) => T + (h - T - B) * (1 - v / max);
  const grid = [0, 0.5, 1].map((k) => `<line x1="${L}" x2="${w - R}" y1="${y(max * k)}" y2="${y(max * k)}" class="grid"/>
    <text x="${L - 8}" y="${y(max * k) + 4}" text-anchor="end">${k ? fmtBytes(max * k) + "/s" : "0"}</text>`).join("");
  const series = ["rx", "tx"].map((key) => {
    if (points.length < 2) return "";
    const d = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p[key]).toFixed(1)}`).join("");
    return `<path d="${d}L${x(points.length - 1).toFixed(1)} ${y(0)}L${x(0).toFixed(1)} ${y(0)}Z" class="a-${key}"/><path d="${d}" class="s-${key}"/>`;
  }).join("");
  setHTML(box, `<svg class="hchart" width="${w}" height="${h}" role="img" aria-label="Скорость за 2 минуты">${grid}${series}<line class="cursor" y1="${T}" y2="${h - B}" visibility="hidden"/>
    <text x="${L}" y="${h - 6}">2 мин назад</text><text x="${w - R}" y="${h - 6}" text-anchor="end">сейчас</text></svg>`);
  speedAt = { points, x, iw };
  if (speedX != null) showSpeedTip();
}
let speedAt = null, speedX = null;

function showSpeedTip() {
  const tip = $("speedTip"), cur = document.querySelector("#speed .cursor"), pts = speedAt?.points || [];
  const i = Math.round((speedX - speedAt.x(0)) / speedAt.iw);
  const p = pts[i];
  tip.hidden = !p;
  cur.setAttribute("visibility", p ? "visible" : "hidden");
  if (!p) return;
  cur.setAttribute("x1", speedAt.x(i));
  cur.setAttribute("x2", speedAt.x(i));
  const ago = Math.round(((pts.length - 1 - i) * POLL_MS) / 1000);
  setHTML(tip, `<b>${ago ? ago + " с назад" : "сейчас"}</b><br><i class="k-rx"></i>Принято ${fmtRate(p.rx)}<br><i class="k-tx"></i>Отправлено ${fmtRate(p.tx)}`);
  const box = $("speed").clientWidth;
  tip.style.left = Math.min(speedAt.x(i) + 12, box - tip.offsetWidth) + "px";
  tip.style.top = "14px";
}
$("speed").addEventListener("pointermove", (e) => {
  if (!speedAt) return;
  speedX = e.clientX - $("speed").getBoundingClientRect().left;
  showSpeedTip();
});
$("speed").addEventListener("pointerleave", () => {
  speedX = null;
  $("speedTip").hidden = true;
  document.querySelector("#speed .cursor")?.setAttribute("visibility", "hidden");
});

// ---------- кто сейчас пользуется сетью ----------

// Сглаживаем скорость, иначе строки прыгали бы каждые 2 секунды.
const appRate = new Map(); // программа -> { rx, tx, pids, name }
function trackApps(s) {
  const now = new Map();
  for (const p of s.processes) {
    const a = now.get(p.app) || { rx: 0, tx: 0, pids: [] };
    a.rx += p.rxBps; a.tx += p.txBps; a.pids.push(p.pid);
    now.set(p.app, a);
  }
  for (const app of appRate.keys()) if (!now.has(app)) appRate.delete(app);
  for (const [app, a] of now) {
    const old = appRate.get(app);
    const mix = (k) => (old ? old[k] * 0.6 + a[k] * 0.4 : a[k]);
    appRate.set(app, { rx: mix("rx"), tx: mix("tx"), pids: a.pids });
  }
}
function renderTopApps(s) {
  if (!s.processesSupported) { setHTML($("topApps"), `<div class="empty">Нет данных о процессах для этой ОС</div>`); return; }
  const rows = [...appRate].map(([app, a]) => ({ app, ...a, sum: a.rx + a.tx })).filter((a) => a.sum >= 100).sort((a, b) => b.sum - a.sum).slice(0, 6);
  const max = rows[0]?.sum || 1;
  setHTML($("topApps"), rows.map((a) => `
    <button class="app-row" data-app="${esc(a.app)}"><span class="ell">${esc(a.app)}</span>
      <span class="app-bar"><i class="b-rx" style="width:${((a.rx / max) * 100).toFixed(0)}%"></i><i class="b-tx" style="width:${((a.tx / max) * 100).toFixed(0)}%"></i></span>
      <span class="num">${fmtRate(a.sum)}</span></button>`).join("") || `<div class="empty">Сейчас тихо: ни одна программа не обменивается данными</div>`);
}
$("topApps").addEventListener("click", (e) => {
  const b = e.target.closest("[data-app]");
  if (b) openProcess(b.dataset.app, appRate.get(b.dataset.app)?.pids || []);
});
