"use strict";

const POLL_MS = 2000;
const WIFI_POLL_MS = 5000;
const HISTORY = 60; // точек на графике у каждой карты

const state = {
  tab: "home",
  snap: null,
  wifi: null,
  history: {},            // имя карты -> [{rx, tx}]
  sort: { key: "rxBps", dir: -1 },
  expanded: new Set(),    // раскрытые группы приложений
};

const hidden = (v) => !v || v === "<redacted>";

// ---------- вкладки ----------

// Пять разделов, внутри них вкладки. Адреса вкладок (#scheme, #wifi…) прежние:
// старые закладки работают.
const SECTIONS = {
  home: ["home"],
  net: ["scheme", "wifi", "quality"],
  mac: ["computer", "history", "firewall"],
  events: ["events", "journal"],
  deep: ["analysis", "packets"],
};
const sectionOf = (tab) => Object.keys(SECTIONS).find((s) => SECTIONS[s].includes(tab));
const lastTab = {}; // раздел -> вкладка, которую в нём открывали последней

function setTab(tab) {
  if (!sectionOf(tab)) tab = "home";
  const sec = sectionOf(tab);
  state.tab = lastTab[sec] = tab;
  if (location.hash !== "#" + tab) history.replaceState(null, "", "#" + tab);
  const mark = (b, on) => {
    b.classList.toggle("active", on);
    b.setAttribute("aria-current", on ? "page" : "false");
    if (on) b.scrollIntoView({ block: "nearest", inline: "nearest" });
  };
  document.querySelectorAll("#tabs button").forEach((b) => mark(b, b.dataset.sec === sec));
  $("subtabs").hidden = SECTIONS[sec].length < 2;
  document.querySelectorAll("#subtabs button").forEach((b) => {
    b.hidden = b.dataset.in !== sec;
    mark(b, b.dataset.tab === tab);
  });
  document.querySelectorAll(".tab").forEach((s) => (s.hidden = s.id !== "tab-" + tab));
  render();
  if (tab === "scheme" || tab === "wifi") pollWiFi(true);
  if (tab === "scheme") { pollExtras(); pollLAN(); pollSchemeQuality(); }
  if (tab === "home") { renderHome(); pollHome(); }
  if (tab === "firewall") loadFirewall();
  if (tab === "history") { renderHistory(); pollHistory(); }
  if (tab === "events") { renderEventLog(); pollEventLog(); }
  if (tab === "journal") { renderJournal(); pollJournal(); }
  if (tab === "analysis") { renderAnalysis(); pollAnalysis(); }
  if (tab === "quality") { renderQuality(); pollQuality(); renderSpeedTest(); pollSpeed(); }
  if (tab === "packets") openWire(); else leaveWire();
}

// ---------- загрузка данных ----------

async function poll() {
  try {
    const data = await getJSON("api/snapshot");
    state.snap = data;
    for (const it of data.interfaces) {
      const h = (state.history[it.name] ||= []);
      h.push({ rx: it.rxBps, tx: it.txBps });
      if (h.length > HISTORY) h.shift();
    }
    trackApps(data);
    setStatus(true, data);
    render();
  } catch (e) {
    setStatus(false, null, e.message);
    if (state.tab === "home") renderHome();
  } finally {
    setTimeout(poll, POLL_MS);
  }
}

let wifiTimer = null;
async function pollWiFi(now) {
  clearTimeout(wifiTimer);
  if (state.tab !== "scheme" && state.tab !== "wifi") return;
  if (!now || !state.wifi) {
    try {
      state.wifi = await getJSON("api/wifi");
    } catch (e) {
      state.wifi = { supported: false, error: e.message };
    }
    render();
  }
  if (state.tab === "wifi") pollWiFiRouter();
  wifiTimer = setTimeout(() => pollWiFi(false), WIFI_POLL_MS);
}

function setStatus(ok, snap, err) {
  state.online = ok;
  $("pulse").className = "pulse " + (ok ? "ok" : "err");
  const banner = $("banner");
  if (ok) {
    $("host").textContent = snap.hostname;
    $("host").title = `${snap.os} · ${new Date(snap.time).toLocaleTimeString(LOCALE)}`;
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

// Короткое имя провайдера: "EXAMPLE TELECOM S.A., ES" и т.п.
function ispName(isp) {
  if (!isp || !isp.ip) return "";
  const owner = (isp.ip.contacts || []).find((c) => (c.roles || []).includes("registrant"));
  return asShort(isp.ip.asName || owner?.org || owner?.name || isp.ip.netName);
}
function asShort(name) {
  let n = name || "";
  if (n.includes(" - ")) n = n.split(" - ").slice(1).join(" - ");
  return n.replace(/, [A-Z]{2}$/, "");
}

async function routerModal() {
  openModal("Роутер", `<div class="empty">Проверяю роутер: пинг и порты…</div>`);
  let r;
  try { r = await getJSON("api/router"); } catch (e) { r = { error: e.message }; }
  state.router = r;
  const body = modalBody();
  if (!body) return;
  const second = secondRouter(state.isp, state.snap?.network);
  body.innerHTML = `
    ${r.error ? `<div class="banner inline err">${esc(r.error)}</div>` : ""}
    ${second.length ? `<div class="banner inline">За этим роутером есть ещё один: по маршруту видно второй частный адрес
      <b>${esc(second.join(", "))}</b>.
      Обычно это модем или роутер провайдера, а ваш роутер подключён к нему (двойной NAT).</div>` : ""}
    <div class="owner"><div class="label">Шлюз в интернет</div><div class="owner-name">${esc(r.vendor || "Роутер")} · ${esc(r.ip || "")}</div>
      ${r.webUrl ? `<a class="btn" href="${esc(r.webUrl)}" target="_blank" rel="noopener">Открыть веб-интерфейс роутера</a>` : ""}
      ${devByIP(r.ip) ? `<button class="btn2" id="routerDev">Имя и пакеты роутера</button>` : ""}</div>
    <div class="grid2">
      <div class="panel"><h3>Устройство</h3>${kv([
        ["IP-адрес", r.ip],
        ["MAC-адрес", r.mac],
        ["Производитель", r.vendor || (r.randomMac ? "частный MAC" : "")],
        ["Имя в сети", r.hostname],
        ["Подключение Mac", [r.port, r.interface].filter(Boolean).join(" · ")],
      ])}</div>
      <div class="panel"><h3>Сеть, которую он раздаёт</h3>${kv([
        ["Маска подсети", r.subnetMask],
        ["Подсеть", state.lan?.subnet],
        ["DHCP-сервер", r.dhcpServer],
        ["DNS-серверы", (r.dns || []).join(", ")],
        ["Устройств в сети", state.lan ? `${state.lan.online} сейчас, всего замечено ${state.lan.devices.length}` : ""],
      ])}</div>
      <div class="panel"><h3>Связь с роутером</h3>${kv([
        ["Пинг", r.pingSent ? `${r.pingRecv} из ${r.pingSent} ответов` : ""],
        ["Задержка", r.pingRecv ? `мин ${r.pingMin.toFixed(1)} · сред ${r.pingAvg.toFixed(1)} · макс ${r.pingMax.toFixed(1)} мс` : "нет ответа"],
        ["Потери", r.pingSent ? Math.round(100 * (1 - r.pingRecv / r.pingSent)) + "%" : ""],
      ])}</div>
      <div class="panel"><h3>Открытые порты на роутере</h3>
        <div class="chips">${(r.openPorts || []).map((p) => `<span class="chip ${p.open ? "on" : ""}" title="${p.open ? "порт открыт" : "закрыт или фильтруется"}">${p.port}<small>${esc(p.service)}</small></span>`).join("")}</div>
        <div class="muted small" style="margin-top:8px">Подсвечены открытые. Telnet (23) открытым быть не должен: это небезопасно.</div>
      </div>
    </div>`;
  $("routerDev")?.addEventListener("click", () => deviceModal(devByIP(r.ip)));
}

async function ispModal() {
  openModal("Провайдер", `<div class="empty">Определяю внешний IP и маршрут…</div>`, true);
  let isp = state.isp;
  if (!isp || !isp.publicIp) {
    try { isp = await getJSON("api/isp"); } catch (e) { isp = { error: e.message, hops: [] }; }
    state.isp = isp;
  }
  const body = modalBody();
  if (!body) return;
  const hops = isp.hops || [];
  const roles = hopRoles(hops, state.snap?.network?.gateway, state.snap?.network?.defaultInterface);
  body.innerHTML = `
    ${isp.error ? `<div class="banner inline err">${esc(isp.error)}</div>` : ""}
    <div class="owner"><div class="label">Ваш провайдер</div><div class="owner-name">${esc(ispName(isp) || "—")}</div>
      <div class="muted">Внешний IP: <b class="mono">${esc(isp.publicIp || "—")}</b>${isp.publicIp6 ? ` · IPv6 <span class="mono">${esc(isp.publicIp6)}</span>` : ""}.
      Так ваш Mac видят сайты в интернете.</div></div>
    <h3>Маршрут до интернета <span class="muted small">(traceroute до 1.1.1.1, первые 8 шагов)</span></h3>
    <div class="table-wrap flat"><table>
      <thead><tr><th class="num">Шаг</th><th>Адрес</th><th>Имя</th><th>Чей</th><th class="num">Задержка</th></tr></thead>
      <tbody>${hops.map((h, i) => `<tr>
        <td class="num">${h.n}</td>
        <td class="mono">${h.ip ? esc(h.ip) : `<span class="muted" title="Этот маршрутизатор не отвечает на трассировку">* скрыт</span>`}</td>
        <td class="small">${esc(h.host || "")}</td>
        <td>${h.ip && !h.asName ? HOP_ROLE[roles[i]] || "" : h.asName ? esc(h.asName.split(" - ").pop()) + ` <span class="muted">AS${esc(h.asn)}</span>` : ""}</td>
        <td class="num">${h.rttMs ? h.rttMs.toFixed(1) + " мс" : ""}</td></tr>`).join("")}</tbody>
    </table></div>
    <h3>Кому принадлежит внешний IP</h3>
    ${isp.ip ? ipInfoHTML(isp.ip) : ""}`;
}

let extrasTimer = null;
async function pollExtras() {
  clearTimeout(extrasTimer);
  if (state.tab !== "scheme") return;
  const router = state.routerAt && Date.now() - state.routerAt < 30000
    ? state.router : await getJSON("api/router").catch(() => null);
  if (router && router !== state.router) state.routerAt = Date.now();
  state.router = router;
  render();
  if (!state.isp || Date.now() - (state.ispAt || 0) > 120000) {
    getJSON("api/isp").then((isp) => { state.isp = isp; state.ispAt = Date.now(); render(); }).catch(() => {});
    state.ispAt = Date.now();
  }
  extrasTimer = setTimeout(pollExtras, 10000);
}

// ---------- вкладка "Фаервол" ----------

async function loadFirewall() {
  renderFirewall();
  try { state.fw = await getJSON("api/firewall"); } catch (e) { state.fw = { error: e.message }; }
  renderFirewall(); // не при каждом замере: иначе закрывалось бы раскрытое пояснение
}

function onOff(on, good) {
  return `<span class="pill ${on === good ? "good" : "warn"}">${on ? "включено" : "выключено"}</span>`;
}

function renderFirewall() {
  const fw = state.fw;
  const root = $("firewall");
  if (!fw) { setHTML(root, `<div class="empty">Читаю настройки фаервола…</div>`); return; }
  if (fw.supported === false || fw.error && !fw.supported) { setHTML(root, `<div class="empty">${esc(fw.error || "Недоступно")}</div>`); return; }
  const exposed = (fw.listening || []).filter((l) => l.exposed);
  setHTML(root, `
    <div class="fw-hero ${fw.enabled ? "on" : "off"}">
      <div class="fw-shield"><svg viewBox="0 0 40 44" aria-hidden="true"><path d="M20 3 36 9v12c0 10-7 17-16 20C11 38 4 31 4 21V9z"/>${fw.enabled ? `<path d="m12.500 22 5.500 5.500 10-11"/>` : `<path d="M20 13v11M20 30v.500"/>`}</svg></div>
      <div>
        <div class="wifi-hero-title">Брандмауэр macOS ${fw.enabled ? "включён" : "выключен"}</div>
        <div class="muted">${fw.blockAll ? "Блокируются все входящие подключения." : fw.enabled ? "Входящие подключения проверяются по правилам программ." : "Любая программа может принимать подключения из сети."}
          ${fw.managed ? " Настройками управляет организация (MDM): изменить их можно только через администратора." : ""}</div>
      </div>
    </div>

    <details class="panel explain"><summary>Как это работает</summary>
      <p>В macOS два уровня защиты.</p>
      <p><b>1. Брандмауэр приложений</b> (Системные настройки → Сеть → Брандмауэр). Он следит только за <b>входящими</b> подключениями и решает по программе, а не по порту:
      когда программа впервые хочет принимать подключения из сети, macOS спрашивает «Разрешить?», и ответ запоминается как правило.
      Подписанные Apple и известными разработчиками программы могут пропускаться автоматически. Исходящий трафик (сайты, обновления) он не ограничивает.</p>
      <p><b>2. pf</b> (packet filter) это фильтр пакетов в ядре, тот же, что в BSD. Он работает по адресам и портам, в обе стороны, но по умолчанию почти пустой:
      его включают VPN, Docker, системы защиты или администратор.</p>
      <p>Ниже видно, какие порты сейчас ждут подключений. Порт, открытый только на 127.0.0.1, доступен лишь с этого Mac, а порт на «*» доступен из сети, если его пропустит брандмауэр.</p>
    </details>

    <div class="grid2">
      <div class="panel"><h3>Брандмауэр приложений</h3>${kv([
        ["Брандмауэр", onOff(fw.enabled, true), true],
        ["Блокировать все входящие", onOff(fw.blockAll, true), true],
        ["Пропускать встроенные подписанные программы", onOff(fw.allowSignedBuiltin, false), true],
        ["Пропускать скачанные подписанные программы", onOff(fw.allowSignedDownloaded, false), true],
        ["Скрытый режим (не отвечать на ping)", onOff(fw.stealth, true), true],
        ["Журнал", fw.managed ? "недоступно: управляется организацией" : onOff(fw.logging, true), !fw.managed],
        ["Управление", fw.managed ? "организация (MDM)" : "пользователь"],
        ["Ответ системы", fw.rawState],
      ])}
      <div class="muted small" style="margin-top:8px">Зелёным отмечены значения, которые безопаснее. «Пропускать подписанные» удобно, но означает, что такие программы откроют порт без вопроса.</div></div>
      <div class="panel"><h3>Пакетный фильтр pf</h3>
        ${fw.root ? kv([["Состояние", fw.pfEnabled ? "включён" : "выключен"], ["Статус", fw.pfStatus], ["Правил", String((fw.pfRules || []).length)]]) +
          ((fw.pfRules || []).length ? `<pre class="hex">${esc(fw.pfRules.join("\n"))}</pre>` : "")
        : `<div class="muted">Чтобы прочитать правила pf, агенту нужны права администратора: запустите его через <code>make agent-sudo</code>.</div>`}
      </div>
    </div>

    <div class="panel"><h3>Правила для программ <span class="muted small">(${(fw.apps || []).length})</span></h3>
      ${(fw.apps || []).length ? `<div class="table-wrap flat"><table><thead><tr><th>Программа</th><th>Правило</th></tr></thead><tbody>
        ${fw.apps.map((a) => `<tr><td class="mono">${esc(a.path)}</td><td><span class="pill ${a.allowed ? "warn" : "good"}">${a.allowed ? "разрешены входящие" : "входящие заблокированы"}</span></td></tr>`).join("")}
      </tbody></table></div>` : `<div class="muted">Правил нет${fw.managed ? " или их скрывает организация (MDM)" : ""}.</div>`}
    </div>

    <div class="panel"><h3>Кто ждёт входящих подключений <span class="muted small">(${(fw.listening || []).length}, из них доступны из сети: ${exposed.length})</span></h3>
      <div class="table-wrap flat"><table><thead><tr><th>Программа</th><th class="num">PID</th><th>Адрес</th><th class="num">Порт</th><th>Сервис</th><th>Кому доступен</th></tr></thead><tbody>
      ${(fw.listening || []).sort((a, b) => b.exposed - a.exposed).map((l) => `<tr>
        <td>${esc(l.process)}</td><td class="num">${esc(l.pid)}</td><td class="mono">${esc(l.addr)}</td><td class="num">${esc(l.port)}</td><td>${esc(l.service)}</td>
        <td>${l.exposed ? `<span class="pill warn">из сети${fw.enabled ? ", если разрешит брандмауэр" : ""}</span>` : `<span class="pill good">только этот Mac</span>`}</td></tr>`).join("")}
      </tbody></table></div>
    </div>`);
}

// ---------- вкладка "Wi-Fi" ----------

function signalWord(q) {
  if (q == null) return "";
  return q > 80 ? "отличный" : q > 60 ? "хороший" : q > 40 ? "средний" : q > 20 ? "слабый" : "очень слабый";
}

function renderWiFi() {
  const w = state.wifi;
  const root = $("wifi");
  if (!w) return;
  if (!w.supported) {
    setHTML(root, `<div class="empty">${esc(w.error || "Сведения о Wi-Fi недоступны")}</div>`);
    return;
  }
  const red = (v) => (!hidden(v) ? esc(v) : w.helper === "running"
    ? `<span class="muted" title="Точка доступа не транслирует своё имя">скрытая сеть</span>`
    : `<span class="muted">скрыто macOS</span>`);
  const quality = w.quality != null
    ? `<div class="meter"><span style="width:${w.quality}%"></span></div> ${w.quality}% · ${signalWord(w.quality)}` : null;

  const nearby = (w.nearby || []).slice().sort((a, b) => (b.rssi ?? -200) - (a.rssi ?? -200));

  setHTML(root, `
    <div class="wifi-hero">
      <div class="wifi-hero-icon">${wifiSVG(w.quality, !w.connected)}</div>
      <div>
        <div class="wifi-hero-title">${w.connected ? (hidden(w.ssid) ? "Подключено к Wi-Fi" : esc(w.ssid)) : w.powerOn ? "Wi-Fi включён, но не подключён" : "Wi-Fi выключен"}</div>
        <div class="muted">${esc(w.interface)} · ${esc([w.phyMode, w.band, w.width && "ширина " + w.width, w.channel && "канал " + w.channel].filter(Boolean).join(" · "))}</div>
        <div class="rates"><span class="rx">↓ ${fmtRate(w.rxBps)}</span><span class="tx">↑ ${fmtRate(w.txBps)}</span></div>
      </div>
    </div>
    ${wifiHelperBanner(w, nearby)}
    ${wifiScorePanel(w)}
    ${wifiCheckPanel(w)}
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
    <div class="muted small" style="margin-top:8px">Обновлено ${new Date(w.updatedAt).toLocaleTimeString(LOCALE)}</div>`);
}

// Оценка своей сети и точки, похожие на двойника (internal/collector/wificheck.go).
function wifiCheckPanel(w) {
  const c = w.check;
  if (!c) return "";
  const row = (level, title, text, extra = "") => {
    const [mark, word] = WIFI_MARK[level] || WIFI_MARK.info;
    return `<li class="wc-${esc(level)}"><span class="wc-mark" title="${word}">${mark}</span><div><b>${esc(title)}</b><div class="small">${esc(text)}</div>${extra}</div></li>`;
  };
  const twins = (c.twins || []).map((t) => row(t.level, t.ssid, t.reason, `
    <div class="muted small wc-point"><span>${esc(t.bssid)}</span> · <span>${esc([t.band, "канал " + t.channel, t.security, t.rssi != null ? t.rssi + " dBm" : ""].filter(Boolean).join(" · "))}</span></div>
    ${t.connected ? `<div class="small wc-now">Mac сейчас подключён к этой точке.</div>` : ""}
    ${t.canTrust ? `<button class="btn2" data-wifi-trust="${esc(t.bssid)}" data-ssid="${esc(t.ssid)}">Это моя точка</button>` : ""}`)).join("");
  const state = c.noNames ? "Чтобы искать двойника, нужны имена сетей: запустите помощник PacketPulse Wi-Fi."
    : c.learning ? "Сеть новая: 10 минут агент запоминает её точки, потом сообщит о каждой новой."
    : twins ? "" : "Точек с именем вашей сети, похожих на подделку, не видно.";
  return `<div class="grid2">
    <div class="panel"><h3>Безопасность сети</h3><ul class="wc">${(c.items || []).map((i) => row(i.level, i.title, i.text)).join("")}</ul></div>
    <div class="panel"><h3>Сеть-двойник</h3>
      ${twins ? `<ul class="wc">${twins}</ul>` : ""}
      ${state ? `<p class="small">${state}</p>` : ""}
      ${c.noNames ? "" : `<p class="muted small"><span>Точек вашей сети видно:</span> ${c.points}</p>`}
      <p class="muted small">Двойник называется так же, как ваша сеть, чтобы устройства подключились к нему. Полную копию, где совпадают имя, адрес, канал и защита, так не отличить.</p>
    </div>
    ${wifiRouterPanel(w)}
  </div>`;
}

document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-wifi-trust]");
  if (!b) return;
  b.disabled = true;
  try {
    await postJSON("api/wifi/trust", { ssid: b.dataset.ssid, bssid: b.dataset.wifiTrust });
    state.wifi = null; // показать новый ответ сразу
    pollWiFi(true);
  } catch (err) {
    b.disabled = false;
    alert(tr("Не удалось сохранить:") + " " + tr(String(err.message)));
  }
});

// Подсказка, как показать имена сетей: macOS отдаёт их только программам
// с доступом к геолокации, поэтому их берёт помощник PacketPulse Wi-Fi.
function wifiHelperBanner(w, nearby) {
  const namesHidden = w.redacted || nearby.some((n) => hidden(n.ssid));
  if (!namesHidden || w.helper === "running") return "";
  const settings = `<b>Системные настройки → Конфиденциальность и безопасность → Службы геолокации → PacketPulse Wi-Fi</b>`;
  const body = {
    notDetermined: `Помощник <b>PacketPulse Wi-Fi</b> запущен и ждёт разрешения. Нажмите <b>«Разрешить»</b> в окне macOS про геолокацию.
      Если окна нет, включите доступ вручную: ${settings}. Через несколько секунд здесь появятся имена.`,
    denied: `Помощнику <b>PacketPulse Wi-Fi</b> запрещён доступ к геолокации, поэтому macOS не отдаёт ему имена сетей.
      Включите его: ${settings}.`,
    restricted: `Доступ к геолокации ограничен настройками Mac (например, профилем компании), помощник не может получить имена сетей.`,
  }[w.helper] || `Запустите помощник <b>PacketPulse Wi-Fi</b>, это маленькое приложение без окна. Выполните в папке проекта:
      <pre>make wifi-helper</pre>
      Оно соберётся, запустится и спросит доступ к геолокации: нажмите <b>«Разрешить»</b>.
      Дальше <code>make agent</code> и <code>make agent-sudo</code> запускают его сами.`;
  return `<div class="banner inline">
    <b>Почему не видно имён сетей.</b> Начиная с macOS 14.4 система отдаёт имена Wi-Fi (SSID) и адреса точек доступа (BSSID)
    только программам с доступом к геолокации. Сама macOS и телефон их видят, а агент из терминала нет.
    Ваше местоположение PacketPulse не использует, разрешение нужно только ради имён сетей.<br><br>${body}
  </div>`;
}

// ---------- вкладка "Компьютер": сетевые карты ----------

function renderInterfaces() {
  // Обычно нужны одна-две карты, а у Mac их больше двадцати.
  const used = (it) => it.default || (it.up && (it.bytesRecv + it.bytesSent > 1 << 20 || it.rxBps + it.txBps > 0));
  const showDown = $("showDown").checked;
  $("downCount").textContent = `(${state.snap.interfaces.filter((it) => !used(it)).length})`;
  const list = state.snap.interfaces
    .filter((it) => showDown || used(it))
    .sort((a, b) => (b.default - a.default) || (b.up - a.up) || (b.bytesRecv + b.bytesSent) - (a.bytesRecv + a.bytesSent));

  const root = $("ifaces");
  setHTML(root, list.map((it) => `
    <div class="card clickable ${it.up ? "" : "down"} ${it.default ? "default" : ""}" data-iface="${esc(it.name)}" tabindex="0" title="Подробнее о карте">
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
    </div>`).join(""));

  root.querySelectorAll("canvas.spark").forEach((cv) => drawSpark(cv, state.history[cv.dataset.name] || []));
}

function drawSpark(cv, pts) {
  const css = getComputedStyle(document.documentElement);
  const dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth, h = cv.clientHeight;
  cv.width = w * dpr; cv.height = h * dpr;
  const ctx = cv.getContext("2d");
  ctx.scale(dpr, dpr);
  const max = Math.max(1, ...pts.map((p) => Math.max(p.rx, p.tx)));
  const step = w / (HISTORY - 1);
  const offset = (HISTORY - pts.length) * step;
  for (const [key, color] of [["rx", css.getPropertyValue("--c-rx")], ["tx", css.getPropertyValue("--c-tx")]]) {
    ctx.beginPath();
    pts.forEach((p, i) => {
      const x = offset + i * step, y = h - 2 - (p[key] / max) * (h - 4);
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = color; ctx.lineWidth = 1.5; ctx.stroke();
  }
}

// ---------- окно сетевой карты ----------

const KIND_RU = { physical: ["Физическая", "good"], virtual: ["Виртуальная", "warn"], tunnel: ["Туннель", "warn"], loopback: ["Внутренняя (loopback)", "warn"] };

async function ifaceModal(name) {
  openModal("Сетевая карта " + name, `<div class="empty">Собираю сведения…</div>`, true);
  let d;
  try { d = await getJSON("api/iface?name=" + encodeURIComponent(name)); } catch (e) { d = { error: e.message }; }
  const body = modalBody();
  if (!body) return;
  const it = state.snap?.interfaces.find((i) => i.name === name) || {};
  const kind = KIND_RU[d.kind] || [d.kind || "", ""];
  body.innerHTML = `
    ${d.error ? `<div class="banner inline err">${esc(d.error)}</div>` : ""}
    <div class="owner">
      <div class="label">${esc(name)}${d.hardwarePort ? " · " + esc(d.hardwarePort) : ""}</div>
      <div class="owner-name">${esc(d.title || name)} <span class="pill ${kind[1]}">${esc(kind[0])}</span></div>
      <p style="margin:8px 0 0;line-height:1.55">${esc(d.description || "")}</p>
      ${d.guess ? `<div class="muted small" style="margin-top:6px">Описание основано на имени и типе карты, Apple официально это не документирует.</div>` : ""}
    </div>
    <div class="grid2">
      <div class="panel"><h3>Кто создал и держит</h3>${kv([
        ["Создаёт", d.createdBy],
        ["Владелец туннеля", (d.owners || []).map((o) => `${o.process} (PID ${o.pid})`).join(", ") ||
          (name.startsWith("utun") ? "macOS скрывает чужие процессы, видно только при запуске агента через sudo" : "")],
        ["Агенты macOS", (d.agents || []).map(esc).join("<br>"), true],
        ["Входит в мост", d.parent],
        ["Участники моста", (d.members || []).join(", ")],
      ])}</div>
      <div class="panel"><h3>Состояние</h3>${kv([
        ["Статус", d.status || (it.up ? "работает" : "выключена")],
        ["Тип (по macOS)", d.type],
        ["Качество связи", d.linkQuality],
        ["Скорость к сети", d.uplink],
        ["Скорость из сети", d.downlink],
        ["Сейчас", it.name ? `↓ ${fmtRate(it.rxBps)} · ↑ ${fmtRate(it.txBps)}` : ""],
        ["Всего", it.name ? `↓ ${fmtBytes(it.bytesRecv)} (${fmtNum(it.packetsRecv)} пак.) · ↑ ${fmtBytes(it.bytesSent)} (${fmtNum(it.packetsSent)} пак.)` : ""],
        ["Ошибки", it.errIn || it.errOut ? `${fmtNum(it.errIn)} / ${fmtNum(it.errOut)}` : ""],
      ])}</div>
      <div class="panel"><h3>Адреса</h3>${kv([
        ["MAC", d.mac || it.mac],
        ["IP", (d.addrs || []).map(esc).join("<br>") || "нет", true],
        ["MTU", d.mtu],
      ])}</div>
      <div class="panel"><h3>Технические детали</h3>${kv([
        ["Флаги", d.flags],
        ["Опции", d.options],
        ["Среда (media)", d.media],
        ["Планировщик очереди", d.scheduler],
        ["Поколение", d.generation],
      ])}</div>
    </div>
    <div class="panel"><h3>Какие программы сейчас работают через эту карту <span class="muted small">(${(d.users || []).length})</span></h3>
      ${(d.users || []).length ? `<div class="table-wrap flat"><table><thead><tr><th>Программа</th><th class="num">PID</th><th class="num">Соединений</th><th class="num">Принято</th><th class="num">Отправлено</th></tr></thead><tbody>
        ${d.users.map((u) => `<tr class="clickable-row" data-pid="${u.pid}" data-name="${esc(u.process)}"><td>${esc(u.process)}</td><td class="num">${u.pid}</td><td class="num">${u.conns}</td><td class="num">${fmtBytes(u.bytesIn)}</td><td class="num">${fmtBytes(u.bytesOut)}</td></tr>`).join("")}
      </tbody></table></div><div class="muted small" style="margin-top:6px">Нажмите на программу, чтобы открыть её соединения.</div>`
      : `<div class="muted">Сейчас ни у одной программы нет соединений через эту карту.</div>`}
    </div>`;
  body.addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-pid]");
    if (tr) openProcess(tr.dataset.name, [+tr.dataset.pid]);
  });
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
  setHTML(tbody, html);

  $("procsNote").hidden = !onLinux(state.snap);
  empty.hidden = rows.length > 0;
  empty.textContent = state.snap.processesSupported ? "Нет процессов под выбранные фильтры" : "Нет данных о процессах для этой ОС";

  document.querySelectorAll("#procs th").forEach((th) => {
    th.classList.toggle("sorted", th.dataset.sort === state.sort.key);
    th.classList.toggle("asc", state.sort.dir === 1);
  });
}

// ---------- окно программы ----------

function openProcess(label, pids) {
  const url = "process.html?pid=" + pids.join(",") + "&name=" + encodeURIComponent(label);
  window.open(url, "_blank");
}

// ---------- общий рендер ----------

function render() {
  if (state.tab === "wifi") renderWiFi();
  if (!state.snap) return;
  if (state.tab === "home") renderHome();
  if (state.tab === "scheme") renderScheme();
  if (state.tab === "computer") {
    renderInterfaces();
    renderProcesses();
  }
}

// ---------- события ----------

const openSection = (sec) => setTab(lastTab[sec] || SECTIONS[sec][0]);
document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => openSection(b.dataset.sec)));
document.querySelectorAll("#subtabs button").forEach((b) => b.addEventListener("click", () => setTab(b.dataset.tab)));
window.addEventListener("hashchange", () => setTab(location.hash.slice(1)));

function schemeAction(target) {
  if (textSelected(target)) return; // выделяли текст, а не нажимали
  const n = target.closest("[data-go]");
  if (n) {
    const go = n.dataset.go;
    if (go === "router") routerModal();
    else if (go === "isp") ispModal();
    else setTab(go);
    return;
  }
  const d = target.closest("[data-dev]");
  if (d && state.lan) deviceModal(devByIP(d.dataset.dev));
}
for (const id of ["now", "netPath", "route", "lan", "feed"]) $(id).addEventListener("click", (e) => !e.target.closest("[data-act]") && schemeAction(e.target));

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
  if (tr && !textSelected(tr)) openProcess(tr.dataset.label, tr.dataset.pids.split(",").map(Number));
});
$("ifaces").addEventListener("click", (e) => {
  const c = e.target.closest("[data-iface]");
  if (c && !textSelected(c)) ifaceModal(c.dataset.iface);
});
$("ifaces").addEventListener("keydown", (e) => {
  const c = e.target.closest("[data-iface]");
  if (c && (e.key === "Enter" || e.key === " ")) ifaceModal(c.dataset.iface);
});
for (const id of ["showDown", "groupApp", "onlyActive"]) {
  const saved = localStorage.getItem("pp-" + id);
  if (saved !== null) $(id).checked = saved === "1";
  $(id).addEventListener("change", () => { localStorage.setItem("pp-" + id, $(id).checked ? "1" : "0"); render(); });
}
window.addEventListener("themechange", render);
// Выделение сняли: показываем то, что успело обновиться.
window.addEventListener("textfree", () => {
  render();
  if (state.tab === "scheme") { renderLAN(); refreshDeviceModal(); }
  ({ home: renderHome, firewall: renderFirewall, history: renderHistory, events: renderEventLog, journal: renderJournal, analysis: renderAnalysis, quality: () => { renderQuality(); renderSpeedTest(); } })[state.tab]?.();
});
$("filter").addEventListener("input", render);
window.addEventListener("resize", () => { render(); if (state.tab === "history") renderHistory(); if (state.tab === "quality") { renderQuality(); renderSpeedTest(); } });

// lan.js подключается после app.js: стартуем, когда загружены все скрипты.
document.addEventListener("DOMContentLoaded", () => {
  setTab(location.hash.slice(1) || "home");
  poll();
});
