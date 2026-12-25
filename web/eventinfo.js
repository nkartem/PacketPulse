"use strict";
// Окно одного события: что произошло простыми словами, программа, устройство,
// порты и соединения. Открывается из колокольчика и со вкладки «События».
// evInfoHTML не трогает страницу: её проверяет test/eventinfo.test.js.

const evOpen = (e) => `<button class="ev-open" title="Показать подробности">${esc(e.title)}</button>`;

// Что это значит и что делать. Сначала ищем по заголовку, потом по виду события.
const EV_HELP = {
  "Похоже на перебор портов": ["Программа на этом Mac меньше чем за минуту обратилась ко многим портам одного адреса. Так узнают, какие сервисы на нём включены. Это делают сканеры сети и программы умного дома, но и вредоносные программы тоже.",
    "Если вы сами запускали проверку сети, всё в порядке. Если программа незнакома, посмотрите ниже, где она лежит, кто её подписал и кто запустил, и закройте её."],
  "Похоже на перебор адресов": ["Программа на этом Mac меньше чем за минуту обратилась к одному и тому же порту на многих адресах. Так ищут устройства с определённым сервисом. Черви распространяются так же.",
    "Если вы сами искали устройства в сети, всё в порядке. Если программа незнакома, посмотрите ниже, где она лежит, кто её подписал и кто запустил, и закройте её."],
  "Подозрительное соединение": ["Программа на этом Mac соединилась с адресом в интернете через порт, который наружу обычно не используют. Чаще всего это старые протоколы без шифрования или удалённое управление.",
    "Если вы сами подключались к серверу этой программой, всё в порядке. Если нет, выясните, что это за программа."],
  "Связь через равные промежутки": ["Программа регулярно выходит на связь с одним адресом на необычном порту. Так проверяют обновления, но так же ждут команд и вредоносные программы.",
    "Проверьте, знакома ли вам программа и чей это адрес."],
  "Похоже на подбор пароля к этому Mac": ["С одного адреса много раз подряд пытались войти на этот Mac. Агент видит только соединения, а не пароли, и ничего не блокирует.",
    "Если это не вы, выключите ненужный общий доступ: Системные настройки, Основные, Общий доступ. Пароль должен быть длинным."],
  "Возможна подмена роутера": ["Адрес роутера стал отвечать с MAC другого устройства. Так перехватывают чужой трафик. Так же может выглядеть замена роутера или узел mesh-сети.",
    "Если роутер вы не меняли, найдите это устройство и отключите его от сети. До этого не вводите важные пароли."],
  "Адрес точки Wi-Fi виден дважды": ["Точка Wi-Fi с таким адресом видна сразу в двух местах. Так выглядит сеть-двойник, которой заманивают подключиться.",
    "Проверьте список точек на вкладке «Wi-Fi» и не вводите пароль от Wi-Fi на незнакомых страницах."],
  upload: ["Программа за 10 минут отправила в интернет намного больше, чем обычно. Так бывает при резервном копировании, отправке видео, раздаче торрентов и тесте скорости. Так же выглядит и кража файлов.",
    "Вспомните, отправляли ли вы что-то большое этой программой. Если нет, посмотрите ниже, куда ушли данные."],
  device: ["В сети появилось устройство, которого агент раньше не видел. Это может быть гость, новая техника или телефон, который сменил свой MAC.",
    "Если устройство ваше, пометьте его доверенным. Если незнакомое, смените пароль Wi-Fi."],
  blocked: ["В сети снова появилось устройство, которое вы пометили как нежелательное. PacketPulse сам его не отключает.",
    "Заблокируйте его в настройках роутера или смените пароль Wi-Fi."],
  network: ["Mac перешёл в другую сеть. Устройства в ней агент запоминает отдельно.", ""],
  port: ["На устройстве включился сервис, которого при прошлой проверке не было. Так бывает после обновления или смены настроек.",
    "Выясните, какая программа открыла порт. Если он не нужен, закройте его."],
  portclosed: ["Сервис, который отвечал при прошлой проверке, больше не отвечает. Это не опасно.", ""],
  vuln: ["У программы или прошивки устройства есть известная опасная уязвимость. Версию агент определяет по ответам устройства и может ошибиться.",
    "Обновите прошивку или программу. Если сервис не нужен, выключите его."],
  autostart: ["Программа теперь запускается сама, без вас. Так делают многие обычные программы при установке, но так закрепляются и вредоносные.",
    "Если вы ничего не устанавливали и не обновляли, проверьте эту запись на вкладке «Компьютер»."],
  offline: ["Три проверки связи подряд остались без ответа. Причина может быть в провайдере, роутере или Wi-Fi.",
    "Вкладка «Связь» покажет, где пропала связь: до роутера или после него."],
  online: ["Проверочные серверы снова отвечают.", ""],
  camera: ["Программа включила камеру.", "Если вы не звоните и не снимаете, закройте эту программу и проверьте разрешения: Системные настройки, Конфиденциальность и безопасность, Камера."],
  mic: ["Программа включила микрофон.", "Если вы не звоните и не записываете звук, закройте эту программу и проверьте разрешения: Системные настройки, Конфиденциальность и безопасность, Микрофон."],
  stream: ["По сети пошёл ровный поток, похожий на звонок или видео.", "Если вы сейчас не звоните и ничего не смотрите, проверьте, что это за программа."],
  wifi: ["Появились точки Wi-Fi с именем вашей сети, которых раньше не было. Это может быть новый роутер или усилитель, но и сеть-двойник тоже.",
    "Проверьте список точек на вкладке «Wi-Fi». Свои отметьте как свои."],
  http: ["В запросе без шифрования есть признаки атаки на сайт. Это подсказка по тексту запроса: удалась ли атака, агент не знает.",
    "Подробности покажет вкладка «Пакеты», кнопка «Признаки атак»."],
};

function evHelp(e) {
  if (Object.hasOwn(EV_HELP, e.title)) return EV_HELP[e.title];
  if (e.kind === "suspicious") return EV_HELP[e.title.includes("Wi-Fi") ? "wifi" : "http"];
  return Object.hasOwn(EV_HELP, e.kind) ? EV_HELP[e.kind] : null;
}

const evWhen = (t) => new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const asIs = (s) => `<span translate="no">${esc(s)}</span>`;

// Замечания, которые меняют смысл тревоги.
function evHints(e, d) {
  const res = [], live = d.proc?.pids?.length > 0;
  // Проверили ту же программу, которую видели во время события, и она одна.
  const other = live && d.path && d.path !== d.proc.path, sure = live && !other && d.path && d.pids?.length === 1;
  if (other && d.path.startsWith("/")) res.push("Когда агент проверял программу, под тем же номером процесса работал уже другой файл. Сведения о программе ниже могут относиться не к той, что вызвала событие.");
  if (e.kind === "upload" && d.pids?.length > 1) res.push("Отправляли несколько процессов с этим именем, а проверен только первый из них.");
  if (d.copy === "same") res.push("Это ещё одна запущенная копия агента PacketPulse: код у неё тот же. Но в работающую копию мог вмешаться чужой код, поэтому тревогу агент не скрыл. Если вы сами запускали вторую копию, всё в порядке.");
  if (d.copy === "other") res.push("В файле программы написано, что это другая сборка PacketPulse. Такую надпись легко подделать, поэтому тревогу агент не скрыл. Если вы сами запускали вторую копию (например, при разработке), всё в порядке.");
  if (e.kind === "upload" && sure && d.proc.sign?.kind === "apple" && d.proc.path === "/usr/bin/networkQuality") {
    res.push("По подписи это тест скорости, встроенный в macOS. Он отправляет ничего не значащие данные, чтобы измерить канал. Если вы сами его запускали, всё в порядке.");
  } else if (e.kind === "upload" && !sure && d.app === "networkQuality") {
    res.push("Так называется тест скорости, встроенный в macOS: он отправляет ничего не значащие данные. Но проверить саму работавшую программу агент не смог.");
  }
  return res.map((t) => `<div class="banner inline">${t}</div>`).join("");
}

const evPlace = (l) => l.site || l.host;

function evLinksHTML(it) {
  const { links } = it, up = it.event.kind === "upload", one = it.event.details?.addr;
  if (!links.length) return "";
  const rows = links.map((l) => `<tr><td>${evPlace(l) ? `<div>${asIs(evPlace(l))}</div>` : ""}<a href="#" class="ip mono" data-ip="${esc(l.addr)}" title="Кому принадлежит этот адрес">${esc(l.addr)}</a><span class="mono">:${esc(l.port)}</span></td>
    <td class="num">${fmtNum(l.count)}</td><td class="num">${fmtBytes(l.tx)}</td><td class="num">${fmtBytes(l.rx)}</td>
    <td class="muted small">${new Date(l.first).toLocaleTimeString(LOCALE)}</td></tr>`).join("");
  return `<h3>${up ? "Куда ушли данные" : one ? "Соединения с этим адресом" : "Соединения программы"} <span class="muted small">(${links.length})</span></h3>
    <p class="muted small">Из журнала соединений за время события. Объём считается за всё соединение, поэтому сумма может отличаться от числа в уведомлении.</p>
    <div class="table-wrap"><table class="static"><thead><tr><th>Адресат</th><th class="num">Раз</th><th class="num">Отправлено</th><th class="num">Принято</th><th>Начало</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function evPortsHTML(it) {
  if (!it.ports.length || it.event.details?.port && !it.ports[0].name) return "";
  const known = it.ports.filter((p) => p.name), rest = it.ports.filter((p) => !p.name);
  const list = rest.length ? `<p class="small">${known.length ? "Остальные порты:" : "Порты:"} <span class="mono">${rest.map((p) => esc(p.port)).join(", ")}</span></p>` : "";
  return `<h3>${it.event.details?.ports ? "Какие порты" : "Что это за порт"} <span class="muted small">(${it.ports.length})</span></h3>
    ${known.length ? `<div class="table-wrap"><table class="static"><tbody>${known.map((p) => `<tr><td class="mono">${esc(p.port)}</td><td><b>${esc(p.name)}</b>${p.risk ? ` ${levelTag(p.risk, NOTE_LEVEL[p.risk][1])}` : ""}<div class="muted small">${esc(p.desc)}</div></td></tr>`).join("")}</tbody></table></div>` : ""}${list}`;
}

function evDeviceHTML(it) {
  const v = it.device;
  if (!v) return "";
  return `<div class="panel"><h3>Устройство</h3>${kv([
    ["Имя", v.isSelf ? "Этот Mac" : v.isRouter && !v.name ? "Роутер" : v.name && asIs(v.name) || "неизвестно", true],
    ["IP сейчас", v.ip], ["MAC-адрес", v.mac], ["Производитель", v.vendor && asIs(v.vendor), true],
    ["Состояние", v.online ? "в сети" : "не в сети"],
    ["Пометка", MARKS[v.mark]?.[0]],
  ])}${v.guess ? `<p class="muted small">Устройство найдено по адресу. Во время события этот адрес мог быть у другого.</p>` : ""}</div>`;
}

// evInfoHTML собирает окно. now: карточка программы, которая работает сейчас,
// если в самом событии сведений о ней нет.
function evInfoHTML(it, now) {
  const e = it.event, d = e.details || {}, help = evHelp(e), card = d.proc || now;
  const facts = kv([
    ["Когда", evWhen(e.time)],
    ["Началось", d.from && evWhen(d.from)],
    ["Программа", d.app && asIs(d.app), true],
    ["PID", (d.pids || []).join(", ")],
    ["Файл", d.path && d.path !== d.proc?.path ? `<span class="mono" translate="no">${esc(d.path)}</span>` : "", true],
    ["Запись автозапуска", d.file && `<span class="mono" translate="no">${esc(d.file)}</span>`, true],
    ["Адрес", d.addr && `<a href="#" class="ip mono" data-ip="${esc(d.addr)}" title="Кому принадлежит этот адрес">${esc(d.addr)}</a>${d.host ? ` ${asIs(d.host)}` : ""}`, true],
    ["Порт", d.port],
    ["Страница", d.page && asIs(d.page), true],
    ["Разных портов", d.ports && e.kind !== "port" && e.kind !== "portclosed" ? fmtNum(d.ports.length) : ""],
    ["Разных адресов", d.hosts && fmtNum(d.hosts.length)],
    ["Отправлено", d.bytes && fmtBytes(d.bytes)],
    ["Обычно за 10 минут", d.bytes && (d.usual ? fmtBytes(d.usual) : "раньше не отправляла")],
  ]);
  const actions = [
    it.device?.ip && `<button class="btn2" data-evi="device">Открыть устройство</button>`,
    d.app && `<button class="btn2" data-evi="app">Открыть программу</button>`,
    it.journal && `<button class="btn2" data-evi="journal">Показать в журнале</button>`,
    it.journal && `<button class="btn2" data-evi="graph">Показать связь на графе</button>`,
    e.kind === "device" && it.device && !it.device.mark && ["trusted", "blocked"].map((m) => `<button class="btn2" data-mark="${m}" data-mac="${esc(it.device.mac)}">${m === "trusted" ? "Доверять" : "Нежелательное"}</button>`).join(""),
  ].filter(Boolean).join("");
  return `<div class="evi"><div class="evi-head"><b>${esc(e.title)}</b><p class="muted">${esc(e.text)}</p></div>
    ${evHints(e, d)}
    ${help ? `<div class="panel explain"><p>${help[0]}</p>${help[1] ? `<p><b>Что сделать.</b> ${help[1]}</p>` : ""}</div>` : ""}
    ${actions ? `<div class="evi-act">${actions}</div>` : ""}<div id="eviNote" class="small" role="status"></div>
    <div class="grid2"><div class="panel"><h3>Событие</h3>${facts}</div>${evDeviceHTML(it)}</div>
    ${it.old ? `<p class="muted small">Это событие записала прошлая версия агента, она подробностей не сохраняла. Здесь то, что удалось найти в тексте и в журнале соединений.</p>` : ""}
    ${card ? `<h3>Что это за программа</h3>${d.proc ? (d.proc.pids?.length ? "" : `<p class="muted small">Программа закрылась раньше, чем агент её проверил. Это сведения о её файле, а его могли подменить.</p>`) : `<p class="muted small">Сведения о программе с таким именем, которая работает сейчас. Во время события это могла быть другая.</p>`}${procCardHTML(card, 0)}` : ""}
    ${evPortsHTML(it)}
    ${d.hosts ? `<h3>Какие адреса</h3><p class="mono small">${d.hosts.map(esc).join(", ")}</p>` : ""}
    ${evLinksHTML(it)}</div>`;
}

// ---------- окно ----------

const evPids = (app) => appRate.get(app)?.pids || [];

async function openEvent(id, fromBell) {
  const back = fromBell ? `<p><button class="btn2" id="eviBack">← Все уведомления</button></p>` : "";
  const body = openModal("Подробности события", `${back}<div id="eviBox"><div class="empty">Загружаю…</div></div>`, true);
  body.querySelector("#eviBack")?.addEventListener("click", openBell);
  const box = body.querySelector("#eviBox");
  let it, now = null;
  try {
    it = await getJSON("api/events/item?id=" + id);
    const app = it.event.details?.app;
    if (app && !it.event.details.proc && evPids(app).length) {
      now = await getJSON("api/process?pid=" + evPids(app).slice(0, 5).join(",")).then((c) => c[0], () => null);
    }
  } catch (e) {
    box.innerHTML = `<div class="banner inline err">${esc(agentError(e))}</div>`;
    return;
  }
  if (it.event.kind === "digest") return openDigest(Date.parse(it.event.time) / 1000);
  box.innerHTML = evInfoHTML(it, now);
  box.addEventListener("click", (e) => {
    const ip = e.target.closest("a.ip");
    if (ip) { e.preventDefault(); showIP(ip.dataset.ip); return; }
    const b = e.target.closest("[data-evi]");
    if (b) evGo(b.dataset.evi, it, box.querySelector("#eviNote"));
  });
}

// evGo ведёт из события к устройству, программе или связи.
async function evGo(where, it, note) {
  const d = it.event.details, q = [d.app, d.addr].filter(Boolean).join(" ");
  if (where === "app") {
    if (evPids(d.app).length) openProcess(d.app, evPids(d.app));
    else note.textContent = "Эта программа сейчас не работает или не пользуется сетью.";
    return;
  }
  if (where === "device") {
    note.textContent = "Загружаю…";
    if (state.tab !== "scheme") setTab("scheme");
    await pollLAN();
    if (!note.isConnected) return;
    const dev = (state.lan?.devices || []).find((x) => x.mac && x.mac === it.device.mac) || devByIP(it.device.ip);
    if (dev) deviceModal(dev);
    else note.textContent = "Этого устройства сейчас нет в списке.";
    return;
  }
  if (where === "journal") {
    closeModal();
    for (const el of jourInputs) if (el.type === "checkbox") el.checked = false; else el.value = "";
    jour.q = $("jourSearch").value = q;
    jour.paged = false;
    readJourFilters();
    setTab("journal");
    return;
  }
  note.textContent = "Собираю трафик…";
  const age = Date.now() - Date.parse(it.event.time);
  Object.assign(an, { device: "", label: "", range: age < 23 * 3600000 ? "day" : "week", q, data: null, error: "" });
  $("anSearch").value = q;
  $("anLabel").value = "";
  setTab("analysis");
  await pollAnalysis();
  if (note.isConnected) openGraph();
}

document.addEventListener("click", (e) => {
  const row = e.target.closest(".event[data-ev]");
  if (!row || textSelected(row)) return;
  const b = e.target.closest("button, a");
  if (b && !b.classList.contains("ev-open")) return; // «Доверять», «Открыть сводку»
  openEvent(+row.dataset.ev, !!row.closest("#modal"));
});
