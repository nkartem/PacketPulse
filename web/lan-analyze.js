"use strict";
// Окно «Анализ пакетов» устройства: выводы, граф и статистика по последним
// пакетам между ним и этим Mac. Всё считается на странице из того, что агент
// уже собрал (api/lan/packets и api/analysis), нового захвата здесь нет.
// Расчёт (la*) не трогает страницу: его проверяет test/lan-analyze.test.js.

// Порты, которым агент не дал имени в ленте пакетов.
const LA_PORTS = {
  8008: "Chromecast", 8009: "Chromecast", 8060: "Roku", 8554: "Видео с камеры (RTSP)", 32400: "Plex",
  34567: "Видеорегистратор (DVR)", 37777: "Камера Dahua", 62078: "Синхронизация iPhone",
};
const LA_EPHEMERAL = 49152; // отсюда macOS берёт порты для своих исходящих соединений
const LA_MANY_PORTS = 8;    // столько разных портов за LA_BURST обычная программа не трогает
const LA_MANY_ADDRS = 10;
const LA_BURST = 10000;
const LA_COLS = ["Кто отправил", "Что за пакеты", "Порт", "Кому"];

const laPort = (addr) => Number(/^[\d.]+:(\d+)$/.exec(addr)?.[1] || 0);

// laPacket узнаёт порт сервиса и на чьей он стороне. Второй порт случайный.
function laPacket(p) {
  const from = laPort(p.src), to = laPort(p.dst);
  let port = p.dir === "bcast" ? to : Math.min(from, to);
  if (port >= LA_EPHEMERAL && LA_PORTS[Math.max(from, to)]) port = Math.max(from, to);
  const devPort = p.dir === "out" ? to : from, macPort = p.dir === "out" ? from : to;
  const side = !port || p.dir === "bcast" || devPort === macPort ? "" : port === devPort ? "dev" : "mac";
  const unnamed = p.kind.startsWith(p.proto + " :");
  return { ...p, at: Date.parse(p.time), port, side, devPort, macPort, name: unnamed ? LA_PORTS[port] || "Другой " + p.proto : p.kind, label: "" };
}

// laBurst: самый большой набор разных значений key за ms миллисекунд.
function laBurst(list, key, ms) {
  const xs = [...list].sort((a, b) => a.at - b.at);
  let best = new Set();
  for (let i = 0; i < xs.length; i++) {
    const seen = new Set();
    for (let k = i; k < xs.length && xs[k].at - xs[i].at <= ms; k++) seen.add(xs[k][key]);
    if (seen.size > best.size) best = seen;
  }
  return best;
}

const laGroup = (list, key) => {
  const m = new Map();
  for (const p of list) {
    const k = key(p);
    if (!m.has(k)) m.set(k, { name: k, n: 0, bytes: 0, from: 0, to: 0 });
    const g = m.get(k);
    g.n++;
    g.bytes += p.size;
    g[p.dir === "out" ? "to" : "from"]++;
  }
  return [...m.values()].sort((a, b) => b.n - a.n || b.bytes - a.bytes);
};

// Адрес ARP-запроса это тот, кого ищут, а сам запрос слышат все.
const laPeer = (p) => p.dir !== "bcast" ? "Этот Mac" : p.proto === "ARP" ? "Всем в сети" : "Всем в сети · " + p.dst.split(":")[0];

// laAnalyze: пакеты, сведения об устройстве и его адресаты
// (если трафик смотрели) → выводы и статистика.
function laAnalyze(packets, d, flows = []) {
  const list = packets.map(laPacket), out = [];
  const add = (level, title, text) => out.push({ level, title, text });
  const mark = (ps, label) => ps.forEach((p) => { if (p.label !== "suspicious") p.label = label; });

  // Устройство стучится на порты Mac. Порты выше LA_EPHEMERAL не в счёт: туда приходят ответы.
  // На порт отправителя не смотрим: его выбирает само устройство и могло бы так спрятаться.
  const knocks = list.filter((p) => p.dir === "in" && p.macPort && p.macPort < LA_EPHEMERAL);
  const knocked = laBurst(knocks, "macPort", LA_BURST);
  if (knocked.size >= LA_MANY_PORTS) {
    mark(knocks, "suspicious");
    for (const p of knocks) p.port = p.macPort; // на графе нужны порты, в которые стучались
    add("bad", "Устройство перебирает порты этого Mac", `Разных портов за несколько секунд: ${knocked.size}. Так ищут, к чему можно подключиться. Если вы не запускали на нём проверку сети, проверьте устройство.`);
  }

  const asks = list.filter((p) => p.kind === "ARP" && p.dir === "bcast" && p.src !== p.dst);
  const asked = laBurst(asks, "dst", LA_BURST);
  if (asked.size >= LA_MANY_ADDRS) {
    if (!d.isRouter) mark(asks, "standard");
    add(d.isRouter ? "info" : "warn", "Устройство ищет других в сети", `Спросило разных адресов: ${asked.size}. ${d.isRouter
      ? "Для роутера это обычно: он ищет, кому передать пакеты."
      : "Так работают программы поиска устройств, но так же ведёт себя и заражённое устройство."}`);
  }

  // Маленькие пакеты это только попытка соединиться, данных в них нет.
  const talk = (port) => list.filter((p) => p.proto === "TCP" && p.port === port && p.size > 100);
  for (const [port, name] of [[23, "Telnet"], [21, "FTP"]]) {
    const ps = talk(port);
    if (!ps.length) continue;
    mark(ps, "standard");
    add("warn", `Данные идут без шифрования: ${name}`, "Пароль в таком соединении виден всем, кто слушает сеть. Лучше выключить этот сервис.");
  }
  if (talk(80).length) add("info", "Есть обмен по HTTP без шифрования", "Обычно это страница настроек или проверка из PacketPulse. Пароль на такой странице передаётся открыто.");

  const cast = list.filter((p) => p.dir === "bcast");
  const castSec = cast.length ? Math.max(1, (cast[0].at - cast.at(-1).at) / 1000) : 1;
  if (cast.length >= 40 && cast.length / castSec >= 5) {
    mark(cast, "standard");
    add("warn", "Слишком много рассылок", `Рассылок всем в секунду: ${Math.round(cast.length / castSec)}. Они занимают Wi-Fi у всех устройств. Помогает перезагрузка устройства.`);
  }

  const c = d.check || {};
  if (c.vulns) add("warn", `Проверка нашла возможные уязвимости: ${c.vulns}`, "Подробности в окне устройства, вкладка «Уязвимости».");
  if (c.risky) add("warn", `Проверка нашла опасные открытые порты: ${c.risky}`, "Подробности в окне устройства, вкладка «Порты».");

  const badFlows = flows.filter((f) => f.label === "suspicious").length;
  if (badFlows) add("bad", `Подозрительные адресаты устройства: ${badFlows}`, "Причины указаны в таблице адресатов ниже.");

  // Только разговоры, которые начал Mac: иначе за проверку сошли бы его ответы
  // на перебор. Кто начал, судим по первому пакету пары портов (старые в конце).
  // Перебор портов выше LA_EPHEMERAL не ловим: без флагов TCP от агента он
  // неотличим от ответов на соединения Mac, начало которых уже забыто.
  const first = new Map();
  for (const p of list) first.set(`${p.proto} ${p.devPort} ${p.macPort}`, p.dir);
  const began = (p) => p.dir === "out" && p.macPort >= LA_EPHEMERAL && first.get(`${p.proto} ${p.devPort} ${p.macPort}`) === "out";
  const probed = laBurst(list.filter(began), "devPort", LA_BURST);
  if (probed.size >= LA_MANY_PORTS) {
    add("info", "Этот Mac проверял порты устройства", `Разных портов за несколько секунд: ${probed.size}. PacketPulse делает это сам, когда узнаёт тип устройства или проверяет порты. Эти пакеты начал Mac, а не устройство. Названия на графе говорят, для чего обычно нужен порт, а не что такой сервис есть на устройстве.`);
  }
  if (list.some((p) => p.dir === "in" && p.kind === "ICMP" && p.summary.includes("DestinationUnreachable(Port)"))) {
    add("info", "Устройство ответило, что порт закрыт", "Это обычный ответ ICMP на пакет UDP к порту, который никто не слушает.");
  }
  if (list.length && !list.some((p) => p.dir !== "out")) {
    add("info", "Устройство не отвечало", "Все эти пакеты отправил Mac. Устройство спит, выключено или закрыто брандмауэром.");
  }

  const count = (dir) => list.filter((p) => p.dir === dir);
  const sum = (ps) => ({ n: ps.length, bytes: ps.reduce((s, p) => s + p.size, 0) });
  const times = list.map((p) => p.at);
  const start = Math.min(...times), end = Math.max(...times);
  // Столбики по времени: 60 равных отрезков от первого пакета до последнего.
  const bars = Array(60).fill(0);
  for (const t of times) bars[Math.min(59, Math.floor((60 * (t - start)) / (end - start || 1)))]++;
  return {
    list, findings: out, start, end, bars,
    level: ["bad", "warn"].find((l) => out.some((f) => f.level === l)) || "ok",
    total: sum(list), in: sum(count("in")), out: sum(count("out")), bcast: sum(cast),
    kinds: laGroup(list, (p) => p.name), peers: laGroup(list, laPeer),
  };
}

// laPath: путь пакета на графе. У ARP и ICMP портов нет, но узел в колонке
// нужен: иначе их линии шли бы под чужими портами.
function laPath(p, title) {
  const dev = [title, false], mac = ["Этот Mac", true];
  const [from, to] = p.dir === "out" ? [mac, dev] : [dev, p.dir === "in" ? mac : [laPeer(p), true]];
  return [[0, ...from], [1, p.name, true], p.port ? [2, `${p.proto} ${p.port}`] : [2, "Без порта", true], [3, ...to]];
}

// ---------- окно ----------

const LA_VERDICT = {
  bad: ["bad", "Есть подозрительное"], warn: ["warn", "Стоит проверить"], ok: ["ok", "Ничего подозрительного не видно"],
};

// Вывод и находки. Пустой level: выводов ещё нет. more(f): что добавить к находке.
// Нужна и окну «Анализ» вкладки «Пакеты» (review.js).
function laVerdictHTML(level, intro, findings, more = () => "") {
  const [cls, text] = LA_VERDICT[level] || ["ok", "Выводов пока нет"];
  return `<div class="panel la-verdict ${cls}"><h3>${text}</h3>${intro}
    ${findings.map((f) => `<div class="la-find">${levelTag(...NOTE_LEVEL[f.level])}<div><b>${esc(f.title)}</b><div class="small muted">${esc(f.text)}</div>${more(f)}</div></div>`).join("")}</div>`;
}

function laStatsHTML(a, d, flows) {
  const tile = (label, x, cls) => `<div><div class="label">${label}</div><div class="value ${cls}">${fmtNum(x.n)}</div><div class="muted small">${fmtBytes(x.bytes)}</div></div>`;
  const max = a.kinds[0]?.n || 1;
  const t = d.traffic;
  const whole = t ? `<p class="muted small">За всё время работы агента: от устройства ${fmtNum(t.inPkts + t.bcastPkts)} (${fmtBytes(t.inBytes)}), от Mac ${fmtNum(t.outPkts)} (${fmtBytes(t.outBytes)}).</p>` : "";
  return `<h3>Статистика</h3>
    <div class="grid2">
      <div class="panel">
        <div class="dev-stats">${tile("Прислал этому Mac", a.in, "rx")}${tile("Рассылки всем", a.bcast, "")}${tile("Mac отправил ему", a.out, "tx")}</div>
        <div class="label muted small" style="margin-top:12px">Пакеты по времени: ${clock(a.start)} – ${clock(a.end)}</div>
        ${sparkSVG(a.bars, 300, 46)}${whole}
      </div>
      <div class="panel"><div class="label muted small">Какие пакеты</div>
        ${a.kinds.map((k) => `<div class="la-kind"><span class="ell" title="${esc(k.name)}">${esc(k.name)}</span><span class="la-bar"><i style="width:${((100 * k.n) / max).toFixed(0)}%"></i></span>
          <span class="num">${fmtNum(k.n)}</span><span class="num muted">${fmtBytes(k.bytes)}</span></div>`).join("")}
      </div>
    </div>
    <h3>С кем обменивалось</h3>
    <div class="table-wrap"><table class="lanpk"><thead><tr><th>Собеседник</th><th class="num">От устройства</th><th class="num">К устройству</th><th class="num">Объём</th></tr></thead>
      <tbody>${a.peers.map((p) => `<tr><td>${esc(p.name)}</td><td class="num">${fmtNum(p.from)}</td><td class="num">${fmtNum(p.to)}</td><td class="num">${fmtBytes(p.bytes)}</td></tr>`).join("")}</tbody></table></div>
    ${laFlowsHTML(flows, d)}`;
}

// Адресаты устройства известны, только если трафик устройства смотрели.
function laFlowsHTML(flows, d) {
  if (!flows.length) {
    return d.isRouter ? "" : `<p class="muted small">Что устройство шлёт в интернет, отсюда не видно. Чтобы узнать, включите «Смотреть трафик этого устройства» в его окне.</p>`;
  }
  const top = laTopFlows(flows);
  return `<h3>Куда ходило устройство за неделю</h3>
    <p class="muted small">Собрано, пока вы смотрели трафик устройства. Показано: ${top.length} из ${flows.length}.</p>
    ${laFlowsTable(top)}`;
}

// Нужны и окну программы (app-traffic.js).
function laTopFlows(flows) {
  const order = ["suspicious", "standard", "normal"];
  return [...flows].sort((x, y) => order.indexOf(x.label) - order.indexOf(y.label) || y.rx + y.tx - x.rx - x.tx).slice(0, 15);
}

function laFlowsTable(flows) {
  return `<div class="table-wrap"><table class="lanpk"><thead><tr><th>Адресат</th><th>Порт</th><th class="num">Объём</th><th>Оценка</th></tr></thead>
      <tbody>${flows.map((f) => `<tr><td class="la-host">${brandTag(f.brand, f.brandBy)} <span translate="no">${esc(f.host || f.addr)}</span></td><td class="mono">${esc(f.port)}</td><td class="num">${fmtBytes(f.rx + f.tx)}</td>
        <td class="wrap">${levelTag(AN_LABEL[f.label]?.c || "", AN_LABEL[f.label]?.t || f.label)} ${grWhy(f.reasons || [])}</td></tr>`).join("")}</tbody></table></div>`;
}

function laGraphHTML(a, title, pickedId) {
  const g = layoutGraph(a.list.map((p) => ({ path: laPath(p, title), weight: 1, label: p.label })));
  const picked = g.cols.flat().find((n) => n.id === pickedId);
  const mine = picked ? [...picked.flows].map((i) => a.list[i]) : [];
  return `<h3>Граф пакетов</h3>
    <p class="muted small gr-info" aria-live="polite">${picked
      ? `<b class="gr-name">${esc(picked.name)}</b> · пакетов: ${fmtNum(mine.length)} · ${fmtBytes(mine.reduce((s, p) => s + p.size, 0))}`
      : "Нажмите на узел, чтобы увидеть только его пакеты. Толщина линии показывает число пакетов, цвет: жёлтый требует внимания, красный подозрительный."}</p>
    ${drawGraph(g, LA_COLS, pickedId, (n) => `${n.name} · пакетов: ${fmtNum(n.bytes)}`)}
    ${picked ? `<div class="la-picked">${lanPacketsTable(mine)}</div>` : ""}`;
}

async function openLanAnalysis(ip) {
  const d = devByIP(ip);
  if (!d) return;
  const title = devTitle(d);
  const body = openModal("Анализ пакетов · " + devModalTitle(d), `<div class="pk-head">
      <button class="btn2" data-la="back">← К устройству</button><button class="btn2" data-la="reload">Обновить</button></div>
    <div id="laVerdict"><div class="empty">Собираю пакеты…</div></div><div id="laGraph"></div><div id="laStats"></div>`, true);
  const [verdict, graph, stats] = ["#laVerdict", "#laGraph", "#laStats"].map((s) => body.querySelector(s));
  let a = null, picked = "";
  const draw = () => { graph.innerHTML = a.list.length ? laGraphHTML(a, title, picked) : ""; };

  // Картинка сама не обновляется: иначе она менялась бы, пока её изучают.
  const load = async () => {
    const reload = body.querySelector('[data-la="reload"]');
    reload.disabled = true;
    try {
      const now = devByIP(ip) || d;
      const [res, flows] = await Promise.all([
        getJSON("api/lan/packets?ip=" + encodeURIComponent(ip)),
        now.mac && !now.isRouter ? getJSON("api/analysis?range=week&device=" + encodeURIComponent(now.mac)).then((r) => r.flows || []).catch(() => []) : [],
      ]);
      if (!body.isConnected) return;
      a = laAnalyze(res.packets, now, flows);
      picked = "";
      const seen = a.list.length
        ? `<p class="muted small">Разобрано пакетов: ${fmtNum(a.total.n)}. Это последние пакеты, которые агент держит в памяти. Mac видит только то, что устройство шлёт ему и всем в сети.</p>`
        : `<div class="empty">Пакетов пока не было</div>`;
      verdict.innerHTML = laVerdictHTML(a.list.length || a.findings.length ? a.level : "", seen, a.findings);
      stats.innerHTML = a.list.length ? laStatsHTML(a, now, flows) : laFlowsHTML(flows, now);
      draw();
    } catch (e) {
      if (body.isConnected) verdict.innerHTML = `<div class="banner inline err">${esc(e.message)}</div>`;
    }
    reload.disabled = false;
  };

  body.addEventListener("click", (e) => {
    const act = e.target.closest("[data-la]")?.dataset.la;
    if (act === "back") { deviceModal(devByIP(ip) || d); return; }
    if (act === "reload") { load(); return; }
    const id = e.target.closest("[data-gr]")?.dataset.gr;
    if (id === undefined) return;
    const at = graph.querySelector(".gr-scroll").scrollLeft;
    picked = picked === id ? "" : id;
    draw();
    graph.querySelector(".gr-scroll").scrollLeft = at;
    [...graph.querySelectorAll("[data-gr]")].find((x) => x.dataset.gr === id)?.focus({ preventScroll: true });
  });
  await load();
}

document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-pk-analyze]");
  if (b) openLanAnalysis(b.dataset.pkAnalyze);
});
