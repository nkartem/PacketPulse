"use strict";
// Окно программы на вкладке «История»: её пакеты, анализ с выводами и граф.
// История хранит только объёмы, а журнал только соединения, поэтому сами
// пакеты берутся из памяти агента (api/app/packets), и за прошлое их нет.
// Расчёт (ap* до раздела «окно») не трогает страницу: test/app-traffic.test.js.

const AP_ROWS = 200;        // строк в таблице за один раз
const AP_EPHEMERAL = 49152; // отсюда macOS берёт порты для исходящих соединений
const AP_MANY_SILENT = 10;  // столько адресов без ответа уже похоже на перебор
const AP_PERIOD = { hour: "за час", day: "за день", week: "за неделю" };

// apPackets соединяет пакеты с их соединениями и ставит оценку адресата.
function apPackets(res, flows) {
  const rate = new Map(flows.map((f) => [f.addr + " " + f.port, f.label]));
  const conns = res.conns.map((c) => {
    const lport = Number(c.localPort), rport = Number(c.remotePort), l4 = c.proto.toUpperCase();
    return {
      ...c, l4, port: rport >= AP_EPHEMERAL && lport < AP_EPHEMERAL ? lport : rport,
      peer: c.site || c.host || c.remoteAddr, kind: c.service || "Другой " + l4,
      label: rate.get(c.remoteAddr + " " + c.remotePort) || "",
    };
  });
  return { conns, list: res.packets.map((p) => ({ ...p, at: Date.parse(p.time), c: conns[p.conn] })) };
}

const apSum = (ps) => ({ n: ps.length, bytes: ps.reduce((s, p) => s + p.size, 0) });

// apAnalyze: что видно по соединениям за период (flows) и по пакетам в памяти.
function apAnalyze({ conns, list }, flows) {
  const findings = [];
  const add = (level, title, text) => findings.push({ level, title, text });
  const bytes = (f) => f.rx + f.tx;
  const rx = flows.reduce((s, f) => s + f.rx, 0), tx = flows.reduce((s, f) => s + f.tx, 0);

  const count = (label) => flows.filter((f) => f.label === label).length;
  if (count("suspicious")) add("bad", `Подозрительные адресаты программы: ${count("suspicious")}`, "Причины указаны в таблице адресатов ниже.");
  for (const [port, name] of [["23", "Telnet"], ["21", "FTP"]]) {
    if (flows.some((f) => f.port === port && bytes(f))) add("warn", `Данные идут без шифрования: ${name}`, "Пароль в таком соединении виден всем, кто слушает сеть.");
  }

  // Ответа нет, если агент видел просьбу открыть соединение, но ни одного пакета назад.
  const asked = new Set(list.filter((p) => p.dir === "out" && p.flags?.includes("SYN") && !p.flags.includes("ACK")).map((p) => p.c));
  const silent = new Set([...asked].filter((c) => !c.seenIn).map((c) => c.remoteAddr + " " + c.remotePort)).size;
  if (silent) {
    add(silent >= AP_MANY_SILENT ? "warn" : "info", `Адресаты не ответили: ${silent}`, silent >= AP_MANY_SILENT
      ? "Программа просила открыть соединение, но ответа не было. Когда таких адресов много, это похоже на поиск устройств или открытых портов."
      : "Программа просила открыть соединение, но ответа не было. Сервер выключен, адрес закрыт брандмауэром или ответ ещё не пришёл.");
  }
  const came = new Set(list.filter((p) => p.dir === "in" && p.flags?.includes("SYN") && !p.flags.includes("ACK")).map((p) => p.c));
  if ([...came].some((c) => c.scope === "internet")) add("warn", "К программе подключались из интернета", "Проверьте, должна ли она принимать подключения. Для торрентов и игр это обычно.");
  else if (came.size) add("info", "К программе подключались из локальной сети", "Она принимает подключения от других устройств.");

  if (count("standard")) add("info", `Адресаты, которые требуют внимания: ${count("standard")}`, "Часто это просто новый адрес. Причины указаны в таблице адресатов ниже.");
  if (flows.some((f) => f.port === "80" && bytes(f))) add("info", "Есть обмен по HTTP без шифрования", "Содержимое таких страниц и запросов видно всем, кто слушает сеть.");
  if (tx > 10 * 1024 * 1024 && tx > 3 * rx) add("info", "Программа больше отправляет, чем получает", "Так бывает при резервном копировании, отправке файлов и видеозвонках. Проверьте, знаете ли вы, что она отправляет.");
  const resets = list.filter((p) => p.dir === "in" && p.flags?.includes("RST")).length;
  if (resets >= 5) add("info", `Серверы резко разрывали соединения: ${resets}`, "Обычно сервер так закрывает ненужное соединение. Если программа при этом плохо работает, дело может быть в сервере или в сети.");

  // Одно и то же имя бывает у многих адресов: складываем их.
  const peers = new Map();
  for (const f of flows) peers.set(f.host || f.addr, (peers.get(f.host || f.addr) || 0) + bytes(f));
  const top = [...peers].sort((a, b) => b[1] - a[1])[0];
  if (top && top[1]) add("info", `Главный адресат: ${top[0]}`, `На него приходится ${Math.round((100 * top[1]) / (rx + tx))}% объёма соединений.`);

  const kinds = new Map();
  for (const p of list) {
    const k = kinds.get(p.c.kind) || { name: p.c.kind, n: 0, bytes: 0 };
    k.n++;
    k.bytes += p.size;
    kinds.set(p.c.kind, k);
  }
  return {
    findings, level: ["bad", "warn"].find((l) => findings.some((f) => f.level === l)) || "ok",
    in: apSum(list.filter((p) => p.dir === "in")), out: apSum(list.filter((p) => p.dir === "out")),
    kinds: [...kinds.values()].sort((a, b) => b.n - a.n), conns: conns.length, peers: peers.size,
  };
}

// apLinks складывает пакеты с одинаковым путём на графе. Подозрительные и
// самые частые впереди: иначе их не было бы на картинке.
function apLinks(list, app) {
  const m = new Map();
  for (const p of list) {
    const path = [[0, app], [1, p.c.kind, !p.c.service], [2, `${p.c.l4} ${p.c.port}`], [3, p.c.peer]];
    const id = path.map((x) => x[1]).join("\n");
    if (!m.has(id)) m.set(id, { path, weight: 0, label: "", packets: [] });
    const l = m.get(id);
    l.weight++;
    l.packets.push(p);
    if (p.c.label === "suspicious" || (p.c.label === "standard" && !l.label)) l.label = p.c.label;
  }
  const bad = (l) => l.label === "suspicious";
  return [...m.values()].sort((a, b) => bad(b) - bad(a) || b.weight - a.weight);
}

// ---------- окно ----------

function apTableHTML(list, max) {
  return `<div class="table-wrap"><table class="lanpk"><thead><tr><th>Время</th><th>Направление</th><th>С кем</th><th>Протокол</th><th class="num">Размер</th><th>Что это</th></tr></thead>
    <tbody>${list.slice(0, max).map((p) => {
      const c = p.c, addr = (c.remoteAddr.includes(":") ? `[${c.remoteAddr}]` : c.remoteAddr) + ":" + c.remotePort;
      return `<tr><td class="mono">${clock(p.time)}</td><td class="${p.dir === "in" ? "rx" : "tx"}">${p.dir === "in" ? "↓ принят" : "↑ отправлен"}</td>
        <td class="la-host">${brandTag(c.brand, c.brandBy)} ${c.peer === c.remoteAddr ? "" : `<span translate="no">${esc(c.peer)}</span> `}<span class="mono muted small">${esc(addr)}</span></td>
        <td><span class="kind">${esc(c.kind)}</span> <span class="muted small">${c.l4}</span></td><td class="num">${fmtBytes(p.size)}</td><td class="wrap">${esc(p.summary)}</td></tr>`;
    }).join("")}</tbody></table></div>
    ${list.length > max ? `<button class="btn2 more" data-ap-more>Показать ещё</button>` : ""}`;
}

// Почему пакетов нет. Пусто: захват идёт.
function apNoCaptureHTML(d) {
  if (d.packetsError) return `<div class="banner inline err">${esc(d.packetsError)}</div>`;
  const r = d.res;
  if (!r.supported) return `<div class="banner inline">${esc(r.error)}</div>`;
  if (r.enabled) return "";
  return `<div class="banner inline"><b>Чтобы видеть каждый пакет, агенту нужны права администратора.</b><br>
    Остановите агента (Ctrl+C) и запустите так:<pre>make agent-sudo</pre>
    Анализ и граф за выбранный период работают и без этого: они построены по журналу соединений.
    ${r.error ? `<div class="small muted">Ошибка: ${esc(r.error)}</div>` : ""}</div>`;
}

function apPacketsHTML(d, v) {
  const off = apNoCaptureHTML(d);
  const note = `<p class="muted small">История хранит только объёмы, поэтому пакетов за прошедшее время в ней нет. Здесь последние пакеты, которые агент держит в памяти: до 200 на соединение и только с момента его запуска.</p>`;
  if (off) return off + note;
  const seen = (k) => d.conns.reduce((s, c) => s + c[k], 0);
  const list = v.dir ? d.list.filter((p) => p.dir === v.dir) : d.list;
  const btn = (k, text) => `<button data-ap-dir="${k}" class="${v.dir === k ? "active" : ""}" aria-pressed="${v.dir === k}">${text}</button>`;
  return `${note}
    <p class="muted small">Захват идёт с ${clock(d.res.since)}. По соединениям, которые ещё в памяти: принято пакетов ${fmtNum(seen("seenIn"))}, отправлено ${fmtNum(seen("seenOut"))}. Показаны последние: ${fmtNum(d.list.length)}.${d.res.unknown
      ? ` Ещё у ${fmtNum(d.res.unknown)} пакетов программа не определена: соединение закрылось слишком быстро или порт общий у нескольких программ.` : ""}</p>
    <div class="ap-bar"><div class="tabs seg">${btn("", "Все")}${btn("in", "↓ Принятые")}${btn("out", "↑ Отправленные")}</div></div>
    ${list.length ? apTableHTML(list, v.rows) : `<div class="panel empty">Таких пакетов в памяти нет. Воспользуйтесь программой и нажмите «Обновить».</div>`}`;
}

function apAnalysisHTML(d, range) {
  const a = d.a, period = AP_PERIOD[range], sum = d.hist?.apps[0];
  const tile = (label, value, more, cls = "") => `<div><div class="label">${label}</div><div class="value ${cls}">${value}</div><div class="muted small">${more}</div></div>`;
  const max = a.kinds[0]?.n || 1;
  const top = laTopFlows(d.flows);
  const known = d.flows.length || d.list.length;
  return `${d.flowsError ? `<div class="banner inline err">${esc(d.flowsError)}</div>` : ""}
    ${laVerdictHTML(known ? a.level : "", `<p class="muted small">Это подсказки, а не приговор. Они построены по журналу соединений ${period}${d.list.length ? " и по пакетам в памяти" : ""}. Содержимое зашифрованных соединений не видно.</p>`, a.findings)}
    <h3>Трафик ${period}</h3>
    <div class="panel">${sum ? `<div class="dev-stats">${tile("Принято", fmtBytes(sum.rx), "", "rx")}${tile("Отправлено", fmtBytes(sum.tx), "", "tx")}${tile("Адресатов", fmtNum(a.peers), "")}</div>
      <div class="legend" style="margin-top:12px"><span><i class="k-rx"></i>Принято</span><span><i class="k-tx"></i>Отправлено</span></div><div id="apChart"></div>` : `<div class="empty">За это время трафика не было</div>`}</div>
    ${d.list.length ? `<h3>Пакеты в памяти</h3>
    <div class="grid2"><div class="panel"><div class="dev-stats">${tile("Принятые", fmtNum(a.in.n), fmtBytes(a.in.bytes), "rx")}${tile("Отправленные", fmtNum(a.out.n), fmtBytes(a.out.bytes), "tx")}${tile("Соединений", fmtNum(a.conns), "")}</div></div>
      <div class="panel"><div class="label muted small">Какие пакеты</div>${a.kinds.slice(0, 8).map((k) => `<div class="la-kind"><span class="ell">${esc(k.name)}</span><span class="la-bar"><i style="width:${((100 * k.n) / max).toFixed(0)}%"></i></span>
        <span class="num">${fmtNum(k.n)}</span><span class="num muted">${fmtBytes(k.bytes)}</span></div>`).join("")}</div></div>` : ""}
    ${top.length ? `<h3>Адресаты ${period}</h3>
    <p class="muted small">Показано: ${top.length} из ${d.flows.length}. Соединение считается целиком, даже если началось раньше, поэтому сумма может не совпасть с трафиком за период.</p>${laFlowsTable(top)}` : ""}`;
}

function apGraphHTML(d, v, app, range) {
  const bar = `<div class="ap-bar"><div class="tabs seg">${[["packets", "Пакеты в памяти"], ["period", "Соединения " + AP_PERIOD[range]]].map(([k, t]) =>
    `<button data-ap-graph="${k}" class="${v.graph === k ? "active" : ""}" aria-pressed="${v.graph === k}">${t}</button>`).join("")}</div></div>`;
  const packets = v.graph === "packets";
  const all = packets ? apLinks(d.list, app) : d.flows;
  if (!all.length) return bar + (packets ? apNoCaptureHTML(d) || `<div class="panel empty">Пакетов этой программы в памяти нет.</div>` : `<div class="panel empty">За это время соединений не было.</div>`);
  const items = all.slice(0, GR_MAX); // подозрительные уже впереди
  const g = packets ? layoutGraph(items, [3]) : graphData(items);
  const picked = g.cols.flat().find((n) => n.id === v.node);
  const mine = packets && picked ? [...picked.flows].flatMap((i) => items[i].packets).sort((a, b) => b.at - a.at) : [];
  const info = !picked ? `Нажмите на узел, чтобы увидеть только его связи. Толщина линии показывает ${packets ? "число пакетов" : "объём"}, цвет: жёлтый требует внимания, красный подозрительный.`
    : packets ? `<b class="gr-name">${esc(picked.name)}</b> · пакетов: ${fmtNum(mine.length)} · ${fmtBytes(apSum(mine).bytes)}` : pickedHTML(picked, items);
  return `${bar}<p class="muted small gr-info" aria-live="polite">${info}</p>
    ${drawGraph(g, packets ? ["Программа", "Что за пакеты", "Порт", "С кем"] : GR_COLS.map(([, t]) => t), v.node, (n) => `${n.name} · ${packets ? "пакетов: " + fmtNum(n.bytes) : fmtBytes(n.bytes)}`)}
    ${all.length > items.length ? `<p class="muted small">На картинке подозрительные и самые крупные связи: ${items.length} из ${fmtNum(all.length)}.</p>` : ""}
    ${mine.length ? `<div class="la-picked">${apTableHTML(mine, v.rows)}</div>` : ""}`;
}

async function openAppTraffic(app, range) {
  const body = openModal(app, `<div class="pk-head"><div class="tabs seg"><button data-ap-view="packets">Пакеты</button><button data-ap-view="analysis">Анализ</button><button data-ap-view="graph">Граф</button></div>
      <button class="btn2" data-ap-reload>Обновить</button></div><div id="apBox"></div>`, true);
  const box = body.querySelector("#apBox"), reload = body.querySelector("[data-ap-reload]");
  const v = { view: "packets", dir: "", rows: AP_ROWS, graph: "", node: "" };
  let d = null;
  const draw = () => {
    body.querySelectorAll("[data-ap-view]").forEach((b) => {
      b.classList.toggle("active", b.dataset.apView === v.view);
      b.setAttribute("aria-pressed", b.dataset.apView === v.view);
    });
    if (!d) { box.innerHTML = `<div class="empty">Собираю трафик…</div>`; return; }
    box.innerHTML = v.view === "packets" ? apPacketsHTML(d, v) : v.view === "graph" ? apGraphHTML(d, v, app, range) : apAnalysisHTML(d, range);
    const chart = box.querySelector("#apChart");
    if (chart) chart.innerHTML = chartSVG(d.hist.buckets, Math.max(320, chart.clientWidth));
  };
  // Окно само не обновляется: иначе список менялся бы, пока его изучают.
  const load = async () => {
    reload.disabled = true;
    d = null;
    draw();
    const q = "app=" + encodeURIComponent(app);
    const none = { supported: true, enabled: false, conns: [], packets: [] };
    // Страница новее агента: он ещё не знает этого запроса.
    const why = (e) => e.message === "Not Found" ? "Агент запущен старой версии и пакеты программ не показывает. Перезапустите его: make agent-sudo" : e.message;
    let packetsError = "", flowsError = "";
    const [res, an, hist] = await Promise.all([
      getJSON("api/app/packets?" + q).catch((e) => { packetsError = why(e); return none; }),
      getJSON(`api/analysis?range=${range}&${q}`).catch((e) => { flowsError = e.message; return { flows: [] }; }),
      getJSON(`api/history?range=${range}&${q}`).catch(() => null),
    ]);
    if (!body.isConnected) return;
    // Старый агент не знает параметра app и отдаёт все программы сразу.
    const flows = an.flows.filter((f) => f.app === app);
    const own = hist?.apps.length === 1 && hist.apps[0].app === app ? hist : null;
    const ps = apPackets(res, flows);
    d = { res, flows, hist: own, packetsError, flowsError, ...ps, a: apAnalyze(ps, flows) };
    v.rows = AP_ROWS;
    v.node = "";
    v.graph ||= d.list.length ? "packets" : "period";
    draw();
    reload.disabled = false;
  };

  body.addEventListener("click", (e) => {
    const ip = e.target.closest("a.ip");
    if (ip) { e.preventDefault(); showIP(ip.dataset.ip); return; }
    const b = e.target.closest("button");
    if (!b) return;
    const { apView, apDir, apGraph, apReload, apMore, gr: id } = b.dataset;
    if (apReload !== undefined) { load(); return; }
    if (!d) { if (apView) { v.view = apView; draw(); } return; }
    const keep = id !== undefined ? box.querySelector(".gr-scroll").scrollLeft : 0;
    if (apMore !== undefined) v.rows += AP_ROWS;
    else {
      v.rows = AP_ROWS;
      if (apView) { v.view = apView; v.node = ""; }
      else if (apDir !== undefined) v.dir = apDir;
      else if (apGraph) { v.graph = apGraph; v.node = ""; }
      else if (id !== undefined) v.node = v.node === id ? "" : id;
      else return;
    }
    const listTop = box.querySelector(".la-picked")?.scrollTop;
    draw();
    if (apMore !== undefined && listTop) box.querySelector(".la-picked").scrollTop = listTop;
    // Кнопки перерисованы: возвращаем фокус на ту же.
    const same = [...box.querySelectorAll("button")].find((x) => id !== undefined ? x.dataset.gr === id
      : apDir !== undefined ? x.dataset.apDir === apDir : apGraph ? x.dataset.apGraph === apGraph : apMore !== undefined && x.dataset.apMore !== undefined);
    same?.focus({ preventScroll: true });
    if (id !== undefined) box.querySelector(".gr-scroll").scrollLeft = keep;
  });
  await load();
}
