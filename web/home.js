"use strict";
// Главный экран: всё ли в порядке и что сделать. Своих проверок не запускает,
// а собирает готовые выводы агента: связь, события, устройства, Wi-Fi, фаервол.
// homeReport не трогает страницу: её проверяет test/home.test.js.

const HOME_DAYS = 7;      // за сколько дней показываем события
const HOME_ROWS = 3;      // событий одного вида в карточке
const HOME_FAST = 10000;  // связь и события
const HOME_SLOW = 60000;  // проверки устройств и телефон
const HOME_FW = 300000;   // Wi-Fi и фаервол: агенту нужно запустить несколько программ

const home = { events: null, devices: {}, fixes: null, wifi: null, fw: null, phone: null, errors: {}, at: {}, showHidden: false };

// События, с которыми стоит разобраться. Остальное (звонки, запись, смена сети)
// видно в журнале.
const HOME_EVENTS = {
  blocked: ["bad", "Проверьте, чьё это устройство. Чтобы не пускать его, смените пароль Wi-Fi или заблокируйте устройство в роутере."],
  suspicious: ["bad", "Нажмите на событие: там видно, что произошло и что проверить. Если это ваше действие, нажмите «Разобрался»."],
  vuln: ["bad", "Обновите прошивку устройства. Если обновления нет, отключите его от интернета."],
  port: ["warn", "Если вы ничего не включали на этом устройстве, нажмите на событие: там сказано, что это за порт."],
  upload: ["warn", "Проверьте, знаете ли вы, что отправляла эта программа: резервная копия, фото, видео."],
  autostart: ["warn", "Если вы недавно ничего не устанавливали, нажмите на событие и проверьте, что это за программа."],
  device: ["warn", "Знакомое отметьте доверенным. Если не знаете, чьё оно, смените пароль Wi-Fi."],
};

const HOME_LINK = {
  wifi: "Подойдите ближе к роутеру или перезагрузите его. Если Mac подключён кабелем, проверьте кабель.",
  provider: "Перезагрузите роутер. Если не помогло, позвоните провайдеру: ваша домашняя сеть работает.",
  down: "Проверьте, включён ли Wi-Fi на Mac и горят ли лампочки на роутере. Затем перезагрузите роутер.",
  unknown: "Перезагрузите роутер. Если не помогло, позвоните провайдеру.",
};

// homeKey: короткий ключ карточки. Изменилось содержимое, изменится и ключ,
// и скрытая раньше карточка появится снова.
function homeKey(name, parts) {
  let h = 0;
  for (const c of parts.slice().sort().join("\n")) h = (h * 31 + c.codePointAt(0)) | 0;
  return `${name}:${(h >>> 0).toString(36)}`;
}

// homeReport собирает итог. d: всё, что известно; чего нет (null), то и
// называем непроверенным: «в порядке» говорим только о том, что проверили.
function homeReport(d, hiddenKeys = []) {
  const todo = [], checks = [];
  const add = (level, key, title, text, act) => todo.push({ level, key, title, text, ...act });
  const check = (name, tab, level, text) => checks.push({ name, tab, level, text });

  // Связь
  const level = d.quality?.verdict.level;
  if (!level || level === "wait") check("Интернет", "quality", d.errors.quality ? "none" : "wait", d.errors.quality ? "не удалось проверить" : "проверяю…");
  else if (level === "good") check("Интернет", "quality", "ok", "работает хорошо");
  else {
    const bad = level === "down";
    check("Интернет", "quality", bad ? "bad" : "warn", bad ? "нет связи" : "работает плохо");
    add(bad ? "bad" : "warn", "", bad ? "Нет связи" : "Интернет работает плохо", d.quality.verdict.text, { advice: HOME_LINK[level], go: "quality", label: "Посмотреть связь" });
  }

  // События: одна карточка на вид
  if (!d.events) check("События", "events", d.errors.events ? "none" : "wait", d.errors.events ? "не удалось проверить" : "проверяю…");
  else {
    let count = 0, worst = "ok";
    for (const [kind, [lvl, advice]] of Object.entries(HOME_EVENTS)) {
      const rows = d.events.filter((e) => e.kind === kind && !e.done && !(kind === "device" && d.devices[e.mac]?.mark));
      if (!rows.length) continue;
      count += rows.length;
      if (worst !== "bad") worst = lvl;
      todo.push({ level: lvl, key: "", title: rows[0].title, events: rows, advice });
    }
    check("События", "events", worst, count ? `разобрать: ${count}` : "новых тревог нет");
  }

  // Устройства в сети
  const fx = d.fixes;
  if (!fx) check("Устройства в сети", "scheme", d.errors.fixes ? "none" : "wait", d.errors.fixes ? "не удалось проверить" : "проверяю…");
  else {
    const urgent = fx.items.filter((f) => f.level === "bad");
    if (urgent.length) {
      add("bad", homeKey("fixes", urgent.map((f) => `${f.ip} ${f.port || ""} ${f.name}`)), "На устройствах есть срочные проблемы",
        `Срочных дел: ${urgent.length}. Это опасные порты и уязвимости.`, { act: "fixes", label: "Что исправить" });
    }
    if (urgent.length) check("Устройства в сети", "scheme", "bad", `срочных дел: ${urgent.length}`);
    else if (!fx.devices) check("Устройства в сети", "scheme", "none", "других устройств не видно");
    else if (fx.checked < fx.devices) check("Устройства в сети", "scheme", "none", `проверено ${fx.checked} из ${fx.devices}`);
    else check("Устройства в сети", "scheme", "ok", "срочных проблем нет");
  }

  // Wi-Fi
  const w = d.wifi;
  if (!w) check("Wi-Fi", "wifi", d.errors.wifi ? "none" : "wait", d.errors.wifi ? "не удалось проверить" : "проверяю…");
  else if (!w.supported) check("Wi-Fi", "wifi", "none", "нет данных");
  else if (!w.connected || !w.check) check("Wi-Fi", "wifi", "off", "не подключён");
  else {
    const items = (w.check.items || []).filter((i) => i.level === "bad" || i.level === "warn")
      .concat((w.check.twins || []).filter((t) => t.level === "bad" || t.level === "warn").map((t) => ({ level: t.level, title: "Сеть-двойник", text: t.reason })));
    for (const i of items) add(i.level, homeKey("wifi", [w.ssid || "", i.title, i.text]), `Wi-Fi: ${i.title}`, i.text, { go: "wifi", label: "Открыть Wi-Fi" });
    const lvl = items.some((i) => i.level === "bad") ? "bad" : items.length ? "warn" : (w.check.items || []).some((i) => i.level === "ok") ? "ok" : "none";
    check("Wi-Fi", "wifi", lvl, { bad: "сеть защищена плохо", warn: "есть замечания", ok: "сеть защищена", none: "защиту узнать не удалось" }[lvl]);
  }

  // Фаервол
  const fw = d.fw;
  if (!fw) check("Фаервол", "firewall", d.errors.fw ? "none" : "wait", d.errors.fw ? "не удалось проверить" : "проверяю…");
  else if (fw.supported === false || !fw.rawState) check("Фаервол", "firewall", "none", "нет данных");
  else if (fw.enabled) check("Фаервол", "firewall", "ok", "включён");
  else if (fw.managed) check("Фаервол", "firewall", "off", "управляет организация");
  else {
    check("Фаервол", "firewall", "warn", "выключен");
    add("warn", "firewall-off", "Брандмауэр macOS выключен", "Любая программа может принимать подключения из сети.",
      { advice: "Включите его: Системные настройки → Сеть → Брандмауэр.", go: "firewall", label: "Подробнее" });
  }

  const order = { bad: 0, warn: 1 };
  todo.sort((a, b) => order[a.level] - order[b.level]);
  const shown = todo.filter((t) => !t.key || !hiddenKeys.includes(t.key));
  const hiddenTodo = todo.filter((t) => t.key && hiddenKeys.includes(t.key));

  let state = "good", title = "Всё в порядке", text = "Делать ничего не нужно.";
  if (d.offline) [state, title, text] = ["bad", "Нет связи с агентом", "Запустите агента: на Mac make agent-sudo, на Linux make up и откройте ссылку, которую он напечатает. Пока он не работает, сеть никто не проверяет."];
  else if (shown.some((t) => t.level === "bad")) [state, title, text] = ["bad", "Нужно ваше внимание", "Начните с верхнего пункта."];
  else if (shown.length) [state, title, text] = ["warn", "Есть что проверить", "Ничего срочного, но взгляните на список."];
  else if (checks.some((c) => c.level === "wait")) [state, title, text] = ["wait", "Проверяю…", "Собираю результаты проверок."];
  else if (hiddenTodo.length) [state, title, text] = ["good", "Нового ничего нет", "Есть пункты, которые вы скрыли."];
  else if (checks.some((c) => c.level === "none")) [state, title, text] = ["good", "Проблем не видно", "Но проверить удалось не всё: смотрите список ниже."];
  return { state, title, text, todo: d.offline ? [] : shown, hidden: d.offline ? [] : hiddenTodo, checks: d.offline ? [] : checks };
}

// ---------- загрузка ----------

let homeTimer = null;
async function pollHome() {
  clearTimeout(homeTimer);
  if (state.tab !== "home") return;
  const load = async (key, every, url, put) => {
    if (Date.now() - (home.at[key] || 0) < every) return;
    home.at[key] = Date.now();
    try {
      put(await getJSON(url));
      delete home.errors[key];
    } catch (e) {
      home.errors[key] = agentError(e);
    }
    if (state.tab === "home") renderHome();
  };
  await Promise.all([
    load("quality", HOME_FAST - 1000, "api/quality?range=hour", (d) => { state.quality = d; }),
    load("events", HOME_FAST - 1000, `api/events/log?days=${HOME_DAYS}`, (d) => { home.events = d.events; home.devices = d.devices; }),
    load("fixes", HOME_SLOW, "api/lan/fixes", (d) => { home.fixes = d; }),
    load("wifi", HOME_FW, "api/wifi", (d) => {
      if (d.updatedAt?.startsWith("0001")) home.at.wifi = 0; // агент только запустился и ещё читает Wi-Fi: спросим снова
      else home.wifi = d;
    }),
    load("fw", HOME_FW, "api/firewall", (d) => { home.fw = d; }),
    load("phone", HOME_SLOW, "api/phone", (d) => { home.phone = d; }),
  ]);
  clearTimeout(homeTimer);
  homeTimer = setTimeout(pollHome, HOME_FAST);
}

// ---------- показ ----------

const HOME_MARK = { good: "✓", ok: "✓", warn: "!", bad: "!", wait: "…", none: "?", off: "–" };
const homeHidden = () => { try { return JSON.parse(localStorage.getItem("ppHomeHidden")) || []; } catch { return []; } };

function homeEvent(e) {
  const d = home.devices[e.mac] || {};
  const known = d.name && !e.text.includes(d.name) ? `<span translate="no">${esc(d.name)}</span> · ` : "";
  const when = new Date(e.time).toLocaleString(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  return `<div class="event" data-ev="${e.id}"><svg viewBox="0 0 20 20" class="ui-ico event-ico e-${esc(e.kind)}" aria-hidden="true">${EVENT_ICON[e.kind] || ""}</svg>
    <div class="ev-text">${known}<button class="ev-open" title="Показать подробности">${esc(e.text || e.title)}</button>
      ${e.kind === "device" && e.mac ? `<div class="ev-ask"><button class="btn2" data-mark="trusted" data-mac="${esc(e.mac)}">Доверять</button><button class="btn2" data-mark="blocked" data-mac="${esc(e.mac)}">Нежелательное</button></div>` : ""}</div>
    <span class="muted small">${esc(when)}</span></div>`;
}

function homeCard(t, i, isHidden) {
  const rows = t.events || [];
  const btns = [
    t.label && `<button class="btn2" ${t.act ? `data-home-act="${t.act}"` : `data-home-go="${t.go}"`}>${t.label}</button>`,
    rows.length > HOME_ROWS && `<button class="btn2" data-home-go="events">Показать все: ${rows.length}</button>`,
    rows.length && `<button class="btn2" data-home-done="${i}">Разобрался</button>`,
    t.key && (isHidden ? `<button class="btn2" data-home-back="${esc(t.key)}">Вернуть</button>` : `<button class="btn2" data-home-hide="${esc(t.key)}">Скрыть</button>`),
  ].filter(Boolean).join("");
  return `<li class="todo ${t.level}"><span class="v-ico" aria-hidden="true">!</span><div>
    <h3>${esc(t.title)}${rows.length > 1 ? ` <span class="muted">· ${rows.length}</span>` : ""}</h3>
    ${t.text ? `<p>${esc(t.text)}</p>` : ""}
    ${rows.length ? `<div class="events">${rows.slice(0, HOME_ROWS).map(homeEvent).join("")}</div>` : ""}
    ${t.advice ? `<p><b>Что сделать.</b> ${esc(t.advice)}</p>` : ""}
    <div class="todo-act">${btns}</div></div></li>`;
}

let homeShown = null; // что сейчас на экране: по нему понимаем нажатия

function renderHome() {
  const r = homeReport({ ...home, quality: state.quality, offline: state.online === false }, homeHidden());
  const net = state.snap?.network?.defaultInterface;
  const def = state.snap?.interfaces.find((i) => i.name === net);
  const phone = home.phone && !home.phone.active;
  const html = `
    <div class="home-top ${r.state}">
      <span class="home-ico" aria-hidden="true">${HOME_MARK[r.state]}</span>
      <div role="status"><h2>${r.title}</h2><p>${r.text}</p></div>
      ${def && r.state !== "bad" ? `<div class="now-rates"><span><i class="k-rx"></i>Принимает<b>${fmtRate(def.rxBps)}</b></span><span><i class="k-tx"></i>Отправляет<b>${fmtRate(def.txBps)}</b></span></div>` : ""}
    </div>
    ${r.todo.length ? `<h2 class="home-h">Что сделать</h2><ul class="todos">${r.todo.map((t, i) => homeCard(t, i)).join("")}</ul>` : ""}
    ${r.checks.length ? `<h2 class="home-h">Что проверено</h2><div class="checks">${r.checks.map((c) => `
      <button class="chk ${c.level}" data-home-go="${c.tab}"><span class="v-ico" aria-hidden="true">${HOME_MARK[c.level]}</span><span><b>${c.name}</b><small>${esc(c.text)}</small></span></button>`).join("")}</div>` : ""}
    ${phone ? `<p class="muted">Уведомления на телефон выключены. <button class="link-btn" data-home-act="phone">Настроить Telegram, Slack или WhatsApp</button></p>` : ""}
    ${r.hidden.length ? `<p class="muted">Скрыто пунктов: ${r.hidden.length}. <button class="link-btn" data-home-act="hidden">${home.showHidden ? "Свернуть" : "Показать"}</button></p>
      ${home.showHidden ? `<ul class="todos">${r.hidden.map((t, i) => homeCard(t, i, true)).join("")}</ul>` : ""}` : ""}`;
  if (setHTML($("home"), html)) homeShown = r;
}

function homeHide(key, on) {
  const keys = homeHidden().filter((k) => k !== key);
  if (on) keys.push(key);
  localStorage.setItem("ppHomeHidden", JSON.stringify(keys.slice(-100)));
  renderHome();
}

async function homeDone(t, btn) {
  btn.disabled = true;
  try {
    const ids = t.events.map((e) => e.id);
    for (let i = 0; i < ids.length; i += 200) await postJSON("api/events/done", { ids: ids.slice(i, i + 200) });
    for (const e of t.events) e.done = true;
    renderHome();
  } catch (e) {
    btn.disabled = false;
    alert(tr(agentError(e)));
  }
}

// Список «Что исправить» называет устройства по именам: берём их у агента.
async function homeFixes() {
  if (!state.lan) state.lan = await getJSON("api/lan").catch(() => null);
  openFixes();
}

$("home").addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  const d = b.dataset;
  if (d.homeGo) setTab(d.homeGo);
  else if (d.homeDone) homeDone(homeShown.todo[+d.homeDone], b);
  else if (d.homeHide) homeHide(d.homeHide, true);
  else if (d.homeBack) homeHide(d.homeBack, false);
  else if (d.homeAct === "fixes") homeFixes();
  else if (d.homeAct === "phone") openSettings("setPhone");
  else if (d.homeAct === "hidden") { home.showHidden = !home.showHidden; renderHome(); }
});
