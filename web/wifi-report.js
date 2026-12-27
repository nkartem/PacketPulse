"use strict";
// Вкладка «Wi-Fi»: общая оценка безопасности сети, проверка её пароля и отчёт.
// Сколько баллов снимает каждый пункт, решает агент (internal/collector/wificheck.go),
// страница складывает их и добавляет пароль, который агенту не передаётся.
// wifiScore, wifiPwItem и wifiReport не трогают страницу: их проверяет test/wifi-report.test.js.

const WIFI_MARK = { ok: ["✓", "хорошо"], info: ["i", "к сведению"], warn: ["!", "внимание"], bad: ["✕", "опасно"] };
const WIFI_TWIN_COST = { bad: 45, warn: 16 };
const WIFI_PW_COST = { bad: 45, warn: 16, ok: 0 };
const WIFI_RISK = { ok: "Низкий риск", warn: "Средний риск", bad: "Высокий риск", "": "Оценить не удалось" };
const WIFI_GOOD = 85; // с этого балла риск низкий
// Чего с Mac не видно: в баллы не входит.
const WIFI_MANUAL = [
  "Обновите прошивку роутера и включите автообновление, если оно есть.",
  "Смените заводской пароль для входа в настройки роутера.",
  "Гостей и умные устройства подключайте к отдельной гостевой сети.",
];
const WIFI_PW_MIN = 8; // короче пароль WPA не бывает

// Вход в Wi-Fi проверяют медленнее, чем быстрые хеши: одна видеокарта пробует
// 2–3,5 млн паролей WPA2 в секунду (hashcat, режим 22000), 30–40 карт около 100 млн.
const WIFI_PW_RATE = 1e8;
const wifiPwBits = (bits) => bits + Math.log2(PW_RATE / WIFI_PW_RATE);

// Имени сети может не быть: тогда сеть узнаём по роутеру и каналу.
const wifiPwKey = (w) => (hidden(w.ssid) ? `? ${w.router} ${w.band} ${w.channel}` : `= ${w.ssid}`);
const wifiPwOf = (w) => (state.wifiPw?.key === wifiPwKey(w) ? state.wifiPw.item : null);

// wifiPwItem превращает оценку пароля в пункт проверки. Сам пароль в него не попадает.
// leaks: сколько раз встретился в утечках или null, если не проверяли.
function wifiPwItem(guess, leaks) {
  const item = (level, text) => ({ title: "Пароль сети", level, text, cost: WIFI_PW_COST[level] });
  if (leaks) return item("bad", "Этот пароль есть в утечках, его пробуют первым. Смените пароль сети.");
  const bits = wifiPwBits(guess.bits), [, level, label] = pwLevel(bits);
  return item(level, [`${label}. Подбор по записанному входу: ${pwTime(bits)}.`,
    level !== "ok" && "Возьмите от 14 знаков или 5 случайных слов.",
    leaks === null && "По базе утечек не проверен."].filter(Boolean).join(" "));
}

// wifiScore: null, если проверки нет или агент старый. score пустой, если не
// известно даже шифрование: тогда ставить оценку нечестно.
function wifiScore(check, pw) {
  if (!check || check.rated === undefined) return null;
  const items = (check.items || []).slice();
  if (check.password) {
    items.push(pw || { level: "info", title: "Пароль сети", text: "Не проверен. Агент его не знает: введите пароль сами, он не покинет эту страницу.", unknown: true });
  }
  // Поддельных точек можно создать сколько угодно, поэтому считаем только худшую.
  const twin = (check.twins || []).filter((t) => WIFI_TWIN_COST[t.level]).sort((a, b) => WIFI_TWIN_COST[b.level] - WIFI_TWIN_COST[a.level])[0];
  if (twin) items.push({ level: twin.level, title: "Сеть-двойник", text: twin.reason, cost: WIFI_TWIN_COST[twin.level] });
  else if (check.noNames || check.learning) {
    items.push({ level: "info", title: "Сеть-двойник", unknown: true, text: check.noNames
      ? "Чтобы искать двойника, нужны имена сетей: запустите помощник PacketPulse Wi-Fi."
      : "Сеть новая: 10 минут агент запоминает её точки, потом сообщит о каждой новой." });
  } else items.push({ level: "ok", title: "Сеть-двойник", text: "Точек с именем вашей сети, похожих на подделку, не видно." });
  const lost = items.filter((i) => i.cost > 0).sort((a, b) => b.cost - a.cost);
  const score = check.rated ? Math.max(0, 100 - lost.reduce((s, i) => s + i.cost, 0)) : null;
  // Высокий риск бывает только из-за опасного: несколько мелочей его не дают.
  const level = score === null ? "" : lost.some((i) => i.level === "bad") ? "bad" : score >= WIFI_GOOD ? "ok" : "warn";
  return { score, level, risk: WIFI_RISK[level], items, lost, unknown: items.filter((i) => i.unknown) };
}

function wifiScorePanel(w) {
  if (!w.check) return "";
  const s = wifiScore(w.check, wifiPwOf(w));
  if (!s) return `<div class="banner inline">Агент старой версии и не считает общую оценку сети. Перезапустите его.</div>`;
  return `<div class="panel wscore">
    <div class="wscore-num"><h3>Оценка безопасности</h3>
      <div><b>${s.score ?? "—"}</b>${s.score === null ? "" : ` <span class="muted">из 100</span>`}</div>
      <span class="tag ${s.level}">${s.risk}</span>
      ${s.score === null ? "" : `<div class="wscore-bar ${s.level}" aria-hidden="true"><span style="width:${s.score}%"></span></div>`}</div>
    <div><h3>Что исправить</h3>
      ${s.lost.length ? `<ol class="wscore-fix">${s.lost.map((i) => `<li><b>${esc(i.title)}</b> <span class="muted small">−${i.cost}</span><div class="small">${esc(i.text)}</div></li>`).join("")}</ol>`
        : `<p class="small">${s.unknown.length ? "В том, что удалось проверить, замечаний нет." : "Замечаний нет."}</p>`}
      ${s.unknown.length ? `<p class="small"><b>Не проверено, поэтому оценка может быть ниже:</b> ${s.unknown.map((i) => `<span>${esc(i.title)}</span>`).join(", ")}.</p>` : ""}
      </div>
    <div class="small"><h3>Чего с Mac не видно</h3><ul class="wscore-manual">${WIFI_MANUAL.map((t) => `<li>${t}</li>`).join("")}</ul></div>
    <div class="wscore-acts">${w.check.password ? `<button class="btn2" data-wifi-act="password">Проверить пароль сети</button>` : ""}
      <button class="btn2" data-wifi-act="html">⤓ Отчёт HTML</button><button class="btn2" data-wifi-act="pdf">Отчёт PDF</button></div>
  </div>`;
}

// ---------- отчёт ----------

function wifiReport(w, pw, now) {
  const t = (s) => esc(tr(String(s ?? "")));
  const s = wifiScore(w.check, pw);
  const rows = (list) => `<table>${list.map(([a, b]) => `<tr><td class="k">${a}</td><td>${b}</td></tr>`).join("")}</table>`;
  const twins = w.check.twins || [];
  const facts = [["Защита", w.security], ["Стандарт", w.phyMode], ["Диапазон", w.band], ["Канал", w.channel], ["Ширина канала", w.width],
    ["Уровень сигнала (RSSI)", w.rssi != null && w.rssi + " dBm"], ["Шум", w.noise != null && w.noise + " dBm"], ["Сигнал/шум (SNR)", w.snr != null && w.snr + " dB"],
    ["Точек вашей сети видно:", w.check.noNames ? "" : w.check.points]].filter((f) => f[1]);
  return reportPage(tr("PacketPulse: безопасность Wi-Fi"), `
<h1>${t("Безопасность сети Wi-Fi")}</h1>
<p>${t("Сеть")}: ${hidden(w.ssid) ? t("имя скрыто macOS") : esc(w.ssid)} · ${esc(now.toLocaleString(LOCALE, { day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit" }))}</p>
<ul><li><b>${s.score ?? "—"}</b>${s.score === null ? "" : t("из 100")}</li><li class="${s.level}">${t(s.risk)}</li></ul>
${s.unknown.length ? `<p>${t("Не проверено, поэтому оценка может быть ниже:")} ${s.unknown.map((i) => t(i.title)).join(", ")}.</p>` : ""}
<p>${t("В отчёте есть имя вашей сети и её слабые места: не отправляйте его незнакомым. Пароля в нём нет.")}</p>
<h2>${t("Что исправить")}</h2>
${s.lost.length ? rows(s.lost.map((i) => [`−${i.cost}`, `<b>${t(i.title)}</b><div>${t(i.text)}</div>`])) : `<p>${t("Замечаний нет.")}</p>`}
<h2>${t("Все проверки")}</h2>
${rows(s.items.map((i) => [`<i class="${i.unknown ? "" : i.level}">${t(i.unknown ? "не проверено" : (WIFI_MARK[i.level] || WIFI_MARK.info)[1])}</i>`, `<b>${t(i.title)}</b><div>${t(i.text)}</div>`]))}
${twins.length ? `<h2>${t("Точки с именем вашей сети")}</h2>${rows(twins.map((p) => [`<i class="${esc(p.level)}">${t((WIFI_MARK[p.level] || WIFI_MARK.info)[1])}</i>`,
    `<b>${esc(p.bssid)}</b> ${esc([p.band, p.channel && tr("канал " + p.channel), tr(p.security || ""), p.rssi != null && p.rssi + " dBm"].filter(Boolean).join(" · "))}<div>${t(p.reason)}</div>`]))}` : ""}
<h2>${t("Подключение")}</h2>
${rows(facts.map(([k, v]) => [t(k), t(v)]))}
<h2>${t("Чего с Mac не видно")}</h2>
<table>${WIFI_MANUAL.map((x) => `<tr><td>${t(x)}</td></tr>`).join("")}</table>`);
}

document.addEventListener("click", (e) => {
  const act = e.target.closest("[data-wifi-act]")?.dataset.wifiAct, w = state.wifi;
  if (!act || !w?.check) return;
  if (act === "password") {
    const key = wifiPwKey(w);
    openPassword((guess, leaks) => {
      state.wifiPw = { key, item: wifiPwItem(guess, leaks) }; // только в памяти страницы
      closeModal();
      renderWiFi();
    });
    return;
  }
  const html = wifiReport(w, wifiPwOf(w), new Date());
  if (act === "html") saveReport("wifi", html); else printReport(html);
});
