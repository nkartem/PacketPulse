"use strict";
// Проверка своего пароля (шестерёнка). Пароль не покидает эту страницу: стойкость
// и SHA-1 считает браузер, а агенту уходят только первые 5 знаков хеша
// (internal/collector/pwned.go). Ничего не сохраняем.

// Самое частое в утечках. Замены вроде 0 вместо o снимаем раньше.
const PW_COMMON = ("password passwort passw0rd qwerty qwertz azerty letmein welcome admin administrator root user login guest master monkey dragon " +
  "football baseball iloveyou sunshine princess shadow superman batman michael jordan ashley daniel jessica charlie andrew michelle " +
  "secret trustno1 starwars computer internet samsung iphone google apple summer winter spring autumn january monday hello freedom " +
  "whatever killer hunter soccer cheese pepper ginger cookie flower lovely access default changeme test love angel money " +
  "parol privet lubov lyubov natasha marina andrey sergey dmitry maksim nastya svetlana tatyana vladimir aleksandr moskva spartak zenit " +
  "пароль привет любовь солнышко наташа марина андрей сергей дмитрий максим настя александр владимир москва спартак зенит йцукен админ").split(" ");
const PW_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "йцукенгшщзхъ", "фывапролджэ", "ячсмитьбю", "abcdefghijklmnopqrstuvwxyz",
  "абвгдеёжзийклмнопрстуфхцчшщъыьэюя", "1qaz2wsx3edc4rfv5tgb6yhn7ujm", "qazwsxedcrfvtgbyhnujm"];
const PW_ROWS_ALL = PW_ROWS.concat(PW_ROWS.map((r) => [...r].reverse().join("")));
const PW_LEET = { 0: "o", 1: "i", 3: "e", 4: "a", 5: "s", 7: "t", "@": "a", $: "s", "!": "i" };
const PW_MAX = 256;

// passwordGuess оценивает, сколько бит надо перебрать: делит пароль на самые
// дешёвые для взломщика куски (слова, ряды клавиш, повторы, годы).
function passwordGuess(pw) {
  // Длинные повторы сжимаем: сто одинаковых знаков не лучше трёх.
  const chars = [...pw.slice(0, PW_MAX).replace(/(.{1,8}?)\1{3,}/gsu, "$1$1$1")], n = chars.length;
  const low = chars.map((c) => c.toLowerCase()), plain = low.map((c) => PW_LEET[c] || c);
  const lowS = low.map((c) => (c.length === 1 ? c : "\u0000")).join(""), plainS = plain.map((c) => (c.length === 1 ? c : "\u0000")).join("");
  const has = (re) => re.test(pw);
  const pool = (has(/[a-z]/) ? 26 : 0) + (has(/[A-Z]/) ? 26 : 0) + (has(/\d/) ? 10 : 0) + (has(/[а-яё]/) ? 33 : 0) + (has(/[А-ЯЁ]/) ? 33 : 0) +
    (has(/[^a-zA-Z\dа-яёА-ЯЁ]/) ? 33 : 0);
  const one = Math.log2(Math.max(pool, 2));
  const best = [0], from = [null];
  for (let i = 1; i <= n; i++) {
    best[i] = best[i - 1] + one;
    from[i] = { at: i - 1, kind: "" };
    for (let j = Math.max(0, i - 40); j <= i - 3; j++) {
      const hit = pwChunk(chars.slice(j, i).join(""), lowS.slice(j, i), plainS.slice(j, i));
      if (hit && best[j] + hit.bits < best[i]) {
        best[i] = best[j] + hit.bits;
        from[i] = { at: j, kind: hit.kind };
      }
    }
  }
  const kinds = new Set();
  for (let i = n; i > 0; i = from[i].at) if (from[i].kind) kinds.add(from[i].kind);
  return { bits: best[n], kinds, length: [...pw].length };
}

function pwChunk(raw, low, plain) {
  const n = low.length;
  const caps = raw === low ? 0 : /^.[^A-ZА-ЯЁ]*$/.test(raw) || raw === raw.toUpperCase() ? 1 : Math.min(n, 6);
  if (/^(19|20)\d\d$/.test(low)) return { bits: 7, kind: "date" };
  if (/^(0[1-9]|[12]\d|3[01])[./-]?(0[1-9]|1[0-2])[./-]?((19|20)\d\d|\d\d)$/.test(low)) return { bits: 15, kind: "date" };
  if (/^(.)\1+$/.test(low)) return { bits: 5 + Math.log2(n), kind: "repeat" };
  const half = low.match(/^(.{2,}?)\1+$/);
  if (half) return { bits: Math.min(half[1].length * 5, 25) + Math.log2(n / half[1].length), kind: "repeat" };
  if (PW_COMMON.includes(low)) return { bits: 7 + caps, kind: "common" };
  if (PW_COMMON.includes(plain)) return { bits: 9 + caps, kind: "common" };
  if ((n > 3 || /^\d+$/.test(low)) && PW_ROWS_ALL.some((r) => r.includes(low))) return { bits: 6 + Math.log2(n) + caps, kind: "row" };
  // Похоже на слово: буквы, гласные есть, согласных подряд немного.
  if (n >= 4 && /^([a-z]+|[а-яё]+)$/.test(low) && !/[^aeiouyаеёиоуыэюя]{4}/.test(low)) {
    const v = low.replace(/[^aeiouyаеёиоуыэюя]/g, "").length / n;
    if (v >= 0.2 && v <= 0.7) return { bits: 12 + Math.max(0, n - 5) * 1.7 + caps, kind: "word" };
  }
  return null;
}

const PW_LEVELS = [
  [30, "bad", "Очень слабый", 1], [50, "bad", "Слабый", 2], [65, "warn", "Средний", 3], [85, "ok", "Хороший", 4], [Infinity, "ok", "Отличный", 5],
];
const PW_TIPS = {
  common: "В нём есть слово из списка самых частых паролей. Замена букв на похожие цифры не помогает.",
  row: "В нём есть соседние клавиши или знаки по порядку: такое пробуют первым.",
  repeat: "В нём есть повторы: они почти не добавляют стойкости.",
  date: "В нём есть год или дата: их перебирают быстро.",
};

const pwLevel = (bits) => PW_LEVELS.find(([max]) => bits < max);

// Если украли базу с быстрыми хешами, подбирают около 10 миллиардов в секунду.
const PW_RATE = 1e10;
function pwTime(bits) {
  const s = 2 ** (bits - 1) / PW_RATE;
  for (const [limit, div, unit] of [[1, 0, "меньше секунды"], [60, 1, "сек"], [3600, 60, "мин"], [86400, 3600, "ч"], [86400 * 365, 86400, "дн."], [86400 * 365 * 1000, 86400 * 365, "г."]]) {
    if (s < limit) return div ? `${fmtNum(Math.max(1, Math.round(s / div)))} ${unit}` : unit;
  }
  return "больше тысячи лет";
}

// forWiFi: проверяем пароль сети. Функция получает оценку и число утечек
// (null, если их не проверяли), когда владелец нажмёт «Учесть в оценке сети».
function openPassword(forWiFi) {
  const body = openModal(forWiFi ? "Пароль сети Wi-Fi" : "Проверка пароля", `<p class="muted small">Пароль не покидает эту страницу: его не получают ни агент, ни интернет, и он нигде не сохраняется.
      В базу утечек уходят только первые 5 знаков его хеша, по ним пароль не узнать.</p>
    <div class="pw-row"><input type="password" id="pwInput" class="ws-input" maxlength="${PW_MAX}" placeholder="Введите пароль" aria-label="Введите пароль" autocomplete="off" autocapitalize="off" spellcheck="false" data-1p-ignore data-lpignore="true">
      <button class="btn2" id="pwShow" aria-pressed="false">Показать пароль</button></div>
    <div id="pwStrength" aria-live="polite"></div>
    <button class="btn2" id="pwCheck" disabled>Проверить по базе утечек</button>
    ${forWiFi ? `<button class="btn2" id="pwUse" disabled>Учесть в оценке сети</button>` : ""}
    <div id="pwLeak" aria-live="polite"></div>`);
  const input = body.querySelector("#pwInput"), check = body.querySelector("#pwCheck"), leak = body.querySelector("#pwLeak"), show = body.querySelector("#pwShow");
  let asked = 0; // ответ на прежний пароль не показываем под новым
  const use = body.querySelector("#pwUse");
  let leaks = null;
  use?.addEventListener("click", () => forWiFi(passwordGuess(input.value), leaks));
  input.focus();
  input.addEventListener("input", () => {
    asked++;
    leak.innerHTML = "";
    leaks = null;
    if (use) use.disabled = [...input.value].length < WIFI_PW_MIN;
    check.disabled = !input.value;
    body.querySelector("#pwStrength").innerHTML = input.value ? strengthHTML(passwordGuess(input.value), !!forWiFi) : "";
  });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !check.disabled) check.click(); });
  show.addEventListener("click", () => {
    const on = input.type === "password";
    input.type = on ? "text" : "password";
    show.textContent = on ? "Скрыть пароль" : "Показать пароль";
    show.setAttribute("aria-pressed", on);
  });
  check.addEventListener("click", async () => {
    const my = ++asked;
    check.disabled = true;
    leak.innerHTML = `<p class="muted small">Проверяю…</p>`;
    let html, n = null;
    try {
      n = await pwLeaks(input.value);
      html = leakHTML(n);
    } catch (e) {
      html = `<div class="banner inline err">${esc(e.message)}</div>`;
    }
    if (my !== asked || !body.isConnected) return;
    leaks = n;
    leak.innerHTML = html;
    check.disabled = false;
  });
}

// pwLeaks возвращает, сколько раз пароль встретился в утечках.
async function pwLeaks(pw) {
  if (!window.crypto?.subtle) throw new Error("Браузер не даёт посчитать хеш. Откройте страницу по адресу http://localhost:8080.");
  const sum = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(pw));
  const hex = [...new Uint8Array(sum)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  const r = await getJSON("api/password/range?prefix=" + hex.slice(0, 5));
  return Object.hasOwn(r.hashes, hex.slice(5)) ? r.hashes[hex.slice(5)] : 0;
}

function leakHTML(n) {
  return n
    ? `<div class="banner inline err"><b>Этот пароль есть в утечках.</b> Сколько раз встретился: ${fmtNum(n)}. Его пробуют первым, каким бы сложным он ни был. Смените его везде, где он стоит.</div>`
    : `<div class="banner inline good"><b>В известных утечках этого пароля нет.</b> Это ещё не значит, что он стойкий: смотрите оценку выше.</div>`;
}

function strengthHTML(g, wifi) {
  const bits = wifi ? wifiPwBits(g.bits) : g.bits;
  const [, cls, label, fill] = pwLevel(bits);
  const tips = [...g.kinds].map((k) => PW_TIPS[k]).filter(Boolean);
  if (wifi && g.length < WIFI_PW_MIN) tips.push("Пароль Wi-Fi не бывает короче 8 знаков: введите его целиком.");
  if (g.length < 12) tips.push("Он короткий. Лучше от 14 знаков: длина важнее редких символов.");
  if (fill < 4) tips.push("Проще всего взять 5 случайных слов, не связанных между собой, или пароль из менеджера паролей.");
  return `<div class="pw-meter" aria-hidden="true">${[1, 2, 3, 4, 5].map((i) => `<i class="${i <= fill ? cls : ""}"></i>`).join("")}</div>
    <p><span class="tag ${cls}">${label}</span> <span class="small">${wifi ? "Подбор по записанному входу" : "Подбор по украденной базе"}: ${pwTime(bits)}</span></p>
    ${tips.length ? `<ul class="small pw-tips">${tips.map((t) => `<li>${t}</li>`).join("")}</ul>` : ""}
    <p class="muted small">${wifi ? "Это примерная оценка для WPA2: 100 миллионов попыток в секунду, столько дают 30–40 мощных видеокарт. В WPA3 подбирать пароль по записанному входу нельзя."
      : "Это примерная оценка: 10 миллиардов попыток в секунду. Сайты с хорошей защитой хранят пароли так, что подбор идёт намного дольше."}</p>`;
}
