"use strict";
// Оценка безопасности Wi-Fi и отчёт (web/wifi-report.js). Имена и адреса выдуманы.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

function page(lang) {
  const ctx = vm.createContext({
    localStorage: { getItem: () => lang, setItem() {} }, window: { addEventListener() {} }, state: {},
    hidden: (v) => !v || v === "<redacted>",
    document: { documentElement: {}, addEventListener() {}, getElementById: () => null },
  });
  for (const f of ["i18n-en.js", "i18n.js", "common.js", "password.js", "wifi-report.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../web", f), "utf8"), ctx, { filename: f });
  }
  return (name) => vm.runInContext(name, ctx);
}
const ru = page("ru"), en = page("en");

const wpa3 = { level: "ok", title: "Шифрование", text: "WPA3: лучшая защита. Пароль нельзя подбирать по записанному входу." };
const wps = { level: "warn", title: "WPS", text: "x", cost: 20 };
const check = (extra) => ({ rated: true, password: true, items: [wpa3], twins: [], points: 1, ...extra });
const twin = (level, extra) => ({ ssid: "Example", bssid: "02:11:22:33:44:55", channel: "1", band: "2GHz", security: "Open", level, reason: "r", ...extra });
const good = { level: "ok", cost: 0, title: "Пароль сети", text: "" };
const clean = { level: "ok", title: "Уязвимости роутера", text: "" };
const score = (c, pw, router = clean) => ru("wifiScore")(c, pw, router);

test("баллы складываются, худшее сверху", () => {
  assert.equal(score(check(), good).score, 100);
  assert.equal(score(check(), good).level, "ok");
  const s = score(check({ items: [{ ...wps, cost: 5, title: "a" }, wps] }), good);
  assert.equal(s.score, 75);
  assert.equal(s.level, "warn");
  assert.deepEqual(Array.from(s.lost, (i) => i.title), ["WPS", "a"]);
  assert.equal(score(check({ items: [{ ...wps, level: "bad", cost: 70 }, { ...wps, level: "bad", cost: 70 }] }), good).score, 0);
});

test("опасного достаточно для высокого риска, двойников считаем один раз", () => {
  assert.equal(score(check({ twins: [twin("warn"), twin("bad"), twin("bad")] }), good).score, 55);
  assert.equal(score(check({ twins: [twin("bad")] }), good).level, "bad");
  assert.equal(score(check({ twins: [twin("warn")] }), good).level, "warn");
  assert.equal(score(check({ items: [wps, wps, wps] }), good).level, "warn"); // мелочи не делают риск высоким
  assert.equal(score(check({ twins: [twin("info")] }), good).score, 100);
});

test("непроверенное названо, без шифрования оценки нет", () => {
  assert.deepEqual(Array.from(score(check({ noNames: true })).unknown, (i) => i.title), ["Пароль сети", "Сеть-двойник"]);
  assert.equal(score(check({ rated: false })).score, null);
  assert.equal(score({ items: [], twins: [] }), null); // старый агент
  assert.equal(score(check({ password: false })).unknown.length, 0); // открытая сеть: пароля нет
});

test("пароль Wi-Fi", () => {
  const item = (pw, leaks) => ru("wifiPwItem")(ru("passwordGuess")(pw), leaks);
  assert.equal(item("password1", 0).level, "bad");
  assert.equal(item("vK8#tq2Lw9!zRm4x", null).level, "ok");
  assert.match(item("vK8#tq2Lw9!zRm4x", null).text, /По базе утечек не проверен/);
  assert.equal(item("vK8#tq2Lw9!zRm4x", 3).level, "bad");
  assert.ok(!JSON.stringify(item("vK8#tq2Lw9!zRm4x", 0)).includes("vK8"));
});

test("отчёт: чужой текст не становится разметкой, перевод полный", () => {
  const pw = en("wifiPwItem")(en("passwordGuess")("sunshine1"), null);
  const w = { ssid: "<img src=x>", band: "2GHz", channel: "6", security: "WPA3 Personal", rssi: -50, noise: -90, snr: 40,
    check: check({ noNames: false, twins: [twin("bad", { security: "<b>x", reason: "Один и тот же адрес точки виден на двух каналах сразу: возможно, его скопировали." })] }) };
  const router = { ip: "192.0.2.1", vendor: "<i>v", model: "AX1", manual: true, programs: ["dnsmasq 2.80"], item: { level: "bad", cost: 45, title: "Уязвимости роутера", text: "Роутер в списке устройств сети пока не найден." },
    fixes: [{ name: "<u>x", count: 2, exploited: 1, ids: ["CVE-1"] }] };
  const html = en("wifiReport")(w, pw, router, new Date(0));
  assert.ok(!html.includes("<img") && !html.includes("<b>x") && !html.includes("<i>v") && !html.includes("<u>x"));
  assert.ok(!html.includes("<script"));
  assert.doesNotMatch(html.replace(/<style>[\s\S]*?<\/style>/, ""), /[А-Яа-яЁё]/);
  for (const c of [check({ noNames: true }), check({ learning: true, rated: false }), check({ password: false })]) {
    assert.doesNotMatch(en("wifiReport")({ ssid: "<redacted>", check: c }, null, null, new Date(0)), /[А-Яа-яЁё]/);
    assert.doesNotMatch(en("tr")(en("wifiScorePanel")({ ssid: "", check: c })), /[А-Яа-яЁё]/);
  }
});

test("пароль другой сети не учитываем", () => {
  ru("state").wifiPw = { key: ru("wifiPwKey")({ ssid: "A" }), item: good };
  assert.equal(ru("wifiPwOf")({ ssid: "A" }), good);
  assert.equal(ru("wifiPwOf")({ ssid: "B" }), null);
});

test("роутер входит в оценку, чужой роутер не подставляем", () => {
  assert.equal(score(check(), good, { level: "bad", cost: 45, title: "r", text: "" }).level, "bad");
  assert.equal(score(check(), good, null).unknown.length, 1);
  ru("state").wifiRouter = { ip: "192.0.2.1", item: clean };
  assert.ok(ru("wifiRouterOf")({ router: "192.0.2.1" }));
  assert.equal(ru("wifiRouterOf")({ router: "192.0.2.9" }), null);
  assert.equal(ru("wifiRouterOf")({}), null);
});
