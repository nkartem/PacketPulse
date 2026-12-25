"use strict";
// Граф с сервисами (web/graph.js), «Телефон через Mac» (web/share.js) и
// ежедневная сводка (web/digest.js). Запуск: make test-web.
// Адреса и имена в примерах выдуманы.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const button = { addEventListener() {}, dataset: {} };
const page = vm.createContext({
  localStorage: { getItem: () => "en", setItem() {} },
  document: { documentElement: {}, addEventListener() {}, getElementById: () => button, querySelector: () => button },
  window: { addEventListener() {} },
});
for (const f of ["i18n-en.js", "i18n.js", "common.js", "graph.js", "digest.js", "share.js"]) {
  let src = fs.readFileSync(path.join(__dirname, "../web", f), "utf8");
  if (f === "graph.js") src = `const an = { data: null }, ws = { status: null };` + src;
  vm.runInContext(src, page, { filename: f });
}
const [graphData, shHTML, dgHTML, brandTag, tr] = ["graphData", "shHTML", "dgHTML", "brandTag", "tr"].map((n) => vm.runInContext(n, page));

const CYR = /[А-Яа-яЁё]/;
// Страница переводит каждый кусок текста и подсказку отдельно.
function assertEnglish(html) {
  const texts = html.split(/<[^>]+>/).concat([...html.matchAll(/(?:title|aria-label|placeholder)="([^"]*)"/g)].map((m) => m[1]));
  for (const t of texts) assert.doesNotMatch(tr(t.trim()), CYR);
}

const flow = (more) => ({ app: "Browser", addr: "198.51.100.1", port: "443", scope: "internet", rx: 10, tx: 5, label: "normal", reasons: [], ...more });

test("граф: сервис и сайт вместо IP-адреса", () => {
  const g = graphData([flow({ host: "a.googlevideo.com", brand: "YouTube", asName: "GOOGLE" }), flow({ host: "b.googlevideo.com", brand: "YouTube", addr: "198.51.100.2", asName: "GOOGLE" }), flow({ addr: "198.51.100.3" })]);
  assert.deepEqual(Array.from(g.cols, (c) => c.length), [1, 1, 3, 2]);
  assert.equal(g.cols[1][0].name, "YouTube");
  assert.deepEqual(Array.from(g.cols[2], (n) => n.name).sort(), ["198.51.100.3", "a.googlevideo.com", "b.googlevideo.com"]);
});

test("граф: подозрительная связь не красит общий сервис", () => {
  const g = graphData([flow({ host: "x.example", brand: "Cloudflare", label: "suspicious" })]);
  assert.equal(g.cols[1][0].bad, false);
  assert.equal(g.cols[2][0].bad, true);
});

test("название по владельцу адреса помечено как неточное", () => {
  assert.equal(brandTag(""), "");
  assert.match(brandTag("Google", "owner"), /brand-tag dim/);
  assert.match(brandTag("YouTube", "ptr"), /dim.*YouTube\?/);
  assert.doesNotMatch(brandTag("YouTube", "site"), /dim/);
});

const share = (more) => ({ supported: true, active: false, over: [], from: "en7", fromPort: "USB LAN", clients: [], ...more });
const phone = { ip: "192.168.2.2", mac: "02:00:00:00:00:01", name: "Test-Phone" };
const STATES = {
  "нет агента": [null],
  "не macOS": [share({ supported: false, error: "пока доступно только на macOS" })],
  "нет интернета": [share({ from: "", fromPort: "" })],
  "Wi-Fi": [share({ from: "en0", fromPort: "Wi-Fi" })],
  "VPN": [share({ from: "utun4", fromPort: "" })],
  "готово к раздаче": [share()],
  "раздача без телефона": [share({ active: true, iface: "bridge100", over: ["Wi-Fi"] })],
  "телефон подключён": [share({ active: true, iface: "bridge100", over: ["Wi-Fi"], clients: [phone] }), false],
  "захват идёт": [share({ active: true, iface: "bridge100", over: ["Wi-Fi"], clients: [phone] }), true],
};

test("помощник: шаги отмечаются по мере готовности", () => {
  const done = (k) => (shHTML(...STATES[k]).match(/sh-step ok/g) || []).length;
  assert.deepEqual(["нет интернета", "готово к раздаче", "раздача без телефона", "телефон подключён", "захват идёт"].map(done), [0, 1, 2, 3, 4]);
  assert.match(shHTML(...STATES["Wi-Fi"]), /sh-step warn/);
  assert.match(shHTML(...STATES["готово к раздаче"]), /data-sh-start disabled/);
  assert.match(shHTML(...STATES["телефон подключён"]), /data-sh-mac="02:00:00:00:00:01"/);
});

test("помощник переведён целиком", () => {
  for (const k in STATES) assertEnglish(shHTML(...STATES[k]));
});

const item = (text) => ({ time: 1767000000, title: "Новое устройство в сети", text });
const digest = (more) => ({ from: 1767000000, to: 1767086400, rx: 1, tx: 2, offline: 0, counts: {}, devices: [], ports: [], autostart: [], alerts: [], links: [], ...more });
const link = { app: "tool", addr: "198.51.100.7", port: "23", bytes: 30, reasons: [{ code: "risky", text: "Необычный порт 8081" }, { code: "ok", text: "скрыто" }] };

test("сводка: пустая и полная", () => {
  assert.match(dgHTML(digest()), /Ничего нового/);
  const full = dgHTML(digest({ offline: 2, counts: { devices: 70, links: 1 }, devices: [item("Test-Phone")], links: [link] }));
  assert.match(full, /Новые устройства: 70/);
  assert.match(full, /Показано: 1 из 70/);
  assert.doesNotMatch(full, /Ничего нового|скрыто|Открывшиеся порты/);
  assertEnglish(dgHTML(digest()));
  assertEnglish(full);
});

test("чужие имена не становятся разметкой", () => {
  const x = `<img src=x onerror=alert(1)>"'`;
  const html = shHTML(share({ active: true, iface: x, over: [x], from: x, fromPort: x, error: x, clients: [{ ip: x, mac: x, name: x }] }), false) +
    dgHTML(digest({ counts: { devices: 1, links: 1 }, devices: [{ time: 1, title: x, text: x }], links: [{ ...link, app: x, host: x, port: x, brand: x, reasons: [{ code: x, text: x }] }] })) + brandTag(x);
  assert.doesNotMatch(html, /<img/);
});

test("у всех текстов новых окон есть английский перевод", () => {
  for (const f of ["share.js", "digest.js"]) {
    const src = fs.readFileSync(path.join(__dirname, "../web", f), "utf8").replace(/^\s*\/\/.*$/gm, "").replace(/\s\/\/ .*$/gm, "");
    const left = tr(src).match(/[А-Яа-яЁё]+/g);
    assert.equal(left, null, f + ": " + left);
  }
});
