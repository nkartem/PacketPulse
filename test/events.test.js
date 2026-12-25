"use strict";
// Журнал событий (web/events.js) и тест скорости (web/speed.js): поиск, отчёт,
// график. Запуск: make test-web. Адреса и имена в примерах выдуманы.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const CYR = /[А-Яа-яЁё]/;

function page(lang) {
  const el = () => ({ addEventListener() {}, dataset: {}, classList: { toggle() {} } });
  const ctx = vm.createContext({
    localStorage: { getItem: () => lang, setItem() {} },
    document: { documentElement: {}, addEventListener() {}, getElementById: el, querySelector: el, querySelectorAll: () => [] },
    window: { addEventListener() {} },
  });
  for (const f of ["i18n-en.js", "i18n.js", "common.js", "events.js", "quality.js", "speed.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../web", f), "utf8"), ctx, { filename: f });
  }
  return (name) => vm.runInContext(name, ctx);
}
const ru = page("ru"), en = page("en");

const rows = () => [
  { id: 4, time: "2026-03-05T10:00:00Z", kind: "suspicious", title: "Возможна подмена роутера", text: "x" },
  { id: 3, time: "2026-03-05T09:00:00Z", kind: "device", title: "Новое устройство в сети", text: "Tablet · 192.0.2.7", mac: "02:00:00:00:00:07" },
  { id: 2, time: "2026-03-02T09:00:00Z", kind: "port", title: "На устройстве открылся порт", text: "192.0.2.8 · TCP 23 · Telnet", mac: "02:00:00:00:00:08" },
  { id: 1, time: "2026-03-01T09:00:00Z", kind: "record", title: "Долгая запись трафика", text: "" },
];
const devices = { "02:00:00:00:00:08": { mark: "trusted", name: "Printer" } };
const ids = (get, f) => Array.from(get("evFilter")(rows(), { q: "", group: "", alien: false, ...f }, devices), (e) => e.id);

test("поиск, группы и доверенные устройства", () => {
  assert.deepEqual(ids(ru, {}), [4, 3, 2, 1]);
  assert.deepEqual(ids(ru, { q: "УСТРОЙСТВО tablet" }), [3]);
  assert.deepEqual(ids(ru, { q: "printer" }), [2]); // своё имя, которого нет в тексте события
  assert.deepEqual(ids(ru, { group: "ports" }), [2]);
  assert.deepEqual(ids(ru, { group: "other" }), [1]);
  assert.deepEqual(ids(ru, { alien: true }), [4, 3, 1]);
  assert.deepEqual(ids(en, { q: "new device" }), [3]); // в английском режиме ищем по видимому тексту
});

test("события делятся на дни", () => {
  assert.deepEqual(Array.from(ru("evDays")(rows()), ([, l]) => l.length), [2, 1, 1]);
});

test("отчёт: без чужой разметки и целиком на английском", () => {
  const evil = [{ id: 1, time: "2026-03-05T10:00:00Z", kind: "device", title: "Новое устройство в сети", text: `<script>alert(1)</script>"`, mac: "a" }];
  const meta = { q: "<b>", group: "devices", alien: true, from: "2026-03-01T00:00:00Z", to: "2026-03-06T00:00:00Z" };
  const html = ru("evReport")(evil, { a: { name: "<img src=x>", mark: "blocked" } }, meta);
  assert.doesNotMatch(html, /<script|<img|<b><|«<b>/);
  assert.match(html, /default-src 'none'/);
  assert.match(html, /&lt;script&gt;/);
  const text = en("evReport")(rows(), devices, { ...meta, q: "" });
  assert.doesNotMatch(text, CYR);
  assert.match(text, /New device on the network/);
});

test("график скорости: место точки задаёт время теста", () => {
  const t = (h, down) => ({ at: new Date(Date.UTC(2026, 2, 5, h)).toISOString(), down, up: down / 2 });
  const svg = ru("speedChart")([t(0, 50), t(1, 80), t(10, 90)], 678);
  const xs = [...svg.matchAll(/<circle cx="([\d.]+)"/g)].map((m) => +m[1]);
  assert.equal(xs.length, 6);
  assert.ok(Math.abs((xs[1] - xs[0]) / (xs[2] - xs[0]) - 0.1) < 0.01);
  assert.doesNotMatch(svg, /NaN|Infinity/);
  assert.doesNotMatch(ru("speedChart")([t(0, 0), t(0, 0)], 600), /NaN|Infinity/);
});
