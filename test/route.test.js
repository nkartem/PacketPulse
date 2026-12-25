"use strict";
// Полная схема (web/route.js). Запуск: make test-web. Адреса выдуманы
// (диапазоны для документации) или частные.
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
  for (const f of ["i18n-en.js", "i18n.js", "common.js", "app.js", "scheme.js", "route.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../web", f), "utf8"), ctx, { filename: f });
  }
  return (name) => vm.runInContext(name, ctx);
}
const ru = page("ru"), en = page("en");
const plain = (v) => JSON.parse(JSON.stringify(v)); // объекты из другого контекста

const NET = { gateway: "192.168.1.1", defaultInterface: "en0" };
const lan = (n, ip) => ({ n, ip, rttMs: n, scope: "lan" });
const pub = (n, ip, asn, asName) => ({ n, ip, rttMs: n, scope: "internet", asn, asName });
const none = (n) => ({ n, ip: "", rttMs: 0, scope: "any" });
const isp = (hops) => ({ publicIp: "203.0.113.7", ip: { asn: "64500", asName: "EX-AS - Example Telecom, ES" }, hops });
const HOME = pub(2, "203.0.113.254", "64500", "EX-AS - Example Telecom, ES");
const model = (hops, net = NET) => plain(ru("routeModel")(isp(hops), net));
const shape = (m) => m.zones.map((z) => [z.kind, z.title, z.hops.map((h) => h.ip)]);

test("частные адреса после публичного это сеть провайдера, а не двойной NAT", () => {
  const m = model([lan(1, "192.168.1.1"), HOME, lan(3, "10.0.0.1"), lan(4, "10.0.0.2"), pub(5, "198.51.100.1", "64501", "TR-AS - Transit, FR")]);
  assert.deepEqual(shape(m), [
    ["isp", "Example Telecom", ["203.0.113.254", "10.0.0.1", "10.0.0.2"]],
    ["other", "Transit", ["198.51.100.1"]],
  ]);
  assert.deepEqual(m.second, []);
  assert.deepEqual(m.inner, ["10.0.0.1", "10.0.0.2"]);
});

test("частный адрес сразу за роутером: второй роутер", () => {
  const m = model([lan(1, "192.168.1.1"), lan(2, "192.168.0.1"), { ...HOME, n: 3 }]);
  assert.deepEqual(shape(m).map((z) => z[0]), ["second", "isp"]);
  assert.deepEqual(m.second, ["192.168.0.1"]);
  assert.deepEqual(m.inner, []);
});

test("100.64.0.0/10 это общий NAT провайдера", () => {
  const m = model([lan(1, "192.168.1.1"), { ...lan(2, "100.64.0.1"), scope: "internet" }]);
  assert.deepEqual(shape(m), [["isp", "Example Telecom", ["100.64.0.1"]]]);
  assert.equal(m.zones[0].hops[0].role, "cgnat");
  assert.deepEqual(m.second, []);
});

test("повторы и молчащие узлы складываются в одну строку", () => {
  const m = model([lan(1, "192.168.1.1"), none(2), none(3), pub(4, "203.0.113.254", "64500", "x"), pub(5, "203.0.113.254", "64500", "x")]);
  assert.deepEqual(m.zones[0].hops.map((h) => [h.from, h.to, h.role]), [[2, 3, "hidden"], [4, 5, "public"]]);
});

test("маршрут не через роутер: VPN, второго роутера нет", () => {
  for (const net of [NET, { gateway: "", defaultInterface: "utun4" }]) {
    const m = model([lan(1, "10.8.0.1"), pub(2, "203.0.113.254", "64500", "x")], net);
    assert.equal(m.vpn, true);
    assert.deepEqual(m.second, []);
    assert.deepEqual(shape(m).map((z) => z[0]), ["vpn", "isp"]);
  }
});

test("цель, пустой маршрут и отсутствие данных", () => {
  assert.equal(model([lan(1, "192.168.1.1"), HOME, pub(3, "1.1.1.1", "13335", "CF")]).reached, true);
  assert.equal(model([lan(1, "192.168.1.1"), HOME]).reached, false);
  assert.deepEqual(shape(model([])), [["isp", "Example Telecom", []]]);
  assert.equal(model([none(1), none(2)]).traced, false);
  assert.deepEqual(plain(ru("routeModel")(null, NET)).zones, []);
  assert.deepEqual(plain(ru("routeModel")({ error: "x" }, undefined)).zones, []);
});

test("все тексты полной схемы есть в английском словаре", () => {
  const tr = en("tr");
  for (const name of ["HOP_ROLE", "ZONE_KIND", "ZONE_TITLE"]) {
    for (const t of Object.values(en(name))) assert.doesNotMatch(tr(t), CYR, t);
  }
  const m = { traced: false, vpn: true, second: ["10.0.0.1"], inner: ["10.0.0.2"], reached: false };
  for (const x of [m, { ...m, traced: true }]) {
    for (const note of en("routeNotes")(x, {})) {
      for (const piece of note.split(/<[^>]*>/)) assert.doesNotMatch(tr(piece), CYR, piece);
    }
  }
});

test("скрипты главной страницы не затирают функции друг друга", () => {
  const web = path.join(__dirname, "../web");
  const files = [...fs.readFileSync(path.join(web, "index.html"), "utf8").matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
  const seen = {};
  for (const f of files) {
    for (const [, name] of fs.readFileSync(path.join(web, f), "utf8").matchAll(/^(?:async )?function (\w+)/gm)) {
      assert.equal(seen[name], undefined, `${name}: ${seen[name]} и ${f}`);
      seen[name] = f;
    }
  }
});
