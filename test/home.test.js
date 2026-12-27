"use strict";
// Главный экран: что считается проблемой и когда можно сказать «всё в порядке».
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ctx = vm.createContext({ state: {}, localStorage: {}, $: () => ({ addEventListener() {} }), document: { addEventListener() {} } });
vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "web", "home.js"), "utf8"), ctx);
const report = (d, hidden) => JSON.parse(JSON.stringify(vm.runInContext("homeReport", ctx)(d, hidden)));

const fine = () => ({
  errors: {}, devices: {}, events: [],
  quality: { verdict: { level: "good", text: "" } },
  fixes: { devices: 3, checked: 3, items: [] },
  wifi: { supported: true, connected: true, ssid: "home", check: { items: [{ level: "ok", title: "Защита", text: "" }], twins: [] } },
  fw: { supported: true, rawState: "x", enabled: true },
});

test("всё проверено и в порядке", () => {
  const r = report(fine());
  assert.equal(r.title, "Всё в порядке");
  assert.equal(r.todo.length, 0);
  assert.ok(r.checks.every((c) => c.level === "ok"));
});

test("непроверенное не выдаём за порядок", () => {
  assert.equal(report({ ...fine(), fixes: { devices: 5, checked: 2, items: [] } }).title, "Проблем не видно");
  assert.equal(report({ ...fine(), fw: null, errors: { fw: "x" } }).title, "Проблем не видно");
  assert.equal(report({ ...fine(), events: null }).state, "wait");
  assert.equal(report({ ...fine(), offline: true }).title, "Нет связи с агентом");
});

test("события собраны по видам, разобранные и доверенные не мешают", () => {
  const e = (id, kind, extra) => ({ id, kind, title: kind, text: "", ...extra });
  const r = report({
    ...fine(), devices: { aa: { mark: "trusted" } },
    events: [e(1, "device", { mac: "aa" }), e(2, "device", { mac: "bb" }), e(3, "device", { mac: "cc" }), e(4, "suspicious"), e(5, "suspicious", { done: true }), e(6, "call")],
  });
  assert.equal(r.state, "bad");
  assert.deepEqual(r.todo.map((t) => t.events.map((x) => x.id)), [[4], [2, 3]]); // срочное сверху
});

test("скрытый пункт возвращается, когда изменился", () => {
  const d = { ...fine(), fixes: { devices: 1, checked: 1, items: [{ level: "bad", ip: "192.0.2.1", port: 23, name: "Telnet" }] } };
  const key = report(d).todo[0].key;
  const r = report(d, [key]);
  assert.equal(r.todo.length, 0);
  assert.equal(r.hidden.length, 1);
  assert.notEqual(r.title, "Всё в порядке");
  d.fixes.items.push({ level: "bad", ip: "192.0.2.2", port: 23, name: "Telnet" });
  assert.equal(report(d, [key]).todo.length, 1);
});

test("выключенный фаервол и плохая связь", () => {
  const r = report({ ...fine(), fw: { supported: true, rawState: "x", enabled: false }, quality: { verdict: { level: "down", text: "нет" } } });
  assert.deepEqual(r.todo.map((t) => t.level), ["bad", "warn"]);
  assert.equal(report({ ...fine(), fw: { supported: true, rawState: "x", managed: true } }).todo.length, 0);
});
