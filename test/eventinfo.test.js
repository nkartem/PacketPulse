"use strict";
// Окно события (web/eventinfo.js). Запуск: make test-web. Адреса и имена
// в примерах выдуманы.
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
  for (const f of ["i18n-en.js", "i18n.js", "common.js", "events.js", "eventinfo.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../web", f), "utf8"), ctx, { filename: f });
  }
  return (name) => vm.runInContext(name, ctx);
}
const ru = page("ru"), en = page("en");

const proc = (over) => ({ pids: [5], name: "scan", path: "/opt/scan", user: "root", started: "2026-03-05T09:00:00Z", sign: { kind: "none" },
  parents: [{ pid: 1, name: "launchd" }], autostart: [], notes: [{ level: "warn", text: "У программы нет подписи: кто её сделал, проверить нельзя." }], sha256: "ab", ...over });
const item = (event, over) => ({ old: false, journal: true, links: [], ports: [], device: null, ...over,
  event: { id: 1, time: "2026-03-05T10:00:00Z", kind: "suspicious", title: "Похоже на перебор портов", text: "scan → 192.0.2.9 · разных портов за минуту: 20", details: {}, ...event } });
const full = () => item({ details: { app: "scan", pids: [5], addr: "192.0.2.9", ports: ["23", "4000"], from: "2026-03-05T09:59:30Z", count: 2, copy: "other", proc: proc() } }, {
  old: true,
  device: { ip: "192.0.2.9", mac: "02:00:00:00:00:09", name: "Printer", vendor: "Acme", online: true, guess: true, mark: "trusted" },
  ports: [{ port: "23", name: "Telnet", desc: "Почтовый сервер: принимает письма.", risk: "bad" }, { port: "4000" }],
  links: [{ addr: "192.0.2.9", port: "23", count: 2, rx: 10, tx: 20, first: "2026-03-05T09:59:30Z", last: "2026-03-05T09:59:31Z" }] });

// Страница переводит каждый кусок текста и подсказки отдельно: проверяем так же.
function untranslated(html) {
  const parts = html.split(/<[^>]*>/).concat([...html.matchAll(/(?:title|aria-label|placeholder)="([^"]*)"/g)].map((m) => m[1]));
  return [...new Set(parts.map((p) => en("tr")(p.trim())).filter((p) => CYR.test(p)))];
}

test("в окне есть программа, устройство, порты и соединения", () => {
  const html = ru("evInfoHTML")(full());
  assert.doesNotMatch(html, />(false|undefined|null)</);
  for (const s of ["/opt/scan", "не подписана", "launchd", "Printer", "02:00:00:00:00:09", "Telnet", "4000", "Соединения с этим адресом",
    'data-evi="device"', 'data-evi="app"', 'data-evi="journal"', "другая сборка PacketPulse"]) assert.ok(html.includes(s), s);
});

test("чужая разметка не проходит", () => {
  const x = `<img src=x>"`;
  const it = item({ title: x, text: x, details: { app: x, addr: x, host: x, page: x, file: x, path: x, port: x, hosts: [x], ports: [x] } }, {
    device: { ip: x, mac: x, name: x, vendor: x }, ports: [{ port: x, name: x, desc: x }], links: [{ addr: x, port: x, site: x, count: 1, rx: 0, tx: 0, first: 0 }] });
  assert.doesNotMatch(ru("evInfoHTML")(it, proc({ name: x, path: x, user: x })), /<img/);
});

test("старое событие без подробностей", () => {
  const html = ru("evInfoHTML")(item({ details: undefined }, { old: true, journal: false }));
  assert.match(html, /прошлая версия агента/);
  assert.doesNotMatch(html, /undefined|null|NaN|data-evi/);
});

test("тест скорости macOS узнаётся по подписи, а не только по имени", () => {
  const up = (p, over) => ru("evInfoHTML")(item({ kind: "upload", title: "Необычно большая отправка", details: { app: "networkQuality", pids: [5], path: "/usr/bin/networkQuality", checked: "same", bytes: 2e8, proc: p, ...over } }));
  assert.match(up(proc({ path: "/usr/bin/networkQuality", sign: { kind: "apple" } })), /По подписи это тест скорости/);
  assert.match(up(proc({ pids: [], path: "/usr/bin/networkQuality", sign: { kind: "apple" } })), /агент не смог[^]*могли подменить/);
  const nq = proc({ path: "/usr/bin/networkQuality", sign: { kind: "apple" } });
  for (const [p, over] of [[proc({ path: "/tmp/networkQuality" })], [nq, { checked: "changed" }], [nq, { checked: undefined }], [nq, { pids: [5, 6] }]]) {
    assert.doesNotMatch(up(p, over), /По подписи это/);
  }
  assert.match(up(nq, { path: "/tmp/networkQuality", checked: "changed" }), /уже другой файл[^]*\/tmp\/networkQuality/);
  assert.match(up(nq, { pids: [5, 6] }), /несколько процессов/);
});

test("всё переведено на английский", () => {
  const left = untranslated(en("evInfoHTML")(full()));
  const kinds = ["upload", "device", "blocked", "network", "port", "portclosed", "vuln", "autostart", "offline", "online", "camera", "mic", "stream", "suspicious", "record"];
  const titles = Object.keys(en("EV_HELP")).filter((t) => CYR.test(t)).concat("Новые точки с именем вашей сети Wi-Fi");
  const some = { app: "a", path: "/x", file: "/y", addr: "192.0.2.1", port: "22", page: "/p", hosts: ["192.0.2.1"], bytes: 1e8 };
  for (const k of kinds) left.push(...untranslated(en("evInfoHTML")(item({ kind: k, title: "x", text: "", details: some }, { device: { ip: "192.0.2.1", mac: "a" } }), proc())));
  for (const t of titles) left.push(...untranslated(en("evInfoHTML")(item({ title: t, text: "" }))));
  left.push(...untranslated(en("evInfoHTML")(item({ kind: "upload", title: "x", text: "", details: { app: "networkQuality", bytes: 1, usual: 5 } }, { links: full().links }))));
  left.push(...untranslated(en("evInfoHTML")(item({ kind: "upload", title: "x", text: "", details: { app: "a", pids: [5], path: "/usr/bin/networkQuality", checked: "same", proc: proc({ path: "/usr/bin/networkQuality", sign: { kind: "apple" } }) } }))));
  left.push(...untranslated(en("evInfoHTML")(item({ kind: "upload", title: "x", text: "", details: { app: "networkQuality", copy: "same", pids: [5, 6], path: "/x", proc: proc({ pids: [] }) } }))));
  left.push(...untranslated(en("evInfoHTML")(item({ details: { app: "a", path: "/x", checked: "changed", proc: proc() } }))));
  left.push(...untranslated(en("evOpen")({ title: "x" })));
  // Строки, которые появляются по нажатию.
  const src = fs.readFileSync(path.join(__dirname, "../web/eventinfo.js"), "utf8");
  left.push(...[...src.matchAll(/(?:textContent = |openModal\()"([^"]+)"/g)].map((m) => en("tr")(m[1])).filter((s) => CYR.test(s)), ...untranslated(en("tr")("← Все уведомления")));
  assert.deepEqual([...new Set(left)], []);
});
