"use strict";
// Выводы окна «Анализ пакетов» (web/lan-analyze.js). Запуск: make test-web.
// Скрипты страницы не модули, поэтому загружаем их так же, как браузер:
// в одну общую область. Адреса и имена в примерах выдуманы.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const page = vm.createContext({
  localStorage: { getItem: () => "en", setItem() {} },
  document: { documentElement: {}, addEventListener() {} },
  window: { addEventListener() {} },
});
for (const f of ["i18n-en.js", "i18n.js", "lan-analyze.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "../web", f), "utf8"), page, { filename: f });
}
const run = (code) => vm.runInContext(code, page);
const [analyze, tr, pathOf] = [run("laAnalyze"), run("tr"), run("laPath")];

const DEV = "192.0.2.10", MAC = "192.0.2.2";
const T0 = Date.UTC(2026, 0, 1, 12);
const pkt = (sec, dir, proto, src, dst, more = {}) => ({
  time: new Date(T0 + sec * 1000).toISOString(), dir, proto, src, dst, size: 54, kind: proto + " :1", summary: "", ...more,
});
// Агент отдаёт новые пакеты первыми.
const result = (pkts, d = {}, flows = []) => analyze([...pkts].reverse(), { ip: DEV, ...d }, flows);
const titles = (a) => Array.from(a.findings, (f) => f.title);
const range = (n) => Array.from({ length: n }, (_, i) => i);

const macChecks = range(10).flatMap((i) => [
  pkt(1, "out", "TCP", `${MAC}:${61000 + i}`, `${DEV}:${8000 + i}`),
  pkt(1, "in", "TCP", `${DEV}:${8000 + i}`, `${MAC}:${61000 + i}`),
]);
const devKnocks = range(10).map((i) => pkt(i / 2, "in", "TCP", `${DEV}:${50000 + i}`, `${MAC}:${20 + i}`));
const arpSweep = range(12).map((i) => pkt(i / 4, "bcast", "ARP", DEV, `192.0.2.${100 + i}`, { kind: "ARP" }));
const telnet = [pkt(0, "in", "TCP", `${DEV}:23`, `${MAC}:61000`, { kind: "Telnet", size: 300 })];
const flood = range(60).map((i) => pkt(i / 20, "bcast", "UDP", `${DEV}:5353`, "224.0.0.251:5353", { kind: "mDNS" }));
const unreachable = [pkt(0, "in", "ICMP", DEV, MAC, { kind: "ICMP", summary: "служебное сообщение ICMP: DestinationUnreachable(Port)" })];

test("проверка портов с этого Mac не выглядит нападением устройства", () => {
  const a = result([...macChecks, ...unreachable]);
  assert.equal(a.level, "ok");
  assert.deepEqual(titles(a), ["Этот Mac проверял порты устройства", "Устройство ответило, что порт закрыт"]);
  assert.ok(a.list.every((p) => p.label === ""));
});

test("перебор портов этого Mac подозрителен, а несколько портов нет", () => {
  const a = result(devKnocks);
  assert.equal(a.level, "bad");
  assert.equal(a.list.filter((p) => p.label === "suspicious").length, 10);
  assert.equal(result(devKnocks.slice(0, 7)).level, "ok");
  // Те же порты, но раз в минуту: это не перебор.
  assert.equal(result(range(10).map((i) => pkt(i * 60, "in", "TCP", `${DEV}:50000`, `${MAC}:${20 + i}`))).level, "ok");
});

test("устройство не спрячет перебор выбором своего порта", () => {
  for (const src of [1, 53, 443]) {
    const a = result(range(10).map((i) => pkt(i / 2, "in", "TCP", `${DEV}:${src}`, `${MAC}:${1000 + i}`)));
    assert.equal(a.level, "bad", `порт отправителя ${src}`);
    assert.deepEqual(Array.from(a.list, (p) => p.port).sort((x, y) => x - y), range(10).map((i) => 1000 + i));
  }
  // Пакеты с разных портов устройства не значат, что проверку начал Mac.
  assert.deepEqual(titles(result(range(10).map((i) => pkt(i / 2, "in", "TCP", `${DEV}:${20 + i}`, `${MAC}:61000`)))), []);
  // И ответы Mac на такой перебор тоже.
  assert.deepEqual(titles(result(range(10).flatMap((i) => [
    pkt(i / 2, "in", "TCP", `${DEV}:${20 + i}`, `${MAC}:${61000 + i}`),
    pkt(i / 2, "out", "TCP", `${MAC}:${61000 + i}`, `${DEV}:${20 + i}`),
  ]))), []);
});

test("поиск адресов по ARP: для роутера обычен, для устройства нет", () => {
  assert.equal(result(arpSweep).level, "warn");
  assert.equal(result(arpSweep, { isRouter: true }).level, "ok");
});

test("Telnet: предупреждаем о данных, а не о попытке соединиться", () => {
  assert.equal(result(telnet).level, "warn");
  assert.equal(result(telnet.map((p) => ({ ...p, size: 54 }))).level, "ok");
});

test("частые рассылки", () => {
  assert.equal(result(flood).level, "warn");
  assert.equal(result(range(60).map((i) => pkt(i * 5, "bcast", "UDP", `${DEV}:5353`, "224.0.0.251:5353", { kind: "mDNS" }))).level, "ok");
});

test("находки проверок и подозрительные адресаты входят в оценку", () => {
  assert.equal(result(telnet.slice(1), { check: { vulns: 2 } }).level, "warn");
  assert.equal(result([], {}, [{ label: "suspicious" }, { label: "normal" }]).level, "bad");
});

test("порт сервиса, а не случайный порт", () => {
  const a = result([
    pkt(0, "in", "TCP", `${DEV}:62078`, `${MAC}:61580`, { kind: "TCP :61580" }),
    pkt(1, "in", "TCP", `${DEV}:443`, `${MAC}:62078`, { kind: "HTTPS" }),
    pkt(2, "out", "UDP", `${MAC}:51264`, `${DEV}:137`, { kind: "NetBIOS" }),
  ]);
  assert.deepEqual(Array.from(a.list, (p) => [p.port, p.name]), [[137, "NetBIOS"], [443, "HTTPS"], [62078, "Синхронизация iPhone"]]);
});

test("статистика сходится с числом пакетов", () => {
  const all = [...macChecks, ...arpSweep, ...flood];
  const a = result(all);
  assert.equal(a.total.n, all.length);
  assert.equal(a.in.n + a.out.n + a.bcast.n, all.length);
  for (const k of ["kinds", "peers"]) assert.equal(a[k].reduce((s, x) => s + x.n, 0), all.length);
  assert.equal(a.bars.reduce((s, x) => s + x, 0), all.length);
});

test("без пакетов ничего не ломается", () => {
  const a = result([]);
  assert.equal(a.level, "ok");
  assert.equal(a.findings.length, 0);
  assert.equal(result(unreachable).bars[0], 1); // один пакет, отрезок нулевой длины
});

test("путь на графе: у ARP нет порта, рассылка идёт всем", () => {
  const names = (p) => Array.from(pathOf(result([p]).list[0], "Phone"), (n) => n[1]);
  assert.deepEqual(names(arpSweep[0]), ["Phone", "ARP", "Без порта", "Всем в сети"]);
  assert.deepEqual(names(flood[0]), ["Phone", "mDNS", "UDP 5353", "Всем в сети · 224.0.0.251"]);
  assert.deepEqual(names(macChecks[0]), ["Этот Mac", "Другой TCP", "TCP 8000", "Phone"]);
});

test("у всех выводов есть английский перевод", () => {
  const cases = [
    result([...devKnocks, ...telnet, ...arpSweep, ...flood], { check: { vulns: 1, risky: 1 } }, [{ label: "suspicious" }]),
    result([...macChecks, ...unreachable]), result(arpSweep, { isRouter: true }), result([macChecks[0]]),
    result([pkt(0, "in", "TCP", `${DEV}:80`, `${MAC}:61000`, { kind: "HTTP", size: 900 }), { ...telnet[0], src: `${DEV}:21` }]),
  ];
  const seen = new Set();
  for (const f of cases.flatMap((a) => Array.from(a.findings))) {
    seen.add(f.title.replace(/:.*/, ""));
    assert.doesNotMatch(tr(f.title) + tr(f.text), /[А-Яа-яЁё]/);
  }
  const src = fs.readFileSync(path.join(__dirname, "../web/lan-analyze.js"), "utf8");
  assert.equal(seen.size, src.match(/\badd\("|\badd\(d\./g).length, "проверены не все выводы");
});
