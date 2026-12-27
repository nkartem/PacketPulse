"use strict";
// Окно программы на вкладке «История» (web/app-traffic.js). Запуск: make test-web.
// Адреса и имена в примерах выдуманы.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const el = { addEventListener() {} };
const page = vm.createContext({
  localStorage: { getItem: () => "en", setItem() {} },
  document: { documentElement: {}, addEventListener() {}, getElementById: () => el },
  window: { addEventListener() {} }, addEventListener() {}, getSelection: () => null,
});
for (const f of ["i18n-en.js", "i18n.js", "common.js", "graph.js", "lan-analyze.js", "app-traffic.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "../web", f), "utf8"), page, { filename: f });
}
const run = (code) => vm.runInContext(code, page);
run(`const AN_LABEL = {}; const clock = (t) => String(t); const devByIP = () => null;`);
const [packets, analyze, links, packetsHTML, graphHTML, analysisHTML, tr] =
  ["apPackets", "apAnalyze", "apLinks", "apPacketsHTML", "apGraphHTML", "apAnalysisHTML", "tr"].map(run);

const conn = (more) => ({ proto: "tcp", localPort: "50000", remoteAddr: "198.51.100.1", remotePort: "443", service: "HTTPS", scope: "internet", site: "example.org", seenIn: 1, seenOut: 1, ...more });
const pkt = (c, dir, more) => ({ time: "2026-01-02T03:04:05Z", dir, conn: c, size: 100, data: 50, summary: "ACK", ...more });
const flow = (more) => ({ app: "curl", host: "example.org", addr: "198.51.100.1", port: "443", scope: "internet", rx: 900, tx: 100, label: "normal", reasons: [], ...more });
const res = (conns, pkts, more) => ({ supported: true, enabled: true, since: "2026-01-02T03:00:00Z", unknown: 0, conns, packets: pkts, ...more });
const both = (conns, pkts, flows = []) => analyze(packets(res(conns, pkts), flows), flows);
const titles = (a) => Array.from(a.findings, (f) => f.title).join("\n");
const view = (r, flows = []) => { const ps = packets(r, flows); return { res: r, flows, hist: null, packetsError: "", flowsError: "", ...ps, a: analyze(ps, flows) }; };
const opt = (more) => ({ view: "packets", dir: "", rows: 200, graph: "packets", node: "", ...more });

test("обычный обмен не вызывает тревоги", () => {
  const a = both([conn()], [pkt(0, "out"), pkt(0, "in", { size: 300 })], [flow()]);
  assert.equal(a.level, "ok");
  assert.deepEqual([a.in.n, a.in.bytes, a.out.n, a.out.bytes], [1, 300, 1, 100]);
  assert.match(a.findings.at(-1).text, /100%/);
});

test("нет данных: нет выводов", () => assert.equal(both([], []).findings.length, 0));

test("адресаты без ответа", () => {
  const syn = { flags: ["SYN"] };
  const many = Array.from({ length: 10 }, (_, i) => conn({ remoteAddr: `198.51.100.${i}`, seenIn: 0 }));
  assert.equal(both(many, many.map((_, i) => pkt(i, "out", syn))).level, "warn");
  assert.equal(both(many.slice(0, 2), [pkt(0, "out", syn), pkt(1, "out", syn)]).level, "ok");
  assert.doesNotMatch(titles(both([conn()], [pkt(0, "out", syn)])), /не ответили/); // ответ был
});

test("кто подключался к программе", () => {
  const syn = pkt(0, "in", { flags: ["SYN"] });
  assert.match(titles(both([conn()], [syn])), /из интернета/);
  assert.match(titles(both([conn({ scope: "lan" })], [syn])), /из локальной сети/);
  assert.doesNotMatch(titles(both([conn()], [pkt(0, "in", { flags: ["SYN", "ACK"] })])), /подключались/);
});

test("оценка адресата переходит на пакеты и граф", () => {
  const d = packets(res([conn(), conn({ remoteAddr: "198.51.100.2", site: "bad.example" })], [pkt(0, "in"), pkt(0, "in"), pkt(1, "in")]),
    [flow({ addr: "198.51.100.2", label: "suspicious" })]);
  const l = links(d.list, "curl");
  assert.deepEqual(Array.from(l, (x) => [x.path[3][1], x.weight, x.label]), [["bad.example", 1, "suspicious"], ["example.org", 2, ""]]);
});

test("порт сервиса, а не случайный", () => {
  const d = packets(res([conn({ localPort: "8080", remotePort: "60000" }), conn()], [pkt(0, "in"), pkt(1, "in")]), []);
  assert.deepEqual(Array.from(d.conns, (c) => c.port), [8080, 443]);
});

test("направление и длинный список", () => {
  const d = view(res([conn()], [pkt(0, "in"), pkt(0, "out"), pkt(0, "out")]));
  assert.equal(packetsHTML(d, opt({ dir: "out" })).match(/↑ отправлен</g).length, 2);
  assert.doesNotMatch(packetsHTML(d, opt({ dir: "out" })), /↓ принят</);
  assert.match(packetsHTML(d, opt({ rows: 2 })), /data-ap-more/);
});

test("без захвата окно говорит, что нужен sudo", () => {
  const d = view(res([], [], { enabled: false }), [flow()]);
  assert.match(packetsHTML(d, opt()), /make agent-sudo/);
  assert.match(graphHTML(d, opt(), "curl", "hour"), /make agent-sudo/);
  assert.match(graphHTML(d, opt({ graph: "period" }), "curl", "hour"), /example\.org/);
});

test("узел графа оставляет свои пакеты", () => {
  const d = view(res([conn(), conn({ site: "other.example" })], [pkt(0, "in"), pkt(1, "in"), pkt(1, "in")]));
  assert.equal(graphHTML(d, opt({ node: "3:other.example" }), "curl", "hour").match(/↓ принят</g).length, 2);
});

test("текст из сети не становится разметкой", () => {
  const x = `"><img src=x onerror=alert(1)>`;
  const flows = [flow({ app: x, host: x, addr: x, port: x, asName: x, label: "suspicious", reasons: [{ code: "new", text: x }] })];
  const d = view(res([conn({ site: x, host: x, service: x, remoteAddr: x, remotePort: x })], [pkt(0, "in", { summary: x })], { error: x }), flows);
  const all = packetsHTML(d, opt()) + analysisHTML(d, "hour") + graphHTML(d, opt({ node: "3:" + x }), x, "hour") + graphHTML(d, opt({ graph: "period", node: "2:" + x }), x, "hour");
  assert.doesNotMatch(all, /<img/);
});

test("у всех текстов окна есть английский перевод", () => {
  const src = fs.readFileSync(path.join(__dirname, "../web/app-traffic.js"), "utf8").replace(/^\s*\/\/.*$/gm, "").replace(/\s\/\/ .*$/gm, "");
  const left = tr(src).match(/[А-Яа-яЁё][^"`<>$]*/g);
  assert.equal(left, null, String(left?.join("\n")));
});

test("направление пакета по-английски", () => assert.equal(tr("↑ отправлен") + tr("↓ принят"), "↑ sent↓ received"));
