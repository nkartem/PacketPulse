"use strict";
// Окно «Анализ» и граф вкладки «Пакеты» (web/review.js). Запуск: make test-web.
// Адреса и имена в примерах выдуманы.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const button = { addEventListener() {}, dataset: {} };
const page = vm.createContext({
  localStorage: { getItem: () => "en", setItem() {} },
  document: { documentElement: {}, addEventListener() {}, getElementById: () => button },
  window: { addEventListener() {} },
});
for (const f of ["i18n-en.js", "i18n.js", "common.js", "graph.js", "lan-analyze.js", "review.js"]) {
  let src = fs.readFileSync(path.join(__dirname, "../web", f), "utf8");
  // Из остальных файлов нужны только эти мелочи.
  if (f === "graph.js") src = `const ws = { applied: "" }, AN_LABEL = { suspicious: { t: "Подозрительный", c: "bad" } }; const clock = () => "12:00", sparkSVG = () => "";` + src;
  vm.runInContext(src, page, { filename: f });
}
const run = (code) => vm.runInContext(code, page);
const [pathOf, hit, graph, analysis, bar, tr] = ["rvPath", "rvHit", "rvGraphHTML", "rvAnalysisHTML", "rvBarHTML", "tr"].map(run);

const noName = () => "";
const flow = (more) => ({ client: "192.0.2.10", server: "198.51.100.20", app: "TLS", l4: "TCP", port: 443, conns: 1, packets: 4, up: 100, down: 900, label: "normal", filter: "tls", ...more });
const names = (f, by = "addr", name = noName) => Array.from(pathOf(f, by, name), (n) => n[1]);
const review = (flows, more) => ({ source: "live", packets: 10, bytes: 1000, start: "2026-01-02T03:04:05Z", duration: 2, level: "ok", findings: [], bars: [1], protos: [], hosts: [], procs: [], flows, flowCount: flows.length, ...more });
const pick = (more) => ({ by: "addr", q: "", app: "", label: "", node: "", ...more });

test("путь на графе", () => {
  assert.deepEqual(names(flow({ host: "example.org", clientSelf: true })), ["Этот Mac", "TLS", "TCP 443", "example.org"]);
  assert.deepEqual(names(flow({ proc: "curl" }), "proc"), ["curl", "TLS", "TCP 443", "198.51.100.20"]);
  assert.deepEqual(names(flow(), "proc")[0], "Не определена");
  assert.deepEqual(names(flow({ app: "ARP", l4: "", port: 0, server: "", cast: true })), ["192.0.2.10", "ARP", "Без порта", "Всем в сети"]);
  assert.deepEqual(names(flow({ app: "TCP", port: 0, ports: 20 }))[2], "Много портов");
  assert.deepEqual(names(flow({ server: "", addrs: 20 }))[3], "Много адресов");
  assert.deepEqual(names(flow(), "addr", (ip) => (ip === "192.0.2.10" ? "Phone" : "")), ["Phone", "TLS", "TCP 443", "198.51.100.20"]);
});

test("поиск и фильтры", () => {
  const f = flow({ host: "example.org", proc: "curl" });
  for (const q of ["EXAMPLE", "curl", "tcp 443", "192.0.2", " tls "]) assert.ok(hit(f, pick({ q }), noName), q);
  assert.ok(!hit(f, pick({ q: "другое" }), noName));
  assert.ok(hit(flow({ clientSelf: true }), pick({ q: "this mac" }), noName)); // ищем и по переводу
  assert.ok(!hit(f, pick({ app: "DNS" }), noName));
  assert.ok(!hit(f, pick({ label: "suspicious" }), noName));
});

test("граф: не больше 40 связей, узел оставляет свои", () => {
  const many = Array.from({ length: 60 }, (_, i) => flow({ server: `198.51.100.${i}` }));
  assert.match(graph(review(many), pick(), noName), /40 из 60/);
  const html = graph(review(many), pick({ node: "3:198.51.100.7" }), noName);
  assert.equal(html.match(/data-rv-filter/g).length, 1);
  assert.match(graph(review(many), pick({ q: "нет такого" }), noName), /Ничего не найдено/);
});

test("текст из пакетов не становится разметкой", () => {
  const x = `"><img src=x onerror=alert(1)>`;
  const f = flow({ client: x, server: x, host: x, app: x, proc: x, filter: x, reasons: [x], label: "suspicious" });
  const share = [{ name: x, host: x, packets: 1, bytes: 1, filter: x }];
  const r = review([f], { findings: [{ kind: "scan", level: "bad", title: x, text: x, who: x, filter: x }], protos: share, hosts: share, procs: share });
  const all = graph(r, pick({ q: "" }), noName) + graph(r, pick({ by: "proc", node: "1:" + x }), noName) + analysis(r, noName) + bar(r, pick({ q: x }));
  assert.doesNotMatch(all, /<img/);
});

test("у всех текстов окна есть английский перевод", () => {
  const src = fs.readFileSync(path.join(__dirname, "../web/review.js"), "utf8").replace(/^\s*\/\/.*$/gm, "").replace(/\s\/\/ .*$/gm, "");
  const html = fs.readFileSync(path.join(__dirname, "../web/index.html"), "utf8").match(/<button[^>]*id="ws(Review|Graph)".*/g).join("\n");
  const left = tr(src + html).match(/[А-Яа-яЁё]+/g);
  assert.equal(left, null, String(left));
});

test("подсказка о видимости: есть при захвате, нет у файла", () => {
  const r = { packets: 1, bytes: 60, start: "2026-01-01T00:00:00Z", duration: 1, flowCount: 0, level: "", findings: [], bars: [], protos: [], hosts: [], procs: [] };
  const hint = "Обычно здесь виден только трафик этого Mac";
  run(`ws.status = { source: "live" }`);
  assert.ok(analysis(r, noName).includes(hint));
  run(`ws.status = { source: "file" }`);
  assert.ok(!analysis(r, noName).includes(hint));
});

test("подсказка на вкладке «Пакеты» переведена целиком", () => {
  const html = fs.readFileSync(path.join(__dirname, "../web/index.html"), "utf8");
  const block = html.match(/<details class="ws-scope"[\s\S]*?<\/details>/)[0];
  const texts = block.split(/<[^>]+>/).map((s) => s.trim()).filter(Boolean);
  assert.ok(texts.length > 10);
  for (const t of texts) assert.doesNotMatch(tr(t), /[А-Яа-яЁё]/);
});
