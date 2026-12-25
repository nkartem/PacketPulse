"use strict";
// Сводка по своему домену (шестерёнка): DNS, регистрация, сертификаты и защита
// почты. Собирает агент (internal/collector/domain.go), здесь только показ.

const DOM_LEVEL = { bad: ["bad", "Исправьте"], warn: ["warn", "Обратите внимание"], info: ["", "К сведению"], good: ["ok", "В порядке"] };
const DOM_CERT = { ok: ["ok", "в порядке"], expired: ["bad", "просрочен"], name: ["bad", "другое имя"], untrusted: ["bad", "нет доверия"], none: ["", "не отвечает"] };

function openDomain() {
  const body = openModal("Проверка домена", `<p class="muted small">Для владельцев сайта или почты на своём домене: что видно о нём всем и что стоит исправить. Агент читает только открытые записи и сертификат сайта, ничего не подбирает и не меняет.</p>
    <form id="domForm" class="dom-form"><input id="domName" class="ws-input" placeholder="example.com" aria-label="Домен" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="253" required>
      <input id="domSel" class="ws-input" placeholder="Селектор DKIM, если знаете" aria-label="Селектор DKIM, если знаете" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="62">
      <button class="btn2" id="domGo">Проверить домен</button></form>
    <p class="muted small">Имя домена уйдёт вашему серверу DNS, реестру доменов (rdap.org) и журналу сертификатов Cert Spotter.</p>
    <div id="domOut" aria-live="polite"></div>`, true);
  const form = body.querySelector("#domForm"), out = body.querySelector("#domOut"), go = body.querySelector("#domGo");
  body.querySelector("#domName").focus();
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    go.disabled = true;
    out.innerHTML = `<p class="muted">Проверяю, это займёт до минуты…</p>`;
    try {
      const r = await postJSON("api/domain", { domain: domainASCII(body.querySelector("#domName").value), selector: body.querySelector("#domSel").value.trim() });
      out.innerHTML = domainHTML(r);
    } catch (err) {
      out.innerHTML = `<div class="banner inline err">${esc(err.message)}</div>`;
    }
    go.disabled = false;
  });
}

// Из адреса страницы берём имя сайта, а «пример.рф» браузер сам переводит в xn--….
function domainASCII(s) {
  s = s.trim();
  try { return new URL(/^https?:\/\//i.test(s) ? s : "http://" + s).hostname; } catch { return s; }
}

const domDate = (d) => (d && !d.startsWith("0001") ? new Date(d).toLocaleDateString(LOCALE) : "—");

function domainHTML(r) {
  const count = (l) => r.findings.filter((f) => f.level === l).length;
  const findings = r.findings.map((f) => {
    const [cls, label] = DOM_LEVEL[f.level] || DOM_LEVEL.info;
    return `<li><span class="tag ${cls}">${label}</span><div><b>${esc(f.title)}</b><div class="small">${esc(f.text)}</div>${f.detail ? `<code class="small">${esc(f.detail)}</code>` : ""}</div></li>`;
  }).join("");
  const rec = (list) => `<div class="table-wrap"><table class="static dom-recs"><tbody>${list.map((x) => `<tr><td><b>${esc(x.type)}</b></td>
    <td class="mono">${x.type === "A" || x.type === "AAAA" ? `<a href="#" class="ip" data-ip="${esc(x.value)}">${esc(x.value)}</a>` : esc(x.value)}${x.owner ? `<div class="muted small">${esc(x.owner)}</div>` : ""}</td></tr>`).join("")}</tbody></table></div>`;
  const g = r.reg;
  const reg = g ? `<h3>Регистрация</h3><dl class="dom-reg">
    <dt>Имя</dt><dd>${esc(g.name)}</dd>${g.registrar ? `<dt>Регистратор домена</dt><dd>${esc(g.registrar)}</dd>` : ""}
    <dt>Зарегистрирован</dt><dd>${domDate(g.registered)}</dd><dt>Оплачен до</dt><dd>${domDate(g.expires)}</dd></dl>` : "";
  const certs = r.certs.length ? `<h3>Сертификат сайта</h3><div class="table-wrap"><table class="static"><thead><tr><th>Сайт</th><th>Состояние</th><th>Кто выдал</th><th>Действует до</th><th>Шифрование</th></tr></thead>
    <tbody>${r.certs.map((c) => { const [cls, t] = DOM_CERT[c.state] || DOM_CERT.none; return `<tr><td>${esc(c.host)}</td><td><span class="tag ${cls}">${t}</span></td><td>${esc(c.issuer || "—")}</td><td>${domDate(c.to)}</td><td>${esc(c.version || "—")}</td></tr>`; }).join("")}</tbody></table></div>` : "";
  const log = `<h3>Имена из журналов сертификатов</h3>
    <p class="muted small">Каждый выданный сертификат попадает в открытый журнал, поэтому эти имена видны всем. Проверьте, нет ли среди них забытых сайтов и сертификатов, которые вы не заказывали.</p>
    ${r.logNote ? `<p class="small">${esc(r.logNote)}</p>` : ""}
    ${r.names.length ? `<div class="dom-names">${r.names.map((n) => `<code>${esc(n)}</code>`).join("")}</div>
      <details class="dom-log"><summary>Действующие сертификаты: ${fmtNum(r.log.length)}</summary><div class="table-wrap"><table class="static"><thead><tr><th>Выдан</th><th>Действует до</th><th>Кто выдал</th><th>Имена</th></tr></thead>
      <tbody>${r.log.map((c) => `<tr><td>${domDate(c.from)}</td><td>${domDate(c.to)}</td><td>${esc(c.issuer)}</td><td class="dom-cn">${esc(c.names.join(", "))}</td></tr>`).join("")}</tbody></table></div></details>`
      : r.logNote ? "" : `<p class="small">Действующих сертификатов в журналах нет.</p>`}`;
  return `<h3 class="dom-title">${esc(r.domain)}</h3>
    <p class="small">Исправить: ${count("bad")} · обратить внимание: ${count("warn")} · в порядке: ${count("good")}</p>
    <ul class="dom-find">${findings}</ul>
    ${r.mail.length ? `<h3>Защита почты</h3>${rec(r.mail)}` : ""}${certs}${reg}
    <h3>Записи DNS</h3>${rec(r.dns)}${log}`;
}
