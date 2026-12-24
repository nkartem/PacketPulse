"use strict";
// Порты и уязвимости устройства: блок в окне устройства и итог на карточке.

const CHECK_PHASE = {
  ports: "Проверяю известные порты", full: "Проверяю все порты, это может занять несколько минут",
  vulns: "Сверяю программы с базой уязвимостей", audit: "Проверяю настройки устройства",
};
const RISK = { warn: ["warn", "лучше закрыть, если не пользуетесь"], bad: ["bad", "опасно"] };
const SEVERITY = {
  critical: ["bad", "критическая"], high: ["bad", "высокая"], medium: ["warn", "средняя"], low: ["ok", "низкая"],
};
const VULNS_SHOWN = 8;
const PORT_CHANGE = {
  opened: ["warn", "открылся"], closed: ["ok", "закрылся"],
  silent: ["", "перестал отвечать", "Порт закрыл брандмауэр, сервис выключен или ответ потерялся: точно сказать нельзя"],
  answered: ["warn", "стал отвечать", "Раньше этот порт UDP молчал. Он мог быть открыт и тогда"],
  found: ["", "нашли впервые", "Этот порт раньше не проверяли, поэтому неизвестно, когда он открылся"],
};

let checkTimer = null;
state.checkAll = false;   // раскрыт ли весь список уязвимостей
state.checkTab = "ports"; // ports, vulns или audit
state.portLog = false;    // показаны ли прошлые изменения портов

function stopCheckPoll() { clearTimeout(checkTimer); checkTimer = null; }

async function renderCheck(d) {
  const box = $("dev-check");
  if (!box || d.isSelf) return;
  let r;
  try { r = await getJSON("api/lan/check?ip=" + encodeURIComponent(d.ip)); } catch (e) { r = { failed: e.message }; }
  if (box.isConnected && state.devModal === d.ip) drawCheck(d, r);
}

// Вкладки и кнопки обновляются сами, а поле модели стоит отдельно, чтобы
// обновление не стирало то, что в него пишут.
function checkPanel(d) {
  return `<div class="panel pass"><div id="dev-check"></div>
    ${d.mac ? `<form id="dev-model" class="dev-rename" data-mac="${esc(d.mac)}" data-ip="${esc(d.ip)}" hidden>
      <label for="dev-model-in">Модель</label>
      <input id="dev-model-in" maxlength="40" value="${esc(d.customModel || "")}" placeholder="например, QE55Q60B" autocomplete="off">
      <button class="btn2">Сохранить и проверить</button>
      <span class="muted small" id="dev-model-note">Впишите, если устройство не назвало её само или ошиблось</span>
    </form>` : ""}
    <div id="dev-check-body" role="tabpanel"></div></div>`;
}

function drawCheck(d, r) {
  const box = $("dev-check");
  if (!box) return;
  state.check = r;
  const vulns = state.checkTab === "vulns";
  setHTML(box, checkHead(d, r));
  setHTML($("dev-check-body"), r.failed ? "" : vulns ? aboutHTML(d, r) + vulnsHTML(r.vulns) : state.checkTab === "audit" ? auditHTML(r.audit) : portsHTML(r.ports, r));
  if ($("dev-model")) $("dev-model").hidden = !vulns || !!r.failed;
  stopCheckPoll();
  if (r.running) checkTimer = setTimeout(() => renderCheck(d), 1000); // ход проверки обновляем чаще
}

function checkHead(d, r) {
  if (r.failed) return `<h3>Порты и уязвимости</h3><div class="banner inline err">${esc(r.failed)}</div>`;
  const btn = (what, text, title) => `<button class="btn2" data-check="${what}" data-ip="${esc(d.ip)}" title="${title}">${text}</button>`;
  const tab = (id, text, n) => `<button role="tab" data-check-tab="${id}" aria-selected="${state.checkTab === id}" class="${state.checkTab === id ? "active" : ""}">${text}${n === undefined ? "" : ` <small>${n}</small>`}</button>`;
  const pct = r.total ? Math.round((100 * r.done) / r.total) : 0;
  const head = r.running
    ? `<div class="check-run"><div class="scanbar"><span style="width:${pct}%"></span></div>
        <span class="muted small">${CHECK_PHASE[r.running] || ""}${r.total ? `: ${fmtNum(r.done)} из ${fmtNum(r.total)}` : "…"}</span>
        ${btn("stop", "Остановить", "Прервать проверку")}</div>`
    : `<div class="check-btns">${state.checkTab === "vulns"
      ? btn("vulns", "Проверить уязвимости", "Узнать модель и версии программ и найти их в базе NVD")
      : state.checkTab === "audit" ? btn("audit", "Проверить настройки", "Веб-страницы, шифрование, SSH, общий доступ и забытые файлы. Обычно одна-две минуты")
      : btn("ports", "Проверить порты", "Известные порты TCP и UDP, несколько секунд")
        + btn("full", "Проверить все порты", "Все 65535 портов TCP и известные сервисы UDP, до 10 минут")}</div>`;
  return `<div class="tabs seg check-tabs" role="tablist">${tab("ports", "Порты", r.ports?.ports.length)}${tab("vulns", "Уязвимости", r.vulns?.vulns.filter((x) => !x.similar).length)}${tab("audit", "Аудит", r.audit?.findings.filter((x) => x.level !== "info").length)}</div>${head}
    ${r.error ? `<div class="banner inline err">${esc(r.error)}</div>` : ""}`;
}

// Что известно об устройстве: по этим словам и ищем в базе.
function aboutHTML(d, r) {
  const a = r.about || {}, model = d.customModel || a.model || d.fp?.model;
  if (!model && !a.firmware) {
    return r.vulns || r.ports ? `<div class="banner inline">Устройство не назвало свою модель. Так ведёт себя большинство, а общего способа её спросить нет.
      <b>Что можно сделать.</b> Включите устройство и проверьте ещё раз: спящее не отвечает.
      Или впишите модель выше: она есть на наклейке и в настройках, обычно в разделе «Об устройстве».</div>` : "";
  }
  return `<h4>Что известно об устройстве</h4>${kv([
    ["Модель", `${esc(model)}${d.customModel ? ` <span class="muted small">(вручную)</span>` : ""}`, true],
    ["Прошивка", [a.firmware, a.firmwareDate].filter(Boolean).join(" · ")],
    ["Операционная система", a.os],
    ["Программы", (a.products || []).map((p) => p.name + " " + p.version).join(", ")],
    ["Откуда узнали", (a.sources || []).join(", ")],
  ].filter((x) => x[1] && x[1] !== "undefined"))}`;
}

// Что изменилось с прошлой проверки и раньше.
function portChangesHTML(r) {
  const log = r.portLog || [], at = Date.parse(r.ports.at);
  const last = log.length && Date.parse(log[0].at) === at ? log[0] : null;
  const older = last ? log.slice(1) : log;
  const rows = (x) => `<div class="port-changes">${x.changes.map(portChangeRow).join("")}${x.more
    ? `<div class="muted small">и ещё ${fmtNum(x.more)}</div>` : ""}</div>`;
  const now = last ? `<div class="muted small">Прошлая проверка: ${agoSpan(last.prev)}</div>${rows(last)}`
    : r.portsPrev ? `<div class="muted small">С прошлой проверки ничего не изменилось. Она была ${agoSpan(r.portsPrev)}</div>`
    : `<div class="muted small">Сравнивать пока не с чем. Изменения появятся после следующей проверки.</div>`;
  const when = (t) => esc(new Date(t).toLocaleString(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }));
  return `<h4>Что изменилось</h4>${now}
    ${older.length ? state.portLog
      ? older.map((x) => `<div class="port-when muted small">${when(x.at)}</div>${rows(x)}`).join("")
      : `<button class="btn2 more" data-port-log>Прошлые изменения</button>` : ""}`;
}

function portChangeRow(c) {
  const [cls, label, hint] = PORT_CHANGE[c.kind] || ["", c.kind];
  const bad = c.risk === "bad" && c.kind !== "closed" && c.kind !== "silent";
  return `<div><span class="mono">${c.port}</span> <span class="muted small">${c.proto === "udp" ? "UDP" : "TCP"}</span>
    <span>${esc(c.name)}</span> <span class="${bad ? "tag bad" : cls ? "tag " + cls : "muted small"}"${hint ? ` title="${hint}"` : ""}>${esc(label)}</span></div>`;
}

function portsHTML(p, r) {
  if (!p) return `<div class="muted small">Порты ещё не проверяли.</div>`;
  const when = `<span class="muted small">${p.full ? "Проверены все порты TCP" : "Проверены известные порты TCP"} (${fmtNum(p.checked)}), ${agoSpan(p.at)}</span>${udpNote(p)}`;
  if (!p.ports.length) {
    return `<h4>Открытые порты</h4>${when}<div class="check-empty">${p.silent
      ? "Устройство не ответило ни на одном порту: оно спит или закрыто брандмауэром."
      : "Открытых портов не нашли."}</div>${portChangesHTML(r)}`;
  }
  return `<h4>Открытые порты: ${p.ports.length}</h4>${when}
    ${portChangesHTML(r)}
    <div class="check-list">${p.ports.map((x) => `<div class="check-row">
      <div class="check-key mono">${x.port}<div class="muted small">${x.proto === "udp" ? "UDP" : "TCP"}</div></div>
      <div><div><b>${esc(x.name)}</b> ${RISK[x.risk] ? `<span class="tag ${RISK[x.risk][0]}">${RISK[x.risk][1]}</span>` : ""}</div>
        <div class="small">${esc(x.desc)}</div>
        ${x.banner || x.title ? `<div class="muted small">Ответ: <span class="mono" translate="no">${esc([x.title, x.banner].filter(Boolean).join(" · "))}</span></div>` : ""}</div>
    </div>`).join("")}</div>`;
}

// Молчащий порт UDP не называем закрытым: отличить одно от другого нельзя.
function udpNote(p) {
  const u = p.udp;
  if (!u) return `<div class="muted small">Порты UDP ещё не проверяли: нажмите «Проверить порты».</div>`;
  const open = p.ports.filter((x) => x.proto === "udp").length;
  return `<div class="muted small">Известных сервисов UDP проверено: ${u.checked}. Ответили: ${open}, закрыты: ${u.closed}, молчат: ${u.silent.length}${u.silent.length
    ? ` <span title="Порты: ${u.silent.join(", ")}">(это может быть и открытый порт, который не понял запрос)</span>` : ""}.</div>`;
}

function vulnsHTML(v) {
  if (!v) return `<h4>Известные уязвимости</h4><div class="muted small">Уязвимости ещё не проверяли.</div>`;
  // Записи о других моделях той же марки в счёт не идут: это только повод сверить.
  const own = v.vulns.filter((x) => !x.similar), similar = v.vulns.filter((x) => x.similar);
  const shown = state.checkAll ? own : own.slice(0, VULNS_SHOWN);
  const checked = v.checked.map((c) => `<span class="chip" title="${c.similar ? "похожие устройства" : c.byModel ? "поиск по модели" : "порт " + c.port}">${esc(c.name)}<small>${c.count}</small></span>`).join("");
  const exact = v.vulns.some((x) => !x.byModel), byModel = own.some((x) => x.byModel);
  const notes = [
    exact && "Совпала версия программы. Это значит «возможно уязвимо»: на самом устройстве дыру никто не пробовал.",
    exact && v.checked.some((c) => c.distro) && "Программа из сборки Linux: там исправления часто ставят, не меняя номер версии, поэтому часть записей может быть уже закрыта.",
    byModel && "Записи с пометкой «по модели» найдены по названию устройства: версию прошивки программа не сверяла, и они могут к ней не относиться.",
    v.checked.some((c) => c.byModel && !c.count) && "Ноль рядом с названием: в базе нет записей именно о нём. Производители бытовой техники сообщают туда не обо всех дырах.",
    own.length > 0 && "Что делать: обновите прошивку или программу, а ненужный сервис выключите. Описания в базе только на английском.",
  ].filter(Boolean);
  return `<h4>Известные уязвимости${own.length ? `: ${own.length}` : ""}</h4>
    <span class="muted small">По базе NVD, ${agoSpan(v.at)}</span>
    ${v.error ? `<div class="banner inline err">Проверили не всё: ${esc(v.error)}</div>` : ""}
    ${checked ? `<div class="chips check-chips">${checked}</div>` : ""}
    ${notes.map((n) => `<p class="muted small">${n}</p>`).join("")}
    ${own.length ? `<div class="check-list">${shown.map(vulnRow).join("")}</div>
      ${shown.length < own.length ? `<button class="btn2 more" data-check-all>Показать все</button>` : ""}`
    : v.error && !v.checked.length ? ""
    : `<div class="check-empty">${v.checked.length
      ? "В базе нет записей об этих программах и моделях. Это не гарантия: о части дыр ещё никто не знает."
      : "Устройство не сообщило ни версий программ, ни точной модели, поэтому сверять с базой нечего. Это не значит, что уязвимостей нет."}</div>`}
    ${similar.length ? `<h4>О похожих устройствах: ${similar.length}</h4>
      <p class="muted small">Эти записи о другой технике той же марки. Сверьте модель и год в описании: к вашему устройству они могут не относиться.</p>
      <div class="check-list">${similar.map(vulnRow).join("")}</div>` : ""}`;
}

function vulnRow(x) {
  const [cls, label] = SEVERITY[x.severity] || ["", "без оценки"];
  return `<div class="check-row">
    <div class="check-key"><span class="tag ${cls}">${x.score ? x.score.toFixed(1) : "—"}</span><div class="muted small">${label}</div></div>
    <div><div><a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(x.id)}" target="_blank" rel="noopener noreferrer"><b>${esc(x.id)}</b></a>
        <span class="kind">${esc(x.product)}</span> ${x.byModel && !x.similar ? `<span class="kind">по модели</span>` : ""}
        ${x.exploited ? `<span class="tag bad">уже используют в атаках</span>` : ""}</div>
      <div class="small">${esc(x.desc)}</div></div>
  </div>`;
}

const AUDIT_KIND = { web: "веб-страница", tls: "шифрование TLS", ssh: "SSH", smb: "общий доступ SMB", pages: "забытые файлы" };
const AUDIT_LEVEL = { bad: ["bad", "опасно"], warn: ["warn", "стоит исправить"], info: ["", "к сведению"] };

// Аудит: насколько безопасно настроены сервисы устройства.
function auditHTML(a) {
  const about = `<p class="muted small">Агент смотрит только то, что устройство отдаёт любому соседу ещё до входа: не подбирает пароли, никуда не входит и ничего не меняет.
    Запускается только по этой кнопке. В журнале устройства могут остаться эти запросы.</p>`;
  if (!a) return `<h4>Настройки безопасности</h4>${about}<div class="muted small">Настройки ещё не проверяли.</div>`;
  const checked = a.checked.map((c) => `<span class="chip">${AUDIT_KIND[c.kind] || esc(c.kind)}<small>${c.port}</small></span>`).join("");
  return `<h4>Настройки безопасности</h4><span class="muted small">Проверено ${agoSpan(a.at)}</span>
    ${checked ? `<div class="chips check-chips">${checked}</div>` : ""}
    ${a.findings.length ? `<div class="check-list">${a.findings.map(auditRow).join("")}</div>`
    : `<div class="check-empty">${a.checked.length ? "Слабых мест в этих настройках не нашли. Это не гарантия: проверка смотрит только самое частое."
      : "Проверять нечего: на открытых портах нет ни веб-страниц, ни SSH, ни SMB."}</div>`}
    ${about}`;
}

function auditRow(f) {
  const [cls, label] = AUDIT_LEVEL[f.level] || ["", f.level];
  return `<div class="check-row"><div class="check-key mono">${f.port}<div class="muted small">TCP</div></div>
    <div><div><b>${esc(f.title)}</b> <span class="${cls ? "tag " + cls : "kind"}">${esc(label)}</span></div>
      ${f.proof ? `<div class="mono small" translate="no">${esc(f.proof)}</div>` : ""}
      <div class="small">${esc(f.desc)}</div>
      <div class="small"><b>Что сделать.</b> ${esc(f.do)}</div></div></div>`;
}

// Итог проверки на карточке устройства в списке.
function checkLine(d) {
  const c = d.check;
  if (!c || !(c.ports || c.vulns || c.audit)) return "";
  const tags = [];
  if (c.vulns) tags.push(`<span class="tag ${c.exploited ? "bad" : SEVERITY[c.severity]?.[0] || "warn"}">уязвимости: ${c.vulns}</span>`);
  if (c.risky) tags.push(`<span class="tag bad">опасные порты: ${c.risky}</span>`);
  if (c.audit) tags.push(`<span class="tag warn">слабые настройки: ${c.audit}</span>`);
  if (c.opened) tags.push(`<span class="tag warn">новые порты: ${c.opened}</span>`);
  if (!tags.length) tags.push(`<span class="muted small">открытые порты: ${c.ports}</span>`);
  return `<div class="dev-check">${tags.join(" ")}</div>`;
}

document.addEventListener("click", async (e) => {
  if (e.target.closest("[data-check-all]")) {
    state.checkAll = true;
    const d = devByIP(state.devModal);
    if (d) drawCheck(d, state.check);
    return;
  }
  if (e.target.closest("[data-port-log]")) {
    state.portLog = true;
    const d = devByIP(state.devModal);
    if (d) drawCheck(d, state.check);
    return;
  }
  const tab = e.target.closest("[data-check-tab]");
  if (tab) {
    state.checkTab = tab.dataset.checkTab;
    const d = devByIP(state.devModal);
    if (d) drawCheck(d, state.check);
    document.querySelector(`[data-check-tab="${state.checkTab}"]`)?.focus();
    return;
  }
  const b = e.target.closest("[data-check]");
  if (!b) return;
  const ip = b.dataset.ip, d = devByIP(ip);
  if (!d) return;
  b.disabled = true;
  let r;
  try { r = await postJSON("api/lan/check", { ip, what: b.dataset.check }); } catch (err) { r = { ...state.check, error: err.message }; }
  if (state.devModal !== ip) return;
  $("dev-check")._html = null; // кнопка выключена, блок надо нарисовать заново
  drawCheck(d, r);
});

// Модель вручную: сохраняем и сразу ищем по ней.
document.addEventListener("submit", async (e) => {
  if (e.target.id !== "dev-model") return;
  e.preventDefault();
  const note = $("dev-model-note"), { mac, ip } = e.target.dataset;
  try {
    await postJSON("api/lan/model", { mac, model: $("dev-model-in").value });
    note.textContent = "Сохранено";
    await pollLAN();
    const r = await postJSON("api/lan/check", { ip, what: "vulns" });
    const d = devByIP(ip);
    if (d && state.devModal === ip) drawCheck(d, r);
  } catch (err) {
    note.textContent = err.message;
  }
});

// Переключатель автоматической проверки над списком устройств.
$("lan").addEventListener("change", async (e) => {
  if (e.target.dataset.act !== "autocheck") return;
  const on = e.target.checked;
  try {
    await postJSON("api/lan/autocheck", { on });
    state.lan.autoCheck = on;
  } catch (err) {
    alert(tr(err.message));
  }
  $("lan")._html = null;
  renderLAN();
});
