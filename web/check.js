"use strict";
// Порты и уязвимости устройства: блок в окне устройства и итог на карточке.

const CHECK_PHASE = {
  ports: "Проверяю известные порты", full: "Проверяю все порты, это может занять несколько минут",
  vulns: "Сверяю программы с базой уязвимостей",
};
const RISK = { warn: ["warn", "лучше закрыть, если не пользуетесь"], bad: ["bad", "опасно"] };
const SEVERITY = {
  critical: ["bad", "критическая"], high: ["bad", "высокая"], medium: ["warn", "средняя"], low: ["ok", "низкая"],
};
const VULNS_SHOWN = 8;

let checkTimer = null;
state.checkAll = false; // раскрыт ли весь список уязвимостей

function stopCheckPoll() { clearTimeout(checkTimer); checkTimer = null; }

async function renderCheck(d) {
  const box = $("dev-check");
  if (!box || d.isSelf) return;
  let r;
  try { r = await getJSON("api/lan/check?ip=" + encodeURIComponent(d.ip)); } catch (e) { r = { failed: e.message }; }
  if (box.isConnected && state.devModal === d.ip) drawCheck(d, r);
}

function drawCheck(d, r) {
  const box = $("dev-check");
  if (!box) return;
  state.check = r;
  setHTML(box, checkHTML(d, r));
  stopCheckPoll();
  if (r.running) checkTimer = setTimeout(() => renderCheck(d), 1000); // ход проверки обновляем чаще
}

function checkHTML(d, r) {
  if (r.failed) return `<div class="panel pass"><h3>Порты и уязвимости</h3><div class="banner inline err">${esc(r.failed)}</div></div>`;
  const btn = (what, text, title) => `<button class="btn2" data-check="${what}" data-ip="${esc(d.ip)}" title="${title}">${text}</button>`;
  const pct = r.total ? Math.round((100 * r.done) / r.total) : 0;
  const head = r.running
    ? `<div class="check-run"><div class="scanbar"><span style="width:${pct}%"></span></div>
        <span class="muted small">${CHECK_PHASE[r.running] || ""}${r.total ? `: ${fmtNum(r.done)} из ${fmtNum(r.total)}` : "…"}</span>
        ${btn("stop", "Остановить", "Прервать проверку")}</div>`
    : `<div class="check-btns">
        ${btn("ports", "Проверить порты", "Известные порты TCP и UDP, несколько секунд")}
        ${btn("full", "Проверить все порты", "Все 65535 портов TCP и известные сервисы UDP, до 10 минут")}
        ${btn("vulns", "Проверить уязвимости", "Узнать версии программ и найти их в базе NVD")}</div>`;
  return `<div class="panel pass"><h3>Порты и уязвимости</h3>${head}
    ${r.error ? `<div class="banner inline err">${esc(r.error)}</div>` : ""}
    ${portsHTML(r.ports)}${vulnsHTML(r.vulns)}</div>`;
}

function portsHTML(p) {
  if (!p) return `<div class="muted small">Порты ещё не проверяли.</div>`;
  const when = `<span class="muted small">${p.full ? "Проверены все порты TCP" : "Проверены известные порты TCP"} (${fmtNum(p.checked)}), ${agoSpan(p.at)}</span>${udpNote(p)}`;
  if (!p.ports.length) {
    return `<h4>Открытые порты</h4>${when}<div class="check-empty">${p.silent
      ? "Устройство не ответило ни на одном порту: оно спит или закрыто брандмауэром."
      : "Открытых портов не нашли."}</div>`;
  }
  return `<h4>Открытые порты: ${p.ports.length}</h4>${when}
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
  const shown = state.checkAll ? v.vulns : v.vulns.slice(0, VULNS_SHOWN);
  const checked = v.checked.map((c) => `<span class="chip" title="${c.byModel ? "поиск по модели" : "порт " + c.port}">${esc(c.name)}<small>${c.count}</small></span>`).join("");
  const exact = v.vulns.some((x) => !x.byModel), byModel = v.vulns.some((x) => x.byModel);
  const notes = [
    exact && "Совпала версия программы. Это значит «возможно уязвимо»: на самом устройстве дыру никто не пробовал.",
    exact && v.checked.some((c) => c.distro) && "Программа из сборки Linux: там исправления часто ставят, не меняя номер версии, поэтому часть записей может быть уже закрыта.",
    byModel && "Записи с пометкой «по модели» найдены по названию устройства: версия прошивки неизвестна, и они могут к ней не относиться.",
    v.vulns.length > 0 && "Что делать: обновите прошивку или программу, а ненужный сервис выключите. Описания в базе только на английском.",
  ].filter(Boolean);
  return `<h4>Известные уязвимости${v.vulns.length ? `: ${v.vulns.length}` : ""}</h4>
    <span class="muted small">По базе NVD, ${agoSpan(v.at)}</span>
    ${v.error ? `<div class="banner inline err">Проверили не всё: ${esc(v.error)}</div>` : ""}
    ${checked ? `<div class="chips check-chips">${checked}</div>` : ""}
    ${notes.map((n) => `<p class="muted small">${n}</p>`).join("")}
    ${v.vulns.length ? `<div class="check-list">${shown.map(vulnRow).join("")}</div>
      ${shown.length < v.vulns.length ? `<button class="btn2 more" data-check-all>Показать все</button>` : ""}`
    : v.error && !v.checked.length ? ""
    : `<div class="check-empty">${v.checked.length
      ? "В базе нет записей об этих программах и моделях. Это не гарантия: о части дыр ещё никто не знает."
      : "Устройство не сообщило ни версий программ, ни модели, поэтому сверять с базой нечего. Это не значит, что уязвимостей нет."}</div>`}`;
}

function vulnRow(x) {
  const [cls, label] = SEVERITY[x.severity] || ["", "без оценки"];
  return `<div class="check-row">
    <div class="check-key"><span class="tag ${cls}">${x.score ? x.score.toFixed(1) : "—"}</span><div class="muted small">${label}</div></div>
    <div><div><a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(x.id)}" target="_blank" rel="noopener noreferrer"><b>${esc(x.id)}</b></a>
        <span class="kind">${esc(x.product)}</span> ${x.byModel ? `<span class="kind">по модели</span>` : ""}
        ${x.exploited ? `<span class="tag bad">уже используют в атаках</span>` : ""}</div>
      <div class="small">${esc(x.desc)}</div></div>
  </div>`;
}

// Итог проверки на карточке устройства в списке.
function checkLine(d) {
  const c = d.check;
  if (!c || !(c.ports || c.vulns)) return "";
  const tags = [];
  if (c.vulns) tags.push(`<span class="tag ${c.exploited ? "bad" : SEVERITY[c.severity]?.[0] || "warn"}">уязвимости: ${c.vulns}</span>`);
  if (c.risky) tags.push(`<span class="tag bad">опасные порты: ${c.risky}</span>`);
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
