"use strict";
// Окно «Что исправить первым»: главное из последних проверок всех устройств.
// Список составляет агент (internal/collector/fixes.go).

const FIXES_SHOWN = 10;

async function openFixes() {
  const body = openModal("Что исправить первым", `<div class="empty">Смотрю результаты проверок…</div>`, true);
  let r;
  try { r = await getJSON("api/lan/fixes"); } catch (e) {
    body.innerHTML = `<div class="banner inline err">${esc(e.message)}</div>`;
    return;
  }
  if (!body.isConnected) return;
  const draw = (all) => {
    const items = all ? r.items : r.items.slice(0, FIXES_SHOWN);
    body.innerHTML = `<p class="muted small">Самое срочное сверху. По последним проверкам портов, уязвимостей и настроек. Проверено устройств: ${r.checked} из ${r.devices}.</p>
      ${r.checked < r.devices ? `<div class="banner inline">Не все устройства проверены. Откройте устройство и нажмите «Проверить порты» и «Проверить уязвимости» или включите автоматическую проверку над списком.</div>` : ""}
      ${items.length ? `<div class="check-list">${items.map(fixRow).join("")}</div>` : r.checked ? `<div class="check-empty">Срочных дел нет. Это не гарантия: многие устройства не сообщают версии программ.</div>` : ""}
      ${items.length < r.items.length ? `<button class="btn2 more" data-fix-all>Показать все</button>` : ""}`;
  };
  draw(false);
  body.addEventListener("click", (e) => {
    if (e.target.closest("[data-fix-all]")) return draw(true);
    const b = e.target.closest("[data-fix-dev]");
    const d = b && devByIP(b.dataset.fixDev);
    if (!d) return;
    deviceModal(d);
    state.checkTab = b.dataset.tab;
    renderCheck(d);
  });
}

// Что сделать: коротко и для обычного человека.
function fixAdvice(f) {
  if (f.do) return esc(f.do); // находка аудита
  if (!f.port) {
    return f.router ? "Обновите прошивку роутера в его настройках." : "Обновите прошивку или программу. Если сервис не нужен, выключите его.";
  }
  if (f.opened) return "Выясните, какая программа открыла порт. Если он не нужен, закройте его.";
  return "Если не пользуетесь, выключите этот сервис в настройках устройства.";
}

function fixRow(f) {
  const d = devByIP(f.ip);
  const what = f.port
    ? `<b>${esc(f.name)}</b> <span class="muted small">${f.proto === "udp" ? "UDP" : "TCP"} ${f.port}</span>`
    : `<b translate="no">${esc(f.name)}</b> <span class="muted small">опасных уязвимостей: ${f.count}</span>`;
  const tags = [
    f.exploited && `<span class="tag bad">уже используют в атаках</span>`,
    f.opened && `<span class="tag warn">открылся недавно</span>`,
    f.byModel && `<span class="kind">по модели</span>`,
  ].filter(Boolean).join(" ");
  const why = f.port ? (f.proof ? `<span class="mono" translate="no">${esc(f.proof)}</span><br>` : "") + esc(f.desc) : `${f.ids.map((id) => `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}" target="_blank" rel="noopener noreferrer">${esc(id)}</a>`).join(", ")}
    ${f.byModel ? `<span class="muted">Нашли по названию устройства, версию прошивки не сверяли.</span>` : f.distro ? `<span class="muted">Программа из сборки Linux: дыра может быть уже закрыта.</span>` : ""}`;
  return `<div class="check-row fix-row">
    <div class="check-key"><span class="tag ${f.level}">${f.level === "bad" ? "срочно" : "проверьте"}</span></div>
    <div><div>${what} ${tags}</div>
      <div class="small">${why}</div>
      <div class="small"><b>Что сделать.</b> ${fixAdvice(f)}</div>
      <div class="fix-dev"><button class="btn2" data-fix-dev="${esc(f.ip)}" data-tab="${f.do ? "audit" : f.port ? "ports" : "vulns"}"><span translate="${d?.custom || d?.name || d?.hostname ? "no" : "yes"}">${esc(d ? devTitle(d) : f.ip)}</span></button>
        <span class="muted small"><span class="mono">${esc(f.ip)}</span> · проверено ${agoSpan(f.at)}</span></div></div>
  </div>`;
}

$("lan").addEventListener("click", (e) => { if (e.target.closest('[data-act="fixes"]')) openFixes(); });
