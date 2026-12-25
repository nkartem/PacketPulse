"use strict";
// Помощник «Телефон через Mac» на вкладке «Пакеты». Владелец сам включает в
// macOS «Общий доступ к интернету», а страница показывает, что уже готово, и
// запускает захват на карте раздачи. Настройки Mac никто не меняет.
// shHTML не трогает страницу: её проверяет test/services.test.js.

const shareState = { info: null, timer: null };
const SH_POLL_MS = 3000;

// Имя подключённого устройства по его адресу, для окна «Анализ».
const shareName = (ip) => shareState.info?.clients?.find((c) => c.ip === ip)?.name || "";

async function loadShare() {
  const was = shareState.info?.iface || "";
  try { shareState.info = await getJSON("api/share"); } catch { shareState.info = null; return; }
  // Карта раздачи появляется и исчезает: список карт устарел.
  if ((shareState.info.iface || "") !== was) await loadIfaces();
}

function shSourceHTML(s) {
  if (!s.from) return ["", "Mac сейчас не подключён к интернету. Сначала подключите его."];
  const name = `<b translate="no">${esc(s.fromPort || s.from)}</b>`;
  if (/^(utun|ipsec|ppp)/.test(s.from)) return ["warn", `Интернет у Mac сейчас идёт через VPN (<span translate="no">${esc(s.from)}</span>). С включённым VPN раздача может не работать: если у телефона не будет интернета, выключите VPN.`];
  if (s.fromPort === "Wi-Fi" && !(s.active && !s.over.includes("Wi-Fi"))) {
    return ["warn", `Mac получает интернет по ${name}. По Wi-Fi его тогда раздать нельзя: Wi-Fi в Mac один. Подключите Mac к роутеру кабелем (подойдёт переходник USB – Ethernet).`];
  }
  return ["ok", `Mac получает интернет через ${name}, его можно раздать.`];
}

function shHTML(s, running) {
  if (!s) return `<div class="empty">Проверяю раздачу…</div>`;
  if (!s.supported) return `<div class="panel empty">${esc(s.error || "пока доступно только на macOS")}</div>`;
  const step = (n, state, title, html) => `<li class="sh-step ${state}"><span class="sh-n" aria-hidden="true">${state === "ok" ? "✓" : n}</span><div><b>${title}</b>${html}</div></li>`;
  const [src, srcText] = shSourceHTML(s);
  const on = s.active, some = on && s.clients.length > 0;
  const clients = s.clients.map((c) => `<li><div><b translate="no">${esc(c.name || c.vendor || c.ip)}</b><div class="muted small mono" translate="no">${esc(c.ip)} · ${esc(c.mac)}</div></div>
    <button class="btn2" data-sh-mac="${esc(c.mac)}">Показать трафик</button></li>`).join("");
  return `<p class="muted">Телефон получит интернет от этого Mac, и его пакеты станут видны на вкладке. Подключайте только свои устройства.</p>
    ${s.error ? `<div class="banner inline err">${esc(s.error)}</div>` : ""}
    <ol class="sh-steps">
      ${step(1, src, "Интернет на Mac", `<p>${srcText}</p>`)}
      ${step(2, on ? "ok" : "", "Включите раздачу", on
        ? `<p>Раздача включена: ${s.over.map((x) => `<span translate="no">${esc(x)}</span>`).join(", ")} · карта <span class="mono" translate="no">${esc(s.iface)}</span></p>`
        : `<p>Откройте Системные настройки → Основные → Общий доступ и нажмите ⓘ у строки «Общий доступ к интернету».</p>
           <p>В «Предоставлять доступ через» выберите подключение из шага 1, в списке ниже включите Wi-Fi. В «Параметры Wi-Fi» задайте имя сети и пароль, затем включите сам переключатель.</p>
           <p><a class="btn2" href="x-apple.systempreferences:com.apple.Sharing-Settings.extension">Открыть «Общий доступ»</a> <span class="muted small">работает, если страница открыта на этом Mac</span></p>`)}
      ${step(3, some ? "ok" : "", "Подключите телефон", some
        ? `<ul class="sh-clients">${clients}</ul>`
        : `<p>На телефоне выберите сеть Wi-Fi, которую создал Mac.${on ? " Жду устройства…" : ""}</p>`)}
      ${step(4, running ? "ok" : "", "Смотрите трафик", running
        ? `<p>Захват уже идёт. Закройте это окно: пакеты в списке, выводы и названия сервисов в окне «Анализ».</p>`
        : `<p>Захват начнётся только на карте раздачи. Пакеты прошлого захвата из списка пропадут.</p>
           <button class="btn2" data-sh-start ${on ? "" : "disabled"}>Начать захват всех подключённых</button>`)}
    </ol>
    <p class="muted small">Содержимое HTTPS остаётся зашифрованным: видно, с какими сервисами связывается телефон и сколько передаёт. Когда закончите, выключите раздачу там же, где включали.</p>`;
}

const shRunning = () => !!ws.status?.running && ws.status.source === "live" && !!shareState.info?.iface && ws.status.name === shareState.info.iface;

// Начинаем захват на карте раздачи. mac: оставить в списке одно устройство.
// Фильтр по MAC, а не по IP: у телефона есть ещё и адреса IPv6.
async function shStart(mac) {
  const iface = shareState.info?.iface;
  if (!iface) return;
  if (!shRunning()) {
    if (ws.status?.frames > 0 && !confirm(tr("Начать новый захват? Пакеты, которые сейчас в списке, пропадут."))) return;
    localStorage.setItem("pp-ws-ifaces", JSON.stringify([iface]));
    $("wsBPF").value = "";
    await loadIfaces();
    if (!selectedIfaces().includes(iface)) { alert(tr("Карта раздачи пропала. Проверьте, включена ли раздача.")); return; }
    await startCapture();
  }
  closeModal();
  applyFilter(mac ? "eth.addr == " + mac : "");
}

function openShare() {
  const body = openModal("Телефон через Mac", shHTML(shareState.info));
  const tick = async () => {
    clearTimeout(shareState.timer);
    await loadShare();
    if (!body.isConnected) return;
    if (shareState.info) setHTML(body, shHTML(shareState.info, shRunning()));
    else setHTML(body, `<div class="banner inline err">Не удалось узнать состояние раздачи. Если агент запущен старой версии, перезапустите его: make agent-sudo</div>`);
    shareState.timer = setTimeout(tick, SH_POLL_MS);
  };
  body.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (b) shStart(b.dataset.shMac || "");
  });
  tick();
}

$("wsPhone").addEventListener("click", openShare);
document.querySelector("[data-phone]").addEventListener("click", openShare);
