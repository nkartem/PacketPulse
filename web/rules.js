"use strict";
// Окно «Настройки»: о чём показывать уведомления macOS и расписание теста
// скорости. Правила применяет агент (internal/collector/rules.go).

const NOTIFY_MODES = { all: "обо всём", unknown: "только о неизвестном и подозрительном" };

async function loadNotifySettings() {
  const box = $("setNotify");
  const draw = (d) => {
    box.innerHTML = `${settingRow({ id: "setNotifyMode", title: "Всплывающие уведомления macOS" }, NOTIFY_MODES, d.mode)}
      <p class="muted small">О доверенных устройствах агент сообщает тихо: события видны в колокольчике и на вкладке «События», но не всплывают. Опасное всплывает всегда: подозрительные соединения, опасные уязвимости и порты, нежелательные устройства.</p>
      <p class="small">Доверенных устройств: ${fmtNum(d.trusted)}, нежелательных: ${fmtNum(d.blocked)}. Пометку можно поменять в окне устройства на «Схеме».</p>
      ${d.unmarked ? `<button class="btn2" id="trustAll" data-n="${d.unmarked}">Доверять всем, кто сейчас в сети и без пометки: ${fmtNum(d.unmarked)}</button>` : ""}
      <p class="muted small" id="notifyNote" role="status"></p>`;
  };
  try {
    draw(await getJSON("api/notify"));
  } catch (e) {
    box.innerHTML = `<div class="banner inline err">${esc(agentError(e))}</div>`;
    return;
  }
  const save = async (f, text) => {
    try {
      draw(await f());
      $("notifyNote").textContent = text;
    } catch (e) {
      $("notifyNote").textContent = agentError(e);
    }
  };
  box.addEventListener("change", (e) => {
    if (e.target.name !== "setNotifyMode") return;
    const mode = e.target.value;
    save(() => postJSON("api/notify", { mode }), "Сохранено").then(() => box.querySelector(`input[value="${mode}"]`)?.focus());
  });
  box.addEventListener("click", (e) => {
    if (e.target.id !== "trustAll" || !confirm(tr("Отметить доверенными все устройства, которые сейчас в сети и ещё без пометки? Сначала проверьте на «Схеме», что вы знаете каждое."))) return;
    save(async () => { await postJSON("api/lan/mark/online", {}); return getJSON("api/notify"); }, "Сохранено");
  });
}

async function loadSpeedSettings() {
  const box = $("setSpeed");
  try {
    const d = await getJSON("api/speed");
    box.innerHTML = `<fieldset class="set-row"><legend>Тест скорости</legend><div class="filters"><select id="setSpeedEvery" aria-label="Когда запускать тест скорости">
        ${Object.entries(SPEED_EVERY).map(([h, name]) => `<option value="${h}" ${+h === d.every ? "selected" : ""}>${name}</option>`).join("")}</select></div></fieldset>
      <p class="muted small">Один тест расходует до ${d.maxMB} МБ и секунд на 20 занимает весь канал. Не включайте расписание, если интернет с платой за трафик. Данные идут через сервер Cloudflare.</p>
      <p class="muted small" id="speedNote" role="status"></p>`;
  } catch (e) {
    box.innerHTML = `<div class="banner inline err">${esc(agentError(e))}</div>`;
    return;
  }
  $("setSpeedEvery").addEventListener("change", async (e) => {
    try {
      const d = await postJSON("api/speed", { every: +e.target.value });
      $("speedNote").textContent = d.next ? "Сохранено. Следующий тест: " + speedDate(d.next) : "Сохранено";
      pollSpeed();
    } catch (err) {
      $("speedNote").textContent = agentError(err);
    }
  });
}
