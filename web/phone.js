"use strict";
// Окно «Настройки»: уведомления на телефон. Отправляет агент
// (internal/phone). Сохранённые токены он обратно не присылает: страница
// знает только, что они есть, и пустое поле значит «оставить прежний».

const PH_WHEN = { away: "когда меня нет за Mac", always: "всегда" };
const PH_KEEP = "сохранён, показать нельзя";

// Поля каналов: [имя в API, подпись, секрет, подсказка].
const PH_CHANNELS = {
  telegram: {
    name: "Telegram", note: "Бесплатно, настройка займёт пару минут.",
    steps: ["Откройте в Telegram бота @BotFather, отправьте ему /newbot и придумайте имя.", "Скопируйте токен из его ответа в поле ниже.", "Откройте чат со своим новым ботом и нажмите Start.", "Нажмите «Найти чат» и выберите себя."],
    fields: [["token", "Токен бота", true, "123456789:AA…"], ["chat", "Номер чата", false, "найдётся сам"]],
  },
  slack: {
    name: "Slack", note: "Бесплатно. Нужно право добавлять приложения в вашем Slack.",
    steps: ["Откройте api.slack.com/apps и создайте приложение: Create New App → From scratch.", "Включите Incoming Webhooks и нажмите Add New Webhook.", "Выберите канал, в который писать, и скопируйте адрес в поле ниже."],
    fields: [["url", "Адрес вебхука", true, "https://hooks.slack.com/services/…"]],
  },
  whatsapp: {
    name: "WhatsApp", note: "Сложнее остальных: нужен бизнес-аккаунт Meta, а сообщения могут быть платными. Для личного WhatsApp официального способа нет.",
    steps: ["На developers.facebook.com создайте приложение и добавьте к нему WhatsApp.", "Скопируйте Phone number ID и получите постоянный токен (System User).", "Создайте шаблон категории Utility с одной переменной, например: «PacketPulse: {{1}}. Подробности на вашем Mac.»", "Дождитесь, пока Meta одобрит шаблон, и заполните поля."],
    fields: [["token", "Токен", true, "EAA…"], ["phoneId", "Phone number ID", false, ""], ["to", "Ваш номер с кодом страны", false, ""], ["template", "Имя шаблона", false, "packetpulse_alert"], ["lang", "Язык шаблона", false, "ru"]],
  },
};

function phState(c) {
  if (c.error) return `<span class="tag bad">ошибка</span>`;
  return c.on ? `<span class="tag ok">включено</span>` : c.set ? `<span class="tag">выключено</span>` : `<span class="tag">не настроено</span>`;
}

function phChannel(id, c) {
  const ch = PH_CHANNELS[id];
  const sent = c.sent ? `Последнее сообщение отправлено: ${new Date(c.sent).toLocaleString(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}. ` : "";
  return `<form class="ph" data-ph="${id}" autocomplete="off">
    <div class="ph-head"><b translate="no">${ch.name}</b> ${phState(c)}${c.name ? `<span class="muted small" translate="no">${esc(c.name)}</span>` : ""}</div>
    <p class="muted small">${ch.note}</p>
    ${c.error ? `<p class="small">Не отправилось: ${esc(c.error)}.</p>` : ""}
    ${sent || c.wait ? `<p class="muted small">${sent}${c.wait ? `Ждут отправки: ${c.wait}` : ""}</p>` : ""}
    <details><summary>${c.set ? "Изменить" : "Настроить"}</summary>
      <ol>${ch.steps.map((s) => `<li>${s}</li>`).join("")}</ol>
      <div class="ph-form">${ch.fields.map(([key, label, secret, hint]) => `<label for="ph-${id}-${key}">${label}</label>
        <input id="ph-${id}-${key}" name="${key}" type="${secret ? "password" : "text"}" spellcheck="false" autocomplete="${secret ? "new-password" : "off"}" placeholder="${esc(secret && c.secret ? PH_KEEP : hint)}" value="${esc(secret ? "" : c[key] || "")}">`).join("")}</div>
      <div class="ph-act"><button class="btn2">Сохранить и включить</button>${id === "telegram" ? `<button type="button" class="btn2" data-ph-act="chats">Найти чат</button>` : ""}</div>
      <div class="ph-chats"></div>
    </details>
    ${c.set || c.secret ? `<div class="ph-act">${c.set ? `<button type="button" class="btn2" data-ph-act="test">Прислать проверочное</button>
      <button type="button" class="btn2" data-ph-act="${c.on ? "off" : "on"}">${c.on ? "Выключить" : "Включить"}</button>` : ""}
      <button type="button" class="btn2" data-ph-act="forget">Удалить настройки</button></div>` : ""}
    <p class="muted small ph-note" role="status"></p>
  </form>`;
}

async function loadPhoneSettings() {
  const box = $("setPhone");
  let info;
  const draw = (d) => {
    info = home.phone = d;
    box.innerHTML = `<b>Уведомления на телефон</b>
      <p class="muted small">Приходит то же, что всплывает на Mac. «Меня нет»: экран заблокирован или Mac не трогали 5 минут. Спящий Mac ничего прислать не может: события придут, когда он проснётся.</p>
      ${settingRow({ id: "phWhen", title: "Присылать" }, PH_WHEN, d.when)}
      <label class="toggle"><input type="checkbox" id="phBrief" ${d.brief ? "checked" : ""}> только заголовки, без имён устройств, программ и сайтов</label>
      <p class="muted small">Текст уведомлений проходит через серверы выбранного сервиса. Токены хранятся в базе агента на этом Mac.</p>
      ${Object.keys(PH_CHANNELS).map((id) => phChannel(id, d.channels[id])).join("")}`;
  };
  try {
    draw(await getJSON("api/phone"));
  } catch (e) {
    box.innerHTML = `<div class="banner inline err">${esc(agentError(e))}</div>`;
    return;
  }
  const lang = { lang: LANG };
  const note = (id, text) => { box.querySelector(`[data-ph="${id}"] .ph-note`).textContent = text; };
  // Что сейчас сохранено в канале, вместе с правками из формы.
  const values = (form) => Object.fromEntries(PH_CHANNELS[form.dataset.ph].fields.map(([key]) => [key, form.elements[key].value.trim()]));
  const saved = (id) => Object.fromEntries(PH_CHANNELS[id].fields.map(([key, , secret]) => [key, secret ? "" : info.channels[id][key] || ""]));
  const run = async (id, btn, busy, f) => {
    btn.disabled = true;
    note(id, busy);
    try {
      await f();
    } catch (e) {
      note(id, agentError(e));
    }
    btn.disabled = false;
  };

  box.onchange = async (e) => {
    const patch = e.target.name === "phWhen" ? { when: e.target.value } : e.target.id === "phBrief" ? { brief: e.target.checked } : null;
    if (!patch) return;
    try {
      info = home.phone = await postJSON("api/phone", { ...patch, ...lang });
    } catch (err) {
      alert(tr(agentError(err)));
    }
  };
  box.onsubmit = (e) => {
    e.preventDefault();
    const id = e.target.dataset.ph;
    run(id, e.submitter || e.target.querySelector("button"), "Сохраняю…", async () => {
      const v = values(e.target);
      if (id === "telegram") v.name = v.chat === info.channels.telegram.chat ? info.channels.telegram.name || "" : e.target.dataset.name || "";
      draw(await postJSON("api/phone", { [id]: { ...v, on: true }, ...lang }));
      note(id, "Сохранено. Пришлите себе проверочное сообщение.");
    });
  };
  box.onclick = (e) => {
    const pick = e.target.closest("[data-chat]");
    if (pick) {
      const form = pick.closest("form");
      form.elements.chat.value = pick.dataset.chat;
      form.dataset.name = pick.dataset.name;
      form.requestSubmit();
      return;
    }
    const btn = e.target.closest("[data-ph-act]");
    if (!btn) return;
    const form = btn.closest("form"), id = form.dataset.ph, act = btn.dataset.phAct;
    if (act === "forget" && !confirm(tr("Удалить настройки канала вместе с токеном?"))) return;
    run(id, btn, act === "test" ? "Отправляю…" : act === "chats" ? "Ищу…" : "", async () => {
      if (act === "chats") {
        const { chats } = await postJSON("api/phone/chats", { token: form.elements.token.value });
        form.querySelector(".ph-chats").innerHTML = chats.map((c) => `<button type="button" class="btn2" data-chat="${esc(c.id)}" data-name="${esc(c.name)}" translate="no">${esc(c.name)}</button>`).join("");
        note(id, chats.length ? "Выберите свой чат: бота может найти кто угодно, незнакомых не выбирайте." : "Боту ещё никто не писал. Нажмите Start в чате с ботом и повторите.");
      } else if (act === "test") {
        draw(await postJSON("api/phone/test", { channel: id }));
        note(id, "Отправлено, проверьте телефон.");
      } else if (act === "forget") {
        draw(await postJSON("api/phone", { forget: id }));
        note(id, "Настройки удалены.");
      } else {
        const name = id === "telegram" ? { name: info.channels.telegram.name || "" } : {};
        draw(await postJSON("api/phone", { [id]: { ...saved(id), ...name, on: act === "on" }, ...lang }));
      }
    });
  };
}
