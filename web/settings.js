"use strict";
// Окно «Настройки» (шестерёнка): язык, тема, уведомления и тест скорости
// (rules.js), ежедневная сводка (digest.js).
// Язык и тема хранятся в браузере, открытые окна программ подхватывают их сами (событие storage).

const LANGS = { ru: "Русский", en: "English" };

function settingRow(name, items, current) {
  return `<fieldset class="set-row"><legend>${name.title}</legend>${Object.entries(items).map(([v, t]) =>
    `<label class="toggle"><input type="radio" name="${name.id}" value="${v}" ${v === current ? "checked" : ""}> ${t}</label>`).join("")}</fieldset>`;
}

function openSettings() {
  openModal("Настройки", `<div class="panel">
    ${settingRow({ id: "setLang", title: "Язык" }, LANGS, LANG)}
    ${settingRow({ id: "setTheme", title: "Тема" }, THEME_NAME, currentTheme())}
  </div>
  <div class="panel" id="setNotify"></div>
  <div class="panel" id="setDigest"></div>
  <div class="panel" id="setSpeed"></div>`);
  loadNotifySettings();
  loadSpeedSettings();
  loadDigestSettings();
}

document.addEventListener("change", (e) => {
  if (e.target.name === "setTheme") setTheme(e.target.value);
  if (e.target.name === "setLang") setLang(e.target.value);
});
