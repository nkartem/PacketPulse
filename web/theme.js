"use strict";
// Тема: как в системе, светлая или тёмная. Файл подключается в <head>,
// чтобы страница не мигала другой темой при загрузке.
const THEMES = ["auto", "light", "dark"];
const THEME_NAME = { auto: "Как в системе", light: "Светлая", dark: "Тёмная" };
const currentTheme = () => (THEMES.includes(localStorage.getItem("ppTheme")) ? localStorage.getItem("ppTheme") : "auto");
const systemDark = matchMedia("(prefers-color-scheme: dark)");

function applyTheme() {
  const t = currentTheme();
  document.documentElement.dataset.theme = t === "auto" ? (systemDark.matches ? "dark" : "light") : t;
}
applyTheme();
systemDark.addEventListener("change", applyTheme);
window.addEventListener("storage", (e) => e.key === "ppTheme" && applyTheme()); // окна программ меняются вместе

// setTheme запоминает выбор из окна «Настройки».
function setTheme(t) {
  localStorage.setItem("ppTheme", t);
  applyTheme();
  window.dispatchEvent(new Event("themechange"));
}
