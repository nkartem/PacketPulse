"use strict";
// Тема: как в системе, светлая или тёмная. Файл подключается в <head>,
// чтобы страница не мигала другой темой при загрузке.
const THEMES = ["auto", "light", "dark"];
const THEME_NAME = { auto: "Тема: как в системе", light: "Тема: светлая", dark: "Тема: тёмная" };
const THEME_ICON = {
  auto: `<circle cx="10" cy="10" r="6.5"/><path d="M10 3.5a6.5 6.5 0 0 1 0 13z" fill="currentColor"/>`,
  light: `<circle cx="10" cy="10" r="3.2"/><path d="M10 2.5v2M10 15.5v2M2.5 10h2M15.5 10h2M4.7 4.7l1.4 1.4M13.9 13.9l1.4 1.4M4.7 15.3l1.4-1.4M13.9 6.1l1.4-1.4"/>`,
  dark: `<path d="M16 11.8A6.6 6.6 0 0 1 8.2 4a6.6 6.6 0 1 0 7.8 7.8z"/>`,
};
const currentTheme = () => (THEMES.includes(localStorage.getItem("ppTheme")) ? localStorage.getItem("ppTheme") : "auto");
const systemDark = matchMedia("(prefers-color-scheme: dark)");

function applyTheme() {
  const t = currentTheme();
  document.documentElement.dataset.theme = t === "auto" ? (systemDark.matches ? "dark" : "light") : t;
  const b = document.getElementById("theme");
  if (b) {
    b.innerHTML = `<svg viewBox="0 0 20 20" class="ui-ico">${THEME_ICON[t]}</svg>`;
    b.title = THEME_NAME[t];
    b.setAttribute("aria-label", THEME_NAME[t]);
  }
}
applyTheme();
systemDark.addEventListener("change", applyTheme);
window.addEventListener("storage", (e) => e.key === "ppTheme" && applyTheme()); // окна программ меняются вместе
document.addEventListener("DOMContentLoaded", () => {
  applyTheme();
  document.getElementById("theme")?.addEventListener("click", () => {
    localStorage.setItem("ppTheme", THEMES[(THEMES.indexOf(currentTheme()) + 1) % THEMES.length]);
    applyTheme();
    window.dispatchEvent(new Event("themechange"));
  });
});
