"use strict";
// Языки интерфейса: русский (исходный) и английский.
//
// Страницы пишутся на русском, а в английском режиме этот файл переводит
// текст прямо на странице: всё, что появляется в документе (в том числе
// описания от агента), проходит через словарь I18N_EN из i18n-en.js.
// Язык хранится в localStorage и переключается кнопкой в шапке.

const LANG = localStorage.getItem("ppLang") === "en" ? "en" : "ru";
const LOCALE = LANG === "en" ? "en-GB" : "ru-RU";
document.documentElement.lang = LANG;

const CYR = /[А-Яа-яЁё]/;
let I18N_RE = null;

function i18nRegex() {
  if (I18N_RE) return I18N_RE;
  const keys = Object.keys(I18N_EN).sort((a, b) => b.length - a.length);
  const pat = keys.map((k) => {
    // пробелы в ключе совпадают с любыми пробелами и переносами в тексте страницы
    let p = k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/ /g, "\\s+");
    if (/^\p{L}/u.test(k)) p = "(?<!\\p{L})" + p; // целые слова: «и» не должно менять «или»
    if (/\p{L}$/u.test(k)) p = p + "(?!\\p{L})";
    return p;
  }).join("|");
  I18N_RE = new RegExp(pat, "gu");
  return I18N_RE;
}

// tr переводит строку; на русском возвращает её как есть.
function tr(s) {
  if (LANG !== "en" || !s || !CYR.test(s)) return s;
  return s.replace(i18nRegex(), (m) => I18N_EN[m.replace(/\s+/g, " ")] ?? m);
}

const TR_ATTRS = ["title", "placeholder", "aria-label"];

function translateNode(root) {
  if (root.nodeType === Node.TEXT_NODE) {
    const t = tr(root.nodeValue);
    if (t !== root.nodeValue) root.nodeValue = t;
    return;
  }
  if (root.nodeType !== Node.ELEMENT_NODE || root.closest?.("script,style")) return;
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
  for (let n = root; n; n = walk.nextNode()) {
    if (n.nodeType === Node.TEXT_NODE) {
      if (CYR.test(n.nodeValue)) {
        const t = tr(n.nodeValue);
        if (t !== n.nodeValue) n.nodeValue = t;
      }
    } else {
      for (const a of TR_ATTRS) {
        const v = n.getAttribute(a);
        if (v && CYR.test(v)) {
          const t = tr(v);
          if (t !== v) n.setAttribute(a, t); // ставим только если изменилось, иначе наблюдатель зациклится
        }
      }
    }
  }
}

if (LANG === "en") {
  const start = () => {
    document.title = tr(document.title);
    translateNode(document.body);
    new MutationObserver((list) => {
      for (const m of list) {
        if (m.type === "childList") m.addedNodes.forEach(translateNode);
        else if (m.type === "characterData") translateNode(m.target);
        else if (m.type === "attributes") {
          const v = m.target.getAttribute(m.attributeName);
          const t = v && CYR.test(v) ? tr(v) : v;
          if (t !== v) m.target.setAttribute(m.attributeName, t);
        }
      }
    }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: TR_ATTRS });
  };
  if (document.body) start(); else document.addEventListener("DOMContentLoaded", start);
}

// Кнопка переключения языка в шапке (элемент #lang).
function setupLangSwitch() {
  const b = document.getElementById("lang");
  if (!b) return;
  b.textContent = LANG === "en" ? "RU" : "EN";
  b.title = LANG === "en" ? "Переключить на русский" : "Switch to English";
  b.addEventListener("click", () => {
    localStorage.setItem("ppLang", LANG === "en" ? "ru" : "en");
    location.reload();
  });
}
document.addEventListener("DOMContentLoaded", setupLangSwitch);
