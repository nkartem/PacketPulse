"use strict";
// Общие функции для всех страниц PacketPulse.

const $ = (id) => document.getElementById(id);

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(1)) + " " + u[i];
}
const fmtRate = (n) => (n > 0 ? fmtBytes(n) + "/s" : "—");
const fmtNum = (n) => (n || 0).toLocaleString(LOCALE);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// setHTML меняет содержимое, только если оно другое: так не сбиваются фокус,
// анимации и выделение. Тексты «5 с назад» обновляются сами и не в счёт.
// Пока в el выделяют текст, не трогаем его: иначе выделение пропало бы раньше,
// чем его успеют скопировать. Тогда возвращает false, а когда выделение снимут,
// страница получит событие textfree и перерисуется.
function setHTML(el, html) {
  const key = html.replace(/(data-ago="[^"]*">)[^<]*/g, "$1");
  if (el._html === key) return true;
  if (textBusy(el)) { holdUpdate(); return false; }
  el._html = key;
  el.innerHTML = html;
  return true;
}

// ---------- пауза, пока выделен текст ----------

let pressed = null; // где сейчас нажата кнопка мыши: выделение может только начинаться
let held = false;   // какое-то обновление отложено

// Задевает ли выделение элемент.
function textSelected(el) {
  const s = getSelection();
  return !!s && !s.isCollapsed && s.rangeCount > 0 && s.getRangeAt(0).intersectsNode(el);
}
const textBusy = (el) => (pressed !== null && el.contains(pressed)) || textSelected(el);

function holdUpdate() {
  held = true;
  if (getSelection()?.isCollapsed !== false) return;
  let n = $("held");
  if (!n) {
    n = document.createElement("div");
    n.id = "held";
    n.setAttribute("role", "status");
    n.textContent = "Обновление на паузе, пока выделен текст";
    document.body.appendChild(n);
  }
  n.hidden = false;
}

function releaseUpdates() {
  if (!held || pressed !== null || getSelection()?.isCollapsed === false) return;
  held = false;
  if ($("held")) $("held").hidden = true;
  window.dispatchEvent(new Event("textfree"));
}
document.addEventListener("pointerdown", (e) => {
  pressed = e.target;
  // Нажали кнопку или ссылку: ответ на нажатие важнее старого выделения.
  if (e.target.closest?.("button, a, select, input, label")) getSelection()?.removeAllRanges();
}, true);
for (const ev of ["pointerup", "pointercancel"]) {
  document.addEventListener(ev, () => {
    pressed = null;
    setTimeout(releaseUpdates); // после click: иначе перерисовка убрала бы нажатый элемент
  }, true);
}
window.addEventListener("blur", () => { pressed = null; });
document.addEventListener("selectionchange", () => setTimeout(releaseUpdates));

async function getJSON(url) {
  const res = await fetch(url, { cache: "no-store" });
  const data = await res.json().catch(() => ({ error: res.statusText }));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

async function postJSON(url, body) {
  const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

// agentError: текст ошибки. «Not Found» отвечает агент, который ещё не
// перезапустили после обновления.
// На Linux агент пока не читает пакеты: sudo там их не добавит, и советовать его нельзя.
const onLinux = (snap) => (snap?.os || "").startsWith("linux");
const agentError = (e) => (e.message === "Not Found" ? "Агент запущен старой версии и этого не умеет. Перезапустите его: make agent-sudo" : e.message);

// saveFile скачивает файл от агента. Через fetch, а не ссылкой, чтобы
// показать ошибку (например, «пакетов пока нет»), а не сохранить её в файл.
async function saveFile(url, btn, name) {
  btn.disabled = true;
  try {
    const res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || res.statusText);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await res.blob());
    a.download = name || /filename="(.+?)"/.exec(res.headers.get("Content-Disposition"))?.[1] || "packetpulse";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  } catch (e) {
    alert(tr(e.message));
  }
  btn.disabled = false;
}

// ---------- модальное окно ----------

function openModal(title, html, wide) {
  closeModal();
  const bg = document.createElement("div");
  bg.className = "modal-backdrop";
  bg.id = "modal";
  bg.innerHTML = `<div class="modal ${wide ? "wide" : ""}" role="dialog" aria-modal="true" tabindex="-1">
      <div class="modal-head"><h2></h2><button class="close" title="Закрыть (Esc)">✕</button></div>
      <div class="modal-body"></div>
    </div>`;
  bg.querySelector("h2").textContent = title;
  bg.querySelector(".modal-body").innerHTML = html;
  bg.addEventListener("click", (e) => {
    if (e.target === bg || e.target.closest(".modal-head .close")) closeModal();
  });
  const back = document.activeElement;
  bg.restore = () => back?.isConnected && back.focus();
  document.body.appendChild(bg);
  bg.querySelector(".modal").focus();
  return bg.querySelector(".modal-body");
}
function closeModal() {
  const m = $("modal");
  if (m) { m.remove(); m.restore(); }
  if (typeof onModalClose === "function") onModalClose();
}
const modalBody = () => document.querySelector("#modal .modal-body");

// ---------- подпись программы ----------

const SIGN_KIND = {
  apple: ["ok", "часть macOS"], store: ["ok", "из App Store"], developer: ["ok", "подписана разработчиком"],
  adhoc: ["", "без имени разработчика"], other: ["warn", "подписана неизвестным сертификатом"], none: ["bad", "не подписана"],
};
const NOTE_LEVEL = { bad: ["bad", "опасно"], warn: ["warn", "проверьте"], info: ["", "к сведению"] };

const levelTag = (cls, text) => `<span class="${cls ? "tag " + cls : "kind"}">${esc(text)}</span>`;

function signHTML(s) {
  const [cls, label] = s.broken ? ["warn", "подпись не совпадает"] : SIGN_KIND[s.kind] || ["", "подпись узнать не удалось"];
  return `${levelTag(cls, label)}${s.team ? ` <span translate="no">${esc(s.team)}</span>` : ""}`;
}

const notesHTML = (notes) => notes.map((n) => {
  const [cls, label] = NOTE_LEVEL[n.level] || ["", n.level];
  return `<div class="small note-row">${levelTag(cls, label)} ${esc(n.text)}</div>`;
}).join("");

// Карточка программы (collector.ProcCard).
function procCardHTML(c, i) {
  const chain = c.parents.map((p) => `<span translate="no" title="${esc(p.path || "")}">${esc(p.name)}</span> <span class="muted small">${p.pid}</span>`).join(" ← ");
  const body = `${notesHTML(c.notes)}
    <dl class="kv">
      ${c.sign.kind === "unsupported" ? "" : `<dt>Подпись</dt><dd>${signHTML(c.sign)}${c.sign.notarized ? ` <span class="muted small">проверена Apple (нотаризация)</span>` : ""}</dd>`}
      <dt>Где лежит</dt><dd class="mono" translate="no">${esc(c.path || "—")}</dd>
      ${chain || c.started ? `<dt>Кто запустил</dt><dd>${chain || "—"}</dd>` : ""}
      ${c.started ? `<dt>Запущена</dt><dd>${new Date(c.started).toLocaleString(LOCALE)}</dd>` : ""}
      ${c.user ? `<dt>От имени</dt><dd><span translate="no">${esc(c.user)}</span>${c.user === "root" ? ` <span class="muted small">права администратора</span>` : ""}</dd>` : ""}
      ${c.autostart.length ? `<dt>Автозапуск</dt><dd class="mono" translate="no">${c.autostart.map(esc).join("<br>")}</dd>` : ""}
      ${c.sha256 ? `<dt>SHA-256</dt><dd class="mono small" title="Отпечаток файла: по нему программу можно найти в базах вредоносных файлов">${esc(c.sha256)}</dd>` : ""}
    </dl>`;
  // Замечания не прячем: такую карточку показываем раскрытой.
  return `<details class="panel proc-card" ${i === 0 || c.notes.some((n) => n.level !== "info") ? "open" : ""}>
    <summary><b translate="no">${esc(c.name)}</b> ${c.pids.length ? `<span class="muted small">PID ${c.pids.join(", ")}</span>` : ""}</summary>${body}</details>`;
}

// ---------- состояния TCP ----------

const TCP_STATES = {
  Established: "Соединение установлено: данные идут в обе стороны.",
  SynSent: "Программа отправила запрос на соединение (SYN) и ждёт ответа сервера.",
  SynReceived: "Получен запрос на соединение, отправлено согласие, ждём подтверждения.",
  FinWait1: "Программа начала закрывать соединение (отправила FIN).",
  FinWait2: "Сервер подтвердил закрытие, ждём его FIN.",
  CloseWait: "Сервер закрыл свою сторону, программа ещё не закрыла свою.",
  Closing: "Обе стороны закрывают соединение одновременно.",
  LastAck: "Ждём последнего подтверждения закрытия.",
  TimeWait: "Соединение закрыто, система ещё немного держит порт, чтобы поймать опоздавшие пакеты.",
  Closed: "Соединение закрыто.",
  Listen: "Программа ждёт входящих подключений на этом порту.",
  "": "UDP не устанавливает соединений: пакеты отправляются без рукопожатия.",
};
const stateHint = (s) => TCP_STATES[s] ?? "Состояние TCP-соединения.";
const STATE_RU = {
  Established: "установлено", SynSent: "подключается", SynReceived: "подключается", FinWait1: "закрывается",
  FinWait2: "закрывается", CloseWait: "закрывается", Closing: "закрывается", LastAck: "закрывается",
  TimeWait: "закрыто, ожидание", Closed: "закрыто", Listen: "слушает",
};

document.addEventListener("keydown", (e) => { if (e.key === "Escape" && $("modal")) closeModal(); });

// ---------- области адресов ----------

const SCOPES = {
  internet: ["Интернет", "sc-net"], lan: ["Локальная сеть", "sc-lan"],
  local: ["Этот Mac", "sc-local"], multicast: ["Multicast", "sc-multi"], any: ["Слушает", "sc-any"],
};
const scope = (s) => `<span class="scope ${SCOPES[s]?.[1] || ""}">${SCOPES[s]?.[0] || esc(s)}</span>`;

// Известный сервис (YouTube, Steam). Название придумал агент (internal/brand).
// by "owner": имени сайта нет, известен только владелец адреса.
// by "ptr": название из обратного DNS, его пишет сам владелец адреса.
const brandTag = (name, by) => !name ? "" : by === "ptr"
  ? `<span class="brand-tag dim" title="Не проверено: так сервер называет себя сам (обратный DNS)">${esc(name)}?</span>`
  : by === "owner"
  ? `<span class="brand-tag dim" title="Определено по владельцу адреса: какой это сервис точно, неизвестно">${esc(name)}</span>`
  : `<span class="brand-tag" title="Известный сервис, определён по имени сайта">${esc(name)}</span>`;

// ---------- сведения о владельце IP (общие для окон) ----------

const kv = (rows) => `<dl class="kv">${rows.filter((r) => r && r[1] !== undefined && r[1] !== null && r[1] !== "").map(([k, v, raw]) => `<dt>${esc(k)}</dt><dd>${raw ? v : esc(v)}</dd>`).join("")}</dl>`;

// Имя владельца: у RIPE "владелец" часто служебный объект вроде MAINT-AS64500,
// тогда лучше показать название автономной системы.
function ownerName(owner, info) {
  const looksLikeHandle = (n) => !n || /^(MAINT|ORG|AS)[-\d]/i.test(n) || /^[A-Z0-9]+(-[A-Z0-9]+)+$/.test(n);
  if (owner?.org && !looksLikeHandle(owner.org)) return owner.org;
  if (owner?.name && !looksLikeHandle(owner.name)) return owner.name;
  const as = info.asName || "";
  return (as.includes(" - ") ? as.split(" - ").slice(1).join(" - ") : as) || owner?.name || "";
}

function ipInfoHTML(info) {
  const owner = (info.contacts || []).find((c) => (c.roles || []).includes("registrant")) || (info.contacts || [])[0];
  const date = (d) => (d ? new Date(d).toLocaleString(LOCALE) : "");
  const roleRU = { registrant: "владелец", abuse: "жалобы (abuse)", administrative: "администратор", technical: "технический", noc: "NOC", routing: "маршрутизация", dns: "DNS" };

  return `
    ${info.note ? `<div class="banner inline">${esc(info.note)}</div>` : ""}
    ${info.error ? `<div class="banner inline err">${esc(info.error)}</div>` : ""}
    ${owner || info.asName ? `<div class="owner"><div class="label">Кому принадлежит</div>
      <div class="owner-name">${esc(ownerName(owner, info))}</div>
      ${owner?.address ? `<div class="muted">${esc(owner.address)}</div>` : ""}</div>` : ""}
    <div class="grid2">
      <div class="panel"><h3>Адрес</h3>${kv([
        ["IP", info.ip],
        ["Тип", SCOPES[info.scope]?.[0] || info.scope],
        ["Имя (обратный DNS)", (info.hostnames || []).join(", ") || "нет"],
      ])}</div>
      <div class="panel"><h3>Автономная система</h3>${kv([
        ["ASN", info.asn ? "AS" + info.asn : ""],
        ["Название", info.asName],
        ["Префикс в BGP", info.bgpPrefix],
        ["Страна", info.asCountry],
        ["Регистратор", info.registry],
      ]) || `<div class="muted">нет данных</div>`}</div>
      <div class="panel"><h3>Сеть в реестре</h3>${kv([
        ["Название", info.netName],
        ["Идентификатор", info.netHandle],
        ["Диапазон", info.range],
        ["CIDR", (info.cidr || []).join(", ")],
        ["Тип выделения", info.netType],
        ["Страна", info.country],
        ["Статус", (info.status || []).join(", ")],
        ["Зарегистрирована", date(info.registered)],
        ["Изменена", date(info.lastChanged)],
        ["WHOIS-сервер", info.whoisServer],
        ["Источник", info.rdapUrl ? `<a href="${esc(info.rdapUrl)}" target="_blank" rel="noopener">RDAP</a>` : "", true],
      ]) || `<div class="muted">нет данных</div>`}</div>
      ${(info.remarks || []).length ? `<div class="panel"><h3>Примечания реестра</h3>${info.remarks.map((r) => `<div class="small">${esc(r)}</div>`).join("")}</div>` : ""}
    </div>
    ${(info.contacts || []).length ? `<h3>Контакты</h3><div class="dests">${info.contacts.map((c) => `
      <div class="dest">
        <div class="dest-name">${esc(c.org && c.org !== c.name ? c.org + " · " + c.name : c.name)}</div>
        <div class="dest-meta">${(c.roles || []).map((r) => `<span class="svc">${esc(roleRU[r] || r)}</span>`).join("")} <span class="muted">${esc(c.handle || "")}</span></div>
        ${c.address ? `<div class="small muted" style="margin-top:6px">${esc(c.address)}</div>` : ""}
        ${(c.email || []).length ? `<div class="small" style="margin-top:4px">${c.email.map(esc).join(", ")}</div>` : ""}
        ${(c.phone || []).length ? `<div class="small muted">${c.phone.map(esc).join(", ")}</div>` : ""}
      </div>`).join("")}</div>` : ""}`;
}

async function showIP(ip) {
  openModal("Адрес " + ip, `<div class="empty">Запрашиваю реестры (RDAP, ASN, DNS)…</div>`);
  let info;
  try {
    info = await getJSON("api/ipinfo?ip=" + encodeURIComponent(ip));
  } catch (e) {
    info = { error: e.message };
  }
  const body = modalBody();
  if (!body) return;
  body.innerHTML = ipInfoHTML(info);
}

// ---------- отчёты ----------

// reportPage собирает отдельную страницу: её можно открыть без PacketPulse,
// отправить или напечатать. Скриптов и ссылок на интернет в ней нет, а цвета
// свои: переменных style.css в отдельном файле нет. body уже готовый HTML.
function reportPage(title, body) {
  return `<!DOCTYPE html>
<html lang="${LANG}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>${esc(title)}</title>
<style>
body{font:14px/1.45 -apple-system,"Segoe UI",Roboto,sans-serif;color:#14212c;background:#fff;max-width:820px;margin:32px auto;padding:0 20px}
h1{font-size:22px;margin:0 0 6px}h2{font-size:15px;margin:24px 0 6px;break-after:avoid}p{margin:4px 0;color:#52677a}
ul{display:flex;flex-wrap:wrap;gap:8px;list-style:none;padding:0;margin:16px 0}li{border:1px solid #cbd7e0;border-radius:8px;padding:6px 12px}li b{font-size:17px;margin-right:6px}
table{width:100%;border-collapse:collapse}td{border-top:1px solid #cbd7e0;padding:7px 8px 7px 0;vertical-align:top;overflow-wrap:anywhere}td div{color:#52677a}tr{break-inside:avoid}.k{width:170px;color:#52677a}.t{width:60px;color:#52677a;font-variant-numeric:tabular-nums}
i{font-style:normal;font-size:12px;border:1px solid;border-radius:8px;padding:0 6px}.good,.ok{color:#1a7f37}.bad{color:#c62f28}.warn{color:#8f5f00}
@media print{body{margin:0;max-width:none;padding:0}}
</style></head><body>${body}
</body></html>`;
}

function saveReport(name, html) {
  const a = document.createElement("a"), d = new Date(), two = (n) => String(n).padStart(2, "0");
  a.href = URL.createObjectURL(new Blob([html], { type: "text/html" }));
  a.download = `packetpulse-${name}-${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}-${two(d.getHours())}${two(d.getMinutes())}.html`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}

// PDF делает сам браузер: в окне печати есть «Сохранить как PDF».
function printReport(html) {
  $("evPrint")?.remove();
  const f = document.createElement("iframe");
  f.id = "evPrint";
  f.setAttribute("sandbox", "allow-same-origin allow-modals"); // скрипты в отчёте не выполнятся
  f.setAttribute("aria-hidden", "true");
  f.tabIndex = -1;
  f.onload = () => { f.contentWindow.focus(); f.contentWindow.print(); };
  f.srcdoc = html;
  document.body.appendChild(f);
}
