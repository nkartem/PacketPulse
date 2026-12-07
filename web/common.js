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
const fmtNum = (n) => (n || 0).toLocaleString("ru-RU");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function getJSON(url) {
  const res = await fetch(url, { cache: "no-store" });
  const data = await res.json().catch(() => ({ error: res.statusText }));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

// ---------- модальное окно ----------

function openModal(title, html, wide) {
  closeModal();
  const bg = document.createElement("div");
  bg.className = "modal-backdrop";
  bg.id = "modal";
  bg.innerHTML = `<div class="modal ${wide ? "wide" : ""}" role="dialog">
      <div class="modal-head"><h2></h2><button class="close" title="Закрыть (Esc)">✕</button></div>
      <div class="modal-body"></div>
    </div>`;
  bg.querySelector("h2").textContent = title;
  bg.querySelector(".modal-body").innerHTML = html;
  bg.addEventListener("click", (e) => {
    if (e.target === bg || e.target.closest(".modal-head .close")) closeModal();
  });
  document.body.appendChild(bg);
  return bg.querySelector(".modal-body");
}
function closeModal() {
  const m = $("modal");
  if (m) m.remove();
  if (typeof onModalClose === "function") onModalClose();
}
const modalBody = () => document.querySelector("#modal .modal-body");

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
