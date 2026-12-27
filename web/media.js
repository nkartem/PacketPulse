"use strict";
// Камера, микрофон и аудио/видеопотоки по сети (api/media).
// Полоса над вкладками видна везде, пока что-то включено; подробности на
// вкладке «Компьютер».

const MEDIA_POLL_MS = 2000;

const MEDIA_ICON = {
  camera: `<rect x="2.500" y="5.500" width="10.500" height="9" rx="2"/><path d="m13 9 4.500-2.500v7L13 11"/>`,
  mic: `<rect x="7.500" y="2.500" width="5" height="9" rx="2.500"/><path d="M4.500 9.500a5.500 5.500 0 0 0 11 0M10 15v2.500"/>`,
  stream: `<path d="M3 10h2l2-5 3 10 3-8 2 3h2"/>`,
};
const mediaIco = (k) => `<svg viewBox="0 0 20 20" class="ui-ico media-ico" aria-hidden="true">${MEDIA_ICON[k]}</svg>`;

const STREAM_KIND = { call: "Звонок", airplay: "AirPlay", broadcast: "Трансляция", stream: "Поток" };
const STREAM_MEDIA = { audio: "звук", video: "видео" };
const STREAM_DIR = { both: "↑↓", send: "↑ отправка", recv: "↓ приём" };

async function pollMedia() {
  try {
    state.media = await getJSON("api/media");
  } catch {
    state.media = null; // о потере связи с агентом уже пишет баннер
  }
  renderMedia();
  setTimeout(pollMedia, MEDIA_POLL_MS);
}

function sinceText(t) {
  if (!t) return "";
  const s = Math.max(0, Math.round((Date.now() - new Date(t)) / 1000));
  if (s < 60) return `${s} сек`;
  if (s < 3600) return `${Math.floor(s / 60)} мин`;
  return `${Math.floor(s / 3600)} ч ${Math.floor(s / 60) % 60} мин`;
}

function sensorApps(s) {
  if (!s.apps.length) return "приложение неизвестно";
  return (s.appsGuess ? "вероятно " : "") + s.apps.join(", ");
}

function streamLine(s) {
  const who = s.app || s.process || "?";
  return `${STREAM_KIND[s.kind] || s.kind} · ${who} · ${STREAM_MEDIA[s.media] || ""}`;
}

function renderMedia() {
  const m = state.media;
  const strip = $("media");
  const chips = [];
  if (m?.camera.on) chips.push(`<button class="media-chip cam" data-media="1">${mediaIco("camera")}<b>Камера</b> ${esc(sensorApps(m.camera))}</button>`);
  if (m?.mic.on) chips.push(`<button class="media-chip mic" data-media="1">${mediaIco("mic")}<b>Микрофон</b> ${esc(sensorApps(m.mic))}</button>`);
  for (const s of (m?.streams || []).slice(0, 4)) {
    chips.push(`<button class="media-chip net" data-media="1">${mediaIco("stream")}${esc(streamLine(s))}
      <span class="muted">${[s.rxBps > 0 ? "↓" + fmtRate(s.rxBps) : "", s.txBps > 0 ? "↑" + fmtRate(s.txBps) : ""].join(" ").trim()}</span></button>`);
  }
  strip.hidden = !chips.length;
  if (chips.length) setHTML(strip, chips.join(""));
  if (state.tab === "computer") renderMediaPanel();
}

function sensorRow(kind, title, s, supported, extra) {
  if (!supported) return `<div class="media-row off">${mediaIco(kind)}<div><b>${title}</b><div class="muted small">на этой ОС пока не проверяется</div></div></div>`;
  const state0 = s.on
    ? `<span class="pill warn">включен${kind === "mic" ? "" : "а"} · ${esc(sinceText(s.since))}</span>`
    : `<span class="pill">выключен${kind === "mic" ? "" : "а"}</span>`;
  const apps = s.on ? `<div class="small">${s.apps.length ? (s.appsGuess ? "Вероятно: " : "Приложение: ") + esc(s.apps.join(", ")) : "Какое приложение, ОС не сообщает"}</div>` : "";
  const devs = s.on && s.devices.length ? `<div class="muted small">${esc(s.devices.join(", "))}</div>` : "";
  return `<div class="media-row ${s.on ? "on" : "off"}">${mediaIco(kind)}<div><b>${title}</b> ${state0}${apps}${devs}${extra || ""}</div></div>`;
}

function renderMediaPanel() {
  const box = $("mediaPanel");
  if (!box) return;
  const m = state.media;
  if (!m) { setHTML(box, ""); return; }
  const camNote = m.camera.on && m.camera.appsGuess
    ? `<div class="muted small">macOS не сообщает, кто включил камеру: показаны приложения, которые сейчас пишут звук.</div>` : "";
  const micNote = m.sensorsSupported && !m.micAppsSupported && m.mic.on
    ? `<div class="muted small">Имя приложения у микрофона macOS отдаёт начиная с версии 14.2.</div>` : "";
  const rows = m.streams.map((s) => `<tr>
      <td>${esc(s.app || s.process)} <span class="muted small">${esc(s.pid)}</span></td>
      <td><span class="kind">${esc(STREAM_KIND[s.kind] || s.kind)}</span> ${esc(STREAM_MEDIA[s.media] || "")}</td>
      <td>${esc(s.protocol)}${s.rtp ? ` <span class="pill good" title="Заголовки RTP видны в перехваченных пакетах">RTP ✓</span>` : ""}</td>
      <td>${esc(STREAM_DIR[s.dir] || s.dir)}</td>
      <td class="mono small">${esc(s.site || s.remoteAddr)}${s.remotePort && s.remotePort !== "*" ? ":" + esc(s.remotePort) : ""} ${scope(s.scope)}</td>
      <td class="num">${fmtRate(s.rxBps)}</td><td class="num">${fmtRate(s.txBps)}</td>
      <td class="num">${esc(sinceText(s.since))}</td></tr>`).join("");
  setHTML(box, `<div class="panel media-panel">
    <h3>Камера, микрофон и звонки</h3>
    ${m.sensorsError ? `<div class="banner inline err">${esc(m.sensorsError)}</div>` : ""}
    <div class="media-rows">
      ${sensorRow("camera", "Камера", m.camera, m.sensorsSupported, camNote)}
      ${sensorRow("mic", "Микрофон", m.mic, m.sensorsSupported, micNote)}
    </div>
    <h4>Аудио- и видеопотоки по сети</h4>
    ${m.streams.length ? `<div class="table-wrap"><table class="media-table"><thead><tr>
        <th>Программа</th><th>Что это</th><th>Протокол</th><th>Направление</th><th>Собеседник</th>
        <th class="num">↓ Приём/с</th><th class="num">↑ Отправка/с</th><th class="num">Идёт</th></tr></thead>
        <tbody>${rows}</tbody></table></div>`
      : `<div class="muted small">Сейчас нет. Поток появится здесь, если программа несколько секунд подряд ровно шлёт или принимает UDP (звонок, AirPlay, RTP) или идёт трансляция по RTSP/RTMP.</div>`}
    <div class="muted small media-note">${m.rtpCheck
      ? "Захват пакетов включён: RTP проверяется по заголовкам пакетов."
      : onLinux(state.snap) ? "На Linux агент пока не видит объём UDP, поэтому звонки и потоки по UDP здесь не появятся."
      : "Без прав администратора поток определяется по скорости и портам. С <code>make agent-sudo</code> агент ещё и проверяет заголовки RTP."}</div>
  </div>`);
}

document.addEventListener("click", (e) => {
  if (!e.target.closest("[data-media]")) return;
  setTab("computer");
  $("mediaPanel")?.scrollIntoView({ block: "start", behavior: "smooth" });
});

document.addEventListener("DOMContentLoaded", pollMedia);
