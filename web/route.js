"use strict";
// Полная схема на вкладке «Схема»: каждый узел маршрута до интернета
// (traceroute агента, тот же, что в окне «Провайдер»), собранный по сетям.
// Новых запросов нет: всё берётся из /api/isp.

const TRACE_TARGET = "1.1.1.1";
const isCGNAT = (ip) => /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip || ""); // 100.64.0.0/10

// Первый узел не роутер: трафик уходит в туннель.
const viaVPN = (first, gateway, iface) => /^(utun|ppp|ipsec)/.test(iface || "") || !!(first?.ip && gateway && first.ip !== gateway);

// hopRoles говорит, что за узел на каждом шаге. Важен порядок: частный адрес
// сразу за роутером похож на второй роутер, а после публичного адреса это уже
// внутренняя сеть оператора, и двойного NAT он не означает.
function hopRoles(hops, gateway, iface) {
  const vpn = viaVPN(hops[0], gateway, iface);
  let seenPublic = false;
  return hops.map((h, i) => {
    if (!h.ip) return "hidden";
    if (h.ip === TRACE_TARGET) return "target";
    if (i === 0 && !vpn && h.scope === "lan") return "router";
    const shared = isCGNAT(h.ip);
    if (h.scope === "lan" || shared) return seenPublic ? "inner" : vpn ? "vpn" : shared ? "cgnat" : "second";
    seenPublic = true;
    return "public";
  });
}

const HOP_ROLE = {
  router: "ваш роутер", second: "частный адрес за роутером", cgnat: "общий NAT провайдера",
  inner: "внутренняя сеть оператора", vpn: "узел VPN?", hidden: "не отвечает на проверку", target: "сервер Cloudflare",
};

// Адреса второго роутера, если маршрут на него похож.
function secondRouter(isp, net) {
  const hops = isp?.hops || [];
  const roles = hopRoles(hops, net?.gateway, net?.defaultInterface);
  return [...new Set(hops.filter((h, i) => roles[i] === "second").map((h) => h.ip))];
}

// routeModel раскладывает узлы по сетям: за роутером, провайдер, сети дальше.
function routeModel(isp, net) {
  const hops = isp?.hops || [];
  const roles = hopRoles(hops, net?.gateway, net?.defaultInterface);
  const zones = [];
  let cur = null, waiting = [];
  const provider = () => zones.find((z) => z.kind === "isp");
  const open = (kind, title, asn) => {
    cur = { kind, title, asn: asn || "", hops: [] };
    zones.push(cur);
  };
  const openProvider = () => {
    if (provider()) cur = provider();
    else open("isp", ispName(isp), isp?.ip?.asn);
  };
  // Одинаковые соседние шаги показываем одной строкой: «7–8».
  const add = (step) => {
    const last = cur.hops[cur.hops.length - 1];
    if (last && last.ip === step.ip && last.role === step.role) last.to = step.to;
    else cur.hops.push(step);
  };
  hops.forEach((h, i) => {
    const role = roles[i], step = { from: h.n, to: h.n, ip: h.ip || "", host: h.host || "", ms: h.rttMs || null, role };
    if (role === "router" || role === "target") return;
    // Чей молчащий узел, неизвестно: до первой сети он ждёт следующего узла.
    if (role === "hidden" && !cur) { waiting.push(step); return; }
    if (role === "second" || role === "vpn") { if (cur?.kind !== role) open(role, ""); }
    else if (role === "cgnat") { if (cur?.kind !== "isp") openProvider(); }
    else if (role === "public" && h.asn) {
      if (h.asn === isp?.ip?.asn) { if (cur?.asn !== h.asn) (provider()?.hops.length ? open("other", asShort(h.asName), h.asn) : openProvider()); }
      else if (cur?.asn !== h.asn) {
        if (!provider() && isp?.publicIp) openProvider();
        open("other", asShort(h.asName), h.asn);
      }
    } else if (!cur || (role === "public" && cur.kind !== "isp" && cur.kind !== "other")) openProvider();
    waiting.forEach(add);
    waiting = [];
    add(step);
  });
  if (!provider() && (isp?.publicIp || waiting.length)) {
    // Провайдера на маршруте не видно, но внешний адрес известен.
    openProvider();
  }
  if (waiting.length) waiting.forEach(add);
  return {
    zones,
    reached: roles.includes("target"),
    traced: hops.some((h) => h.ip),
    vpn: viaVPN(hops[0], net?.gateway, net?.defaultInterface),
    second: secondRouter(isp, net),
    // частные адреса после публичного адреса провайдера
    inner: [...new Set(zones.filter((z) => z.kind === "isp").flatMap((z) => z.hops.filter((h) => h.role === "inner").map((h) => h.ip)))],
  };
}

// ---------- рисунок ----------

const ZONE_KIND = { second: "За вашим роутером", isp: "Ваш провайдер", other: "Следующая сеть", vpn: "Мимо роутера" };
const ZONE_TITLE = { second: "Второй роутер или модем", vpn: "Похоже, включён VPN", isp: "Провайдер", other: "Неизвестная сеть" };
const GLOBE = `<circle cx="20" cy="20" r="14" class="i-body"/><ellipse cx="20" cy="20" rx="6" ry="14" class="i-line"/><path d="M6 20h28" class="i-line"/>`;

const routeRow = (o) => `<button class="rt-hop ${o.cls || ""}" data-go="${o.go}">
  ${o.icon ? svg(40, 40, "dev-ico", o.icon) : `<span class="rt-n" title="Шаг маршрута">${o.n}</span>`}
  <span class="rt-text"><b>${o.title}</b>${o.lines.filter(Boolean).map((l) => `<span>${l}</span>`).join("")}</span>
  <span class="rt-ms" ${o.q ? `data-q="${o.q}"` : ""}>${o.ms || ""}</span></button>`;

function hopRow(h) {
  const n = h.from === h.to ? h.from : `${h.from}–${h.to}`;
  const role = HOP_ROLE[h.role] || "";
  return routeRow({
    go: "isp", n, cls: h.role === "hidden" ? "quiet" : "",
    title: h.ip ? `<span class="mono">${esc(h.ip)}</span>` : "Скрытый узел",
    lines: [role, esc(h.host)], ms: h.ms ? fmtMs(h.ms) : "",
  });
}

const zoneHTML = (kind, title, lines, rows) => `<div class="rt-zone"><div class="rt-head"><small>${kind}</small><b>${title}</b>${lines.filter(Boolean).map((l) => `<span>${l}</span>`).join("")}</div>${rows.join("")}</div>`;

function routeNotes(m, isp) {
  const list = [];
  if (!isp) return [];
  if (!m.traced) list.push("Проследить маршрут не удалось: узлы не ответили на проверку. Агент повторит её через 2 минуты.");
  if (m.vpn) list.push("Маршрут начинается не с вашего роутера: похоже, включён VPN. Показан путь внутри него, а провайдером назван владелец внешнего адреса VPN.");
  if (m.second.length) list.push(`<span>За вашим роутером виден ещё один частный адрес:</span> <b class="mono">${esc(m.second.join(", "))}</b>. <span>Обычно это модем или роутер провайдера (двойной NAT).</span>`);
  if (m.inner.length) list.push(`<span>Частные адреса</span> <b class="mono">${esc(m.inner.join(", "))}</b> <span>стоят после публичного адреса провайдера. Это его внутренняя сеть, а не второй роутер у вас: на двойной NAT маршрут не указывает.</span>`);
  if (m.traced && !m.reached) list.push("Агент проверяет первые 8 шагов, поэтому последние узлы перед интернетом могут быть не показаны.");
  if (m.traced) list.push("Задержка узла измерена одним запросом. Если на одном шаге она большая, а дальше снова меньше, это не проблема: такой узел просто отвечает на проверки в последнюю очередь.");
  return list;
}

function renderRoute(s, def) {
  const net = s.network || {}, isp = state.isp, m = routeModel(isp, net);
  const ipv4 = def?.addrs.find((a) => a.includes("."))?.split("/")[0];
  const routerDev = (state.lan?.devices || []).find((d) => d.isRouter);
  const link = (id) => `<div class="link" data-link="${id}"><i class="lane tx"></i><i class="lane rx"></i></div>`;
  const zones = [zoneHTML("У вас дома", "Домашняя сеть", [], [
    routeRow({ go: "computer", icon: DEV_ICONS.computer, title: esc(s.hostname), lines: [esc(ipv4 || "нет IP"), esc(net.defaultPort)] }),
    routeRow({ go: "router", icon: DEV_ICONS.router, title: esc(routerDev?.custom || "Роутер"), cls: "after-wifi", q: "router",
      lines: [esc(net.gateway || "—"), esc(shortVendor(state.router?.vendor || routerDev?.vendor))] }),
  ])];
  if (!isp) zones.push(`<div class="rt-zone"><div class="empty">Определяю маршрут…</div></div>`);
  for (const z of m.zones) {
    zones.push(zoneHTML(ZONE_KIND[z.kind], z.title ? esc(z.title) : ZONE_TITLE[z.kind], [
      z.kind === "isp" && isp.publicIp ? `<span>Внешний IP:</span> <span class="mono">${esc(isp.publicIp)}</span>` : "",
      z.asn ? `AS${esc(z.asn)}` : "",
    ], z.hops.map(hopRow)));
  }
  zones.push(zoneHTML("Цель проверки", "Интернет", [], [
    routeRow({ go: "quality", icon: GLOBE, title: `<span class="mono">${TRACE_TARGET}</span>`, q: "internet", lines: [HOP_ROLE.target] }),
  ]));
  const notes = [isp?.error ? esc(isp.error) : "", ...routeNotes(m, isp)].filter(Boolean);
  const root = $("route");
  setHTML(root, `<div class="rt-zones">${zones.slice(0, -1).join(link("isp"))}${link("internet")}${zones[zones.length - 1]}</div>${notes.length ? `<ul class="rt-notes">${notes.map((n) => `<li>${n}</li>`).join("")}</ul>` : ""}`);

  // Часто меняющееся обновляем отдельно, чтобы не сбивать фокус.
  root.querySelectorAll("[data-q]").forEach((el) => {
    const p = state.quality?.recent[el.dataset.q];
    setHTML(el, p?.avgMs != null ? fmtMs(p.avgMs) : "");
  });
  const bad = badLinks();
  root.querySelector(".after-wifi")?.classList.toggle("bad", bad.includes("wifi"));
  root.querySelectorAll(".link").forEach((l) => paintLink(l, def, bad.includes(l.dataset.link)));
}

// ---------- переключатель ----------

const schemeFull = () => localStorage.getItem("pp-schemeView") === "full";

function showSchemeView() {
  const full = schemeFull();
  $("netPath").hidden = full;
  $("route").hidden = !full;
  document.querySelectorAll("#schemeView button").forEach((b) => {
    const on = (b.dataset.view === "full") === full;
    b.classList.toggle("active", on);
    b.setAttribute("aria-pressed", String(on));
  });
}
$("schemeView").addEventListener("click", (e) => {
  const b = e.target.closest("[data-view]");
  if (!b) return;
  localStorage.setItem("pp-schemeView", b.dataset.view);
  showSchemeView();
  render();
});
showSchemeView();
