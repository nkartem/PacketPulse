"use strict";
// Быстрый поиск (⌘K или /): вкладки, программы, устройства и сетевые карты.
// Цифры 1–5 переключают разделы.

const finder = { items: [], at: 0 };

function finderItems(q) {
  const items = [];
  items.push({ type: "Вкладка", name: "Главная", run: () => setTab("home") });
  document.querySelectorAll("#subtabs button").forEach((b) => items.push({ type: "Вкладка", name: b.textContent, run: () => setTab(b.dataset.tab) }));
  for (const [app, a] of appRate) items.push({ type: "Программа", name: app, run: () => openProcess(app, a.pids) });
  for (const d of state.lan?.devices || []) items.push({ type: "Устройство", name: devTitle(d), note: d.ip, run: () => deviceModal(d) });
  for (const i of state.snap?.interfaces || []) items.push({ type: "Сетевая карта", name: i.name, note: i.hardwarePort, run: () => ifaceModal(i.name) });
  q = q.trim().toLowerCase();
  const text = (i) => [i.name, tr(i.name), i.note].filter(Boolean).join(" ").toLowerCase();
  const starts = (i) => (text(i).startsWith(q) ? 0 : 1);
  return items.filter((i) => text(i).includes(q)).sort((a, b) => starts(a) - starts(b)).slice(0, 12);
}

function openFinder() {
  if ($("finder")) return;
  const bg = document.createElement("div");
  bg.id = "finder";
  bg.className = "modal-backdrop";
  bg.innerHTML = `<div class="finder" role="dialog" aria-modal="true" aria-label="Быстрый поиск">
    <input id="finderIn" type="text" placeholder="Программа, устройство, вкладка или сетевая карта" autocomplete="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="finderList">
    <div id="finderList" role="listbox"></div></div>`;
  document.body.appendChild(bg);
  const back = document.activeElement;
  const close = () => { bg.remove(); back?.focus?.(); };
  const run = (i) => { const it = finder.items[i]; close(); it?.run(); };
  const draw = () => {
    $("finderList").innerHTML = finder.items.map((i, n) => `<div class="find-row ${n === finder.at ? "on" : ""}" id="find-${n}" role="option" aria-selected="${n === finder.at}" data-n="${n}">
      <span class="ell">${esc(i.name)}${i.note ? ` <span class="muted">${esc(i.note)}</span>` : ""}</span><span class="muted small">${i.type}</span></div>`).join("") || `<div class="empty">Ничего не найдено</div>`;
    $("finderIn").setAttribute("aria-activedescendant", "find-" + finder.at);
    document.querySelector(".find-row.on")?.scrollIntoView({ block: "nearest" });
  };
  const search = () => { finder.items = finderItems($("finderIn").value); finder.at = 0; draw(); };
  bg.addEventListener("click", (e) => {
    const row = e.target.closest(".find-row");
    if (row) run(+row.dataset.n);
    else if (e.target === bg) close();
  });
  $("finderIn").addEventListener("input", search);
  bg.addEventListener("keydown", (e) => {
    e.stopPropagation(); // Esc закрывает только поиск, а не окно под ним
    const n = finder.items.length;
    if (e.key === "Escape") close();
    else if (e.key === "Enter") run(finder.at);
    else if (e.key === "ArrowDown" && n) finder.at = (finder.at + 1) % n;
    else if (e.key === "ArrowUp" && n) finder.at = (finder.at + n - 1) % n;
    else return;
    e.preventDefault();
    if ($("finder")) draw();
  });
  search();
  $("finderIn").focus();
}

$("find").addEventListener("click", openFinder);
document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.code === "KeyK") { e.preventDefault(); openFinder(); return; }
  if (e.metaKey || e.ctrlKey || e.altKey || e.target.closest("input, textarea, select") || $("modal")) return;
  if (e.key === "/") { e.preventDefault(); openFinder(); }
  const sec = document.querySelectorAll("#tabs button")[+e.key - 1];
  if (sec) openSection(sec.dataset.sec);
});
