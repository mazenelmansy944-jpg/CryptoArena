// Router + navigation. Each page module exports render(root).
import { call, q } from "./core.js";

const I = {
  home: '<path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
  lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  book: '<path d="M4 4h7a3 3 0 0 1 3 3v13a2 2 0 0 0-2-2H4z"/><path d="M20 4h-4a2 2 0 0 0-2 2"/>',
  sword: '<path d="M14 4l6 0 0 6-9 9-3-3z"/><path d="M5 15l4 4M3 21l3-3"/>',
  eye: '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  grid: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3"/>',
  scan: '<path d="M3 7V4h3M21 7V4h-3M3 17v3h3M21 17v3h-3M7 12h10"/>',
  shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
  gauge: '<path d="M12 14l4-4"/><path d="M3 18a9 9 0 1 1 18 0"/>',
  report: '<path d="M6 3h9l4 4v14H6z"/><path d="M9 13h6M9 17h6M9 9h2"/>',
  check: '<path d="M4 12l5 5L20 6"/>',
};
const svg = (n) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${I[n]}</svg>`;

const NAV = [
  ["Overview", [["home", "Home", "home"], ["arena", "Live Arena", "sword", "red", "LIVE"]]],
  ["Blue Team", [["lab", "Crypto Lab", "lock"], ["learn", "Step-by-Step", "book"], ["tamper", "Tamper Lab", "shield"]]],
  ["AI Analysis", [["detective", "Cipher Detective", "eye", "red", "ML"], ["ecb", "ECB Leak Lab", "grid", "red"]]],
  ["AI Defense", [["password", "Password Lab", "key"], ["scanner", "Data Scanner", "scan", "", "AI"]]],
  ["Insights", [["bench", "Benchmark", "gauge"], ["report", "Advisor & Report", "report"], ["tests", "Test Center", "check"]]],
];

function buildNav() {
  q("#nav").innerHTML = NAV.map(([group, items]) =>
    `<div class="nav-group">${group}</div>` +
    items.map(([id, label, icon, cls = "", tag = ""]) =>
      `<a class="nav-item ${cls}" href="#/${id}" data-id="${id}">${svg(icon)}<span>${label}</span>${tag ? `<span class="tag">${tag}</span>` : ""}</a>`).join("")
  ).join("");
}

const cache = {};
async function route() {
  const id = (location.hash.replace(/^#\/?/, "") || "home").split("?")[0];
  document.querySelectorAll(".nav-item").forEach((a) => a.classList.toggle("active", a.dataset.id === id));
  q("#sidebar").classList.remove("open");
  const view = q("#view");
  try {
    cache[id] = cache[id] || (await import(`./pages/${id}.js`));
  } catch (e) {
    location.hash = "#/home";
    return;
  }
  view.innerHTML = "";
  window.scrollTo(0, 0);
  cache[id].render(view);
  // "#/page?shot" presses the page's main buttons automatically (used for report screenshots);
  // "#/page?shot=idA,idB" presses those buttons, in that order
  if (location.hash.includes("?shot")) {
    await new Promise((r) => setTimeout(r, 1500));
    const ids = (location.hash.split("?shot=")[1] || "").split(",").filter(Boolean);
    const buttons = ids.length ? ids.map((i) => view.querySelector("#" + i)).filter(Boolean) : view.querySelectorAll("[data-shot]");
    for (const b of buttons) {
      b.click();
      await new Promise((r) => setTimeout(r, 1800));
    }
  }
}

function themeButton() {
  const b = q("#themeBtn");
  const paint = () => (b.textContent = document.documentElement.dataset.theme === "light" ? "☾ Dark" : "☀ Light");
  b.onclick = () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("ca-theme", next); } catch (e) {}
    paint();
  };
  paint();
}

async function modelStatus() {
  const el = q("#modelStatus");
  for (let i = 0; i < 30; i++) {
    try {
      const h = await call("/api/health");
      el.innerHTML = h.model_ready ? '<span class="badge b-green">● AI ready</span>' : '<span class="badge b-amber">● training…</span>';
      if (h.model_ready) return;
    } catch (e) {
      el.innerHTML = '<span class="badge b-red">● offline</span>';
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
}

buildNav();
themeButton();
q("#menuBtn").onclick = () => q("#sidebar").classList.toggle("open");
window.addEventListener("hashchange", route);
route();
modelStatus();
