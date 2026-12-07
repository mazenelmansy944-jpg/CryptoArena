// Core helpers shared by every page.

export async function call(path, payload) {
  const init = payload === undefined
    ? { method: "GET" }
    : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) };
  const res = await fetch(path, init);
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

export const q = (sel, root = document) => root.querySelector(sel);
export const qa = (sel, root = document) => Array.from(root.querySelectorAll(sel));
export const safe = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const num = (v, d = 0) => Number(v).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
export const wait = (ms) => new Promise((r) => setTimeout(r, ms));

export function notify(text, tone = "") {
  const box = document.createElement("div");
  box.className = "toast " + tone;
  box.textContent = text;
  q("#toasts").append(box);
  setTimeout(() => box.remove(), 3500);
}

// Runs an async action while showing a spinner on the button; errors become toasts.
export async function withSpinner(button, action) {
  const label = button.innerHTML;
  button.disabled = true;
  button.innerHTML = '<span class="spinner"></span> Working…';
  try {
    return await action();
  } catch (err) {
    notify(err.message, "err");
    return null;
  } finally {
    button.disabled = false;
    button.innerHTML = label;
  }
}

export function note(tone, html) {
  return `<div class="alert ${tone}"><div>${html}</div></div>`;
}

export function result(id, hint = "Output will appear here") {
  return `<div class="out-wrap"><div class="out empty" id="${id}">${safe(hint)}</div>
  <button class="btn sm ghost copy-btn" data-copy="${id}">Copy</button></div>`;
}

export function show(el, text) {
  el.classList.toggle("empty", !text);
  el.textContent = text || "—";
}

export function enableCopy(root) {
  root.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-copy]");
    if (!btn) return;
    const src = root.querySelector("#" + btn.dataset.copy);
    if (!src || src.classList.contains("empty")) return;
    navigator.clipboard.writeText(src.textContent).then(() => notify("Copied", "ok"));
  });
}

export function tabs(name, items, active, extra = "") {
  return `<div class="seg ${extra}" data-tabs="${name}">` +
    items.map(([v, label]) => `<button type="button" data-v="${v}" class="${v === active ? "on" : ""}">${label}</button>`).join("") +
    "</div>";
}

export function onTab(root, name, fn) {
  const group = root.querySelector(`[data-tabs="${name}"]`);
  group.addEventListener("click", (ev) => {
    const b = ev.target.closest("button");
    if (!b) return;
    qa("button", group).forEach((x) => x.classList.toggle("on", x === b));
    fn(b.dataset.v);
  });
}

export function header(eyebrow, title, lead, red = false) {
  return `<div class="page-head"><div>
    <div class="eyebrow ${red ? "red" : ""}">${eyebrow}</div>
    <h1>${title}</h1><p class="lead">${lead}</p></div></div>`;
}

export function meterRow(label, pct, color = "var(--blue)") {
  return `<div class="prob-row"><span>${safe(label)}</span>
    <div class="meter"><i style="width:${Math.max(0, Math.min(100, pct))}%;background:${color}"></i></div>
    <span class="p">${num(pct, 1)}%</span></div>`;
}

export function countUp(el, target, decimals = 0, suffix = "") {
  if (!el) return;  // the page was left before the data arrived
  if (location.hash.includes("?shot")) return void (el.textContent = num(target, decimals) + suffix);
  const start = performance.now();
  const frame = (now) => {
    const t = Math.min(1, (now - start) / 800);
    el.textContent = num(target * (1 - Math.pow(1 - t, 3)), decimals) + suffix;
    if (t < 1) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
  setTimeout(() => (el.textContent = num(target, decimals) + suffix), 900);  // final value even if frames are throttled
}
