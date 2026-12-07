import { call, header, meterRow, note, q, safe, withSpinner } from "../core.js";

const SAMPLE = `Hi Sara, here are the details for the new employee account.
Name: Omar Khaled, national ID 29805121401234, phone 01012345678, email omar.khaled@example.com
Card for the travel booking: 4111 1111 1111 1111 (exp 08/27)
Server login password: Winter#2025 and API token sk_live_51Hq9X2abcdEFGhijKLmnop
Please keep this confidential until HR approves.`;

export function render(root) {
  root.innerHTML = header("Data-loss prevention", "Sensitive Data Scanner",
    "Before you encrypt or send a message, the scanner finds personal and secret data with validated detectors (Luhn, national-ID structure, IBAN mod-97) and a Naive-Bayes classifier rates the whole text.") + `
  <div class="grid g2">
    <div class="card blue stack">
      <label class="field">Message to scan<textarea id="sIn" style="min-height:190px">${safe(SAMPLE)}</textarea></label>
      <div class="row"><button class="btn primary" id="sRun">Scan message</button><button class="btn" id="sClear">Clear</button></div>
    </div>
    <div class="card stack" id="sRes">${note("info", "Press <b>Scan message</b> to analyse the text.")}</div>
  </div>
  <div class="grid g2 mt" id="sMore"></div>`;
  q("#sClear", root).onclick = () => (q("#sIn", root).value = "");
  q("#sRun", root).onclick = (e) => withSpinner(e.currentTarget, () => scan(root));
  q("#sRun", root).click();
}

async function scan(root) {
  const text = q("#sIn", root).value;
  const r = await call("/api/scan", { text });
  const tone = { confidential: "b-red", internal: "b-amber", public: "b-green" }[r.classification];
  let marked = "", last = 0;
  for (const e of r.entities) {
    marked += safe(text.slice(last, e.start)) + `<span class="hl ${e.severity}" title="${safe(e.type)}">${safe(text.slice(e.start, e.end))}</span>`;
    last = e.end;
  }
  marked += safe(text.slice(last));
  q("#sRes", root).innerHTML = `
    <div class="card-head"><div><div class="small faint">CLASSIFICATION</div><h2 style="font-size:22px;text-transform:capitalize">${r.classification}</h2></div>
      <span class="badge ${tone}">Risk ${r.risk}/100</span></div>
    <div class="stack" style="gap:8px">${["confidential", "internal", "public"].map((k) =>
      meterRow(k[0].toUpperCase() + k.slice(1), r.probabilities[k] || 0, k === "confidential" ? "var(--red)" : k === "internal" ? "var(--amber)" : "var(--green)")).join("")}</div>
    <div class="small faint">Naive-Bayes text classifier (word + character n-grams)</div>
    ${note(r.classification === "public" ? "ok" : "warn", safe(r.recommendation))}`;
  q("#sMore", root).innerHTML = `
    <div class="card stack"><h2>Highlighted text</h2><div class="scan-view">${marked}</div>
      <div class="legend"><span><i style="background:var(--red)"></i>critical</span><span><i style="background:var(--amber)"></i>high</span><span><i style="background:var(--violet)"></i>medium</span><span><i style="background:var(--cyan)"></i>low</span></div></div>
    <div class="card stack"><h2>Detected entities (${r.entities.length})</h2>
      ${r.entities.length ? `<div class="table-wrap"><table><tr><th>Type</th><th>Severity</th><th>Masked value</th></tr>${r.entities.map((e) =>
        `<tr><td>${safe(e.type)}</td><td><span class="dot ${e.severity}" style="display:inline-block;margin:0 6px 0 0"></span>${e.severity}</td><td class="mono">${safe(e.masked)}</td></tr>`).join("")}</table></div>` : note("ok", "No sensitive entities found.")}
      <h3 class="mt">Redacted version</h3><div class="out">${safe(r.redacted)}</div></div>`;
}
