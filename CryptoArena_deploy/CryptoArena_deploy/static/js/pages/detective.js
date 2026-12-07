import { call, header, meterRow, note, q, safe, withSpinner } from "../core.js";

const PLAIN = "The project team will present the final demo next week, so please bring your laptop and the printed report to the lab.";
const SAMPLES = [
  ["Caesar", "caesar", "11"], ["Vigenère", "vigenere", "UNIVERSITY"], ["Playfair", "playfair", "FALCON"],
  ["Rail Fence", "railfence", "5"], ["SHA-256", "sha256"], ["Base64", "base64"], ["Plain text", "plaintext"],
];

async function sample(algo, key) {
  if (algo === "plaintext") return PLAIN;
  if (algo === "base64") return btoa(PLAIN);
  if (algo === "sha256") return (await call("/api/hash", { algo: "sha256", text: PLAIN })).digest;
  return (await call("/api/cipher", { algo, op: "encrypt", text: PLAIN, key })).output;
}

export function render(root) {
  root.innerHTML = header("Machine Learning", "Cipher Detective",
    "A Random-Forest classifier trained on thousands of generated ciphertexts. Paste any ciphertext and it identifies the algorithm from statistical fingerprints alone.", true) + `
  <div class="grid g2">
    <div class="card red stack">
      <div class="card-head"><h2>Analyse a ciphertext</h2><span class="badge b-violet">Random Forest · 25 features</span></div>
      <label class="field">Ciphertext<textarea id="dIn" style="min-height:130px"></textarea></label>
      <div class="row">${SAMPLES.map(([n], i) => `<button class="btn sm" data-s="${i}">${n}</button>`).join("")}<button class="btn sm" id="dGen">Fresh AES / RSA sample</button></div>
      <button class="btn danger" id="dRun" data-shot>Identify algorithm</button>
    </div>
    <div class="card stack" id="dRes">${note("info", "Choose a sample or paste your own ciphertext, then press <b>Identify algorithm</b>.")}</div>
  </div>
  <div class="grid g2 mt">
    <div class="card"><div class="card-head"><div><h2>Model card</h2><div class="sub">Evaluated on a held-out 25% test split</div></div>
      <button class="btn sm" id="retrain">Retrain</button></div><div id="mCard"><div class="skeleton" style="height:120px"></div></div></div>
    <div class="card"><div class="card-head"><h2>Confusion matrix</h2></div><div id="cm" class="table-wrap"></div></div>
  </div>`;

  root.querySelectorAll("[data-s]").forEach((b) => (b.onclick = async () => {
    const [, algo, key] = SAMPLES[b.dataset.s];
    q("#dIn", root).value = await sample(algo, key);
  }));
  sample("vigenere", "UNIVERSITY").then((v) => (q("#dIn", root).value = v));
  q("#dGen", root).onclick = (e) => withSpinner(e.currentTarget, async () => {
    const pick = Math.random() < 0.5;
    if (pick) {
      const k = await call("/api/keygen", { algo: "aes", bits: 256 });
      q("#dIn", root).value = (await call("/api/cipher", { algo: "aes", op: "encrypt", text: "Meeting moved to Friday at noon.", key: k.key, mode: "GCM" })).output;
    } else {
      const k = await call("/api/keygen", { algo: "rsa", bits: 2048 });
      q("#dIn", root).value = (await call("/api/cipher", { algo: "rsa", op: "encrypt", text: "Meeting moved to Friday.", key: k.public_pem })).output;
    }
  });
  q("#dRun", root).onclick = (e) => withSpinner(e.currentTarget, () => analyse(root));
  q("#retrain", root).onclick = (e) => withSpinner(e.currentTarget, async () => { card(root, await call("/api/model/retrain", {})); });
  call("/api/model").then((m) => card(root, m));
}

async function analyse(root) {
  const r = await call("/api/detect", { text: q("#dIn", root).value });
  const colors = ["var(--red)", "var(--amber)", "var(--violet)"];
  q("#dRes", root).innerHTML = `
    <div class="card-head"><div><div class="small faint">PREDICTION</div><h2 style="font-size:22px">${safe(r.label)}</h2></div>
      <span class="badge ${r.confidence > 70 ? "b-green" : "b-amber"}">${r.confidence}% confidence</span></div>
    <div class="stack" style="gap:8px">${r.ranking.slice(0, 6).map((x, i) => meterRow(x.label, x.p, colors[i] || "var(--faint)")).join("")}</div>
    <h3 class="mt">Evidence</h3>
    <ul class="small muted" style="margin:0;padding-left:18px">${r.evidence.map((e) => `<li>${safe(e)}</li>`).join("")}</ul>
    <details class="mt small"><summary class="faint" style="cursor:pointer">All feature values</summary>
      <dl class="kv mt">${Object.entries(r.features).map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl></details>`;
}

function card(root, m) {
  q("#mCard", root).innerHTML = `
    <div class="grid g3"><div class="stat"><span class="v" style="color:var(--green-2)">${m.accuracy}%</span><span class="l">Test accuracy</span></div>
    <div class="stat"><span class="v">${m.train_size + m.test_size}</span><span class="l">Samples</span></div>
    <div class="stat"><span class="v">${m.train_seconds}s</span><span class="l">Training time</span></div></div>
    <h3 class="mt">Most important features</h3>
    <div class="stack" style="gap:6px">${m.importances.slice(0, 8).map((f) => meterRow(f.feature, f.weight * 100 / m.importances[0].weight, "var(--violet)").replace(/[\d.]+%<\/span><\/div>$/, `${(f.weight * 100).toFixed(1)}%</span></div>`)).join("")}</div>`;
  const max = Math.max(...m.confusion.flat());
  const short = ["Plain", "Caesar", "Vigen.", "Playf.", "Rail", "AES", "RSA", "SHA256", "B64"];
  q("#cm", root).innerHTML = `<table class="cm"><tr><th></th>${short.map((s) => `<th class="rot">${s}</th>`).join("")}</tr>` +
    m.confusion.map((row, i) => `<tr><th style="text-align:right">${short[i]}</th>${row.map((v, j) =>
      `<td style="background:${i === j ? `color-mix(in srgb, var(--green) ${15 + 70 * v / max}%, transparent)` : v ? "color-mix(in srgb, var(--red) 45%, transparent)" : "var(--panel-2)"}">${v || ""}</td>`).join("")}</tr>`).join("") +
    `</table><div class="small faint mt">Rows = true class · columns = predicted. Diagonal = correct.</div>`;
}
