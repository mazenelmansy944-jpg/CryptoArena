import { hbars } from "../charts.js";
import { call, header, note, q, safe, withSpinner } from "../core.js";

const COLORS = ["var(--red)", "var(--red-2)", "var(--amber)", "var(--green)", "var(--green-2)"];

export function render(root) {
  root.innerHTML = header("Defensive AI", "Password Lab",
    "A pattern-aware strength analyser estimates the real entropy of a password, then the KDF lab measures on this machine how much a slow, salted key-derivation function multiplies the cost of guessing it.") + `
  <div class="grid g2">
    <div class="card blue stack">
      <label class="field">Password<input id="pw" type="text" value="Summer2025!" autocomplete="off" spellcheck="false"></label>
      <div class="meter" style="height:10px"><i id="bar" style="width:0"></i></div>
      <div class="row between"><b id="verdict">—</b><span class="small faint" id="bits"></span></div>
      <div id="find" class="stack" style="gap:0"></div>
      <button class="btn primary" id="lab" data-shot>Measure KDF protection</button>
    </div>
    <div class="card stack" id="kdf">${note("info", "Type a password — the analysis updates as you type. Then press <b>Measure KDF protection</b>.")}</div>
  </div>`;
  const pw = q("#pw", root);
  let timer;
  pw.oninput = () => { clearTimeout(timer); timer = setTimeout(() => quick(root), 180); };
  q("#lab", root).onclick = (e) => withSpinner(e.currentTarget, () => lab(root));
  quick(root);
}

function paint(root, a) {
  const bar = q("#bar", root);
  bar.style.width = `${(a.score + 1) * 20}%`;
  bar.style.background = COLORS[a.score];
  q("#verdict", root).textContent = a.verdict;
  q("#verdict", root).style.color = COLORS[a.score];
  q("#bits", root).textContent = `${a.effective_bits} bits effective · ${a.naive_bits} naive · ${a.length} chars`;
  q("#find", root).innerHTML = a.findings.map((f) => `<div class="finding"><span class="dot ${f.level}"></span><span>${safe(f.text)}</span></div>`).join("") +
    `<div class="small muted mt">${safe(a.suggestion)}</div>`;
}

async function quick(root) {
  const v = q("#pw", root).value;
  if (!v) return;
  try { paint(root, await call("/api/password/quick", { password: v })); } catch (e) { /* ignore while typing */ }
}

async function lab(root) {
  const r = await call("/api/password", { password: q("#pw", root).value });
  paint(root, r.analysis);
  const rows = r.rows.map((x, i) => ({ label: x.iterations === 1 ? "SHA-256 ×1" : `PBKDF2 ×${x.iterations.toLocaleString()}`, value: x.crack_seconds, text: x.crack_time, color: i === 0 ? "var(--red)" : "var(--green)" }));
  q("#kdf", root).innerHTML = `
    <div class="card-head"><div><h2>Storage scheme vs. guessing cost</h2><div class="sub">Measured on this computer · salt ${r.salt.slice(0, 16)}…</div></div></div>
    <div class="table-wrap"><table><tr><th>Scheme</th><th class="num">Time / hash</th><th class="num">Slowdown</th><th class="num">Est. time to guess</th></tr>
    ${r.rows.map((x) => `<tr><td>${x.iterations === 1 ? x.scheme : `${x.scheme} · ${x.iterations.toLocaleString()} it.`}</td>
      <td class="num">${x.ms < 0.01 ? x.ms.toExponential(1) : x.ms.toFixed(2)} ms</td><td class="num">×${x.slowdown.toLocaleString()}</td>
      <td class="num"><b style="color:${x.iterations === 1 ? "var(--red-2)" : "var(--green-2)"}">${x.crack_time}</b></td></tr>`).join("")}</table></div>
    <h3 class="mt">Expected time to guess (log scale)</h3>
    ${hbars(rows, { log: true, unit: " s", decimals: 0 })}
    <div class="small faint">${safe(r.assumption)}</div>`;
}
