import { hbars } from "../charts.js";
import { call, header, note, q, withSpinner } from "../core.js";

const COLOR = { classical: "var(--amber)", symmetric: "var(--blue)", hash: "var(--violet)", asymmetric: "var(--red)", kdf: "var(--green)" };

export function render(root) {
  root.innerHTML = header("Performance", "Benchmark",
    "Measures every algorithm on this machine (best of 3 runs). Modern ciphers run in optimised C / hardware AES-NI; classical ciphers are pure Python and processed on up to 16 KB.") + `
  <div class="card stack">
    <div class="row"><label class="field" style="flex-direction:row;align-items:center;gap:10px">Data size
      <select id="bSize" style="width:auto"><option>16</option><option selected>64</option><option>256</option><option>1024</option></select> KB</label>
      <button class="btn primary" id="bRun">Run benchmark</button>
      <div class="legend" style="margin-left:auto">${Object.entries(COLOR).map(([k, c]) => `<span><i style="background:${c}"></i>${k}</span>`).join("")}</div></div>
  </div>
  <div id="bOut" class="mt"></div>`;
  q("#bRun", root).onclick = (e) => withSpinner(e.currentTarget, () => run(root));
  q("#bRun", root).click();
}

async function run(root) {
  const r = await call(`/api/benchmark?size_kb=${q("#bSize", root).value}`);
  const thr = r.rows.filter((x) => x.mbps > 0 && x.group !== "asymmetric" && x.group !== "kdf");
  const lat = r.rows.filter((x) => x.group === "asymmetric" || x.group === "kdf");
  q("#bOut", root).innerHTML = `<div class="grid g2">
    <div class="card"><div class="card-head"><div><h2>Throughput</h2><div class="sub">MB per second (higher is faster)</div></div></div>
      ${hbars(thr.map((x) => ({ label: x.name, value: x.mbps, color: COLOR[x.group] })), { unit: " MB/s", decimals: 1 })}</div>
    <div class="card"><div class="card-head"><div><h2>Latency per operation</h2><div class="sub">milliseconds (lower is faster)</div></div></div>
      ${hbars(lat.map((x) => ({ label: x.name, value: x.ms, color: COLOR[x.group] })), { unit: " ms", decimals: 2 })}
      ${note("info", "RSA is ~1000× slower than AES — that is why real protocols (TLS) use RSA/ECDH only to exchange an AES key. PBKDF2 is slow <b>on purpose</b>.")}</div>
  </div>
  <div class="card mt"><div class="table-wrap"><table><tr><th>Algorithm</th><th>Group</th><th class="num">Time (ms)</th><th class="num">MB/s</th></tr>
    ${r.rows.map((x) => `<tr><td>${x.name}</td><td><span class="badge b-gray">${x.group}</span></td><td class="num">${x.ms}</td><td class="num">${x.mbps || "—"}</td></tr>`).join("")}</table></div>
    <div class="small faint mt">Modern algorithms: ${r.size_kb} KB · classical: ${r.classical_kb} KB</div></div>`;
}
