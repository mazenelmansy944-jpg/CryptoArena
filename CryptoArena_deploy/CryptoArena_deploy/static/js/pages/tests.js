import { call, countUp, header, q, safe, withSpinner } from "../core.js";

export function render(root) {
  root.innerHTML = header("Quality assurance", "Test Center",
    "Runs the full automated test-suite live: official test vectors, wrong keys, modified messages, invalid inputs and AI accuracy checks. The same scenarios run with pytest.") + `
  <div class="grid g4">
    <div class="card stat"><span class="v" id="tPass" style="color:var(--green-2)">—</span><span class="l">Passed</span></div>
    <div class="card stat"><span class="v" id="tFail">—</span><span class="l">Failed</span></div>
    <div class="card stat"><span class="v" id="tTotal">—</span><span class="l">Test cases</span></div>
    <div class="card stat"><span class="v" id="tTime">—</span><span class="l">Duration</span></div>
  </div>
  <div class="card mt">
    <div class="card-head"><h2>Results</h2><button class="btn primary" id="tRun" data-shot>Run all tests</button></div>
    <div id="tList" class="small faint">Press <b>Run all tests</b>.</div>
  </div>`;
  q("#tRun", root).onclick = (e) => withSpinner(e.currentTarget, () => run(root));
}

async function run(root) {
  q("#tList", root).innerHTML = '<div class="skeleton" style="height:160px"></div>';
  const r = await call("/api/tests");
  countUp(q("#tPass", root), r.passed);
  q("#tFail", root).textContent = r.total - r.passed;
  q("#tFail", root).style.color = r.total - r.passed ? "var(--red-2)" : "var(--text)";
  q("#tTotal", root).textContent = r.total;
  q("#tTime", root).textContent = r.seconds + "s";
  const groups = [...new Set(r.results.map((x) => x.group))];
  q("#tList", root).innerHTML = groups.map((g) => `<h3 class="mt">${safe(g)}</h3>` + r.results.filter((x) => x.group === g).map((x) => `
    <div class="test-row"><span class="st ${x.passed ? "p" : "f"}">${x.passed ? "✓" : "✗"}</span>
      <span>${safe(x.name)}${x.error ? `<div class="small" style="color:var(--red-2)">${safe(x.error)}</div>` : ""}</span>
      <span class="badge ${x.expect === "error" ? "b-amber" : "b-blue"}">${x.expect === "error" ? "expects rejection" : "expects success"}</span>
      <span class="faint mono small">${x.ms} ms</span></div>`).join("")).join("");
}
