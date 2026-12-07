import { gauge } from "../charts.js";
import { call, header, note, q, safe, withSpinner } from "../core.js";

const SCEN = [["message", "Send a private message"], ["file", "Encrypt a large file"], ["password", "Store user passwords"],
  ["signature", "Prove who wrote a document"], ["integrity", "Detect file tampering"], ["keyexchange", "Share a key with someone new"]];

export function render(root) {
  root.innerHTML = header("AI recommendation", "Crypto Advisor & Security Report",
    "Describe what you need to protect and the advisor scores every algorithm against your requirements. The report aggregates the evidence from this session into a security score.") + `
  <div class="grid g2">
    <div class="card blue stack">
      <h2>What do you need?</h2>
      <label class="field">Scenario<select id="aScen">${SCEN.map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select></label>
      <div class="field-row">
        <label class="check"><input type="checkbox" id="aC" checked> Confidentiality</label>
        <label class="check"><input type="checkbox" id="aI" checked> Integrity</label>
        <label class="check"><input type="checkbox" id="aA"> Authenticity</label>
        <label class="check"><input type="checkbox" id="aS" checked> Shared key exists</label>
        <label class="check"><input type="checkbox" id="aL"> Large data</label>
      </div>
      <button class="btn primary" id="aRun">Recommend</button>
      <div id="aOut"></div>
    </div>
    <div class="card stack" id="rank"></div>
  </div>
  <div class="card mt" id="report">
    <div class="card-head"><div><h2>Session Security Report</h2><div class="sub" id="rMeta"></div></div>
      <div class="row no-print"><button class="btn sm" id="rRef">Refresh</button><button class="btn sm" id="rReset">Reset</button><button class="btn sm primary" id="rPrint">Print / Save PDF</button></div></div>
    <div id="rBody"></div>
  </div>`;
  q("#aRun", root).onclick = (e) => withSpinner(e.currentTarget, () => advise(root));
  q("#rRef", root).onclick = (e) => withSpinner(e.currentTarget, () => report(root));
  q("#rReset", root).onclick = async () => { await call("/api/report/reset", {}); report(root); };
  q("#rPrint", root).onclick = () => window.print();
  advise(root);
  report(root);
}

async function advise(root) {
  const r = await call("/api/recommend", {
    scenario: q("#aScen", root).value, confidentiality: q("#aC", root).checked, integrity: q("#aI", root).checked,
    authenticity: q("#aA", root).checked, shared_key: q("#aS", root).checked, large_data: q("#aL", root).checked,
  });
  q("#aOut", root).innerHTML = note("ok", `<b>Recommended: ${safe(r.best.name)}</b><br>${safe(r.why)}`) +
    (r.combo.length ? `<div class="mt small"><b>Suggested construction</b><ol style="margin:6px 0 0;padding-left:20px">${r.combo.map((c) => `<li>${safe(c)}</li>`).join("")}</ol></div>` : "");
  const top = r.ranking[0].score || 1;
  q("#rank", root).innerHTML = `<h2>Algorithm ranking</h2><div class="stack" style="gap:7px">${r.ranking.map((x, i) => `
    <div class="prob-row" style="grid-template-columns:170px 1fr 110px"><span>${safe(x.name)}</span>
      <div class="meter"><i style="width:${(x.score / top) * 100}%;background:${i === 0 ? "var(--green)" : x.status === "broken" ? "var(--red)" : "var(--blue)"}"></i></div>
      <span class="p">${x.status}</span></div>`).join("")}</div>`;
}

async function report(root) {
  const r = await call("/api/report");
  const color = r.score >= 75 ? "var(--green)" : r.score >= 50 ? "var(--amber)" : "var(--red)";
  q("#rMeta", root).textContent = `Generated ${r.generated} · ${r.events} events analysed`;
  q("#rBody", root).innerHTML = `<div class="grid g3">
    <div><div class="gauge">${gauge(r.score, color)}<div class="center"><div><div class="score" style="color:${color}">${r.score}</div><div class="grade">Grade ${r.grade}</div></div></div></div></div>
    <div class="span2"><h3>Findings</h3>${r.findings.map((f) => `<div class="finding"><span class="dot ${f.level}"></span><span>${safe(f.text)}</span></div>`).join("")}
      <div class="mt">${note("info", `<b>Recommended default:</b> ${safe(r.recommendation.name)} for messages and files · RSA-2048/PSS for signatures · PBKDF2 for passwords.`)}</div></div></div>`;
  requestAnimationFrame(() => {
    const c = root.querySelector(".gauge circle[data-off]");
    if (c) c.style.strokeDashoffset = c.dataset.off;
  });
}
