import { call, header, note, onTab, q, safe, tabs, wait, withSpinner } from "../core.js";

const DEFAULTS = {
  caesar: ["HELLO WORLD", "3"], vigenere: ["ATTACKATDAWN", "LEMON"], playfair: ["INSTRUMENTS", "MONARCHY"],
  railfence: ["WEAREDISCOVEREDFLEEATONCE", "3"], aes: ["Two One Nine Two", "Thats my Kung Fu"], rsa: ["HI!", ""], sha256: ["hello world", ""],
};

export function render(root) {
  root.innerHTML = header("Understand the algorithms", "Step-by-Step Explainer",
    "Every algorithm is implemented by the team and traced step by step — including a from-scratch AES-128 verified against the official FIPS-197 test vector.") + `
  <div class="row" style="margin-bottom:16px">${tabs("alg", [["caesar", "Caesar"], ["vigenere", "Vigenère"], ["playfair", "Playfair"], ["railfence", "Rail Fence"], ["aes", "AES rounds"], ["rsa", "RSA math"], ["sha256", "SHA-256 avalanche"]], "caesar")}</div>
  <div class="card stack">
    <div class="field-row">
      <label class="field">Input<input id="lIn" class="mono"></label>
      <label class="field" id="lKeyWrap">Key<input id="lKey" class="mono"></label>
    </div>
    <div class="row"><button class="btn primary" id="lRun">Explain step by step</button><span id="lHint" class="small faint"></span></div>
  </div>
  <div id="lOut" class="mt"></div>`;
  let algo = "caesar";
  const set = (a) => {
    algo = a;
    q("#lIn", root).value = DEFAULTS[a][0];
    q("#lKey", root).value = DEFAULTS[a][1];
    q("#lKeyWrap", root).style.display = a === "rsa" || a === "sha256" ? "none" : "";
    q("#lHint", root).textContent = a === "aes" ? "16 characters of text and a 16-character key (or 32 hex chars) — FIPS-197 style" : "";
    q("#lOut", root).innerHTML = "";
    q("#lRun", root).click();
  };
  onTab(root, "alg", set);
  q("#lRun", root).onclick = (e) => withSpinner(e.currentTarget, async () => {
    const r = await call("/api/explain", { algo, text: q("#lIn", root).value, key: q("#lKey", root).value });
    const out = q("#lOut", root);
    ({ caesar, vigenere, playfair, railfence, aes, rsa, sha256 })[algo](out, r);
  });
  const start = (location.hash.match(/alg=(\w+)/) || [])[1];
  const tab = start && root.querySelector(`[data-tabs="alg"] [data-v="${start}"]`);
  if (tab) tab.click(); else set("caesar");
}

function caesar(el, r) {
  el.innerHTML = `<div class="card stack">
    <h2>Shift by ${r.shift}: <span class="mono">${r.formula}</span></h2>
    <div class="small faint">Plain alphabet</div><div class="alpha-strip">${[...r.plain_alphabet].map((c) => `<div>${c}</div>`).join("")}</div>
    <div class="small faint">Cipher alphabet (shifted ${r.shift})</div><div class="alpha-strip cipher">${[...r.cipher_alphabet].map((c) => `<div>${c}</div>`).join("")}</div>
    ${table(["Plain", "Index", "Operation", "Result", "Cipher"], r.rows.map((x) => [x.p, x.pi, x.op, x.ci, `<b style="color:var(--blue-2)">${x.c}</b>`]))}
    ${note("warn", `Key space: only <b>${r.keyspace}</b> keys — a computer tries them all in microseconds.`)}</div>`;
}

function vigenere(el, r) {
  el.innerHTML = `<div class="card stack">
    <h2>Key “${r.key}” repeated over the message: <span class="mono">${r.formula}</span></h2>
    ${table(["Plain", "Key letter", "P", "K", "(P+K) mod 26", "Cipher"], r.rows.map((x) => [x.p, `<span style="color:var(--amber)">${x.k}</span>`, x.pi, x.ki, x.ci, `<b style="color:var(--blue-2)">${x.c}</b>`]))}
    ${note("info", `Key space: ${r.keyspace}. Weakness: the key repeats, so the Friedman / Kasiski test reveals its length and each column is just a Caesar cipher.`)}</div>`;
}

async function playfair(el, r) {
  const sq = r.square.flat();
  el.innerHTML = `<div class="grid g2"><div class="card stack">
      <h2>5×5 key square</h2><div class="pf-grid" id="pf">${sq.map((c) => `<div data-c="${c}">${c}</div>`).join("")}</div>
      <div id="pfRule" class="small muted">Press play to animate the digraphs</div>
      <button class="btn sm" id="pfPlay">▶ Play animation</button>
      <ul class="small muted" style="padding-left:18px;margin:0">${r.rules.map((x) => `<li>${x}</li>`).join("")}</ul></div>
    <div class="card stack"><h2>Digraphs</h2>
      ${table(["Pair", "Rule", "Result"], r.steps.map((s) => [`<span class="mono">${s.in}</span>`, s.rule, `<b class="mono" style="color:var(--blue-2)">${s.out}</b>`]))}
      <div class="out">${r.ciphertext}</div></div></div>`;
  q("#pfPlay", el).onclick = async () => {
    for (const s of r.steps) {
      el.querySelectorAll("#pf div").forEach((d) => d.classList.remove("a", "b"));
      el.querySelectorAll("#pf div").forEach((d) => {
        if (d.dataset.c === s.in[0] || d.dataset.c === s.in[1]) d.classList.add("a");
        if (d.dataset.c === s.out[0] || d.dataset.c === s.out[1]) d.classList.add("b");
      });
      q("#pfRule", el).innerHTML = `<b class="mono">${s.in}</b> → <b class="mono" style="color:var(--red-2)">${s.out}</b> · ${s.rule}`;
      await wait(1100);
    }
  };
}

function railfence(el, r) {
  el.innerHTML = `<div class="card stack"><h2>Zig-zag over ${r.rails} rails</h2>
    <div class="rail-grid">${r.grid.map((row) => `<div class="r">${row.map((c) => `<div class="c ${c ? "f" : ""}">${safe(c === " " ? "␣" : c)}</div>`).join("")}</div>`).join("")}</div>
    <div class="small faint">Read each rail left → right:</div>
    <div class="math">${r.rows.map((x, i) => `Rail ${i + 1}: ${safe(x)}`).join("<br>")}</div>
    <div class="out">${safe(r.ciphertext)}</div>
    ${note("info", `Transposition: letter frequencies are unchanged (same IoC as English). Key space ${r.keyspace}.`)}</div>`;
}

function aes(el, r) {
  el.innerHTML = `<div class="grid g2">
    <div class="card stack"><h2>AES-128 state (4×4 bytes)</h2>
      <div class="row"><div class="state-grid" id="st"></div><div id="stInfo" class="small muted" style="max-width:260px"></div></div>
      <div class="row"><button class="btn sm" id="prev">◀</button><button class="btn sm primary" id="play">▶ Play all rounds</button><button class="btn sm" id="next">▶</button></div>
      <div class="step-list" id="steps">${r.steps.map((s, i) => `<button data-i="${i}">R${s.round} ${s.step.replace("AddRoundKey", "ARK").replace("MixColumns", "Mix").replace("ShiftRows", "Shift").replace("SubBytes", "Sub").replace("Input block", "In")}</button>`).join("")}</div></div>
    <div class="card stack"><h2>Result</h2>
      <dl class="kv"><dt>Block</dt><dd>${r.block_hex}</dd><dt>Key</dt><dd>${r.key_hex}</dd><dt>Ciphertext</dt><dd style="color:var(--blue-2)">${r.ciphertext}</dd></dl>
      <h3 class="mt">Round keys (key expansion)</h3>
      <div class="math" style="font-size:12px">${r.round_keys.map((k, i) => `K${String(i).padStart(2, "0")} ${k}`).join("<br>")}</div></div></div>`;
  const desc = {
    "Input block": "The 16 input bytes fill the state column by column.",
    SubBytes: "Each byte is replaced through the S-box (inverse in GF(2⁸) + affine map) — the only non-linear step.",
    ShiftRows: "Row r is rotated left by r positions — mixes bytes across columns.",
    MixColumns: "Each column is multiplied by a fixed matrix in GF(2⁸) — diffusion.",
    AddRoundKey: "State XOR round key (from the key schedule).",
  };
  let i = 0, prev = null;
  const draw = () => {
    const s = r.steps[i];
    const flat = s.state.flat();
    q("#st", el).innerHTML = flat.map((b, j) => `<div class="${prev && prev[j] !== b ? "chg" : ""}">${b}</div>`).join("");
    q("#stInfo", el).innerHTML = `<b>Round ${s.round} · ${s.step}</b><br>${desc[s.step]}`;
    el.querySelectorAll("#steps button").forEach((b) => b.classList.toggle("on", +b.dataset.i === i));
    prev = flat;
  };
  q("#steps", el).onclick = (e) => { const b = e.target.closest("button"); if (b) { i = +b.dataset.i; draw(); } };
  q("#prev", el).onclick = () => { i = Math.max(0, i - 1); draw(); };
  q("#next", el).onclick = () => { i = Math.min(r.steps.length - 1, i + 1); draw(); };
  q("#play", el).onclick = async () => { for (i = 0; i < r.steps.length; i++) { draw(); await wait(450); } i = r.steps.length - 1; };
  draw();
}

function rsa(el, r) {
  el.innerHTML = `<div class="grid g2"><div class="card stack"><h2>Key generation</h2>
    <div class="math">1. Choose primes p = ${r.p}, q = ${r.q}<br>2. n = p·q = <b>${r.n}</b><br>3. φ(n) = (p−1)(q−1) = ${r.phi}<br>
    4. Public exponent e = ${r.e} (gcd(e, φ) = 1)<br>5. d = e⁻¹ mod φ(n) = <b>${r.d}</b> (check: e·d mod φ = ${r.check})</div>
    <h3>Extended Euclid</h3><div class="math" style="font-size:12px">${r.euclid.join("<br>")}</div></div>
    <div class="card stack"><h2>Encrypt c = mᵉ mod n · Decrypt m = cᵈ mod n</h2>
    ${table(["Char", "m", "c = m^e mod n", "c^d mod n"], r.chars.map((c) => [safe(c.ch), c.m, `<b style="color:var(--blue-2)">${c.c}</b>`, c.back]))}
    ${note("warn", r.note)}</div></div>`;
}

function sha256(el, r) {
  const cells = [...r.bits_a].map((b, i) => `<i class="${r.bits_b[i] !== b ? "diff" : b === "1" ? "on" : ""}"></i>`).join("");
  el.innerHTML = `<div class="card stack"><h2>Avalanche effect: ${r.changed} / 256 output bits changed (${r.percent}%)</h2>
    <dl class="kv"><dt>Input A</dt><dd>${safe(q("#lIn").value)}</dd><dt>SHA-256(A)</dt><dd>${r.hash_a}</dd>
    <dt>Input B (1 bit flipped)</dt><dd>${safe(r.modified_input)}</dd><dt>SHA-256(B)</dt><dd>${r.hash_b}</dd></dl>
    <div class="bitgrid">${cells}</div>
    <div class="legend"><span><i style="background:var(--blue)"></i>1-bit (unchanged)</span><span><i style="background:var(--red)"></i>bit that flipped</span></div>
    ${note("info", "A secure hash is one-way, collision-resistant and has the avalanche property: a tiny change in input produces an unrelated digest.")}</div>`;
}

function table(head, rows) {
  return `<div class="table-wrap"><table><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</table></div>`;
}
