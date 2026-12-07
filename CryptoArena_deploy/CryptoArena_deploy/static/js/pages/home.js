import { call, countUp, q } from "../core.js";

const FEATURES = [
  ["lab", "ib-blue", "Crypto Lab", "Encrypt, decrypt, hash, sign and verify with 11 classical and modern algorithms. Files too."],
  ["detective", "ib-violet", "Cipher Detective", "Random-Forest model that names the algorithm from the ciphertext alone."],
  ["ecb", "ib-red", "ECB Leak Lab", "See how ECB mode leaks the shape of an image while CBC/CTR hide it."],
  ["password", "ib-amber", "Password Lab", "Pattern-aware strength analysis and real KDF cost measurements."],
  ["scanner", "ib-cyan", "Data Scanner", "Finds cards, IDs, keys and secrets and classifies the message before encryption."],
  ["tamper", "ib-green", "Tamper Lab", "Flip bytes and watch GCM, HMAC and RSA signatures catch it, while CBC does not."],
  ["report", "ib-violet", "Advisor & Report", "Recommends the right algorithm for your scenario and scores your session's security."],
  ["learn", "ib-blue", "Step-by-Step", "Visual internals: Playfair square, rail zig-zag, every AES round, RSA math."],
];

export function render(root) {
  root.innerHTML = `
  <section class="hero">
    <div class="eyebrow">Computer Security &amp; Cryptography Project</div>
    <h1>Encrypt like the <span class="b">Blue Team</span>.<br>Face an <span class="r">AI Red Team</span>.</h1>
    <p class="lead mt">CryptoArena turns cryptography into a live attack-and-defense arena. Encrypt a message, let the AI
      analyse it in real time, and see why outdated ciphers fall in milliseconds while modern cryptography holds.</p>
    <div class="row mt">
      <a class="btn danger lg" href="#/detective">Try the Cipher Detective →</a>
      <a class="btn lg" href="#/lab">Open Crypto Lab</a>
    </div>
    <div class="ticker"><span><b>11</b> algorithms</span><span><b>9</b> cipher classes</span><span><b>8</b> live attack types</span><span><b>41</b> tests</span></div>
    <img class="hero-art" src="/static/img/logo.svg" alt="" style="width:220px">
  </section>

  <div class="grid g4 mt">
    <div class="card stat"><span class="v" id="sAlg">0</span><span class="l">Algorithms</span></div>
    <div class="card stat"><span class="v" id="sAcc">—</span><span class="l">Detective accuracy</span></div>
    <div class="card stat"><span class="v" id="sFeat">0</span><span class="l">ML features</span></div>
    <div class="card stat"><span class="v">5</span><span class="l">AI modules</span></div>
  </div>

  <div class="card mt">
    <div class="card-head"><h2>How CryptoArena works</h2></div>
    <div class="flow">
      <span class="step" style="border-color:var(--blue)">1 · Blue Team encrypts</span><span class="arrow">→</span>
      <span class="step">2 · Ciphertext intercepted</span><span class="arrow">→</span>
      <span class="step" style="border-color:var(--violet)">3 · ML identifies algorithm</span><span class="arrow">→</span>
      <span class="step" style="border-color:var(--red)">4 · Weaknesses explained</span><span class="arrow">→</span>
      <span class="step" style="border-color:var(--green)">5 · Security report &amp; score</span>
    </div>
  </div>

  <div class="grid g4 mt">
    ${FEATURES.map(([id, ib, title, text], i) => `
      <a class="card feature" href="#/${id}" style="text-decoration:none;color:inherit">
        <div class="icon-badge ${ib}">${String(i + 1).padStart(2, "0")}</div>
        <h3>${title}</h3><p>${text}</p></a>`).join("")}
  </div>`;

  countUp(q("#sAlg", root), 11);
  call("/api/model").then((m) => {
    countUp(q("#sAcc", root), m.accuracy, 1, "%");
    countUp(q("#sFeat", root), m.n_features);
  }).catch(() => {});
}
