import { call, enableCopy, header, note, notify, onTab, q, result, safe, show, tabs, withSpinner } from "../core.js";

const ALGOS = {
  caesar: { name: "Caesar", sub: "Shift cipher", key: "Shift (1–25)", def: "3", type: "classical" },
  vigenere: { name: "Vigenère", sub: "Polyalphabetic", key: "Keyword (letters)", def: "LEMON", type: "classical" },
  playfair: { name: "Playfair", sub: "Digraph 5×5", key: "Keyword", def: "MONARCHY", type: "classical" },
  railfence: { name: "Rail Fence", sub: "Transposition", key: "Rails (≥2)", def: "3", type: "classical" },
  aes: { name: "AES", sub: "ECB / CBC / GCM", key: "Key", def: "", type: "modern" },
  rsa: { name: "RSA", sub: "OAEP 2048-bit", key: "PEM key", def: "", type: "modern" },
};

const state = { algo: "caesar", rsa: null };

export function render(root) {
  root.innerHTML = header("Blue Team", "Crypto Lab",
    "Pick an algorithm and perform encryption, decryption, hashing, signing and verification. Invalid keys and inputs are rejected with a clear explanation.") +
    `<div class="row" style="margin-bottom:16px">${tabs("labtab", [["cipher", "Encrypt / Decrypt"], ["hash", "Hash · HMAC · PBKDF2"], ["sign", "Digital Signatures"], ["file", "File Encryption"]], "cipher")}</div>
     <div id="labBody"></div>`;
  enableCopy(root);
  const body = q("#labBody", root);
  const pages = { cipher: cipherPanel, hash: hashPanel, sign: signPanel, file: filePanel };
  onTab(root, "labtab", (v) => pages[v](body));
  cipherPanel(body);
}

/* ───────── encrypt / decrypt ───────── */
function cipherPanel(el) {
  el.innerHTML = `
  <div class="grid g2">
    <div class="card blue stack">
      <div class="card-head"><div><h2>Algorithm</h2><div class="sub">Classical (educational) and modern (production-grade)</div></div></div>
      <div class="algo-pills" id="pills">${Object.entries(ALGOS).map(([id, a]) =>
        `<button class="algo-pill ${id === state.algo ? "on" : ""}" data-id="${id}"><b>${a.name}</b><span>${a.sub}</span></button>`).join("")}</div>
      <div id="keyArea"></div>
      <label class="field">Input<textarea id="inText">Attack at dawn and hold the bridge until the reinforcements arrive.</textarea></label>
      <div class="row">
        <button class="btn primary" id="encBtn" data-shot>Encrypt</button>
        <button class="btn" id="decBtn">Decrypt</button>
        <button class="btn ghost" id="swapBtn" title="Move output to input">⇅ Use output as input</button>
        <span class="faint small" id="timing"></span>
      </div>
    </div>
    <div class="card stack">
      <div class="card-head"><h2>Output</h2><span id="algoBadge" class="badge b-blue"></span></div>
      ${result("cOut")}
      <div id="cMsg"></div>
      <div id="algoInfo" class="small muted"></div>
    </div>
  </div>`;

  const pills = q("#pills", el);
  pills.onclick = (e) => {
    const b = e.target.closest(".algo-pill");
    if (!b) return;
    state.algo = b.dataset.id;
    pills.querySelectorAll(".algo-pill").forEach((x) => x.classList.toggle("on", x === b));
    keyArea();
  };
  q("#encBtn", el).onclick = (e) => run("encrypt", e.currentTarget);
  q("#decBtn", el).onclick = (e) => run("decrypt", e.currentTarget);
  q("#swapBtn", el).onclick = () => {
    const o = q("#cOut", el);
    if (!o.classList.contains("empty")) q("#inText", el).value = o.textContent;
  };

  function keyArea() {
    const a = ALGOS[state.algo];
    const ka = q("#keyArea", el);
    q("#algoBadge", el).textContent = a.name;
    if (state.algo === "aes") {
      ka.innerHTML = `<div class="field-row">
        <label class="field">Mode<select id="aesMode"><option value="GCM">GCM (authenticated)</option><option value="CBC">CBC</option><option value="ECB">ECB (insecure)</option></select></label>
        <label class="field">Key source<select id="keyMode"><option value="hex">Random key (hex)</option><option value="pbkdf2">Passphrase → PBKDF2</option><option value="sha256">Passphrase → SHA-256 (weak)</option></select></label>
      </div>
      <label class="field"><span id="keyLabel">Key (hex: 32 / 48 / 64 chars)</span>
        <div class="row" style="flex-wrap:nowrap"><input id="keyIn" class="mono"><button class="btn sm" id="genKey">Generate</button></div></label>`;
      const gen = async () => { q("#keyIn", el).value = (await call("/api/keygen", { algo: "aes", bits: 256 })).key; };
      q("#genKey", el).onclick = gen;
      q("#keyMode", el).onchange = (e) => {
        const hex = e.target.value === "hex";
        q("#keyLabel", el).textContent = hex ? "Key (hex: 32 / 48 / 64 chars)" : "Passphrase";
        q("#genKey", el).style.display = hex ? "" : "none";
        q("#keyIn", el).value = hex ? "" : "correct horse battery staple";
        if (hex) gen();
      };
      gen();
      info("AES is the NIST standard block cipher (128-bit block, 128/192/256-bit key, 10/12/14 rounds). GCM adds an authentication tag so wrong keys and tampering are detected; CBC needs a random IV; ECB encrypts equal blocks to equal ciphertext.");
    } else if (state.algo === "rsa") {
      ka.innerHTML = `<div class="row"><button class="btn" id="rsaGen">Generate RSA-2048 key pair</button><span class="small faint" id="rsaInfo">${state.rsa ? "Key pair ready" : "No key yet"}</span></div>
        <div class="field-row"><label class="field">Public key (encrypt)<textarea id="pub" style="min-height:80px">${safe(state.rsa?.public_pem || "")}</textarea></label>
        <label class="field">Private key (decrypt)<textarea id="priv" style="min-height:80px">${safe(state.rsa?.private_pem || "")}</textarea></label></div>`;
      q("#rsaGen", el).onclick = (e) => withSpinner(e.currentTarget, async () => {
        state.rsa = await call("/api/keygen", { algo: "rsa", bits: 2048 });
        q("#pub", el).value = state.rsa.public_pem;
        q("#priv", el).value = state.rsa.private_pem;
        q("#rsaInfo", el).textContent = `Generated in ${state.rsa.keygen_ms} ms · e = 65537 · n = ${state.rsa.n_preview}`;
      });
      info("RSA security relies on the difficulty of factoring n = p·q. OAEP padding randomises encryption. RSA-2048 can encrypt at most 190 bytes, so real systems encrypt an AES key with RSA (hybrid encryption).");
    } else {
      ka.innerHTML = `<label class="field">${a.key}<input id="keyIn" class="mono" value="${a.def}"></label>`;
      info({
        caesar: "Each letter is shifted by k positions: C = (P + k) mod 26. Only 25 keys — trivially broken by brute force.",
        vigenere: "Each letter is shifted by the matching key letter. Breaks with the Kasiski/Friedman test and per-column frequency analysis.",
        playfair: "Encrypts pairs of letters using a 5×5 key square (I = J). Hides single-letter frequencies but leaks digraph statistics.",
        railfence: "Writes the text in a zig-zag over N rails and reads row by row. Letters are unchanged, only reordered.",
      }[state.algo]);
    }
  }
  function info(t) { q("#algoInfo", el).textContent = t; }

  async function run(op, btn) {
    const payload = { algo: state.algo, op, text: q("#inText", el).value };
    if (state.algo === "aes") Object.assign(payload, { key: q("#keyIn", el).value, mode: q("#aesMode", el).value, key_mode: q("#keyMode", el).value });
    else if (state.algo === "rsa") payload.key = op === "encrypt" ? q("#pub", el).value : q("#priv", el).value;
    else payload.key = q("#keyIn", el).value;
    q("#cMsg", el).innerHTML = "";
    await withSpinner(btn, async () => {
      try {
        const r = await call("/api/cipher", payload);
        show(q("#cOut", el), r.output);
        q("#timing", el).textContent = `${r.ms} ms`;
        q("#cMsg", el).innerHTML = note("ok", `${op === "encrypt" ? "Encrypted" : "Decrypted"} successfully with <b>${ALGOS[state.algo].name}</b>.`);
      } catch (err) {
        show(q("#cOut", el), "");
        q("#cMsg", el).innerHTML = note("err", `<b>Operation rejected:</b> ${safe(err.message)}`);
      }
    });
  }
  keyArea();
}

/* ───────── hashing ───────── */
function hashPanel(el) {
  el.innerHTML = `
  <div class="grid g3">
    <div class="card blue stack">
      <h2>SHA-256</h2><div class="small muted">One-way 256-bit fingerprint. Any change flips ~50% of the output bits.</div>
      <label class="field">Message<textarea id="hIn">hello world</textarea></label>
      <button class="btn primary" id="hBtn">Hash</button>
      ${result("hOut")}
      <div id="aval"></div>
    </div>
    <div class="card blue stack">
      <h2>HMAC-SHA256</h2><div class="small muted">Keyed hash: proves integrity <i>and</i> that the sender knows the key.</div>
      <label class="field">Message<textarea id="mIn">Transfer 100 EGP to Ali</textarea></label>
      <label class="field">Secret key<input id="mKey" value="shared-secret"></label>
      <div class="row"><button class="btn primary" id="mBtn">Compute tag</button><button class="btn" id="mVer">Verify tag</button></div>
      <label class="field">Tag<input id="mTag" class="mono" placeholder="tag to verify"></label>
      <div id="mMsg"></div>
    </div>
    <div class="card blue stack">
      <h2>PBKDF2-SHA256</h2><div class="small muted">Turns a password into a key with a random salt and many iterations.</div>
      <label class="field">Password<input id="pPw" value="MyPassw0rd"></label>
      <div class="field-row"><label class="field">Iterations<input id="pIt" type="number" value="200000"></label>
      <label class="field">Salt (hex, blank = random)<input id="pSalt" class="mono"></label></div>
      <button class="btn primary" id="pBtn">Derive key</button>
      <dl class="kv" id="pOut"></dl>
    </div>
  </div>`;
  q("#hBtn", el).onclick = (e) => withSpinner(e.currentTarget, async () => {
    const r = await call("/api/hash", { algo: "sha256", text: q("#hIn", el).value });
    show(q("#hOut", el), r.digest);
    const a = r.avalanche;
    const cells = [...a.bits_a].map((b, i) => `<i class="${a.bits_b[i] !== b ? "diff" : b === "1" ? "on" : ""}"></i>`).join("");
    q("#aval", el).innerHTML = `<div class="small muted">Avalanche: flipping 1 input bit changed <b style="color:var(--red-2)">${a.changed}/256 bits (${a.percent}%)</b></div><div class="bitgrid mt" style="margin-top:8px">${cells}</div>`;
  });
  q("#mBtn", el).onclick = (e) => withSpinner(e.currentTarget, async () => {
    const r = await call("/api/hash", { algo: "hmac", text: q("#mIn", el).value, key: q("#mKey", el).value });
    q("#mTag", el).value = r.digest;
    q("#mMsg", el).innerHTML = note("info", "Tag computed. Now edit the message (or key) and press <b>Verify</b>.");
  });
  q("#mVer", el).onclick = (e) => withSpinner(e.currentTarget, async () => {
    const r = await call("/api/hash", { algo: "hmac", verify: true, text: q("#mIn", el).value, key: q("#mKey", el).value, tag: q("#mTag", el).value });
    q("#mMsg", el).innerHTML = r.valid ? note("ok", "<b>Valid</b> — message is authentic and unmodified.") : note("err", "<b>Invalid</b> — message, key or tag was modified.");
  });
  q("#pBtn", el).onclick = (e) => withSpinner(e.currentTarget, async () => {
    const r = await call("/api/hash", { algo: "pbkdf2", text: q("#pPw", el).value, iterations: +q("#pIt", el).value, salt: q("#pSalt", el).value.trim() });
    q("#pOut", el).innerHTML = `<dt>Salt</dt><dd>${r.salt}</dd><dt>Key</dt><dd>${r.derived_key}</dd><dt>Time</dt><dd>${r.ms} ms</dd><dt>Stored as</dt><dd>${r.stored.slice(0, 60)}…</dd>`;
  });
}

/* ───────── signatures ───────── */
function signPanel(el) {
  el.innerHTML = `
  <div class="grid g2">
    <div class="card blue stack">
      <h2>RSA-PSS Digital Signature</h2>
      <div class="small muted">Sign with the private key; anyone with the public key can verify authenticity, integrity and non-repudiation.</div>
      <div class="row"><button class="btn" id="sGen">Generate key pair</button><span class="small faint" id="sInfo"></span></div>
      <label class="field">Document<textarea id="sDoc">I, the student, confirm that this project is our own work.</textarea></label>
      <div class="row"><button class="btn primary" id="sSign">Sign</button><button class="btn" id="sVer">Verify</button></div>
    </div>
    <div class="card stack">
      <h2>Signature</h2>
      ${result("sSig", "Sign a document first")}
      <div id="sMsg"></div>
      ${note("info", "Try it: sign, then change one character of the document and press <b>Verify</b>.")}
    </div>
  </div>`;
  const ensure = async () => {
    if (!state.rsa) state.rsa = await call("/api/keygen", { algo: "rsa", bits: 2048 });
    q("#sInfo", el).textContent = `RSA-2048 ready · e = 65537`;
  };
  q("#sGen", el).onclick = (e) => withSpinner(e.currentTarget, async () => { state.rsa = null; await ensure(); notify("New key pair generated", "ok"); });
  q("#sSign", el).onclick = (e) => withSpinner(e.currentTarget, async () => {
    await ensure();
    const r = await call("/api/sign", { text: q("#sDoc", el).value, key: state.rsa.private_pem });
    show(q("#sSig", el), r.signature);
    q("#sMsg", el).innerHTML = note("ok", "Document signed with the private key.");
  });
  q("#sVer", el).onclick = (e) => withSpinner(e.currentTarget, async () => {
    await ensure();
    const sig = q("#sSig", el).textContent;
    const r = await call("/api/sign", { verify: true, text: q("#sDoc", el).value, signature: sig, key: state.rsa.public_pem });
    q("#sMsg", el).innerHTML = r.valid ? note("ok", "<b>Signature VALID</b> — document is authentic.") : note("err", "<b>Signature INVALID</b> — the document was modified or signed with another key.");
  });
}

/* ───────── files ───────── */
function filePanel(el) {
  el.innerHTML = `
  <div class="grid g2">
    <div class="card blue stack">
      <h2>Encrypt / decrypt any file</h2>
      <div class="small muted">AES-256-GCM with a PBKDF2-derived key. The output file contains salt ‖ nonce ‖ ciphertext ‖ tag.</div>
      <div class="drop" id="drop">Drop a file here or click to choose (max 20 MB)<input type="file" id="fIn" hidden></div>
      <div id="fName" class="small faint"></div>
      <label class="field">Passphrase<input id="fPw" value="my file passphrase"></label>
      <div class="row"><button class="btn primary" id="fEnc">Encrypt file</button><button class="btn" id="fDec">Decrypt .enc file</button></div>
    </div>
    <div class="card stack"><h2>Result</h2><div id="fOut" class="small muted">No file processed yet.</div></div>
  </div>`;
  let file = null;
  const drop = q("#drop", el), input = q("#fIn", el);
  drop.onclick = () => input.click();
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); pick(e.dataTransfer.files[0]); };
  input.onchange = () => pick(input.files[0]);
  function pick(f) { file = f; q("#fName", el).textContent = f ? `${f.name} · ${(f.size / 1024).toFixed(1)} KB` : ""; }

  const go = (op) => async (e) => {
    if (!file) return notify("Choose a file first", "err");
    await withSpinner(e.currentTarget, async () => {
      const b64 = await new Promise((res) => { const r = new FileReader(); r.onload = () => res(r.result.split(",")[1]); r.readAsDataURL(file); });
      try {
        const r = await call("/api/file", { op, data: b64, key: q("#fPw", el).value, mode: "GCM", key_mode: "pbkdf2" });
        const bytes = Uint8Array.from(atob(r.data), (c) => c.charCodeAt(0));
        const name = op === "encrypt" ? file.name + ".enc" : file.name.replace(/\.enc$/, "") || "decrypted.bin";
        const url = URL.createObjectURL(new Blob([bytes]));
        q("#fOut", el).innerHTML = note("ok", `${op === "encrypt" ? "Encrypted" : "Decrypted"} in ${r.ms} ms · ${r.size} bytes`) +
          `<dl class="kv mt"><dt>SHA-256</dt><dd>${r.sha256}</dd></dl><a class="btn primary mt" download="${safe(name)}" href="${url}">Download ${safe(name)}</a>`;
      } catch (err) {
        q("#fOut", el).innerHTML = note("err", `<b>Failed:</b> ${safe(err.message)}`);
      }
    });
  };
  q("#fEnc", el).onclick = go("encrypt");
  q("#fDec", el).onclick = go("decrypt");
}
