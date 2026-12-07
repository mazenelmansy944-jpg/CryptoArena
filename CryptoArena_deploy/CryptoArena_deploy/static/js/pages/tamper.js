import { call, header, note, q, safe, withSpinner } from "../core.js";

let pack = null;

const b64ToBytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const bytesToB64 = (b) => btoa(String.fromCharCode(...b));

export function render(root) {
  root.innerHTML = header("Integrity & authenticity", "Tamper Lab",
    "One message protected four ways. Click any byte to flip a bit, or edit the text, then verify. Authenticated schemes catch every change — unauthenticated CBC decrypts the modified data without complaint.") + `
  <div class="card stack">
    <div class="row" style="flex-wrap:nowrap"><input id="tMsg" value="PAY 0100 EGP TO ALI; REF=INV-2291"><button class="btn primary" id="tPrep">Protect message</button></div>
  </div>
  <div class="grid g2 mt" id="tGrid"></div>
  <div class="card mt stack">
    <div class="card-head"><div><h2>Why CBC alone is dangerous: bit-flipping</h2><div class="sub">Changing bits in the IV changes the same bits of the first plaintext block — without knowing the key.</div></div>
      <button class="btn danger" id="flip" data-shot>Run bit-flip demo</button></div>
    <div id="flipOut"></div>
  </div>`;
  q("#tPrep", root).onclick = (e) => withSpinner(e.currentTarget, () => prepare(root));
  q("#flip", root).onclick = (e) => withSpinner(e.currentTarget, async () => {
    const r = await call("/api/tamper/cbc-flip?amount=0100");
    q("#flipOut", root).innerHTML = `<div class="grid g2">
      <dl class="kv"><dt>Original</dt><dd>${safe(r.original)}</dd><dt>IV before</dt><dd>${r.iv_before}</dd><dt>IV after</dt><dd style="color:var(--red-2)">${r.iv_after}</dd></dl>
      <div class="stack">${note("err", `<b>AES-CBC decrypted:</b> <span class="mono">${safe(r.forged_plaintext)}</span> — accepted with no error.`)}
      ${note("ok", `<b>Same change on AES-GCM:</b> ${safe(r.gcm_result)}`)}</div></div>`;
  });
  q("#tPrep", root).click();
}

async function prepare(root) {
  pack = await call("/api/tamper/prepare", { message: q("#tMsg", root).value });
  const g = q("#tGrid", root);
  g.innerHTML = [
    byteCard("gcm", "AES-256-GCM", "Authenticated encryption", pack.gcm.blob, 12, 16),
    byteCard("cbc", "AES-256-CBC", "Encryption without authentication", pack.cbc.blob, 16, 0),
    textCard("hmac", "HMAC-SHA256", `Tag: ${pack.hmac.tag.slice(0, 32)}…`),
    textCard("rsa", "RSA-PSS signature", `Signature: ${pack.rsa.signature.slice(0, 32)}…`),
  ].join("");
  ["gcm", "cbc"].forEach((k) => {
    const box = q(`#hex-${k}`, g);
    box.onclick = (e) => {
      const s = e.target.closest("span");
      if (!s) return;
      s.classList.toggle("mod");
      const v = parseInt(s.dataset.v, 16) ^ (s.classList.contains("mod") ? 1 : 0);
      s.textContent = v.toString(16).padStart(2, "0");
    };
  });
  g.querySelectorAll("[data-verify]").forEach((b) => (b.onclick = () => withSpinner(b, () => verify(g, b.dataset.verify))));
}

function byteCard(kind, title, sub, blob, ivLen, tagLen) {
  const bytes = b64ToBytes(blob);
  const spans = [...bytes].map((v, i) => {
    const zone = i < ivLen ? "zone-iv" : tagLen && i >= bytes.length - tagLen ? "zone-tag" : "";
    return `<span class="${zone}" data-v="${v.toString(16).padStart(2, "0")}">${v.toString(16).padStart(2, "0")}</span>`;
  }).join("");
  return `<div class="card stack ${kind === "gcm" ? "green" : "red"}">
    <div class="card-head"><div><h2>${title}</h2><div class="sub">${sub}</div></div><button class="btn sm primary" data-verify="${kind}">Decrypt & verify</button></div>
    <div class="hex" id="hex-${kind}">${spans}</div>
    <div class="legend"><span><i style="background:var(--cyan)"></i>${kind === "gcm" ? "nonce" : "IV"}</span>${tagLen ? '<span><i style="background:var(--violet)"></i>auth tag</span>' : ""}<span><i style="background:var(--red)"></i>modified</span></div>
    <div id="res-${kind}" class="small faint">Click bytes to flip a bit, then verify.</div></div>`;
}

function textCard(kind, title, sub) {
  return `<div class="card stack ${kind === "rsa" ? "green" : "blue"}">
    <div class="card-head"><div><h2>${title}</h2><div class="sub mono">${safe(sub)}</div></div><button class="btn sm primary" data-verify="${kind}">Verify</button></div>
    <label class="field">Received message (edit to tamper)<input id="txt-${kind}" value="${safe(pack.message)}"></label>
    <div id="res-${kind}" class="small faint">Change one character, then verify.</div></div>`;
}

async function verify(g, kind) {
  let payload, modified;
  if (kind === "gcm" || kind === "cbc") {
    const spans = [...g.querySelectorAll(`#hex-${kind} span`)];
    const bytes = Uint8Array.from(spans.map((s) => parseInt(s.textContent, 16)));
    modified = spans.some((s) => s.classList.contains("mod"));
    payload = { kind, blob: bytesToB64(bytes), key: pack[kind].key, original: pack.message, modified };
  } else {
    const text = q(`#txt-${kind}`, g).value;
    modified = text !== pack.message;
    payload = kind === "hmac"
      ? { kind, message: text, key: pack.hmac.key, tag: pack.hmac.tag, modified }
      : { kind, message: text, signature: pack.rsa.signature, public_pem: pack.rsa.public_pem, modified };
  }
  const r = await call("/api/tamper/verify", payload);
  let tone = r.ok ? "ok" : "err";
  if (r.silently_changed) tone = "warn";
  const extra = r.plaintext !== undefined ? `<div class="mono small mt">→ ${safe(r.plaintext)}</div>` : "";
  q(`#res-${kind}`, g).innerHTML = note(tone, `${r.detected ? "<b>Tampering detected.</b> " : ""}${safe(r.text)}${extra}`);
}
