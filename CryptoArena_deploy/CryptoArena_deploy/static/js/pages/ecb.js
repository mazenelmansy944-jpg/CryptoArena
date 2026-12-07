import { call, header, note, onTab, q, safe, tabs, withSpinner } from "../core.js";

export function render(root) {
  root.innerHTML = header("Block cipher modes", "ECB Leak Lab",
    "The same AES key, three modes. ECB encrypts identical 16-byte blocks to identical ciphertext, so the picture's outline survives encryption. CBC and CTR hide it completely.", true) + `
  <div class="card stack">
    <div class="row between">
      <div class="drop" id="drop" style="flex:1">Drop an image here or click to upload your own (PNG / JPG)<input type="file" id="img" accept="image/*" hidden></div>
      <button class="btn danger lg" id="run">Encrypt demo logo</button>
    </div>
  </div>
  <div id="ecbOut" class="mt"></div>`;
  const input = q("#img", root), drop = q("#drop", root);
  drop.onclick = () => input.click();
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); load(e.dataTransfer.files[0]); };
  input.onchange = () => load(input.files[0]);
  const btn = q("#run", root);
  btn.onclick = () => withSpinner(btn, () => go(root, null));

  function load(file) {
    if (!file) return;
    const r = new FileReader();
    r.onload = () => withSpinner(btn, () => go(root, r.result));
    r.readAsDataURL(file);
  }
  btn.click();
}

async function go(root, image) {
  const r = await call("/api/ecb", image ? { image } : {});
  const tile = (title, src, leak, tone) => `
    <div class="card img-card ${tone}">
      <div class="row between"><h2>${title}</h2>${leak ? `<span class="badge ${leak.repeated_ratio > 1 ? "b-red" : "b-green"}">${leak.verdict}</span>` : '<span class="badge b-gray">plaintext</span>'}</div>
      <img src="${src}" alt="${safe(title)}" data-raw="${src}" data-map="${leak ? r.maps[title.replace("AES-", "")] : src}">
      ${leak ? `<dl class="kv small"><dt>Repeated blocks</dt><dd>${leak.repeated_ratio}%</dd><dt>Unique blocks</dt><dd>${leak.unique_blocks} / ${leak.blocks}</dd></dl>` : `<div class="small faint">${r.width}×${r.height}px · ${r.width * r.height * 3} bytes</div>`}
    </div>`;
  q("#ecbOut", root).innerHTML = `<div class="row" style="margin-bottom:14px">${tabs("view", [["map", "Block map (1 colour per block)"], ["raw", "Raw ciphertext bytes"]], "map", "red")}</div>
    <div class="grid g4">
      ${tile("Original", r.original, null, "")}
      ${tile("AES-ECB", r.ECB.image, r.ECB.leak, "red")}
      ${tile("AES-CBC", r.CBC.image, r.CBC.leak, "green")}
      ${tile("AES-CTR", r.CTR.image, r.CTR.leak, "green")}
    </div>
    <div class="grid g2 mt">
      <div class="card">${note("err", `<b>ECB detector:</b> ${r.ECB.leak.repeated_ratio}% of ciphertext blocks repeat. An observer who sees only the ciphertext can detect ECB and learn which regions are identical, without the key.`)}</div>
      <div class="card">${note("ok", "<b>Fix:</b> use a mode with a random IV / nonce (CBC, CTR) — ideally <b>AES-GCM</b>, which also authenticates the data.")}</div>
    </div>
    <div class="small faint mt">Key used for this run (random, 128-bit): <span class="mono">${r.key}</span></div>`;
  const out = q("#ecbOut", root);
  const setView = (v) => out.querySelectorAll("img[data-map]").forEach((im) => (im.src = im.dataset[v]));
  onTab(out, "view", setView);
  setView("map");
}
