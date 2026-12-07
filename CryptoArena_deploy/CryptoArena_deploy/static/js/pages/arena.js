// Live Red Team vs Blue Team battle. Uses the existing challenge API and SSE attack stream.
import { call, header, notify, q, safe } from "../core.js";

let activeStream = null;
let activeRoot = null;
const DEFAULT = "THE SECRET MESSAGE IS HIDDEN INSIDE THIS LONG ENGLISH SENTENCE AND THE BLUE TEAM MUST DEFEND IT FROM ATTACKERS";
const ALGORITHMS = [
  ["caesar", "Caesar · weak"], ["vigenere", "Vigenère · weak"],
  ["railfence", "Rail Fence · weak"], ["playfair", "Playfair · weak"],
  ["aes", "AES · strong"], ["rsa", "RSA-OAEP · strong"],
  ["sha256", "SHA-256 · one-way hash"], ["base64", "Base64 · encoding"],
  ["paste", "Intercepted ciphertext · unknown"]
];
const KEYS = {caesar:"3",vigenere:"LEMON",railfence:"3",playfair:"MONARCHY"};
const label = (x) => ({caesar:"Caesar",vigenere:"Vigenère",railfence:"Rail Fence",playfair:"Playfair",aes:"AES",rsa:"RSA-OAEP",sha256:"SHA-256",base64:"Base64",paste:"Unknown"}[x] || x);

function disconnect() {
  if (activeStream) { activeStream.close(); activeStream = null; }
}
function setStatus(root, value, tone="b-gray") {
  q("#battleStatus",root).className = `badge ${tone}`;
  q("#battleStatus",root).textContent = value;
}
function addLog(root, type, message) {
  const area = q("#battleLog",root);
  const el = document.createElement("div");
  el.className = `arena-log-line arena-${type}`;
  const t = document.createElement("span");
  t.className = "arena-log-type";
  t.textContent = type.toUpperCase();
  const m = document.createElement("span");
  m.textContent = message;
  el.append(t,m);
  area.append(el);
  while (area.children.length > 90) area.firstElementChild.remove();
  area.scrollTop = area.scrollHeight;
}
function reset(root) {
  q("#battleLog",root).textContent = "";
  q("#battleOutput",root).textContent = "Waiting for a challenge...";
  q("#battleResult",root).innerHTML = '<div class="small muted">The Red Team findings will appear here when the attack completes.</div>';
  q("#battlePrediction",root).textContent = "—";
  q("#battleConfidence",root).textContent = "—";
  q("#battleCandidates",root).textContent = "0";
  q("#battleRounds",root).textContent = "0";
  q("#battleEvidence",root).textContent = "";
  q("#battleId",root).textContent = "";
  delete root.dataset.challenge;
  setStatus(root,"Ready");
}
function displayFields(root) {
  const algo = q("#arenaAlgo",root).value;
  const isPaste = algo === "paste";
  const needsKey = Object.prototype.hasOwnProperty.call(KEYS,algo);
  q("#arenaKeyWrap",root).hidden = !needsKey;
  q("#arenaAesOptions",root).hidden = algo !== "aes";
  q("#arenaLabel",root).textContent = isPaste ? "Intercepted ciphertext" : "Message to protect";
  q("#arenaMessage",root).placeholder = isPaste ? "Paste the intercepted ciphertext here" : "Enter an English message";
  q("#arenaKey",root).value = KEYS[algo] || "";
  q("#arenaHint",root).textContent = isPaste ? "No key or original algorithm will be supplied to the Red Team." : (algo === "sha256" ? "A hash cannot be decrypted; the Red Team explains the limitation." : "Only ciphertext and non-secret public parameters reach the Red Team.");
  if (isPaste) q("#arenaMessage",root).value = "";
  else if (!q("#arenaMessage",root).value.trim()) q("#arenaMessage",root).value = DEFAULT;
}

export function render(root) {
  disconnect();
  activeRoot = root;
  root.innerHTML = header("THE MAIN EVENT · LIVE ATTACK SIMULATION", "Red Team vs Blue Team Arena",
    "Create an encrypted challenge as the Blue Team. The AI Red Team intercepts only the ciphertext, identifies the algorithm, tests possible weaknesses and streams its analysis in real time.") + `
    <div class="arena-versus">
      <div class="arena-side arena-blue"><span class="arena-side-name">◆ BLUE TEAM</span><strong>Encrypt & defend</strong><span class="small muted">Select a cipher, choose a key, protect your message</span></div>
      <div class="arena-vs">VS</div>
      <div class="arena-side arena-red"><span class="arena-side-name">◆ RED TEAM</span><strong>Detect & attack</strong><span class="small muted">ML cipher identification + live cryptanalysis</span></div>
    </div>
    <div class="grid g2 arena-setup mt">
      <section class="card blue stack">
        <div class="card-head"><h2>01 / Blue Team Challenge</h2><span class="badge b-blue">DEFENDER</span></div>
        <label class="field">Algorithm<select id="arenaAlgo">${ALGORITHMS.map(([v,t])=>`<option value="${v}">${safe(t)}</option>`).join("")}</select></label>
        <div id="arenaKeyWrap"><label class="field">Secret key<input id="arenaKey" class="mono" autocomplete="off" value="3" maxlength="150"></label></div>
        <div id="arenaAesOptions" hidden><label class="field">AES mode<select id="arenaMode"><option value="GCM">GCM — authenticated (recommended)</option><option value="CBC">CBC — no authentication</option><option value="ECB">ECB — leaks patterns</option></select></label><p class="small faint">AES uses a random 256-bit key, kept secret from the attacker.</p></div>
        <label class="field"><span id="arenaLabel">Message to protect</span><textarea id="arenaMessage" rows="5" maxlength="5000">${DEFAULT}</textarea></label>
        <div class="small muted" id="arenaHint">Only ciphertext and public parameters reach the Red Team.</div>
        <div class="row"><button class="btn primary lg" id="arenaCreate">1 · Create challenge</button><button class="btn sm ghost" id="arenaExample">Reset example</button></div>
      </section>
      <section class="card red stack">
        <div class="card-head"><h2>02 / Intercepted Ciphertext</h2><span class="badge b-red">PUBLIC VIEW</span></div>
        <div class="arena-cipher mono" id="battleOutput">Waiting for a challenge...</div>
        <div class="row between"><span id="battleStatus" class="badge b-gray">Ready</span><span id="battleId" class="small faint mono"></span></div>
        <label class="field">Attack playback speed<select id="arenaSpeed"><option value="0.25">Fast · 4×</option><option value="0.6" selected>Demo · 1.7×</option><option value="1">Normal · 1×</option><option value="2">Slow · 0.5×</option></select></label>
        <div class="row"><button class="btn danger lg" id="arenaAttack" disabled>2 · Launch Red Team</button><button class="btn sm ghost" id="arenaStop" disabled>Stop</button></div>
        <p class="small faint">The secret key is never sent to the attack endpoint. A predicted failure on modern encryption is a legitimate outcome.</p>
      </section>
    </div>
    <div class="grid g4 arena-score mt">
      <div class="card"><div class="small muted">AI identification</div><div class="arena-value" id="battlePrediction">—</div></div>
      <div class="card"><div class="small muted">Confidence</div><div class="arena-value" id="battleConfidence">—</div></div>
      <div class="card"><div class="small muted">Candidates streamed</div><div class="arena-value" id="battleCandidates">0</div></div>
      <div class="card"><div class="small muted">Attack stages</div><div class="arena-value" id="battleRounds">0</div></div>
    </div>
    <div class="grid g2 mt arena-results">
      <section class="card stack"><div class="row between"><h2>03 / Live Attack Console</h2><span class="badge b-red">STREAMING EVENTS</span></div><div id="battleLog" class="arena-console" role="log" aria-live="off"></div></section>
      <section class="card stack"><h2>04 / Battle Verdict</h2><div id="battleResult" class="arena-verdict"><div class="small muted">The Red Team findings will appear here when the attack completes.</div></div><h3>AI evidence</h3><div id="battleEvidence" class="small muted"></div><div class="small faint">A high language-fitness score is a heuristic, not proof that every character or key is correct.</div></section>
    </div>`;
  q("#arenaAlgo",root).addEventListener("change",()=> { disconnect(); q("#arenaAttack",root).disabled=true; q("#arenaStop",root).disabled=true; displayFields(root); reset(root); });
  q("#arenaExample",root).onclick=()=>{disconnect();q("#arenaStop",root).disabled=true;q("#arenaAlgo",root).value="caesar";q("#arenaMessage",root).value=DEFAULT;displayFields(root);reset(root);q("#arenaAttack",root).disabled=true;};
  q("#arenaCreate",root).onclick=async()=>{
    disconnect(); reset(root);
    q("#arenaStop",root).disabled=true;
    q("#arenaAttack",root).disabled=true;
    const btn=q("#arenaCreate",root), algo=q("#arenaAlgo",root).value, input=q("#arenaMessage",root).value.trim();
    if (!input) return notify("Enter a message or ciphertext first.","err");
    const payload = {algo,text:input};
    if (Object.prototype.hasOwnProperty.call(KEYS,algo)) payload.key=q("#arenaKey",root).value.trim();
    if (algo==="aes") {payload.mode=q("#arenaMode",root).value;payload.key_mode="hex";}
    btn.disabled=true;btn.textContent="Encrypting...";
    try {
      const r=await call("/api/arena/challenge",payload);
      if (!root.isConnected || activeRoot!==root) return;
      root.dataset.challenge=r.id;
      q("#battleId",root).textContent=`ID ${r.id}`;
      q("#battleOutput",root).textContent=r.ciphertext;
      addLog(root,"blue",`Challenge created using ${label(algo)}. Secret parameters remain private.`);
      addLog(root,"intercept",`${r.ciphertext.length} ciphertext characters intercepted.`);
      q("#arenaAttack",root).disabled=false;
      setStatus(root,"Challenge ready","b-blue");
    } catch(e){ notify(e.message,"err");setStatus(root,"Failed","b-red");}
    finally {btn.disabled=false;btn.textContent="1 · Create challenge";}
  };
  q("#arenaAttack",root).onclick=()=>{
    const id=root.dataset.challenge; if (!id)return;
    disconnect();
    q("#battleLog",root).textContent="";
    q("#battleResult",root).innerHTML='<div class="small muted">The Red Team is running. Watch the console for live updates.</div>';
    q("#battleEvidence",root).textContent="";
    q("#battleCandidates",root).textContent="0";
    q("#battleRounds",root).textContent="0";
    q("#battlePrediction",root).textContent="—";
    q("#battleConfidence",root).textContent="—";
    let candidates=0, stages=0, gotResult=false, resultEvent=null;
    const btn=q("#arenaAttack",root);btn.disabled=true;q("#arenaStop",root).disabled=false;
    setStatus(root,"Red Team attacking...","b-red");
    const stream=new EventSource(`/api/arena/attack/${encodeURIComponent(id)}?speed=${encodeURIComponent(q("#arenaSpeed",root).value)}`);
    activeStream=stream;
    const finish=()=>{stream.close();if(activeStream===stream)activeStream=null; if(root.isConnected){btn.disabled=false;q("#arenaStop",root).disabled=true;}};
    stream.onmessage=(message)=>{
      if (activeStream!==stream || !root.isConnected) {finish();return;}
      let ev; try {ev=JSON.parse(message.data);}catch{return;}
      switch(ev.type){
        case "phase": stages++;q("#battleRounds",root).textContent=String(stages);addLog(root,"phase",ev.text||"");break;
        case "log": addLog(root,"intel",ev.text||"");break;
        case "detect":
          q("#battlePrediction",root).textContent=ev.label||ev.prediction||"—";
          q("#battleConfidence",root).textContent=`${Number(ev.confidence||0).toFixed(1)}%`;
          q("#battleEvidence",root).innerHTML=(ev.evidence||[]).map(t=>`<p>• ${safe(t)}</p>`).join("") || '<span class="faint">No supporting evidence supplied.</span>';
          addLog(root,"ai",`Detected ${ev.label || ev.prediction} · ${ev.confidence}% confidence`);break;
        case "candidate":
          candidates++;q("#battleCandidates",root).textContent=String(candidates);
          if(candidates<=8 || candidates%10===0 || ev.best) addLog(root,"try",`Key ${ev.key ?? "?"} · fitness ${ev.score ?? "?"} · ${String(ev.preview||"").slice(0,80)}`);
          break;
        case "ioc": if(ev.lengths?.length && (ev.lengths.length<=3 || ev.lengths.length%4===0))addLog(root,"analysis",`IoC length ${ev.lengths.at(-1)}: ${ev.values.at(-1)}`);break;
        case "freq":addLog(root,"analysis",ev.title||"Frequency analysis updated");break;
        case "result":
          gotResult=true;resultEvent=ev;
          q("#battleResult",root).innerHTML=`<div class="arena-outcome ${ev.success?(ev.confidence==="low"?"arena-unsure":"arena-breached"):"arena-held"}">${ev.success?(ev.confidence==="low"?"◆ POSSIBLE MATCH · LOW CONFIDENCE":"◆ CIPHER WEAKNESS EXPLOITED"):"◆ NO PLAINTEXT RECOVERED"}</div>
            <dl class="kv mt"><dt>Attack</dt><dd>${safe(ev.algorithm)}</dd><dt>Recovered key</dt><dd class="mono">${safe(ev.key ?? "Not recovered")}</dd><dt>Attempts</dt><dd>${safe(ev.attempts)}</dd><dt>Compute time*</dt><dd>${safe(ev.seconds)} s</dd></dl>
            ${ev.plaintext?`<h3 class="mt">Recovered plaintext</h3><div class="arena-plaintext mono">${safe(ev.plaintext)}</div>`:""}
            ${ev.note?`<div class="small muted mt">${safe(ev.note)}</div>`:""}
            <div class="small faint mt">*Excludes deliberate UI playback delays.</div>`;
          addLog(root,ev.success?(ev.confidence==="low"?"note":"success"):"defense",ev.success?(ev.confidence==="low"?"Candidate found, but the sample is too short to trust it":"Candidate plaintext recovered"):"Attack ended without plaintext recovery");break;
        case "done":
          setStatus(root,ev.detected_correctly?"Battle complete":"Complete · AI misclassified",ev.detected_correctly?"b-green":"b-amber");
          addLog(root,"done",`True algorithm: ${label(ev.true_algorithm)}. ML classification ${ev.detected_correctly?"matched":"did not match"}.`);
          // Attack success is heuristic; classification correctness is assessed separately.
          if(resultEvent && resultEvent.success) addLog(root,"note","Recovered text is the attacker's best candidate; verify against your original message.");
          if(resultEvent && resultEvent.success && !ev.detected_correctly) addLog(root,"note","The classifier picked the wrong cipher, so this candidate is probably not the real plaintext.");
          finish();break;
      }
    };
    stream.onerror=()=>{if(activeStream!==stream)return;setStatus(root,gotResult?"Stream interrupted after result":"Connection interrupted","b-amber");addLog(root,"error","Attack stream disconnected. Try again if incomplete.");finish();};
  };
  q("#arenaStop",root).onclick=()=>{disconnect();q("#arenaAttack",root).disabled=false;q("#arenaStop",root).disabled=true;setStatus(root,"Stopped","b-amber");addLog(root,"stop","Attack playback stopped by the user.");};
  displayFields(root);
  reset(root);
}
