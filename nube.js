/* El Taller de Otto · guardado en el dispositivo + sincronización cifrada con Dropbox
   - Todo se guarda primero en este dispositivo (IndexedDB), así funciona sin conexión.
   - Si conectas Dropbox, la novela se sube CIFRADA con una contraseña que solo sabes tú
     (AES-GCM 256, clave derivada con PBKDF2-SHA256). Dropbox solo ve un archivo ilegible.
   - La app solo tiene acceso a su propia carpeta: Dropbox/Aplicaciones/<nombre de la app>/.
   - Si escribes en dos dispositivos, se fusionan los cambios ficha a ficha. Si la misma ficha
     cambió en los dos, gana la de este dispositivo y la otra se guarda en «conflictos/». */
(() => {
  'use strict';
  const CFG = Object.assign({
    dropboxAppKey: '',
    authUrl: 'https://www.dropbox.com/oauth2/authorize',
    tokenUrl: 'https://api.dropboxapi.com/oauth2/token',
    api: 'https://api.dropboxapi.com',
    content: 'https://content.dropboxapi.com'
  }, window.TALLER_CONFIG || {});
  const FILE = '/taller.otto';
  const COLS = ['items', 'versiones'];
  const store = { items: new Map(), versiones: new Map() };
  const listeners = { items: new Set(), versiones: new Set() };
  const REDIRECT = location.origin + location.pathname.replace(/index\.html$/, '');

  /* estado de la sincronización */
  const S = {
    modo: null,          // 'nube' | 'local'
    refresh: null,       // refresh token de Dropbox
    access: null, accessExp: 0,
    key: null, salt: null,
    base: null, baseRev: null,   // última versión común con la nube
    estado: 'ok',        // ok | subiendo | offline | error | reconectar | clave
    lastSync: 0, msg: ''
  };

  /* ---------- IndexedDB mínimo (clave-valor) ---------- */
  const idb = (() => {
    let p = null;
    const open = () => p || (p = new Promise((res, rej) => {
      const r = indexedDB.open('taller-de-otto-web', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    }));
    const tx = (mode, fn) => open().then(db => new Promise((res, rej) => {
      const t = db.transaction('kv', mode), s = t.objectStore('kv'), q = fn(s);
      t.oncomplete = () => res(q && q.result);
      t.onerror = t.onabort = () => rej(t.error);
    }));
    return {
      get: k => tx('readonly', s => s.get(k)).catch(() => undefined),
      set: (k, v) => tx('readwrite', s => s.put(v, k)),
      del: k => tx('readwrite', s => s.delete(k)).catch(() => {})
    };
  })();

  /* ---------- serializar ---------- */
  const uid = () => {
    const a = new Uint8Array(15); crypto.getRandomValues(a);
    return Array.from(a, b => 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'[b % 62]).join('').slice(0, 20);
  };
  const clone = o => (typeof structuredClone === 'function' ? structuredClone(o) : JSON.parse(JSON.stringify(o)));
  const dump = () => ({
    app: 'El Taller de Otto', version: 2, fecha: Date.now(),
    items: [...store.items].map(([id, d]) => ({ id, ...d })),
    versiones: [...store.versiones].map(([id, d]) => ({ id, ...d }))
  });
  const contenido = d => JSON.stringify({ items: (d && d.items) || [], versiones: (d && d.versiones) || [] });
  function loadData(data) {
    if (!data || typeof data !== 'object') throw new Error('formato');
    const its = Array.isArray(data.items) ? data.items : null;
    if (!its) throw new Error('formato');
    store.items.clear(); store.versiones.clear();
    for (const it of its) if (it && typeof it.id === 'string') { const { id, ...d } = it; store.items.set(id, d); }
    for (const it of (Array.isArray(data.versiones) ? data.versiones : [])) if (it && typeof it.id === 'string') { const { id, ...d } = it; store.versiones.set(id, d); }
  }

  /* ---------- fusión a tres bandas (base común, este dispositivo, la nube) ---------- */
  function fusionar(base, local, remoto) {
    let conflictos = 0;
    const out = {};
    for (const col of COLS) {
      const mapa = d => new Map(((d && d[col]) || []).map(x => [x.id, JSON.stringify(x)]));
      const B = mapa(base), L = mapa(local), R = mapa(remoto);
      const ids = new Set([...B.keys(), ...L.keys(), ...R.keys()]);
      const res = [];
      for (const id of ids) {
        const b = B.get(id), l = L.get(id), r = R.get(id);
        let v;
        if (l === r) v = l;
        else if (l === b) v = r;          // solo cambió en la nube
        else if (r === b) v = l;          // solo cambió aquí
        else { v = l !== undefined ? l : r; conflictos++; }  // cambió en los dos: gana este dispositivo
        if (v !== undefined) res.push(JSON.parse(v));
      }
      out[col] = res;
    }
    return { datos: { app: 'El Taller de Otto', version: 2, fecha: Date.now(), ...out }, conflictos };
  }

  /* ---------- cifrado ---------- */
  const te = new TextEncoder(), td = new TextDecoder();
  const MAGIA = te.encode('OTTO1');
  async function derivar(pass, salt) {
    const k = await crypto.subtle.importKey('raw', te.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  const gz = typeof CompressionStream === 'function';
  async function comprimir(bytes, modo) {
    const s = new Blob([bytes]).stream().pipeThrough(modo === 'c' ? new CompressionStream('gzip') : new DecompressionStream('gzip'));
    return new Uint8Array(await new Response(s).arrayBuffer());
  }
  async function cifrar(obj) {
    let plano = te.encode(JSON.stringify(obj));
    const flag = gz ? 1 : 0;
    if (gz) plano = await comprimir(plano, 'c');
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, S.key, plano));
    const out = new Uint8Array(5 + 1 + 16 + 12 + ct.length);
    out.set(MAGIA, 0); out[5] = flag; out.set(S.salt, 6); out.set(iv, 22); out.set(ct, 34);
    return out;
  }
  function cabecera(bytes) {
    for (let i = 0; i < 5; i++) if (bytes[i] !== MAGIA[i]) throw Object.assign(new Error('formato'), { user: 'El archivo de Dropbox no es del taller.' });
    return { flag: bytes[5], salt: bytes.slice(6, 22), iv: bytes.slice(22, 34), ct: bytes.slice(34) };
  }
  async function descifrar(bytes, key) {
    const h = cabecera(bytes);
    let plano;
    try { plano = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: h.iv }, key, h.ct)); }
    catch (e) { throw Object.assign(new Error('clave'), { clave: true }); }
    if (h.flag === 1) plano = await comprimir(plano, 'd');
    return JSON.parse(td.decode(plano));
  }
  const mismaSal = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

  /* ---------- Dropbox ---------- */
  const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const aleatorio = n => b64url(crypto.getRandomValues(new Uint8Array(n)));
  const SinRed = m => Object.assign(new Error(m || 'sin conexión'), { red: true });

  async function conectar() {
    const verifier = aleatorio(48), state = aleatorio(16);
    const challenge = b64url(await crypto.subtle.digest('SHA-256', te.encode(verifier)));
    localStorage.setItem('otto-oauth', JSON.stringify({ verifier, state }));
    const u = new URL(CFG.authUrl, location.href);
    Object.entries({ client_id: CFG.dropboxAppKey, response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', token_access_type: 'offline', redirect_uri: REDIRECT, state }).forEach(([k, v]) => u.searchParams.set(k, v));
    location.assign(u.href);
  }
  async function token(params) {
    let r;
    try { r = await fetch(CFG.tokenUrl, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: CFG.dropboxAppKey, ...params }) }); }
    catch (e) { throw SinRed(); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(j.error_description || j.error || 'token'), { reconectar: r.status === 400 || r.status === 401 });
    return j;
  }
  async function acceso() {
    if (S.access && Date.now() < S.accessExp - 60000) return S.access;
    const j = await token({ grant_type: 'refresh_token', refresh_token: S.refresh });
    S.access = j.access_token; S.accessExp = Date.now() + (j.expires_in || 14400) * 1000;
    return S.access;
  }
  async function llamada(url, opts, reintento = true) {
    const tok = await acceso();
    let r;
    try { r = await fetch(url, { method: 'POST', ...opts, headers: { Authorization: 'Bearer ' + tok, ...(opts.headers || {}) } }); }
    catch (e) { throw SinRed(); }
    if (r.status === 401 && reintento) { S.access = null; return llamada(url, opts, false); }
    if (r.status === 401) throw Object.assign(new Error('sin permiso'), { reconectar: true });
    return r;
  }
  const argHdr = o => JSON.stringify(o).replace(/[\u007f-￿]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
  async function metadatos(path = FILE) {
    const r = await llamada(CFG.api + '/2/files/get_metadata', { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path }) });
    if (r.status === 409) { const j = await r.json().catch(() => ({})); if (/not_found/.test(j.error_summary || '')) return null; throw new Error(j.error_summary || 'metadatos'); }
    if (!r.ok) throw new Error('metadatos ' + r.status);
    return r.json();
  }
  async function bajar(path = FILE) {
    const r = await llamada(CFG.content + '/2/files/download', { headers: { 'Dropbox-API-Arg': argHdr({ path }) } });
    if (!r.ok) throw new Error('descarga ' + r.status);
    let rev = null;
    try { rev = JSON.parse(r.headers.get('Dropbox-API-Result') || 'null')?.rev || null; } catch (e) {}
    return { bytes: new Uint8Array(await r.arrayBuffer()), rev };
  }
  async function subir(bytes, rev, path = FILE) {
    const mode = rev ? { '.tag': 'update', update: rev } : { '.tag': 'add' };
    const r = await llamada(CFG.content + '/2/files/upload', { headers: { 'Content-Type': 'application/octet-stream', 'Dropbox-API-Arg': argHdr({ path, mode, autorename: !!/conflictos/.test(path), mute: true, strict_conflict: true }) }, body: bytes });
    if (r.status === 409) return { conflicto: true };
    if (!r.ok) throw new Error('subida ' + r.status);
    return r.json();
  }

  /* ---------- ciclo de sincronización ---------- */
  let cadena = Promise.resolve();
  const enCola = fn => (cadena = cadena.then(fn, fn));
  const guardarBase = async () => { await idb.set('base', S.base ? JSON.stringify(S.base) : null).catch(() => {}); await idb.set('baseRev', S.baseRev).catch(() => {}); };

  async function traer() {
    const m = await metadatos();
    if (!m) { S.baseRev = null; return false; }
    if (m.rev === S.baseRev) return false;
    const { bytes, rev } = await bajar();
    const h = cabecera(bytes);
    if (!mismaSal(h.salt, S.salt)) throw Object.assign(new Error('clave'), { clave: true });
    const remoto = await descifrar(bytes, S.key);
    const local = dump();
    const { datos, conflictos } = fusionar(S.base, local, remoto);
    if (contenido(datos) !== contenido(local)) {
      loadData(datos); COLS.forEach(emit); await idb.set('data', JSON.stringify(dump())).catch(() => {});
    }
    if (conflictos) {
      try { const c = await cifrar(remoto); await subir(c, null, '/conflictos/' + new Date().toISOString().replace(/[:.]/g, '-') + '.otto'); } catch (e) {}
      S.msg = conflictos === 1 ? 'Una ficha cambió en dos dispositivos: se ha quedado la de este.' : conflictos + ' fichas cambiaron en dos dispositivos: se han quedado las de este.';
    }
    S.base = remoto; S.baseRev = rev || m.rev;
    await guardarBase();
    return true;
  }
  async function enviar() {
    for (let i = 0; i < 4; i++) {
      const actual = dump();
      if (S.baseRev && contenido(actual) === contenido(S.base)) return;
      const res = await subir(await cifrar(actual), S.baseRev);
      if (res.conflicto) { await traer(); continue; }
      S.base = actual; S.baseRev = res.rev; await guardarBase();
      return;
    }
    throw new Error('demasiados conflictos');
  }
  function sincronizar() {
    if (S.modo !== 'nube' || !S.key || !S.refresh || S.estado === 'reconectar' || S.estado === 'clave') return Promise.resolve();
    return enCola(async () => {
      S.estado = 'subiendo'; chip();
      try { await traer(); await enviar(); S.estado = 'ok'; S.lastSync = Date.now(); pendiente = false; }
      catch (e) {
        console.warn('sync', e);
        S.estado = e.reconectar ? 'reconectar' : e.clave ? 'clave' : e.red || !navigator.onLine ? 'offline' : 'error';
      }
      chip();
    });
  }
  let tSync = null;
  const programar = (ms = 3000) => { clearTimeout(tSync); tSync = setTimeout(sincronizar, ms); };
  addEventListener('online', () => programar(500));
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') programar(300); else if (pendiente) sincronizar(); });
  setInterval(() => { if (document.visibilityState === 'visible') sincronizar(); }, 60000);

  /* ---------- escritura local (agrupada) ---------- */
  let timer = null, writing = null, waiters = [], dirty = false, pendiente = false;
  function persist() {
    dirty = true;
    return new Promise((res, rej) => {
      waiters.push({ res, rej });
      clearTimeout(timer);
      timer = setTimeout(run, 300);
    });
  }
  async function run() {
    if (writing) { await writing.catch(() => {}); }
    const ws = waiters; waiters = [];
    writing = idb.set('data', JSON.stringify(dump()));
    try { await writing; dirty = waiters.length > 0; ws.forEach(w => w.res()); pendiente = true; programar(); }
    catch (e) { const err = Object.assign(new Error('No se pudo guardar'), { code: 'error al guardar en el dispositivo' }); ws.forEach(w => w.rej(err)); }
    finally { writing = null; chip(); }
  }
  addEventListener('beforeunload', e => { if (dirty || waiters.length) { e.preventDefault(); e.returnValue = ''; } });

  /* ---------- API compatible con la que usa la app ---------- */
  const snap = name => ({ docs: [...store[name]].map(([id, d]) => ({ id, data: () => clone(d) })), metadata: { fromCache: false } });
  let emitT = {};
  const emit = name => { clearTimeout(emitT[name]); emitT[name] = setTimeout(() => listeners[name].forEach(cb => { try { cb(snap(name)); } catch (e) { console.error(e); } }), 0); };
  const change = (name, fn) => { fn(); emit(name); return persist(); };
  function collection(name) {
    if (!COLS.includes(name)) { store[name] = store[name] || new Map(); listeners[name] = listeners[name] || new Set(); }
    const m = () => store[name];
    const doc = id => {
      id = id || uid();
      return {
        id,
        set: d => change(name, () => m().set(id, clone(d))),
        update: d => {
          if (!m().has(id)) return Promise.reject(Object.assign(new Error('no existe'), { code: 'not_found' }));
          return change(name, () => m().set(id, { ...m().get(id), ...clone(d) }));
        },
        delete: () => change(name, () => m().delete(id))
      };
    };
    return {
      doc,
      add: d => { const r = doc(); return r.set(d).then(() => ({ id: r.id })); },
      where: (f, op, v) => ({ get: async () => ({ docs: [...m()].filter(([, d]) => op === '==' ? d[f] === v : true).map(([id, d]) => ({ id, data: () => clone(d) })) }) }),
      get: async () => snap(name),
      onSnapshot: cb => { listeners[name].add(cb); emit(name); return () => listeners[name].delete(cb); }
    };
  }
  const dbApi = { collection };
  const downloads = {
    save: async ({ filename, data }) => {
      const blob = data instanceof Blob ? data : new Blob([data], { type: /\.json$/i.test(filename) ? 'application/json' : /\.doc$/i.test(filename) ? 'application/msword' : 'application/octet-stream' });
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename;
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    }
  };
  window.tallerLocal = { dump };
  let readyRes, arrancado = false; const ready = new Promise(r => (readyRes = r));
  window.claude = { use: async name => (name === 'db' ? (await ready, dbApi) : name === 'downloads' ? downloads : null) };

  /* ---------- interfaz ---------- */
  const css = `
  #lsGate{position:fixed;inset:0;z-index:100;display:grid;place-items:center;padding:16px;overflow:auto;background:#07090d;color:#efe3cf;font:400 16px/1.5 Figtree,system-ui,sans-serif}
  #lsGate .box{width:min(520px,100%);background:rgba(16,20,28,.95);border:1px solid #2a3240;border-radius:18px;padding:28px;display:grid;gap:14px;box-shadow:0 20px 60px rgba(0,0,0,.55)}
  #lsGate h1{margin:0;font:500 34px/1.1 'Cormorant Garamond',Georgia,serif;color:#f0d5af}
  #lsGate p{margin:0;color:#c9d2dc}#lsGate small{color:#9eacbd;font-size:13.5px}
  #lsGate button,#lsGate label.b{all:unset;box-sizing:border-box;cursor:pointer;display:block;text-align:left;padding:12px 16px;border-radius:12px;border:1px solid #3a4558;background:#161c27;color:#efe3cf;font-weight:500}
  #lsGate button b,#lsGate label.b b{display:block;font-weight:600}#lsGate button span,#lsGate label.b span{display:block;font-weight:300;font-size:14px;color:#9eacbd}
  #lsGate .pri{background:#d9a96f;border-color:#d9a96f;color:#1b1e26}#lsGate .pri span{color:#3b2c18}
  #lsGate button:focus-visible,#lsGate label.b:focus-within{outline:2px solid #f0d5af;outline-offset:2px}
  #lsGate button[disabled]{opacity:.55;cursor:wait}
  #lsGate input[type=password]{box-sizing:border-box;width:100%;padding:12px 14px;border-radius:12px;border:1px solid #3a4558;background:#0d1118;color:#efe3cf;font:inherit}
  #lsGate input[type=password]:focus{outline:2px solid #d9a96f;outline-offset:1px}
  #lsGate .warn{border-left:3px solid #d9a96f;padding:8px 12px;background:rgba(217,169,111,.08);border-radius:0 8px 8px 0}
  #lsGate .err{color:#ffb4a8}
  #lsChip{position:fixed;right:12px;bottom:12px;z-index:30;display:flex;gap:8px;align-items:center;max-width:calc(100vw - 24px);padding:6px 8px 6px 12px;border-radius:999px;background:rgba(16,20,28,.92);color:#f0d5af;font:500 12.5px Figtree,system-ui,sans-serif;border:1px solid #2a3240;box-shadow:0 4px 16px rgba(0,0,0,.25)}
  #lsChip .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:46vw}
  #lsChip i{width:8px;height:8px;border-radius:50%;background:#7fbf8a;flex:none}#lsChip.bad i{background:#e0705f}#lsChip.idb i{background:#d9a96f}#lsChip.sync i{background:#d9a96f;animation:lsPulse 1s ease-in-out infinite}
  @keyframes lsPulse{50%{opacity:.3}}
  #lsChip button{all:unset;cursor:pointer;padding:3px 9px;border-radius:999px;border:1px solid #3a4558;color:#efe3cf}
  #lsChip button:focus-visible{outline:2px solid #f0d5af}
  @media(max-width:760px){#lsChip{bottom:calc(84px + env(safe-area-inset-bottom));right:8px;font-size:12px}}
  .foco #lsChip{opacity:.35}.foco #lsChip:hover{opacity:1}
  @media print{#lsChip,#lsGate{display:none!important}}`;
  const st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const $ = id => document.getElementById(id);

  function gate(html) {
    let g = $('lsGate');
    if (!g) { g = document.createElement('div'); g.id = 'lsGate'; g.setAttribute('role', 'dialog'); g.setAttribute('aria-modal', 'true'); document.body.appendChild(g); }
    g.innerHTML = `<div class="box">${html}</div>`;
    const f = g.querySelector('input[type=password],button'); f && f.focus();
    return g;
  }
  const closeGate = () => { const g = $('lsGate'); g && g.remove(); };
  function start() {
    closeGate();
    if (!arrancado) { arrancado = true; readyRes(); }
    chip();
    COLS.forEach(emit);
  }

  function bienvenida(err) {
    const hayNube = !!CFG.dropboxAppKey;
    gate(`<h1>El Taller de Otto</h1>
      <p>Tu novela se guarda en este dispositivo. Si la conectas a tu Dropbox, se guarda también allí, <b>cifrada con una contraseña que solo sabes tú</b>, y la tendrás igual en el ordenador y en el móvil.</p>
      ${hayNube ? `<button class="pri" id="lsDbx"><b>Conectar con Dropbox</b><span>Solo podrá usar su propia carpeta dentro de tu Dropbox</span></button>` : `<p class="warn">La sincronización con Dropbox aún no está configurada en esta copia del taller.</p>`}
      <button id="lsLocal"><b>Usar solo en este dispositivo</b><span>Podrás conectar Dropbox más adelante</span></button>
      <label class="b"><b>Cargar una copia de seguridad</b><span>Archivo .json descargado desde «Exportar y copias»</span><input type="file" id="lsFile" accept=".json,application/json" hidden></label>
      ${err ? `<p class="err">${esc(err)}</p>` : ''}`);
    if (hayNube) $('lsDbx').onclick = conectar;
    $('lsLocal').onclick = async () => { S.modo = 'local'; await idb.set('modo', 'local'); start(); };
    $('lsFile').onchange = async ev => {
      const f = ev.target.files[0]; if (!f) return;
      try { loadData(JSON.parse(await f.text())); await persist().catch(() => {}); if (!S.modo) { S.modo = 'local'; await idb.set('modo', 'local'); } start(); }
      catch (e) { bienvenida('Ese archivo no es una copia del taller.'); }
    };
  }

  /* contraseña: crear (no hay nada en Dropbox) o escribir (ya existe) */
  function pedirClave({ nueva, bytes, rev, err }) {
    gate(nueva ? `<h1>Tu contraseña</h1>
      <p>Con ella se cifra la novela antes de subirla a Dropbox. Te la pediré una vez en cada dispositivo.</p>
      <p class="warn"><b>Apúntala en un sitio seguro.</b> Si la olvidas, nadie podrá abrir la copia de Dropbox (tampoco Dropbox). Tus copias descargadas en .json seguirán sirviendo.</p>
      <input type="password" id="lsP1" autocomplete="new-password" placeholder="Contraseña (mínimo 8 caracteres)" aria-label="Contraseña">
      <input type="password" id="lsP2" autocomplete="new-password" placeholder="Repítela" aria-label="Repite la contraseña">
      <button class="pri" id="lsOk"><b>Cifrar y guardar en Dropbox</b></button>
      <button id="lsNo"><b>Ahora no</b><span>Seguir solo en este dispositivo</span></button>
      ${err ? `<p class="err">${esc(err)}</p>` : ''}`
      : `<h1>Tu contraseña</h1>
      <p>Tu novela ya está en Dropbox. Escribe la contraseña con la que la cifraste para abrirla en este dispositivo.</p>
      <input type="password" id="lsP1" autocomplete="current-password" placeholder="Contraseña" aria-label="Contraseña">
      <button class="pri" id="lsOk"><b>Abrir mi novela</b></button>
      <button id="lsNo"><b>Ahora no</b><span>Seguir solo en este dispositivo</span></button>
      ${err ? `<p class="err">${esc(err)}</p>` : ''}`);
    const ok = $('lsOk');
    const go = async () => {
      const p1 = $('lsP1').value, p2 = $('lsP2') && $('lsP2').value;
      if (nueva && p1.length < 8) return pedirClave({ nueva, err: 'Usa al menos 8 caracteres.' });
      if (nueva && p1 !== p2) return pedirClave({ nueva, err: 'Las dos contraseñas no coinciden.' });
      if (!p1) return;
      ok.disabled = true; ok.innerHTML = '<b>Un momento…</b>';
      try {
        if (nueva) {
          S.salt = crypto.getRandomValues(new Uint8Array(16));
          S.key = await derivar(p1, S.salt);
          S.base = null; S.baseRev = null;
        } else {
          const h = cabecera(bytes);
          const key = await derivar(p1, h.salt);
          let remoto;
          try { remoto = await descifrar(bytes, key); }
          catch (e) { if (e.clave) return pedirClave({ nueva, bytes, rev, err: 'Esa no es la contraseña. Inténtalo otra vez.' }); throw e; }
          S.key = key; S.salt = h.salt;
          const local = dump();
          const { datos } = fusionar(null, local, remoto);   // primera vez en este dispositivo: se suma todo, no se borra nada
          loadData(datos); await idb.set('data', JSON.stringify(dump())).catch(() => {});
          S.base = remoto; S.baseRev = rev;
        }
        await idb.set('key', S.key); await idb.set('salt', S.salt); await guardarBase();
        S.modo = 'nube'; S.estado = 'ok'; await idb.set('modo', 'nube');
        start(); sincronizar();
      } catch (e) {
        console.warn(e);
        pedirClave({ nueva, bytes, rev, err: e.red ? 'Sin conexión. Inténtalo cuando tengas internet.' : (e.user || 'Algo ha fallado. Inténtalo otra vez.') });
      }
    };
    ok.onclick = go;
    [$('lsP1'), $('lsP2')].forEach(i => i && i.addEventListener('keydown', e => { if (e.key === 'Enter') go(); }));
    $('lsNo').onclick = async () => { S.modo = 'local'; await idb.set('modo', 'local'); start(); };
  }

  async function trasConectar() {
    gate(`<h1>El Taller de Otto</h1><p>Buscando tu novela en Dropbox…</p>`);
    try {
      const m = await metadatos();
      if (!m) return pedirClave({ nueva: true });
      const { bytes, rev } = await bajar();
      cabecera(bytes);
      pedirClave({ nueva: false, bytes, rev: rev || m.rev });
    } catch (e) {
      console.warn(e);
      if (e.reconectar) return bienvenida('Dropbox ha retirado el permiso. Vuelve a conectar.');
      gate(`<h1>El Taller de Otto</h1><p class="err">${e.red ? 'No hay conexión con Dropbox.' : esc(e.user || 'No he podido leer tu Dropbox.')}</p>
        <button class="pri" id="lsRe"><b>Reintentar</b></button><button id="lsNo"><b>Seguir solo en este dispositivo</b></button>`);
      $('lsRe').onclick = trasConectar;
      $('lsNo').onclick = async () => { S.modo = 'local'; await idb.set('modo', 'local'); start(); };
    }
  }

  /* cargar una copia .json: sustituye lo que hay (y, con Dropbox, se sube como versión nueva) */
  async function cargarCopia(ev) {
    const f = ev.target.files[0]; if (!f) return;
    let datos;
    try { datos = JSON.parse(await f.text()); if (!Array.isArray(datos.items)) throw 0; }
    catch (e) { gate(`<h1>Copia de seguridad</h1><p class="err">Ese archivo no es una copia del taller.</p><button id="lsX"><b>Cerrar</b></button>`); $('lsX').onclick = closeGate; return; }
    const n = datos.items.length, fecha = datos.fecha ? new Date(datos.fecha).toLocaleString('es-ES', { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '';
    gate(`<h1>¿Cargar esta copia?</h1><p><b>${esc(f.name)}</b>${fecha ? ' · ' + esc(fecha) : ''} · ${n} fichas.</p>
      <p class="warn">Lo que hay ahora en el taller se sustituye por esta copia${S.modo === 'nube' ? ', también en Dropbox y en tus otros dispositivos' : ''}. Si no estás seguro, descarga antes una copia de lo actual desde «Exportar y copias».</p>
      <button class="pri" id="lsSi"><b>Sí, cargar la copia</b></button><button id="lsX"><b>Cancelar</b></button>`);
    $('lsX').onclick = closeGate;
    $('lsSi').onclick = async () => { loadData(datos); COLS.forEach(emit); await persist().catch(() => {}); closeGate(); sincronizar(); };
  }

  /* panel al pulsar el chip */
  function panel() {
    const cuando = S.lastSync ? new Date(S.lastSync).toLocaleString('es-ES', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' }) : 'todavía no';
    if (S.modo !== 'nube') {
      gate(`<h1>Guardado</h1><p>Ahora mismo tu novela solo está en <b>este dispositivo</b>. Descarga copias a menudo desde «Exportar y copias».</p>
        ${CFG.dropboxAppKey ? `<button class="pri" id="lsDbx"><b>Conectar con Dropbox</b><span>Para tenerla también en tus otros dispositivos, cifrada</span></button>` : ''}
        <label class="b"><b>Cargar una copia de seguridad</b><span>Sustituye lo que hay ahora por un archivo .json de «Exportar y copias»</span><input type="file" id="lsBk" accept=".json,application/json" hidden></label>
        <button id="lsX"><b>Cerrar</b></button>`);
      if ($('lsDbx')) $('lsDbx').onclick = conectar;
      $('lsBk').onchange = cargarCopia;
      $('lsX').onclick = closeGate; return;
    }
    gate(`<h1>Dropbox</h1>
      <p>Tu novela se guarda en este dispositivo y, cifrada, en tu Dropbox. Última sincronización: <b>${esc(cuando)}</b>.</p>
      ${S.msg ? `<p class="warn">${esc(S.msg)}</p>` : ''}
      ${S.estado === 'reconectar' ? `<button class="pri" id="lsDbx"><b>Volver a conectar Dropbox</b></button>` : ''}
      ${S.estado === 'clave' ? `<button class="pri" id="lsClave"><b>Escribir la contraseña</b><span>Ha cambiado la copia de Dropbox</span></button>` : ''}
      <button id="lsNow"><b>Sincronizar ahora</b></button>
      <label class="b"><b>Cargar una copia de seguridad</b><span>Sustituye lo que hay ahora por un archivo .json de «Exportar y copias»</span><input type="file" id="lsBk" accept=".json,application/json" hidden></label>
      <button id="lsOff"><b>Desconectar este dispositivo</b><span>Tu novela se queda aquí y en Dropbox; solo deja de sincronizarse</span></button>
      <button id="lsX"><b>Cerrar</b></button>`);
    if ($('lsDbx')) $('lsDbx').onclick = conectar;
    if ($('lsClave')) $('lsClave').onclick = async () => { S.key = null; await idb.del('key'); S.estado = 'ok'; trasConectar(); };
    $('lsNow').onclick = () => { S.msg = ''; closeGate(); sincronizar(); };
    $('lsBk').onchange = cargarCopia;
    $('lsOff').onclick = async () => {
      for (const k of ['refresh', 'key', 'salt', 'base', 'baseRev']) await idb.del(k);
      Object.assign(S, { modo: 'local', refresh: null, access: null, key: null, salt: null, base: null, baseRev: null, estado: 'ok' });
      await idb.set('modo', 'local'); closeGate(); chip();
    };
    $('lsX').onclick = closeGate;
  }

  function chip() {
    if (!arrancado) return;
    let c = $('lsChip');
    if (!c) { c = document.createElement('div'); c.id = 'lsChip'; c.setAttribute('role', 'status'); document.body.appendChild(c); }
    const hora = t => new Date(t).toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit' });
    let cls = '', txt = '';
    if (S.modo !== 'nube') { cls = 'idb'; txt = 'Solo en este dispositivo'; }
    else if (dirty || S.estado === 'subiendo') { cls = 'sync'; txt = 'Guardando…'; }
    else if (S.estado === 'offline') { cls = 'idb'; txt = 'Sin conexión · guardado aquí'; }
    else if (S.estado === 'reconectar') { cls = 'bad'; txt = 'Reconecta Dropbox'; }
    else if (S.estado === 'clave') { cls = 'bad'; txt = 'Falta la contraseña'; }
    else if (S.estado === 'error') { cls = 'bad'; txt = 'Dropbox no responde · guardado aquí'; }
    else txt = 'Dropbox' + (S.lastSync ? ' · ' + hora(S.lastSync) : '');
    c.className = cls;
    c.innerHTML = `<i aria-hidden="true"></i><span class="nm">${esc(txt)}</span><button type="button" id="lsMas">${S.modo === 'nube' ? 'Ajustes' : 'Conectar'}</button>`;
    $('lsMas').onclick = panel;
  }

  /* ---------- arranque ---------- */
  async function boot() {
    try { navigator.storage && navigator.storage.persist && navigator.storage.persist(); } catch (e) {}
    const [txt, modo, refresh, key, salt, base, baseRev] = await Promise.all(['data', 'modo', 'refresh', 'key', 'salt', 'base', 'baseRev'].map(k => idb.get(k)));
    if (txt) { try { loadData(JSON.parse(txt)); } catch (e) {} }
    Object.assign(S, { modo: modo || null, refresh: refresh || null, key: key || null, salt: salt || null, base: base ? JSON.parse(base) : null, baseRev: baseRev || null });

    /* vuelta desde Dropbox con el permiso */
    const q = new URLSearchParams(location.search);
    if (q.has('code') || q.has('error')) {
      const saved = JSON.parse(localStorage.getItem('otto-oauth') || 'null');
      localStorage.removeItem('otto-oauth');
      history.replaceState(null, '', REDIRECT);
      if (q.has('error') || !saved || saved.state !== q.get('state')) return bienvenida(q.has('error') ? 'No se ha dado permiso en Dropbox.' : 'La conexión con Dropbox no se ha completado. Inténtalo otra vez.');
      try {
        const j = await token({ grant_type: 'authorization_code', code: q.get('code'), code_verifier: saved.verifier, redirect_uri: REDIRECT });
        S.refresh = j.refresh_token; S.access = j.access_token; S.accessExp = Date.now() + (j.expires_in || 14400) * 1000;
        await idb.set('refresh', S.refresh);
        if (S.key && S.salt) { S.modo = 'nube'; S.estado = 'ok'; await idb.set('modo', 'nube'); start(); sincronizar(); return; }
        return trasConectar();
      } catch (e) { return bienvenida(e.red ? 'Sin conexión: no he podido terminar de conectar Dropbox.' : 'No he podido conectar con Dropbox. Inténtalo otra vez.'); }
    }

    if (S.modo === 'nube' && S.refresh && S.key) {
      if (!txt) {   /* dispositivo sin datos locales: primero traer de Dropbox */
        gate(`<h1>El Taller de Otto</h1><p>Trayendo tu novela de Dropbox…</p>`);
        await Promise.race([sincronizar(), new Promise(r => setTimeout(r, 15000))]);
      }
      start(); sincronizar(); return;
    }
    if (S.modo === 'nube' && S.refresh && !S.key) return trasConectar();
    if (S.modo === 'local' || txt) { S.modo = 'local'; start(); return; }
    bienvenida();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
