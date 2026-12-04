'use strict';
/* مكتبي - كل البيانات على الجهاز فقط (IndexedDB) ومشفرة بـ AES-GCM من الرقم السري */
const $ = s => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const WKEY = 'my_arabic_wallet_transactions_v1';
const BASE = new URL('./', location.href).href;
const S = { docs: [], folders: [], sessions: [], pt: [], pp: [], pset: [] };
let KEY = null, db = null, view = { n: 'home' }, hiddenAt = 0;
const BUILTIN = [
  { id: 'f_ids', name: 'الهويات والكارنيهات والرخص', icon: '🪪', builtin: true },
  { id: 'f_min', name: 'محاضر وجلسات', icon: '📝', builtin: true },
  { id: 'f_poa', name: 'توكيلات', icon: '📜', builtin: true },
  { id: 'f_jdg', name: 'أحكام', icon: '⚖️', builtin: true },
  { id: 'f_oth', name: 'غير مصنف', icon: '📂', builtin: true },
  { id: 'f_trash', name: 'المحذوفات', icon: '🗑️', builtin: true, trash: true }
];

/* ---------- utils ---------- */
const uid = p => p + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
function toast(t, ms = 2600) { const e = $('#toast'); e.textContent = t; e.style.display = 'block'; clearTimeout(toast.t); toast.t = setTimeout(() => e.style.display = 'none', ms); }
function norm(s) {
  return String(s || '').toLowerCase()
    .replace(/[\u064B-\u065F\u0670\u0640]/g, '')
    .replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه').replace(/ؤ/g, 'و').replace(/ئ/g, 'ي')
    .replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d))
    .replace(/\s+/g, ' ').trim();
}
const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const pad = n => String(n).padStart(2, '0');
const ymd = d => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
const fmtD = (s) => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d).toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }); };
const fmtT = t => { if (!t) return ''; const [h, m] = t.split(':').map(Number); return new Date(2000, 0, 1, h, m).toLocaleTimeString('ar-EG', { hour: 'numeric', minute: '2-digit' }); };
const dayDiff = s => { const [y, m, d] = s.split('-').map(Number); const t = new Date(); t.setHours(0, 0, 0, 0); return Math.round((new Date(y, m - 1, d) - t) / 864e5); };

/* ---------- storage + crypto ---------- */
function openDB() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('awraq', 1);
    r.onupgradeneeded = () => { const d = r.result; d.createObjectStore('meta', { keyPath: 'k' }); d.createObjectStore('recs', { keyPath: 'id' }); d.createObjectStore('blobs', { keyPath: 'id' }); d.createObjectStore('rem', { keyPath: 'id' }); };
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
const idb = (st, mode, fn) => new Promise((res, rej) => { const t = db.transaction(st, mode); const rq = fn(t.objectStore(st)); t.oncomplete = () => res(rq && rq.result); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error); });
async function deriveKey(pin, salt) {
  const km = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, km, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encBuf(buf, key = KEY) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, buf); return { iv, ct }; }
const decBuf = (r, key = KEY) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: r.iv }, key, r.ct);
async function saveRec(kind, obj) { const e = await encBuf(enc.encode(JSON.stringify(obj))); await idb('recs', 'readwrite', s => s.put({ id: obj.id, kind, iv: e.iv, ct: e.ct })); }
const delRec = id => idb('recs', 'readwrite', s => s.delete(id));
async function putBlob(id, buf) { const e = await encBuf(buf); await idb('blobs', 'readwrite', s => s.put({ id, iv: e.iv, ct: e.ct })); }
async function getBlob(id) { const r = await idb('blobs', 'readonly', s => s.get(id)); return r ? decBuf(r) : null; }
const delBlob = id => idb('blobs', 'readwrite', s => s.delete(id));
async function loadAll() {
  const recs = await idb('recs', 'readonly', s => s.getAll());
  S.docs = []; S.folders = []; S.sessions = []; S.pt = []; S.pp = []; S.pset = [];
  for (const r of recs) {
    try { const o = JSON.parse(dec.decode(await decBuf(r))); ({ d: S.docs, f: S.folders, pt: S.pt, pp: S.pp, ps: S.pset }[r.kind] || S.sessions).push(o); } catch (e) { console.warn('rec', r.id, e); }
  }
  for (const f of BUILTIN) if (!S.folders.find(x => x.id === f.id)) { S.folders.push({ ...f }); await saveRec('f', f); }
  S.docs.sort((a, b) => b.ts - a.ts);
}
const getMeta = k => idb('meta', 'readonly', s => s.get(k));
const setMeta = (k, v) => idb('meta', 'readwrite', s => s.put({ k, v }));

/* ---------- lock screen ---------- */
async function showLock() {
  KEY = null; S.docs = []; S.folders = []; S.sessions = []; S.pt = []; S.pp = []; S.pset = [];
  $('#app').hidden = true; closeAllSheets();
  const auth = await getMeta('auth');
  const L = $('#lock'); L.hidden = false;
  if (!auth) {
    L.innerHTML = `<div style="font-size:48px">🔐</div><h2>مكتبي</h2>
    <small>اختار رقم سري (٤ أرقام على الأقل). الأوراق بتتشفر على موبايلك بيه. <b>لو نسيته مفيش طريقة لاسترجاع الأوراق</b>، فاحفظ نسخة احتياطية من "المزيد".</small>
    <input id="p1" type="password" inputmode="numeric" autocomplete="new-password" placeholder="الرقم السري">
    <input id="p2" type="password" inputmode="numeric" autocomplete="new-password" placeholder="أعد كتابته">
    <button class="btn" id="go">إنشاء</button><div id="err"></div>`;
    $('#go').onclick = async () => {
      const a = $('#p1').value, b = $('#p2').value;
      if (a.length < 4) return $('#err').textContent = 'الرقم السري لازم يكون ٤ أرقام على الأقل';
      if (a !== b) return $('#err').textContent = 'الرقمين مش متطابقين';
      $('#go').disabled = true; $('#err').textContent = 'جاري التجهيز...';
      const salt = crypto.getRandomValues(new Uint8Array(16)); KEY = await deriveKey(a, salt);
      const e = await encBuf(enc.encode('awraq-ok'));
      await setMeta('auth', { salt, iv: e.iv, ct: e.ct });
      try { navigator.storage && navigator.storage.persist && navigator.storage.persist(); } catch (e) { }
      await enterApp();
    };
  } else {
    L.innerHTML = `<div style="font-size:48px">🔒</div><h2>مكتبي</h2><input id="p1" type="password" inputmode="numeric" autocomplete="current-password" placeholder="الرقم السري"><button class="btn" id="go">فتح</button><div id="err"></div>`;
    const go = async () => {
      const fails = +localStorage.getItem('fails') || 0, until = +localStorage.getItem('until') || 0;
      if (Date.now() < until) return $('#err').textContent = 'محاولات كتير غلط. استنى ' + Math.ceil((until - Date.now()) / 1000) + ' ثانية';
      const pin = $('#p1').value; if (!pin) return;
      $('#go').disabled = true; $('#err').textContent = '...';
      try {
        const k = await deriveKey(pin, auth.v ? auth.v.salt : auth.salt);
        const a = auth.v || auth;
        const t = dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.iv }, k, a.ct));
        if (t !== 'awraq-ok') throw 0;
        KEY = k; localStorage.setItem('fails', 0); await enterApp();
      } catch (e) {
        const f = fails + 1; localStorage.setItem('fails', f);
        if (f >= 5) { localStorage.setItem('until', Date.now() + 30000 * Math.min(f - 4, 10)); }
        $('#err').textContent = 'الرقم السري غلط'; $('#go').disabled = false; $('#p1').value = '';
      }
    };
    $('#go').onclick = go; $('#p1').addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
  }
}
async function enterApp() {
  await loadAll(); $('#lock').hidden = true; $('#lock').innerHTML = ''; $('#app').hidden = false;
  S.docs.forEach(d => { if (d.ocrFail) d.ocrFail = 0; }); view = { n: 'home' }; render(); syncReminders(); checkDueNow(); kickOCR();
  if (!(await getMeta('lastBackup'))) await setMeta('lastBackup', { v: 0, since: Date.now() });
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (KEY && hiddenAt && Date.now() - hiddenAt > 30000) { showLock(); }
  else if (KEY) { checkDueNow(); kickOCR(); }
});

/* ---------- sheets ---------- */
function sheet(html, cls = '') {
  const d = document.createElement('div'); d.className = 'sheet ' + cls; d.innerHTML = '<div>' + html + '</div>';
  d.addEventListener('mousedown', e => { if (e.target === d && !cls.includes('full')) d.remove(); });
  $('#layer').appendChild(d); return d;
}
const closeSheet = el => { const s = el.closest('.sheet'); if (s) { s.querySelectorAll('img[data-url]').forEach(i => URL.revokeObjectURL(i.dataset.url)); s.remove(); } };
const closeAllSheets = () => { $('#layer').innerHTML = ''; };

/* ---------- classification ---------- */
const KW = {
  f_ids: ['بطاقة تحقيق الشخصية', 'بطاقة الرقم القومي', 'الرقم القومي', 'جمهورية مصر العربية', 'نقابة المحامين', 'كارنيه', 'رخصة قيادة', 'رخصة تسيير', 'رخصة', 'ادارة المرور', 'جواز سفر', 'passport', 'national id', 'identity card', 'بطاقة عضوية', 'عضو نقابة', 'محامي بالنقض', 'محامي بالاستئناف', 'تاريخ الميلاد', 'محل الاقامة', 'الديانة', 'الحالة الاجتماعية'],
  f_min: ['محضر', 'جلسة', 'محكمة', 'دعوي', 'صحيفة', 'مذكرة', 'نيابة', 'قسم شرطة', 'قيد', 'اعلان', 'رول', 'محضر جلسة', 'محضر اجتماع', 'اثبات حالة', 'خبير', 'قضية', 'لسنة', 'دائرة', 'المدعي', 'المدعي عليه', 'محضر الجلسة', 'قرار'],
  f_poa: ['توكيل', 'وكالة', 'الشهر العقاري', 'توثيق', 'موكل', 'اوكل', 'وكيلا عنه', 'توكيل رسمي', 'توكيل عام', 'توكيل خاص'],
  f_jdg: ['باسم الشعب', 'حكمت المحكمة', 'منطوق الحكم', 'حيثيات', 'صدر الحكم', 'قضت المحكمة', 'الحكم المطعون فيه', 'بعد الاطلاع علي الاوراق']
};
const KWN = {}; for (const k in KW) KWN[k] = KW[k].map(norm);
function classify(text, cardMode) {
  const n = norm(text); const sc = {};
  for (const k in KWN) sc[k] = KWN[k].reduce((a, w) => a + (n.includes(w) ? 1 : 0), 0);
  if (/(^|\D)[23]\d{13}(\D|$)/.test(n.replace(/\s/g, ''))) sc.f_ids += 3;
  if (cardMode) sc.f_ids += 2;
  if (n.length > 700) sc.f_ids -= 3;
  if (sc.f_ids < 2) sc.f_ids = 0;
  let best = 'f_oth', bs = 0;
  for (const k in sc) if (sc[k] > bs) { best = k; bs = sc[k]; }
  if (best === 'f_oth' && cardMode && n.length < 500) best = 'f_ids';
  return best;
}
const folderName = id => (S.folders.find(f => f.id === id) || { name: 'غير مصنف' }).name;

/* ---------- trash (delete with undo) ---------- */
function undoBar(msg, fn) {
  let b = document.getElementById('undobar'); if (b) b.remove();
  b = document.createElement('div'); b.id = 'undobar'; b.style.cssText = 'position:fixed;left:8px;right:8px;bottom:70px;z-index:50;background:#0f172a;color:#fff;border-radius:12px;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:14px';
  b.innerHTML = '<span></span><button class="btn" style="background:#f59e0b;color:#000">↩️ تراجع</button>'; b.firstChild.textContent = msg;
  b.querySelector('button').onclick = async () => { b.remove(); await fn(); };
  document.body.appendChild(b); setTimeout(() => b.remove(), 12000);
}
async function trashDocs(ids) {
  const ds = ids.map(i => S.docs.find(d => d.id === i)).filter(Boolean);
  const prev = ds.map(d => ({ id: d.id, folder: d.folder, manual: !!d.manual, auto: !!d.auto }));
  for (const d of ds) { d.folder = 'f_trash'; d.manual = true; d.auto = false; await saveRec('d', d); }
  render(); undoBar('اتنقلت ' + ds.length + ' ورقة للمحذوفات', async () => { for (const p of prev) { const d = S.docs.find(x => x.id === p.id); if (d) { d.folder = p.folder; d.manual = p.manual; d.auto = p.auto; await saveRec('d', d); } } render(); toast('اترجعت'); });
}
async function purgeDocs(ds) { for (const d of ds) { for (const p of d.pages) await delBlob(p.bid); await delRec(d.id); } const ids = new Set(ds.map(d => d.id)); S.docs = S.docs.filter(x => !ids.has(x.id)); }

/* ---------- client folders ---------- */
const isClientF = f => !!f && !f.builtin && (f.client || f.icon === '👤');
const clientFolders = () => S.folders.filter(isClientF);
function clientMatch(text) {
  const n = ' ' + norm(text) + ' '; const hits = [];
  for (const f of clientFolders()) {
    const names = [f.name, ...(f.aliases || [])].map(norm).filter(Boolean); let best = 0;
    for (const nm of names) {
      const tk = nm.split(' ').filter(Boolean); if (!tk.length) continue;
      if (tk.length >= 2 && n.includes(' ' + nm + ' ')) best = Math.max(best, 3);
      else if (tk.length >= 2 && tk.every(t => n.includes(t))) best = Math.max(best, 2);
      else if (tk.length === 1 && tk[0].length >= 3 && n.includes(' ' + tk[0] + ' ')) best = Math.max(best, 1);
    }
    if (best) hits.push({ fid: f.id, sc: best });
  }
  if (!hits.length) return null;
  hits.sort((a, b) => b.sc - a.sc);
  const top = hits[0]; const conf = top.sc === 3 && !(hits[1] && hits[1].sc >= 3);
  return { fid: top.fid, conf };
}
function clientTarget(d, type) {
  const text = (d.ocr || '') + ' ' + (d.title || ''); const m = clientMatch(text);
  const curF = S.folders.find(x => x.id === d.folder); const inClient = isClientF(curF);
  if (m && m.conf) return { folder: m.fid, sugg: '' };
  const base = inClient ? d.folder : (type !== 'f_oth' || !d.folder ? type : d.folder);
  return { folder: base, sugg: m && m.fid !== base ? m.fid : '' };
}
function applyClientTarget(d, type) {
  if (d.folder === 'f_trash') { d.type = type; return d.folder; }
  d.type = type; const t = clientTarget(d, type); d.sugg = t.sugg;
  if (t.folder !== d.folder) { d.folder = t.folder; const cf = S.folders.find(x => x.id === t.folder); if (isClientF(cf)) d.client = d.client || cf.name; }
  d.auto = true; return t.folder;
}
function clientSheet(fid) {
  const f = fid ? S.folders.find(x => x.id === fid) : null;
  const sh = sheet(`<h2>👤 ${f ? 'أسماء العميل' : 'عميل جديد'}</h2><label>اسم العميل (زي ما بيتكتب في الأوراق)</label><input id="cl1" value="${esc(f ? f.name : '')}"><label>أسماء تانية أو تهجئة مختلفة (اختياري، افصل بينها بفاصلة)</label><textarea id="cl2" rows="3" placeholder="مثال: محمد احمد علي، محمد أحمد">${esc(f ? (f.aliases || []).join('، ') : '')}</textarea><p class="muted">الاسم بالكامل (كلمتين أو أكتر) بيتصنف تلقائي. الاسم من كلمة واحدة بيتقترح عليك بس.</p><button class="btn block" id="cl-ok">حفظ</button><button class="btn sec block" id="cl-x">إلغاء</button>`);
  const q = i => sh.querySelector(i); q('#cl-x').onclick = () => closeSheet(q('#cl-x'));
  q('#cl-ok').onclick = async () => {
    const n = q('#cl1').value.trim(); if (!n) return toast('اكتب اسم العميل');
    const al = q('#cl2').value.split(/[,،\n]/).map(x => x.trim()).filter(Boolean);
    let g = f; if (!g) { g = { id: uid('f_'), name: n, icon: '👤', client: true, aliases: al }; S.folders.push(g); } else { g.name = n; g.aliases = al; g.client = true; }
    await saveRec('f', g); closeSheet(q('#cl-ok'));
    let c = 0; for (const d of S.docs) { if (d.manual || !d.ocrDone || d.folder === g.id) continue; const m = clientMatch(d.ocr + ' ' + d.title); if (m && m.fid === g.id) { d.sugg = g.id; await saveRec('d', d); c++; } }
    render(); if (c) { toast('لقيت ' + c + ' ورقة ممكن تخص ' + n); setTimeout(suggSheet, 300); } else toast('تم');
  };
}
const suggDocs = () => S.docs.filter(d => d.sugg && d.sugg !== d.folder && S.folders.find(f => f.id === d.sugg));
function suggSheet() {
  const ds = suggDocs();
  const sh = sheet(`<h2>💡 أوراق مقترحة لعملاء</h2>${ds.length ? '' : '<p class="muted">مفيش اقتراحات.</p>'}<div id="sg">${ds.map(d => `<div class="card" style="margin:6px 0;display:flex;gap:8px;align-items:center"><img src="${d.thumb}" style="width:56px;height:56px;object-fit:cover;border-radius:8px"><div style="flex:1;font-size:13px"><b>${esc(d.title)}</b><br>مقترح: 👤 ${esc(folderName(d.sugg))}</div><button class="btn" data-id="${d.id}" data-y="1">✅</button><button class="btn sec" data-id="${d.id}" data-y="0">✖</button></div>`).join('')}</div>${ds.length ? '<button class="btn block" id="sg-all">✅ انقل الكل لعملائها</button>' : ''}<button class="btn sec block" id="sg-x">إغلاق</button>`);
  const q = i => sh.querySelector(i); q('#sg-x').onclick = () => { closeSheet(q('#sg-x')); render(); };
  const mv = async (d, y) => { if (y) { const cf = S.folders.find(f => f.id === d.sugg); d.folder = d.sugg; d.client = d.client || (cf ? cf.name : ''); d.auto = false; d.manual = true; } d.sugg = ''; await saveRec('d', d); };
  sh.querySelectorAll('[data-y]').forEach(b => b.onclick = async () => { const d = S.docs.find(x => x.id === b.dataset.id); if (!d) return; await mv(d, b.dataset.y === '1'); b.closest('.card').remove(); });
  const all = q('#sg-all'); if (all) all.onclick = async () => { for (const d of suggDocs()) await mv(d, true); closeSheet(all); render(); toast('تم النقل'); };
}

/* ---------- image helpers ---------- */
const loadImg = blob => new Promise((res, rej) => { const u = URL.createObjectURL(blob); const i = new Image(); i.onload = () => { res(i); URL.revokeObjectURL(u); }; i.onerror = rej; i.src = u; });
function dHash(src, w, h) {
  const c = document.createElement('canvas'); c.width = 9; c.height = 8; const x = c.getContext('2d'); x.drawImage(src, 0, 0, w, h, 0, 0, 9, 8);
  const d = x.getImageData(0, 0, 9, 8).data; let bits = '';
  for (let y = 0; y < 8; y++) for (let i = 0; i < 8; i++) { const a = d[(y * 9 + i) * 4] * .3 + d[(y * 9 + i) * 4 + 1] * .59 + d[(y * 9 + i) * 4 + 2] * .11, b = d[(y * 9 + i + 1) * 4] * .3 + d[(y * 9 + i + 1) * 4 + 1] * .59 + d[(y * 9 + i + 1) * 4 + 2] * .11; bits += a > b ? '1' : '0'; }
  return bits;
}
const hamm = (a, b) => { let n = 0; for (let i = 0; i < 64; i++) if (a[i] !== b[i]) n++; return n; };
const toBlob = (c, q = .82) => new Promise(r => c.toBlob(r, 'image/jpeg', q));

/* ---------- camera ---------- */
function openCamera(mode) {
  return new Promise(async resolve => {
    const shots = []; let card = false, stream = null;
    const ov = document.createElement('div'); ov.className = 'cam';
    ov.innerHTML = `<video autoplay playsinline muted></video><div class="guide" hidden></div>
    <div class="cbar"><button class="t" data-k="x">إلغاء</button><button class="t" data-k="m">${mode === 'search' ? '' : '🪪 بطاقة'}</button><button class="shut" data-k="s" aria-label="التقاط"></button><span id="cnt" style="min-width:44px;text-align:center">${mode === 'search' ? '' : '0'}</span><button class="t" data-k="d">${mode === 'search' ? '' : 'تم ✔'}</button></div>`;
    document.body.appendChild(ov);
    const v = ov.querySelector('video'), g = ov.querySelector('.guide');
    const stop = () => { if (stream) stream.getTracks().forEach(t => t.stop()); ov.remove(); };
    try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } }, audio: false }); v.srcObject = stream; }
    catch (e) { stop(); toast('الكاميرا مش متاحة: اسمح للتطبيق بالكاميرا من إعدادات Chrome للموقع ده'); return resolve(null); }
    ov.onclick = async e => {
      const k = e.target.dataset.k; if (!k) return;
      if (k === 'x') { stop(); resolve(null); }
      if (k === 'm') { card = !card; e.target.classList.toggle('on', card); g.hidden = !card; }
      if (k === 'd') { stop(); resolve(shots.length ? { shots, card } : null); }
      if (k === 's') {
        if (!v.videoWidth) return;
        const sc = Math.min(1, 1800 / Math.max(v.videoWidth, v.videoHeight));
        const c = document.createElement('canvas'); c.width = Math.round(v.videoWidth * sc); c.height = Math.round(v.videoHeight * sc);
        c.getContext('2d').drawImage(v, 0, 0, c.width, c.height);
        const blob = await toBlob(c); const th = document.createElement('canvas'); const ts = 260 / Math.max(c.width, c.height); th.width = Math.round(c.width * ts); th.height = Math.round(c.height * ts);
        th.getContext('2d').drawImage(c, 0, 0, th.width, th.height);
        shots.push({ buf: await blob.arrayBuffer(), w: c.width, h: c.height, hash: dHash(c, c.width, c.height), thumb: th.toDataURL('image/jpeg', .6) });
        if (navigator.vibrate) navigator.vibrate(30);
        if (mode === 'search') { stop(); resolve({ shots, card }); } else ov.querySelector('#cnt').textContent = shots.length;
      }
    };
  });
}

/* ---------- document scan (edge crop + lighting enhance) ---------- */
function scanGray(img, mw) {
  const sc = Math.min(1, mw / Math.max(img.width, img.height));
  const w = Math.max(8, Math.round(img.width * sc)), h = Math.max(8, Math.round(img.height * sc));
  const c = document.createElement('canvas'); c.width = w; c.height = h;
  c.getContext('2d').drawImage(img, 0, 0, w, h);
  const d = c.getContext('2d').getImageData(0, 0, w, h).data, g = new Float32Array(w * h);
  for (let i = 0; i < w * h; i++) g[i] = d[i * 4] * .3 + d[i * 4 + 1] * .59 + d[i * 4 + 2] * .11;
  return { g, w, h };
}
function boxBlur(g, w, h, r) {
  const t = new Float32Array(w * h), o = new Float32Array(w * h);
  for (let y = 0; y < h; y++) {
    const row = y * w; let s = 0;
    for (let x = -r; x <= r; x++) s += g[row + Math.min(w - 1, Math.max(0, x))];
    for (let x = 0; x < w; x++) { t[row + x] = s / (2 * r + 1); s += g[row + Math.min(w - 1, x + r + 1)] - g[row + Math.max(0, x - r)]; }
  }
  for (let x = 0; x < w; x++) {
    let s = 0;
    for (let y = -r; y <= r; y++) s += t[Math.min(h - 1, Math.max(0, y)) * w + x];
    for (let y = 0; y < h; y++) { o[y * w + x] = s / (2 * r + 1); s += t[Math.min(h - 1, y + r + 1) * w + x] - t[Math.max(0, y - r) * w + x]; }
  }
  return o;
}
function otsu(g) {
  const hist = new Array(256).fill(0);
  for (let i = 0; i < g.length; i++) hist[Math.max(0, Math.min(255, g[i] | 0))]++;
  let sum = 0; for (let i = 0; i < 256; i++) sum += i * hist[i];
  let sB = 0, wB = 0, best = 0, thr = 127; const tot = g.length;
  for (let i = 0; i < 256; i++) {
    wB += hist[i]; if (!wB) continue; const wF = tot - wB; if (!wF) break;
    sB += i * hist[i]; const mB = sB / wB, mF = (sum - sB) / wF, v = wB * wF * (mB - mF) * (mB - mF);
    if (v > best) { best = v; thr = i; }
  }
  return thr;
}
function quadOK(p) {
  let s = 0;
  for (let i = 0; i < 4; i++) {
    const a = p[i], b = p[(i + 1) % 4], c = p[(i + 2) % 4];
    const cr = (b[0] - a[0]) * (c[1] - b[1]) - (b[1] - a[1]) * (c[0] - b[0]);
    if (Math.abs(cr) < 1e-6) return false;
    const sg = cr > 0 ? 1 : -1;
    if (s && sg !== s) return false; s = sg;
  }
  return true;
}
function scanDetect(img) {
  const r = scanGray(img, 420), w = r.w, h = r.h;
  const b = boxBlur(r.g, w, h, 3);
  const t = otsu(b);
  const mask = new Uint8Array(w * h); let cnt = 0;
  for (let i = 0; i < w * h; i++) if (b[i] > t) { mask[i] = 1; cnt++; }
  const ratio = cnt / (w * h);
  if (ratio < 0.12 || ratio > 0.96) return null;
  const lab = new Int32Array(w * h).fill(-1), stack = [];
  let bestSz = 0, bestId = -1, id = 0;
  for (let s = 0; s < w * h; s++) {
    if (!mask[s] || lab[s] >= 0) continue;
    let sz = 0; stack.length = 0; stack.push(s); lab[s] = id;
    while (stack.length) {
      const p = stack.pop(); sz++; const x = p % w, y = (p / w) | 0;
      if (x > 0 && mask[p - 1] && lab[p - 1] < 0) { lab[p - 1] = id; stack.push(p - 1); }
      if (x < w - 1 && mask[p + 1] && lab[p + 1] < 0) { lab[p + 1] = id; stack.push(p + 1); }
      if (y > 0 && mask[p - w] && lab[p - w] < 0) { lab[p - w] = id; stack.push(p - w); }
      if (y < h - 1 && mask[p + w] && lab[p + w] < 0) { lab[p + w] = id; stack.push(p + w); }
    }
    if (sz > bestSz) { bestSz = sz; bestId = id; } id++;
  }
  if (bestSz / (w * h) < 0.12) return null;
  let tl, tr, br, bl, s1 = 1e18, s2 = -1e18, d1 = 1e18, d2 = -1e18;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    if (lab[y * w + x] !== bestId) continue;
    const a = x + y, dd = x - y;
    if (a < s1) { s1 = a; tl = [x, y]; } if (a > s2) { s2 = a; br = [x, y]; }
    if (dd < d1) { d1 = dd; bl = [x, y]; } if (dd > d2) { d2 = dd; tr = [x, y]; }
  }
  const diag = Math.hypot(w, h), pts = [tl, tr, br, bl];
  for (let i = 0; i < 4; i++) for (let j = i + 1; j < 4; j++)
    if (Math.hypot(pts[i][0] - pts[j][0], pts[i][1] - pts[j][1]) < diag * 0.04) return null;
  if (!quadOK(pts)) return null;
  const k = img.width / w;
  return pts.map(p => [p[0] * k, p[1] * k]);
}
function homography(dst, src) {
  const A = [], B = [];
  for (let i = 0; i < 4; i++) {
    const u = dst[i][0], v = dst[i][1], x = src[i][0], y = src[i][1];
    A.push([u, v, 1, 0, 0, 0, -u * x, -v * x]); B.push(x);
    A.push([0, 0, 0, u, v, 1, -u * y, -v * y]); B.push(y);
  }
  const n = 8;
  for (let c = 0; c < n; c++) {
    let p = c;
    for (let r2 = c + 1; r2 < n; r2++) if (Math.abs(A[r2][c]) > Math.abs(A[p][c])) p = r2;
    const ta = A[c]; A[c] = A[p]; A[p] = ta; const tb = B[c]; B[c] = B[p]; B[p] = tb;
    if (!A[c][c]) return null;
    for (let r2 = 0; r2 < n; r2++) {
      if (r2 === c) continue;
      const f = A[r2][c] / A[c][c];
      for (let k = c; k < n; k++) A[r2][k] -= f * A[c][k];
      B[r2] -= f * B[c];
    }
  }
  return B.map((b2, i) => b2 / A[i][i]);
}
function scanWarp(img, quad, maxDim) {
  const tl = quad[0], tr = quad[1], br = quad[2], bl = quad[3];
  const wTop = Math.hypot(tr[0] - tl[0], tr[1] - tl[1]), wBot = Math.hypot(br[0] - bl[0], br[1] - bl[1]);
  const hL = Math.hypot(bl[0] - tl[0], bl[1] - tl[1]), hR = Math.hypot(br[0] - tr[0], br[1] - tr[1]);
  let W = Math.round(Math.max(wTop, wBot)), H = Math.round(Math.max(hL, hR));
  if (W < 200 || H < 200) return null;
  const sc = Math.min(1, maxDim / Math.max(W, H)); W = Math.round(W * sc); H = Math.round(H * sc);
  const H8 = homography([[0, 0], [W, 0], [W, H], [0, H]], [tl, tr, br, bl]);
  if (!H8) return null;
  const scv = document.createElement('canvas'); scv.width = img.width; scv.height = img.height;
  const sx = scv.getContext('2d', { willReadFrequently: true }); sx.drawImage(img, 0, 0);
  const sd = sx.getImageData(0, 0, img.width, img.height).data, iw = img.width, ih = img.height;
  const oc = document.createElement('canvas'); oc.width = W; oc.height = H;
  const ox = oc.getContext('2d'); const od = ox.createImageData(W, H), o = od.data;
  const a = H8[0], b = H8[1], c = H8[2], d = H8[3], e = H8[4], f = H8[5], g2 = H8[6], h2 = H8[7];
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const den = g2 * x + h2 * y + 1; if (!den) continue;
    const fx = (a * x + b * y + c) / den, fy = (d * x + e * y + f) / den;
    const x0 = Math.floor(fx), y0 = Math.floor(fy), dx = fx - x0, dy = fy - y0;
    const xa = Math.min(iw - 1, Math.max(0, x0)), xb = Math.min(iw - 1, Math.max(0, x0 + 1));
    const ya = Math.min(ih - 1, Math.max(0, y0)), yb = Math.min(ih - 1, Math.max(0, y0 + 1));
    const o4 = (y * W + x) * 4;
    for (let ch = 0; ch < 3; ch++) {
      const i00 = (ya * iw + xa) * 4 + ch, i10 = (ya * iw + xb) * 4 + ch, i01 = (yb * iw + xa) * 4 + ch, i11 = (yb * iw + xb) * 4 + ch;
      o[o4 + ch] = sd[i00] * (1 - dx) * (1 - dy) + sd[i10] * dx * (1 - dy) + sd[i01] * (1 - dx) * dy + sd[i11] * dx * dy;
    }
    o[o4 + 3] = 255;
  }
  ox.putImageData(od, 0, 0);
  return oc;
}
function illuMap(cnv) {
  const w = cnv.width, h = cnv.height;
  const gw = Math.max(4, Math.round(w / 14)), gh = Math.max(4, Math.round(h / 14));
  const t = document.createElement('canvas'); t.width = gw; t.height = gh;
  const x = t.getContext('2d');
  try { x.filter = 'grayscale(1) blur(2px)'; } catch (e) { }
  x.drawImage(cnv, 0, 0, gw, gh);
  const d = x.getImageData(0, 0, gw, gh).data, m = new Float32Array(gw * gh);
  for (let i = 0; i < gw * gh; i++) m[i] = d[i * 4] * .3 + d[i * 4 + 1] * .59 + d[i * 4 + 2] * .11;
  return { m, gw, gh };
}
function mapAt(M, fx, fy) {
  const gx = Math.max(0, Math.min(M.gw - 1, fx * (M.gw - 1))), gy = Math.max(0, Math.min(M.gh - 1, fy * (M.gh - 1)));
  const x0 = Math.floor(gx), y0 = Math.floor(gy), dx = gx - x0, dy = gy - y0;
  const x1 = Math.min(M.gw - 1, x0 + 1), y1 = Math.min(M.gh - 1, y0 + 1), m = M.m;
  return m[y0 * M.gw + x0] * (1 - dx) * (1 - dy) + m[y0 * M.gw + x1] * dx * (1 - dy) + m[y1 * M.gw + x0] * (1 - dx) * dy + m[y1 * M.gw + x1] * dx * dy;
}
function scanEnhance(cnv, mode) {
  const w = cnv.width, h = cnv.height, x = cnv.getContext('2d');
  const id = x.getImageData(0, 0, w, h), d = id.data, n = w * h;
  const M = illuMap(cnv);
  const g = new Float32Array(n);
  for (let i = 0; i < n; i++) g[i] = d[i * 4] * .3 + d[i * 4 + 1] * .59 + d[i * 4 + 2] * .11;
  const TARGET = 205;
  if (mode === 'bw') {
    const gn = new Float32Array(n);
    for (let i = 0; i < n; i++) { const px = i % w, py = (i / w) | 0; gn[i] = g[i] * TARGET / Math.max(24, mapAt(M, px / Math.max(1, w - 1), py / Math.max(1, h - 1))); }
    const t = Math.max(110, Math.min(190, otsu(gn)));
    for (let i = 0; i < n; i++) { const v = gn[i] > t ? 255 : 0, o = i * 4; d[o] = d[o + 1] = d[o + 2] = v; }
  } else {
    for (let i = 0; i < n; i++) {
      const px = i % w, py = (i / w) | 0;
      const f = TARGET / Math.max(24, mapAt(M, px / Math.max(1, w - 1), py / Math.max(1, h - 1))), o = i * 4;
      d[o] = Math.min(255, d[o] * f); d[o + 1] = Math.min(255, d[o + 1] * f); d[o + 2] = Math.min(255, d[o + 2] * f);
    }
    const hist = new Array(256).fill(0);
    for (let i = 0; i < n; i++) { const o = i * 4; hist[Math.max(0, Math.min(255, (d[o] * .3 + d[o + 1] * .59 + d[o + 2] * .11) | 0))]++; }
    let lo = 0, hi = 255, acc = 0;
    for (let i = 0; i < 256; i++) { acc += hist[i]; if (acc >= n * .02) { lo = i; break; } }
    acc = 0;
    for (let i = 255; i >= 0; i--) { acc += hist[i]; if (acc >= n * .02) { hi = i; break; } }
    if (hi > lo + 20) { const k = 255 / (hi - lo); for (let i = 0; i < n; i++) { const o = i * 4; for (let ch = 0; ch < 3; ch++) d[o + ch] = Math.max(0, Math.min(255, (d[o + ch] - lo) * k)); } }
  }
  x.putImageData(id, 0, 0);
  return cnv;
}
async function scanShot(shot, mode) {
  const img = await loadImg(new Blob([shot.buf], { type: 'image/jpeg' }));
  let c, cropped = null;
  if (mode === 'orig') {
    c = document.createElement('canvas'); c.width = img.width; c.height = img.height;
    c.getContext('2d').drawImage(img, 0, 0);
  } else {
    cropped = false;
    let qd = null;
    try { qd = scanDetect(img); } catch (e) { console.warn('scanDetect', e); }
    if (qd) {
      let area = 0; for (let i = 0; i < 4; i++) { const a2 = qd[i], b2 = qd[(i + 1) % 4]; area += a2[0] * b2[1] - b2[0] * a2[1]; }
      if (Math.abs(area) / 2 < img.width * img.height * 0.93) { const w2 = scanWarp(img, qd, 1800); if (w2) { c = w2; cropped = true; } }
    }
    if (!cropped) { c = document.createElement('canvas'); c.width = img.width; c.height = img.height; c.getContext('2d').drawImage(img, 0, 0); }
    scanEnhance(c, mode === 'bw' ? 'bw' : 'color');
  }
  const blob = await toBlob(c, .85);
  const th = document.createElement('canvas'); const ts = 260 / Math.max(c.width, c.height);
  th.width = Math.max(1, Math.round(c.width * ts)); th.height = Math.max(1, Math.round(c.height * ts));
  th.getContext('2d').drawImage(c, 0, 0, th.width, th.height);
  return { buf: await blob.arrayBuffer(), w: c.width, h: c.height, hash: dHash(c, c.width, c.height), thumb: th.toDataURL('image/jpeg', .6), cropped };
}
function scanSheet(res) {
  const n = res.shots.length;
  const st = res.shots.map(s => ({ shot: s, mode: res.card ? 'orig' : 'color', proc: {}, url: URL.createObjectURL(new Blob([s.buf], { type: 'image/jpeg' })) }));
  let cur = 0, busy = false;
  const sh = sheet(`<h2>📄 تحسين المسح</h2>
  <div style="text-align:center;background:#334155;border-radius:10px;padding:6px"><img id="sp" style="max-height:44vh;max-width:100%;border-radius:8px" alt=""></div>
  ${n > 1 ? '<div class="row" style="justify-content:center;margin-top:6px"><button class="btn sec" id="pv">‹ السابقة</button><span id="pg" class="muted" style="align-self:center"></span><button class="btn sec" id="nx">التالية ›</button></div>' : ''}
  <div class="row" id="mm" style="justify-content:center;gap:6px;margin-top:8px;flex-wrap:wrap">
    <button class="btn sec" data-m="orig">الأصلية</button><button class="btn sec" data-m="color">✨ قص وتحسين</button><button class="btn sec" data-m="bw">⬛ أبيض وأسود</button>
  </div>
  <p id="ss" class="muted" style="text-align:center;min-height:20px"></p>
  <button class="btn block" id="ok">✔ احفظ وكمّل</button>
  <button class="btn sec block" id="cc">إلغاء</button>`, 'full');
  const q = s => sh.querySelector(s), img = q('#sp');
  const cleanup = () => { st.forEach(s => { URL.revokeObjectURL(s.url); Object.values(s.proc).forEach(p => { if (p.url) URL.revokeObjectURL(p.url); }); }); };
  const show = async () => {
    const s = st[cur];
    q('#mm').querySelectorAll('button').forEach(b => { const on = b.dataset.m === s.mode; b.style.outline = on ? '3px solid #0f3d3e' : 'none'; b.style.background = on ? '#dcebe8' : ''; });
    if (q('#pg')) q('#pg').textContent = (cur + 1) + ' / ' + n;
    let item = s.proc[s.mode];
    if (!item) {
      if (s.mode === 'orig') { item = s.proc.orig = { shot: s.shot, url: s.url, cropped: null }; }
      else {
        if (busy) return; busy = true;
        q('#ss').textContent = 'جاري التحسين…';
        try { const r2 = await scanShot(s.shot, s.mode); item = s.proc[s.mode] = { shot: r2, url: URL.createObjectURL(new Blob([r2.buf], { type: 'image/jpeg' })), cropped: r2.cropped }; }
        catch (e) { console.warn('scan', e); q('#ss').textContent = '⚠️ التحسين ما اشتغلش، الصورة الأصلية زي ما هي'; s.mode = 'orig'; busy = false; show(); return; }
        busy = false;
      }
    }
    img.src = item.url;
    q('#ss').textContent = s.mode === 'orig' ? 'الصورة زي ما اتصورت' : (item.cropped === false ? 'مش واضحة حواف الورقة، فظبطت الإضاءة بس' : '✂️ اتقصت الحواف واتظبطت الإضاءة');
  };
  q('#mm').onclick = e => { const m = e.target.dataset && e.target.dataset.m; if (!m) return; st[cur].mode = m; show(); };
  if (q('#pv')) q('#pv').onclick = () => { cur = (cur - 1 + n) % n; show(); };
  if (q('#nx')) q('#nx').onclick = () => { cur = (cur + 1) % n; show(); };
  q('#cc').onclick = () => { cleanup(); closeSheet(q('#cc')); };
  q('#ok').onclick = () => {
    const shots = st.map(s => (s.proc[s.mode] ? s.proc[s.mode].shot : s.shot));
    cleanup(); closeSheet(q('#ok'));
    saveShots({ shots, card: res.card });
  };
  show();
}

/* ---------- OCR ---------- */
const OCR = { worker: null, q: [], busy: false, loading: false };
/* wake lock + paused banner: web apps cannot read in the background, so keep the screen on while work is pending and say so */
let WL = null;
async function syncWake() {
  const pend = KEY && S.docs.some(d => !d.ocrDone && !d.ocrFail);
  const active = !document.hidden && (OCR.busy || OCR.pause || pend);
  try {
    if (active && !WL && navigator.wakeLock) { WL = await navigator.wakeLock.request('screen'); WL.addEventListener('release', () => { WL = null; }); }
    else if (!active && WL) { await WL.release(); WL = null; }
  } catch (e) { WL = null; }
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) { syncWake(); kickOCR(); } });
function ocrBanner() {
  let b = document.getElementById('ocrbn'); const n = KEY ? S.docs.filter(d => !d.ocrDone && !d.ocrFail).length : 0;
  if (!b) { const t = document.getElementById('top'); if (!t) return; b = document.createElement('div'); b.id = 'ocrbn'; b.style.cssText = 'background:#fef3c7;color:#78350f;font-size:13px;padding:6px 12px;text-align:center'; t.after(b); }
  b.style.display = n ? '' : 'none';
  if (n) b.textContent = '⏳ باقي ' + n + ' ورقة تتقرا. القراءة بتشتغل والتطبيق مفتوح بس، ولو قفلته بتقف وتكمل لوحدها لما تفتحه تاني. سيب الشاشة مفتوحة.';
}
function ocrStatus() { const e = $('#ocrstat'); if (!e) { try { ocrBanner(); syncWake(); } catch (x) { } return; } const n = S.docs.filter(d => !d.ocrDone).length; e.textContent = OCR.busy ? '🔎 جاري قراءة النص… (' + n + ')' : (n ? '⏸ ' + n + ' ورقة مستنية القراءة' : '');  try { ocrBanner(); syncWake(); } catch (e) { } }
async function getWorker() {
  if (OCR.worker) return OCR.worker;
  OCR.worker = await Tesseract.createWorker('ara+eng', 1, { workerPath: BASE + 'worker.min.js', corePath: BASE.replace(/\/$/, ''), langPath: BASE.replace(/\/$/, ''), gzip: true, cacheMethod: 'none' });
  return OCR.worker;
}
async function ocrBuf(buf) {
  const img = await loadImg(new Blob([buf], { type: 'image/jpeg' }));
  const sc = Math.min(1, 1600 / Math.max(img.width, img.height)); const c = document.createElement('canvas'); c.width = Math.round(img.width * sc); c.height = Math.round(img.height * sc);
  const x = c.getContext('2d'); x.filter = 'grayscale(1) contrast(1.25)'; x.drawImage(img, 0, 0, c.width, c.height);
  const w = await getWorker(); const r = await w.recognize(c); return r.data.text || '';
}
async function kickOCR() {
  if (OCR.busy || OCR.pause || !KEY || document.hidden) return;
  const d = S.docs.find(x => !x.ocrDone && !x.ocrFail); if (!d) return ocrStatus();
  OCR.busy = true; ocrStatus();
  try {
    let text = '';
    for (const p of d.pages) { const b = await getBlob(p.bid); if (b) text += '\n' + await ocrBuf(b); }
    d.ocr = text.trim(); d.ocrDone = true;
    if (!d.manual) { const f = classify(d.ocr + ' ' + (d.title || ''), d.card); applyClientTarget(d, f); }
    await saveRec('d', d);
  } catch (e) { console.warn('ocr', e); d.ocrFail = (d.ocrFail || 0) + 1; if (d.ocrFail >= 1) { try { await saveRec('d', d); } catch (_) { } } toast('تعذر قراءة النص (محتاج نت أول مرة لتحميل ملفات القراءة)'); OCR.worker = null; }
  OCR.busy = false; ocrStatus(); if (view.n === 'home' || view.n === 'folder') render(); if (d.ocrDone) setTimeout(kickOCR, 200); else if (S.docs.some(x => !x.ocrDone && !x.ocrFail)) setTimeout(kickOCR, 500);
}

/* ---------- save captured docs ---------- */
async function saveShots(res) {
  const id = uid('d'); const pages = [];
  for (let i = 0; i < res.shots.length; i++) { const s = res.shots[i]; await putBlob(id + '_' + i, s.buf); pages.push({ bid: id + '_' + i, w: s.w, h: s.h, hash: s.hash }); }
  const now = new Date();
  const doc = { id, ts: Date.now(), title: (res.card ? 'بطاقة ' : 'ورقة ') + now.toLocaleDateString('ar-EG') + ' ' + now.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' }), folder: res.card ? 'f_ids' : 'f_oth', card: !!res.card, client: '', caseNo: '', pages, thumb: res.shots[0].thumb, ocr: '', ocrDone: false, auto: false, manual: false };
  S.docs.unshift(doc); await saveRec('d', doc); kickOCR(); render();
  const sh = sheet(`<h2>✅ اتحفظت (${pages.length} صفحة)</h2><p class="muted">القراءة والتصنيف التلقائي شغالين في الخلفية. تقدر تكمل بيانات الورقة دلوقتي أو بعدين.</p>
  <label>العميل</label><input id="c1" list="clients" value=""><label>رقم القضية</label><input id="c2" value="">
  <label>العنوان</label><input id="c3" value="${esc(doc.title)}"><label>المجلد</label><select id="c4"><option value="">تلقائي (حسب محتوى الورقة)</option>${S.folders.map(f => `<option value="${f.id}">${esc(f.name)}</option>`).join('')}</select>
  ${clientsList()}<button class="btn block" id="sv">حفظ</button><button class="btn sec block" id="sk">تخطي</button>`);
  sh.querySelector('#sk').onclick = () => closeSheet(sh.firstChild);
  sh.querySelector('#sv').onclick = async () => {
    doc.client = sh.querySelector('#c1').value.trim(); doc.caseNo = sh.querySelector('#c2').value.trim(); doc.title = sh.querySelector('#c3').value.trim() || doc.title;
    const f = sh.querySelector('#c4').value; if (f) { doc.folder = f; doc.manual = true; }
    await saveRec('d', doc); closeSheet(sh.firstChild); render(); toast('تم');
  };
}
const clientsList = () => '<datalist id="clients">' + [...new Set([...S.docs.map(d => d.client), ...S.sessions.map(s => s.client)].filter(Boolean))].map(c => `<option value="${esc(c)}">`).join('') + '</datalist>';


/* ---------- bulk import (user-picked photos) ---------- */
async function bulkImport(files, fid) {
  files = [...files].filter(f => /^image\//.test(f.type) || /\.(jpe?g|png|webp|heic)$/i.test(f.name));
  if (!files.length) return toast('مفيش صور في اللي اخترته');
  const sh = sheet(`<h2>📥 استيراد ${files.length} صورة</h2><div id="bp" style="height:10px;background:#dde;border-radius:6px;overflow:hidden"><div id="bpf" style="height:100%;width:0;background:#0f3d3e"></div></div><p id="bt" class="muted">جاري الحفظ…</p><p id="bo" class="muted"></p><div id="be" class="muted" style="max-height:120px;overflow:auto;font-size:13px"></div><button class="btn block" id="bx" disabled>تم</button>`, 'full');
  const q = x => sh.querySelector(x); q('#bx').onclick = () => { clearInterval(tm); closeSheet(q('#bx')); render(); };
  const ids = new Set(); let ok = 0, bad = 0;
  const tm = setInterval(() => { const left = S.docs.filter(d => ids.has(d.id) && !d.ocrDone && !d.ocrFail).length; const fail = S.docs.filter(d => ids.has(d.id) && d.ocrFail).length; if (q('#bo')) q('#bo').textContent = ok ? (left ? '🔎 القراءة والتصنيف: ' + (ok - left - fail) + ' من ' + ok : '✅ القراءة والتصنيف خلصوا' + (fail ? ' (' + fail + ' ما اتقرتش)' : '')) : ''; }, 700);
  for (let i = 0; i < files.length; i++) {
    const f = files[i]; let img = null, c = null, th = null;
    try {
      img = await loadImg(f);
      const sc = Math.min(1, 1800 / Math.max(img.width, img.height));
      c = document.createElement('canvas'); c.width = Math.max(1, Math.round(img.width * sc)); c.height = Math.max(1, Math.round(img.height * sc));
      c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
      const blob = await toBlob(c); if (!blob) throw new Error('blob');
      th = document.createElement('canvas'); const ts = 260 / Math.max(c.width, c.height); th.width = Math.max(1, Math.round(c.width * ts)); th.height = Math.max(1, Math.round(c.height * ts));
      th.getContext('2d').drawImage(c, 0, 0, th.width, th.height);
      const hash = dHash(c, c.width, c.height), thumb = th.toDataURL('image/jpeg', .6), w = c.width, h = c.height;
      const id = uid('d'); await putBlob(id + '_0', await blob.arrayBuffer());
      const when = f.lastModified ? new Date(f.lastModified) : new Date();
      const doc = { id, ts: Date.now() + i, title: 'صورة ' + when.toLocaleDateString('ar-EG') + ' ' + when.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' }), folder: fid || 'f_oth', card: false, client: '', caseNo: '', pages: [{ bid: id + '_0', w, h, hash }], thumb, ocr: '', ocrDone: false, auto: false, manual: !!fid };
      S.docs.unshift(doc); await saveRec('d', doc); ids.add(id); ok++; kickOCR();
    } catch (e) { bad++; console.warn('bulk', f.name, e); const li = document.createElement('div'); li.textContent = '⚠️ ما اتحفظتش: ' + f.name; q('#be') && q('#be').appendChild(li); }
    finally { if (c) { c.width = c.height = 0; } if (th) { th.width = th.height = 0; } img = c = th = null; }
    if (q('#bpf')) { q('#bpf').style.width = Math.round((i + 1) / files.length * 100) + '%'; q('#bt').textContent = 'اتحفظ ' + ok + ' من ' + files.length + (bad ? ' • فشل ' + bad : ''); }
    await new Promise(r => setTimeout(r, 30));
  }
  if (q('#bt')) { q('#bt').textContent = 'اتحفظ ' + ok + ' من ' + files.length + (bad ? ' • فشل ' + bad : '') + ' — الأوراق دلوقتي في المجلدات والتصنيف شغال'; q('#bx').disabled = false; }
  render();
  try { const g = await dupScan(); if (g.length && q('#bt')) { const b = document.createElement('button'); b.className = 'btn sec block'; b.textContent = '🔍 لقيت ' + g.length + ' مجموعة أوراق مكررة، راجعها'; b.onclick = () => { closeSheet(b); clearInterval(tm); dupSheet(); }; q('#bx').before(b); } } catch (e) { console.warn('dup', e); }
}
function pickBulk(d) { const fid = d && d.id; const i = document.createElement('input'); i.type = 'file'; i.multiple = true; i.accept = 'image/*'; i.onchange = () => { if (i.files && i.files.length) bulkImport(i.files, fid); }; i.click(); }

/* ---------- export (decrypt only at export time) ---------- */
const CRCT = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = u => { let c = 0xFFFFFFFF; for (let i = 0; i < u.length; i++) c = CRCT[(c ^ u[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
function makeZip(files) {
  const parts = [], cen = []; let off = 0;
  const u16 = n => [n & 255, (n >> 8) & 255], u32 = n => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255];
  for (const f of files) {
    const nm = enc.encode(f.name), crc = crc32(f.data), sz = f.data.length;
    parts.push(new Uint8Array([0x50, 0x4b, 3, 4, 20, 0, 0, 8, 0, 0, 0, 0, 0x21, 0, ...u32(crc), ...u32(sz), ...u32(sz), ...u16(nm.length), 0, 0]), nm, f.data);
    cen.push(new Uint8Array([0x50, 0x4b, 1, 2, 20, 0, 20, 0, 0, 8, 0, 0, 0, 0, 0x21, 0, ...u32(crc), ...u32(sz), ...u32(sz), ...u16(nm.length), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...u32(off)]), nm);
    off += 30 + nm.length + sz;
  }
  const cs = cen.reduce((a, b) => a + b.length, 0);
  return new Blob([...parts, ...cen, new Uint8Array([0x50, 0x4b, 5, 6, 0, 0, 0, 0, ...u16(files.length), ...u16(files.length), ...u32(cs), ...u32(off), 0, 0])], { type: 'application/zip' });
}
const safeName = s => (s || 'ورقة').replace(/[\\/:*?"<>|\n\r]/g, '_').trim().slice(0, 60) || 'ورقة';
function exportSheet(docs, title) {
  const sh = sheet(`<h2>📤 ${esc(title)}</h2><label>الشكل</label><select id="x1"><option value="img">الصور الأصلية (JPG)</option><option value="pdf">ملف PDF واحد</option></select>
  <div id="xl" style="max-height:34vh;overflow:auto;margin:8px 0">${docs.map(d => `<label style="display:flex;gap:8px;align-items:center;padding:4px 0"><input type="checkbox" style="width:auto" value="${d.id}" checked><span>${esc(d.title)} <small class="muted">(${d.pages.length} صفحة)</small></span></label>`).join('')}</div>
  <div class="row"><button class="btn sec" id="xall">تحديد الكل</button><button class="btn sec" id="xnone">إلغاء التحديد</button></div>
  <button class="btn block" id="x-share">📤 مشاركة / حفظ (قايمة أندرويد)</button><button class="btn sec block" id="x-dl">⬇️ تنزيل على الموبايل</button><div id="xs" class="muted"></div>
  <p class="muted">الملفات بتتفك تشفيرها لحظة التصدير بس، وبعد ما تخرج من التطبيق بتبقى ملفات عادية غير محمية. اختار مكان آمن.</p><button class="btn sec block" data-a="close">إغلاق</button>`);
  const q = i => sh.querySelector(i);
  q('#xall').onclick = () => sh.querySelectorAll('#xl input').forEach(i => i.checked = true); q('#xnone').onclick = () => sh.querySelectorAll('#xl input').forEach(i => i.checked = false);
  const build = async () => {
    const ds = [...sh.querySelectorAll('#xl input:checked')].map(i => S.docs.find(d => d.id === i.value)).filter(Boolean); if (!ds.length) { toast('اختار ورقة'); return null; }
    const out = [];
    if (q('#x1').value === 'pdf') { q('#xs').textContent = 'جاري تجهيز الـ PDF…'; const b = await makePDF(ds); out.push({ name: safeName(ds.length === 1 ? ds[0].title : title) + '.pdf', blob: b, type: 'application/pdf' }); }
    else { const used = {}; let k = 0; for (const d of ds) for (let i = 0; i < d.pages.length; i++) { q('#xs').textContent = 'جاري التجهيز ' + (++k); const b = await getBlob(d.pages[i].bid); if (!b) continue; let n = safeName(d.title) + (d.pages.length > 1 ? '_' + (i + 1) : ''); used[n] = (used[n] || 0) + 1; if (used[n] > 1) n += '_' + used[n]; out.push({ name: n + '.jpg', blob: new Blob([b], { type: 'image/jpeg' }), type: 'image/jpeg' }); } }
    q('#xs').textContent = ''; return out.length ? out : null;
  };
  const dl = async out => {
    if (out.length === 1) { download(out[0].blob, out[0].name); return toast('اتنزل في التنزيلات'); }
    const fs = []; for (const o of out) fs.push({ name: o.name, data: new Uint8Array(await o.blob.arrayBuffer()) });
    download(makeZip(fs), safeName(title) + '.zip'); toast('اتنزل ملف ZIP في التنزيلات');
  };
  q('#x-share').onclick = async () => {
    try {
      const out = await build(); if (!out) return; const files = out.map(o => new File([o.blob], o.name, { type: o.type }));
      if (navigator.canShare && navigator.canShare({ files })) { try { await navigator.share({ files, title: safeName(title) }); return; } catch (e) { if (e.name === 'AbortError') return; } }
      await dl(out); toast('المشاركة مش متاحة هنا، اتنزلت بدل كده');
    } catch (e) { console.warn(e); q('#xs').textContent = ''; toast('تعذر التصدير'); }
  };
  q('#x-dl').onclick = async () => { try { const out = await build(); if (out) await dl(out); } catch (e) { console.warn(e); q('#xs').textContent = ''; toast('تعذر التصدير'); } };
}

/* ---------- re-sort stored papers ---------- */
const lastResort = () => { try { return JSON.parse(localStorage.getItem('mk_lastresort') || 'null'); } catch (e) { return null; } };
function resortSheet() {
  const last = lastResort();
  const sh = sheet(`<h2>🔄 إعادة ترتيب الأوراق</h2><p class="muted">بيقرا الأوراق المحفوظة تاني ويحط كل ورقة في مجلدها (بطاقات، محاضر وجلسات، توكيلات، أحكام). اللي مش واضح بيفضل زي ما هو. أول مرة ممكن تاخد وقت لو الأوراق كتير، سيب التطبيق مفتوح.</p>
  <label style="display:flex;gap:8px;align-items:center"><input type="radio" name="rs" value="u" checked style="width:auto"> الأوراق اللي ما رتبتهاش بإيدي بس</label>
  <label style="display:flex;gap:8px;align-items:center"><input type="radio" name="rs" value="a" style="width:auto"> كل الأوراق (حتى اللي حطيتها بإيدي في مجلد)</label>
  <button class="btn block" id="rs-go">ابدأ</button><div id="rsp" class="muted" style="margin-top:8px"></div>
  ${last && last.moves && last.moves.length ? `<button class="btn sec block" id="rs-undo">↩️ تراجع عن آخر ترتيب (${last.moves.length} ورقة)</button>` : ''}<button class="btn sec block" data-a="close">إغلاق</button>`);
  const q = i => sh.querySelector(i);
  if (q('#rs-undo')) q('#rs-undo').onclick = async () => {
    const l = lastResort(); let n = 0; for (const m of l.moves) { const d = S.docs.find(x => x.id === m.id); if (!d) continue; d.folder = m.from; d.manual = m.fm; d.auto = m.fa; await saveRec('d', d); n++; }
    localStorage.removeItem('mk_lastresort'); render(); q('#rsp').textContent = 'رجّعت ' + n + ' ورقة مكانها'; q('#rs-undo').remove();
  };
  q('#rs-go').onclick = async () => {
    const all = sh.querySelector('input[name=rs]:checked').value === 'a'; q('#rs-go').disabled = true; q('#rsp').textContent = 'جاري التحضير…';
    const moves = []; let fail = 0, ocrN = 0, total = 0;
    try {
      OCR.pause = true;
      for (let i = 0; i < 300 && OCR.busy; i++) { if (i % 3 === 0) q('#rsp').textContent = 'بستنى القراءة الجارية تخلص وبعدين أبدأ… (' + Math.round(i * .3) + ' ث)'; await new Promise(r => setTimeout(r, 300)); }
      if (OCR.busy) throw new Error('القراءة الجارية واقفة، جرب تاني بعد دقيقة');
      OCR.busy = true;
      const ds = S.docs.filter(d => d.folder !== 'f_trash' && (all || !d.manual)); total = ds.length;
      if (!total) q('#rsp').textContent = 'مفيش أوراق تتفحص.';
      for (let i = 0; i < ds.length; i++) {
        const d = ds[i]; q('#rsp').textContent = 'جاري الترتيب ' + (i + 1) + ' من ' + total + (fail ? ' • تعذر ' + fail : '');
        try {
          if (!d.ocrDone || !d.ocr) { let t = ''; for (const p of d.pages) { const b = await getBlob(p.bid); if (b) t += '\n' + await ocrBuf(b); } d.ocr = t.trim(); d.ocrDone = true; d.ocrFail = 0; ocrN++; await saveRec('d', d); }
          const f = classify(d.ocr + ' ' + (d.title || ''), d.card);
          const prevF = d.folder, pm = !!d.manual, pa = !!d.auto; d.manual = false; const nf = applyClientTarget(d, f); if (nf !== prevF) { moves.push({ id: d.id, from: prevF, fm: pm, fa: pa, to: nf }); } else { d.manual = pm; d.auto = pa; } await saveRec('d', d);
        } catch (e) { console.warn('resort', e); fail++; OCR.worker = null; }
        await new Promise(r => setTimeout(r, 20));
      }
    } catch (e) { console.warn('resort', e); q('#rsp').innerHTML = '⚠️ ' + esc((e && e.message) || 'حصلت مشكلة') + (moves.length ? '<br>اللي اتنقل لحد دلوقتي (' + moves.length + ') اتحفظ.' : ''); }
    finally { OCR.busy = false; OCR.pause = false; ocrStatus(); }
    if (moves.length) localStorage.setItem('mk_lastresort', JSON.stringify({ at: Date.now(), moves }));
    const by = {}; moves.forEach(m => by[m.to] = (by[m.to] || 0) + 1);
    q('#rsp').innerHTML = `<b>خلص.</b> فُحصت ${total} ورقة، اتنقل ${moves.length}${ocrN ? '، اتقرا نصها ' + ocrN : ''}${fail ? '، تعذر ' + fail : ''}.<br>${Object.keys(by).map(k => esc(folderName(k)) + ': ' + by[k]).join('<br>')}${total - moves.length - fail ? '<br>فضلت زي ما هي (مش واضحة أو في مكانها الصح): ' + (total - moves.length - fail) : ''}`;
    render(); kickOCR();
    if (moves.length && !q('#rs-undo')) { const b = document.createElement('button'); b.className = 'btn sec block'; b.textContent = '↩️ تراجع عن الترتيب ده'; b.onclick = () => { closeSheet(b); resortSheet(); setTimeout(() => document.querySelector('#rs-undo') && document.querySelector('#rs-undo').click(), 50); }; q('#rsp').after(b); }
  };
}

/* ---------- move papers between folders ---------- */
function movePicker(ids, after) {
  const ds = ids.map(i => S.docs.find(d => d.id === i)).filter(Boolean); if (!ds.length) return toast('اختار ورقة');
  const sh = sheet(`<h2>📂 نقل ${ds.length} ${ds.length === 1 ? 'ورقة' : 'ورقة'} إلى…</h2><div id="mvl">${S.folders.map(f => `<button class="btn sec block" data-fid="${f.id}">${f.icon || '👤'} ${esc(f.name)}</button>`).join('')}</div><button class="btn block" id="mv-new">➕ مجلد جديد (وانقل ليه)</button><button class="btn sec block" data-a="close">إلغاء</button>`);
  const go = async fid => { for (const d of ds) { d.folder = fid; d.manual = true; d.auto = false; await saveRec('d', d); } closeSheet(sh.firstChild); if (after) after(); render(); toast('اتنقلت ' + ds.length + ' ورقة إلى «' + folderName(fid) + '»'); };
  sh.querySelectorAll('[data-fid]').forEach(b => b.onclick = () => go(b.dataset.fid));
  sh.querySelector('#mv-new').onclick = async () => { const n = prompt('اسم المجلد الجديد (مثلاً اسم العميل)'); if (!n || !n.trim()) return; const f = { id: uid('f_'), name: n.trim(), icon: '👤' }; S.folders.push(f); await saveRec('f', f); go(f.id); };
}
const selCard = d => `<button class="card doc" data-a="seltog" data-id="${d.id}" style="${view.sel.has(d.id) ? 'outline:3px solid #0f3d3e;background:#dff0ec' : ''}"><img src="${d.thumb}" alt=""><div>${view.sel.has(d.id) ? '✅' : '⬜'} ${esc(d.title)}<small>${isClientF(S.folders.find(x => x.id === d.folder)) && d.type && d.type !== 'f_oth' ? '🏷️ ' + esc(folderName(d.type)) : esc(d.client || folderName(d.folder))}</small></div></button>`;

/* ---------- duplicate finder (never deletes without asking) ---------- */
async function docSha(d) {
  if (d.sha) return d.sha; const p = d.pages[0]; const b = p && await getBlob(p.bid); if (!b) return '';
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', b)); let s = ''; for (let i = 0; i < 8; i++) s += h[i].toString(16).padStart(2, '0');
  d.sha = s; try { await saveRec('d', d); } catch (e) { } return s;
}
const tokSet = t => new Set(norm(t || '').split(/\s+/).filter(w => w.length > 2));
function jacc(a, b) { if (!a.size || !b.size) return 0; let i = 0; for (const x of a) if (b.has(x)) i++; return i / (a.size + b.size - i); }
async function dupScan(onProg) {
  const ds = S.docs.slice(); for (let i = 0; i < ds.length; i++) { if (onProg && i % 5 === 0) onProg(i, ds.length); await docSha(ds[i]); }
  const par = ds.map((_, i) => i), find = i => par[i] === i ? i : (par[i] = find(par[i])), uni = (a, b) => { par[find(a)] = find(b); };
  const kind = {}; const toks = ds.map(d => (d.ocr && d.ocr.length >= 60) ? tokSet(d.ocr) : null);
  for (let i = 0; i < ds.length; i++) for (let j = i + 1; j < ds.length; j++) {
    const a = ds[i], b = ds[j]; let k = null;
    if (a.sha && a.sha === b.sha) k = 'same';
    else if (a.pages[0] && b.pages[0] && a.pages[0].hash && b.pages[0].hash && hamm(a.pages[0].hash, b.pages[0].hash) <= 4) k = 'similar';
    else if (toks[i] && toks[j] && jacc(toks[i], toks[j]) >= .9) k = 'similar';
    if (k) { uni(i, j); const r = find(i); kind[r] = kind[r] === 'similar' || k === 'similar' ? 'similar' : 'same'; }
  }
  const groups = {}; ds.forEach((d, i) => { (groups[find(i)] = groups[find(i)] || []).push(d); });
  // recompute kind per final root: any non-same pair makes the group "similar"
  return Object.values(groups).filter(g => g.length > 1).map(g => {
    let same = true; for (let i = 0; i < g.length && same; i++) for (let j = i + 1; j < g.length; j++) if (!(g[i].sha && g[i].sha === g[j].sha)) { same = false; break; }
    const keep = g.slice().sort((a, b) => ((b.manual ? 4 : 0) + (b.client || b.caseNo ? 2 : 0) + (b.ocrDone ? 1 : 0)) - ((a.manual ? 4 : 0) + (a.client || a.caseNo ? 2 : 0) + (a.ocrDone ? 1 : 0)) || a.ts - b.ts)[0];
    return { docs: g.slice().sort((a, b) => a.ts - b.ts), same, keep: keep.id };
  }).sort((a, b) => (b.same - a.same));
}
async function dupSheet() {
  const sh = sheet('<h2>🔍 البحث عن أوراق مكررة</h2><p id="dp" class="muted">جاري الفحص…</p><div id="dg"></div>'); const q = i => sh.querySelector(i);
  let groups; try { groups = await dupScan((i, n) => { q('#dp').textContent = 'جاري الفحص ' + i + ' من ' + n; }); } catch (e) { console.warn(e); q('#dp').textContent = '⚠️ تعذر الفحص: ' + ((e && e.message) || ''); sh.firstChild.insertAdjacentHTML('beforeend', '<button class="btn sec block" data-a="close">إغلاق</button>'); return; }
  if (!groups.length) { q('#dp').textContent = '✅ مفيش أوراق مكررة.'; sh.firstChild.insertAdjacentHTML('beforeend', '<button class="btn sec block" data-a="close">إغلاق</button>'); return; }
  q('#dp').innerHTML = `لقيت <b>${groups.length}</b> مجموعة. الأوراق الزيادة متعلّم عليها مسبقًا، وانت اللي بتقرر. <b>مفيش حاجة بتتمسح غير لما تضغط "حذف المحدد" وتأكد.</b>`;
  q('#dg').innerHTML = groups.map((g, gi) => `<div class="card" style="margin:8px 0" data-g="${gi}"><div class="badge" style="display:inline-block;margin-bottom:6px">${g.same ? 'نفس الصورة بالظبط' : 'متشابهة'}</div><div style="display:flex;gap:8px;overflow-x:auto">${g.docs.map(d => `<label style="flex:0 0 120px;font-size:12px"><img src="${d.thumb}" style="width:120px;height:120px;object-fit:cover;border-radius:8px;display:block"><input type="checkbox" style="width:auto" value="${d.id}" ${d.id === g.keep ? '' : 'checked'}> ${d.id === g.keep ? 'هتفضل' : 'حذف'}<br>${esc(d.title)}<br><small class="muted">${esc(folderName(d.folder))}</small></label>`).join('')}</div></div>`).join('') +
    '<button class="btn red block" id="dd">🗑️ حذف المحدد</button><button class="btn sec block" data-a="close">إغلاق (من غير حذف)</button>';
  const upd = () => { const n = sh.querySelectorAll('#dg input:checked').length; q('#dd').textContent = '🗑️ حذف المحدد (' + n + ')'; q('#dd').disabled = !n; };
  sh.querySelectorAll('#dg input').forEach(i => i.onchange = upd); upd();
  q('#dd').onclick = async () => {
    for (const c of sh.querySelectorAll('[data-g]')) { const all = c.querySelectorAll('input'), sel = c.querySelectorAll('input:checked'); if (all.length === sel.length) return toast('سيب نسخة واحدة على الأقل من كل مجموعة'); }
    const ids = [...sh.querySelectorAll('#dg input:checked')].map(i => i.value); if (!ids.length) return;
    if (!confirm('هتحذف ' + ids.length + ' ورقة نهائيًا. تأكيد؟')) return;
    let n = 0; for (const id of ids) { const d = S.docs.find(x => x.id === id); if (!d) continue; for (const p of d.pages) await delBlob(p.bid); await delRec(d.id); S.docs = S.docs.filter(x => x !== d); n++; }
    closeSheet(q('#dd')); render(); toast('اتحذفت ' + n + ' ورقة مكررة');
  };
}

/* ---------- views ---------- */
function render() {
  document.querySelectorAll('#nav button').forEach(b => b.classList.toggle('on', b.dataset.v === (view.n === 'folder' ? 'home' : view.n)));
  $('#fab').style.display = ['home', 'folder'].includes(view.n) && !view.sel ? '' : 'none';
  const m = $('#main'); $('#ttl').textContent = 'مكتبي';
  ({ home: vHome, all: vAll, folder: vFolder, search: vSearch, agenda: vAgenda, more: vMore }[view.n] || vHome)(m);
  ocrStatus();
}
function upcomingBanner() {
  const items = S.sessions.filter(s => { const d = dayDiff(s.date); return d === 0 || d === 1; }).sort((a, b) => (a.date + a.time).localeCompare(b.date + b.time));
  return items.map(s => `<div class="banner ${dayDiff(s.date) === 0 ? 'red' : ''}">${dayDiff(s.date) === 0 ? '🔴 النهارده' : '🟠 بكرة'}: <b>${esc(s.title)}</b> ${fmtT(s.time)} ${s.court ? '– ' + esc(s.court) : ''} ${s.caseNo ? '(قضية ' + esc(s.caseNo) + ')' : ''}</div>`).join('');
}
async function backupBanner() {
  const lb = await getMeta('lastBackup'); const last = lb ? (lb.v.v || lb.v.since || 0) : 0; const el = $('#bb');
  if (el && S.docs.length && Date.now() - last > 14 * 864e5) el.innerHTML = '<div class="banner">💾 مفيش نسخة احتياطية حديثة. لو الموبايل ضاع أو اتمسح Chrome، الأوراق بتضيع. اعمل نسخة من "المزيد".</div>';
}
function vHome(m) {
  const cnt = id => S.docs.filter(d => d.folder === id).length;
  const order = [...S.folders.filter(f => f.builtin && !f.trash), ...S.folders.filter(f => !f.builtin), ...S.folders.filter(f => f.trash)];
  m.innerHTML = `<div id="bb"></div>${upcomingBanner()}<div class="grid">${order.map(f => `<button class="card fold" data-a="folder" data-id="${f.id}"><span style="font-size:26px">${f.icon || '👤'}</span><b>${esc(f.name)}</b><small>${cnt(f.id)} ورقة</small></button>`).join('')}
  <button class="card fold" data-a="newfolder" style="background:#e1ecea"><span style="font-size:26px">➕</span><b>مجلد جديد</b><small>اسم عميل + أسماء بديلة</small></button></div>${suggDocs().length ? `<button class="btn block" data-a="sugg" style="background:#b45309">💡 ${suggDocs().length} ورقة مقترحة لعملاء، راجعها</button>` : ''}
  <button class="btn sec block" data-a="bulk">🖼️ استيراد صور من المعرض (اختار كذا صورة)</button><button class="btn sec block" data-a="resort">🔄 إعادة ترتيب الأوراق المحفوظة</button><div class="row" style="margin-top:10px"><h3 style="margin:0;flex:1">آخر الأوراق</h3><button class="btn sec" data-a="allview" data-flt="">📋 كل الأوراق وتحديد</button></div>${S.docs.length ? `<div class="grid">${S.docs.slice(0, 8).map(docCard).join('')}</div>` : '<p class="muted">لسه مفيش أوراق. اضغط 📷 لتصوير أول ورقة.</p>'}`;
  backupBanner();
}
const docCard = d => `<button class="card doc" data-a="doc" data-id="${d.id}"><img src="${d.thumb}" alt=""><div>${esc(d.title)}${d.auto ? ' <span class="badge">تلقائي</span>' : ''}<small>${isClientF(S.folders.find(x => x.id === d.folder)) && d.type && d.type !== 'f_oth' ? '🏷️ ' + esc(folderName(d.type)) : esc(d.client || folderName(d.folder))}${d.caseNo ? ' • ' + esc(d.caseNo) : ''}</small></div></button>`;
function vAll(m) {
  const flt = view.flt || ''; const lim = view.lim || 120;
  const all = S.docs.filter(d => d.folder !== 'f_trash' && (!flt || d.folder === flt));
  const ds = all.slice(0, lim);
  m.innerHTML = `<div class="row"><button class="btn sec" data-a="nav" data-v="home">← رجوع</button><h3 style="margin:0;flex:1">كل الأوراق (${all.length})</h3>${all.length && !view.sel ? '<button class="btn sec" data-a="selstart">☑️ تحديد</button>' : ''}</div>
  <div class="row" style="margin:6px 0"><button class="btn ${flt ? 'sec' : ''}" data-a="allview" data-flt="">الكل</button><button class="btn ${flt === 'f_oth' ? '' : 'sec'}" data-a="allview" data-flt="f_oth">غير مصنف</button></div>
  ${view.sel ? `<div class="muted" style="margin:6px 0">اضغط على الأوراق لتحديدها (${view.sel.size} محددة)</div>` : ''}${ds.length ? `<div class="grid">${ds.map(view.sel ? selCard : docCard).join('')}</div>` : '<p class="muted">مفيش أوراق.</p>'}${all.length > lim ? '<button class="btn sec block" data-a="allmore">عرض أكتر</button>' : ''}${view.sel ? `<div style="height:70px"></div><div style="position:fixed;left:0;right:0;bottom:62px;background:#fff;padding:8px;display:flex;gap:6px;z-index:9;box-shadow:0 -2px 8px #0003"><button class="btn" data-a="selmove" style="flex:2">📂 نقل (${view.sel.size})</button><button class="btn sec" data-a="selhide" style="color:#b91c1c">🗑️ حذف</button><button class="btn sec" data-a="selall">الكل</button><button class="btn sec" data-a="selcancel">إلغاء</button></div>` : ''}`;
}
function vFolder(m) {
  const f = S.folders.find(x => x.id === view.id); if (!f) { view = { n: 'home' }; return render(); }
  const ds = S.docs.filter(d => d.folder === f.id);
  m.innerHTML = `<div class="row"><button class="btn sec" data-a="nav" data-v="home">← رجوع</button><h3 style="margin:0;flex:1">${esc(f.name)}</h3><button class="btn" data-a="bulk" data-id="${f.id}" aria-label="إضافة صور من المعرض">➕ صور</button>${ds.length && !view.sel ? `<button class="btn sec" data-a="selstart" data-id="${f.id}">☑️ تحديد</button>` : ''}${ds.length ? `<button class="btn sec" data-a="expfolder" data-id="${f.id}" aria-label="تصدير">📤</button>` : ''}${f.builtin ? '' : `<button class="btn sec" data-a="renfolder" data-id="${f.id}">✏️</button>`}</div>
  ${view.sel ? `<div class="muted" style="margin:6px 0">اضغط على الأوراق لتحديدها (${view.sel.size} محددة)</div>` : ''}${ds.length ? `<div class="grid">${ds.map(view.sel ? selCard : docCard).join('')}</div>` : '<p class="muted">المجلد فاضي.</p>'}${view.sel ? `<div style="height:70px"></div><div style="position:fixed;left:0;right:0;bottom:62px;background:#fff;padding:8px;display:flex;gap:6px;z-index:9;box-shadow:0 -2px 8px #0003"><button class="btn" data-a="selmove" style="flex:2">📂 نقل (${view.sel.size})</button><button class="btn sec" data-a="selhide" style="color:#b91c1c">${view.id === 'f_trash' ? '🗑️ حذف نهائي' : '🗑️ حذف'}</button><button class="btn sec" data-a="selall">الكل</button><button class="btn sec" data-a="selcancel">إلغاء</button></div>` : ''}
  ${f.trash && ds.length ? `<button class="btn block" data-a="restoreall">↩️ استرجاع الكل</button><button class="btn red block" data-a="emptytrash">🗑️ إفراغ المحذوفات نهائيًا</button>` : ''}${isClientF(f) ? `<button class="btn sec block" data-a="clientedit" data-id="${f.id}">✏️ تعديل الاسم والأسماء البديلة</button>` : ''}${f.builtin ? '' : `<button class="btn red block" data-a="delfolder" data-id="${f.id}">حذف المجلد (الأوراق بترجع "غير مصنف")</button>`}`;
}

/* search */
function snippet(text, words) {
  const n = norm(text); let i = -1; for (const w of words) { i = n.indexOf(w); if (i >= 0) break; }
  if (i < 0) return ''; const raw = text.replace(/\s+/g, ' '); const s = Math.max(0, i - 25); return '…' + raw.slice(s, s + 90) + '…';
}
function vSearch(m) {
  m.innerHTML = `<div class="row"><input id="q" placeholder="ابحث باسم عميل، رقم قضية، كلمة داخل الورقة…" value="${esc(view.q || '')}" style="margin:0"><button class="btn" data-a="mic" title="بحث بالصوت">🎤</button><button class="btn sec" data-a="imgsearch" title="بحث بالصورة">📷</button></div>
  <p class="muted">🎤 الصوت محتاج نت (Chrome بيبعت الصوت لجوجل للتحويل لنص). 📷 بالصورة: صوّر ورقة والتطبيق يدور على الورقة الشبيهة ليها أو اللي فيها نفس الكلام.</p><div id="res"></div>`;
  const q = $('#q'); q.oninput = () => { view.q = q.value; doSearch(); }; doSearch();
}
function doSearch() {
  const r = $('#res'); if (!r) return; const words = norm(view.q || '').split(' ').filter(Boolean);
  if (view.imgRes) { r.innerHTML = '<h3>نتايج البحث بالصورة</h3>' + (view.imgRes.length ? view.imgRes.map(x => resItem(x.d, '', x.note)).join('') : '<p class="muted">مفيش ورقة شبيهة. (لو الصورة مش واضحة جرب تصوّر أقرب.)</p>') + '<button class="btn sec block" data-a="clearimg">مسح نتايج الصورة</button>'; return; }
  if (!words.length) { r.innerHTML = '<p class="muted">اكتب للبحث. البحث بيشمل العنوان والعميل ورقم القضية والنص المقروء من الورقة.</p>'; return; }
  const out = [];
  for (const d of S.docs) {
    const hay = norm([d.title, d.client, d.caseNo, folderName(d.folder), d.ocr].join(' '));
    if (words.every(w => hay.includes(w))) out.push({ d, sc: words.reduce((a, w) => a + hay.split(w).length - 1, 0) + (norm(d.client + ' ' + d.caseNo + ' ' + d.title).includes(words[0]) ? 5 : 0) });
  }
  out.sort((a, b) => b.sc - a.sc);
  const ses = S.sessions.filter(s => { const h = norm([s.title, s.client, s.caseNo, s.court, s.notes].join(' ')); return words.every(w => h.includes(w)); });
  r.innerHTML = (ses.length ? '<h3>مواعيد</h3>' + ses.map(s => `<button class="card" data-a="ses" data-id="${s.id}" style="margin:6px 0"><b>${esc(s.title)}</b><div class="muted">${fmtD(s.date)} ${fmtT(s.time)}</div></button>`).join('') : '') +
    '<h3>أوراق (' + out.length + ')</h3>' + (out.map(x => resItem(x.d, snippet(x.d.ocr || '', words))).join('') || '<p class="muted">مفيش نتايج. لو الورقة لسه متقرتش، استنى شوية (الحالة فوق).</p>');
}
const resItem = (d, sn, note) => `<button class="card item" data-a="doc" data-id="${d.id}" style="margin:6px 0"><img src="${d.thumb}" style="width:64px;height:64px;object-fit:cover;border-radius:8px"><div style="flex:1"><b>${esc(d.title)}</b><div class="muted">${esc(folderName(d.folder))}${d.client ? ' • ' + esc(d.client) : ''}${d.caseNo ? ' • ' + esc(d.caseNo) : ''}</div>${note ? `<div class="muted">${esc(note)}</div>` : ''}${sn ? `<div class="snip">${esc(sn)}</div>` : ''}</div></button>`;
function startMic() {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition; if (!SR) return toast('المتصفح ده مش بيدعم البحث الصوتي');
  const r = new SR(); r.lang = 'ar-EG'; r.interimResults = false; toast('اتكلم دلوقتي…', 5000);
  r.onresult = e => { view.q = e.results[0][0].transcript; view.imgRes = null; render(); toast('«' + view.q + '»'); };
  r.onerror = e => toast(e.error === 'not-allowed' ? 'اسمح بالميكروفون' : e.error === 'network' ? 'البحث الصوتي محتاج نت' : 'ماسمعتش، جرب تاني');
  try { r.start(); } catch (e) { }
}
async function imageSearch() {
  const res = await openCamera('search'); if (!res) return; const s = res.shots[0];
  toast('جاري المقارنة…', 8000); let text = ''; try { text = await ocrBuf(s.buf); } catch (e) { }
  const words = [...new Set(norm(text).split(' ').filter(w => w.length > 2))]; const out = [];
  for (const d of S.docs) {
    const hs = d.pages.map(p => hamm(p.hash || '0'.repeat(64), s.hash)); const hd = Math.min(...hs);
    let ov = 0; if (words.length && d.ocr) { const set = new Set(norm(d.ocr).split(' ')); ov = words.filter(w => set.has(w)).length / words.length; }
    const sc = Math.max(ov, hd <= 14 ? 1 - hd / 32 : 0); if (sc >= .25) out.push({ d, sc, note: ov >= .25 ? 'تشابه في النص ' + Math.round(ov * 100) + '%' : 'تشابه في الشكل' });
  }
  out.sort((a, b) => b.sc - a.sc); view = { n: 'search', imgRes: out.slice(0, 15) }; render(); $('#toast').style.display = 'none';
}

/* doc viewer */
async function openDoc(id) {
  const d = S.docs.find(x => x.id === id); if (!d) return;
  const sh = sheet('<p>جاري الفتح…</p>', 'full'); const bx = sh.firstChild;
  let imgs = ''; for (const p of d.pages) { const b = await getBlob(p.bid); if (b) { const u = URL.createObjectURL(new Blob([b], { type: 'image/jpeg' })); imgs += `<img class="pg" data-url="${u}" src="${u}">`; } }
  const fo = id => S.folders.map(f => `<option value="${f.id}" ${f.id === id ? 'selected' : ''}>${esc(f.name)}</option>`).join('');
  bx.innerHTML = `<div class="row"><button class="btn sec" data-a="close">← رجوع</button><b style="flex:1">${esc(d.title)}</b></div>${imgs}
  <label>العنوان</label><input id="e1" value="${esc(d.title)}"><label>العميل</label><input id="e2" list="clients" value="${esc(d.client)}"><label>رقم القضية</label><input id="e3" value="${esc(d.caseNo)}">
  <label>المجلد ${d.auto && !d.manual ? '<span class="badge">اتصنف تلقائي</span>' : ''} (غيّره لو التصنيف غلط)</label><select id="e4">${fo(d.folder)}</select>${clientsList()}
  <label>النص المقروء ${d.ocrDone ? '' : '(لسه بيتقرا…)'} - تقدر تصححه</label><textarea id="e5">${esc(d.ocr)}</textarea>
  <button class="btn block" id="e-save">حفظ التعديلات</button><button class="btn block" id="e-mv">📂 نقل إلى مجلد</button><button class="btn sec block" id="e-share">مشاركة PDF</button><button class="btn sec block" id="e-exp">📤 تصدير الصورة الأصلية / حفظ</button><button class="btn sec block" id="e-re">إعادة قراءة النص والتصنيف</button><button class="btn red block" id="e-del">حذف</button>`;
  bx.querySelector('#e-save').onclick = async () => {
    d.title = bx.querySelector('#e1').value.trim() || d.title; d.client = bx.querySelector('#e2').value.trim(); d.caseNo = bx.querySelector('#e3').value.trim(); d.ocr = bx.querySelector('#e5').value;
    const f = bx.querySelector('#e4').value; if (f !== d.folder) { d.folder = f; d.manual = true; d.auto = false; }
    await saveRec('d', d); closeSheet(bx); render(); toast('اتحفظ');
  };
  bx.querySelector('#e-share').onclick = () => sharePDF([d], d.title);
  bx.querySelector('#e-mv').onclick = () => movePicker([d.id], () => closeSheet(bx));
  bx.querySelector('#e-exp').onclick = () => exportSheet([d], d.title);
  bx.querySelector('#e-re').onclick = async () => { d.ocrDone = false; d.ocrFail = 0; d.manual = false; await saveRec('d', d); closeSheet(bx); kickOCR(); toast('اتحطت في الدور'); render(); };
  bx.querySelector('#e-del').onclick = async () => { if (d.folder !== 'f_trash') { if (!confirm('تنقل الورقة للمحذوفات؟ (تقدر ترجعها)')) return; closeSheet(bx); await trashDocs([d.id]); return; } if (!confirm('تحذف الورقة نهائيًا؟')) return; for (const p of d.pages) await delBlob(p.bid); await delRec(d.id); S.docs = S.docs.filter(x => x !== d); closeSheet(bx); render(); toast('اتحذفت'); };
}

/* ---------- agenda ---------- */
function vAgenda(m) {
  const all = [...S.sessions].sort((a, b) => (a.date + (a.time || '')).localeCompare(b.date + (b.time || '')));
  const up = all.filter(s => dayDiff(s.date) >= 0), past = all.filter(s => dayDiff(s.date) < 0).reverse();
  const it = s => { const d = dayDiff(s.date); return `<button class="card ${d === 0 ? 'today' : d === 1 ? 'tmrw' : ''}" data-a="ses" data-id="${s.id}" style="margin:6px 0"><b>${esc(s.title)}</b><div class="muted">${fmtD(s.date)} ${fmtT(s.time)} ${d === 0 ? '• النهارده' : d === 1 ? '• بكرة' : d > 1 ? '• بعد ' + d + ' يوم' : ''}</div><div class="muted">${[s.court, s.caseNo && 'قضية ' + s.caseNo, s.client].filter(Boolean).map(esc).join(' • ')}</div></button>`; };
  m.innerHTML = `<div class="row"><button class="btn" data-a="newses" style="flex:1">➕ جلسة / ميعاد</button><button class="btn sec" data-a="deadline" style="flex:1">⏳ ميعاد الطعن</button></div>
  <div class="row"><button class="btn sec" data-a="ics" style="flex:1">📲 تصدير للتقويم (تنبيه قبلها بيوم)</button></div>
  <p class="muted">التنبيه بيظهر لك قبل الميعاد بيوم الساعة ٦ مساءً. اقرأ "المزيد ← حدود التنبيهات" عشان تعرف الضمان الحقيقي.</p>
  <h3>القادمة (${up.length})</h3>${up.map(it).join('') || '<p class="muted">مفيش مواعيد قادمة.</p>'}${past.length ? `<h3>فاتت</h3>${past.slice(0, 15).map(it).join('')}` : ''}`;
}
function sesForm(s) {
  const n = !s; s = s || { id: uid('s'), title: '', date: ymd(new Date(Date.now() + 864e5)), time: '09:00', court: '', caseNo: '', client: '', notes: '' };
  const sh = sheet(`<h2>${n ? 'جلسة / ميعاد جديد' : 'تعديل'}</h2><label>العنوان (مثلاً: جلسة قضية ...)</label><input id="s1" value="${esc(s.title)}"><label>التاريخ</label><input type="date" id="s2" value="${s.date}"><label>الساعة</label><input type="time" id="s3" value="${s.time || ''}">
  <label>المحكمة / المكان</label><input id="s4" value="${esc(s.court)}"><label>رقم القضية</label><input id="s5" value="${esc(s.caseNo)}"><label>العميل</label><input id="s6" list="clients" value="${esc(s.client)}"><label>ملاحظات</label><textarea id="s7">${esc(s.notes)}</textarea>${clientsList()}
  <button class="btn block" id="s-save">حفظ</button>${n ? '' : '<button class="btn sec block" id="s-ics">تصدير للتقويم</button><button class="btn red block" id="s-del">حذف</button>'}`);
  const q = i => sh.querySelector(i);
  q('#s-save').onclick = async () => {
    s.title = q('#s1').value.trim(); s.date = q('#s2').value; s.time = q('#s3').value; s.court = q('#s4').value.trim(); s.caseNo = q('#s5').value.trim(); s.client = q('#s6').value.trim(); s.notes = q('#s7').value;
    if (!s.title || !s.date) return toast('اكتب العنوان والتاريخ');
    await saveRec('s', s); if (!S.sessions.includes(s)) S.sessions.push(s); await syncReminders(); closeSheet(q('#s-save')); render(); toast('اتحفظ'); askNotif();
  };
  if (!n) { q('#s-del').onclick = async () => { if (!confirm('تحذف الميعاد؟')) return; await delRec(s.id); S.sessions = S.sessions.filter(x => x !== s); await syncReminders(); closeSheet(q('#s-del')); render(); }; q('#s-ics').onclick = () => exportICS([s]); }
}
async function syncReminders() {
  const keep = new Set();
  for (const s of S.sessions) {
    if (!s.date) continue; const [y, m, d] = s.date.split('-').map(Number); const fire = new Date(y, m - 1, d - 1, 18, 0).getTime();
    const id = 'r_' + s.id; keep.add(id); const old = await idb('rem', 'readonly', st => st.get(id));
    if (!old || old.fireAt !== fire) await idb('rem', 'readwrite', st => st.put({ id, fireAt: fire, text: 'عندك جلسة/ميعاد بكرة' + (s.time ? ' الساعة ' + fmtT(s.time) : '') + ' - افتح مكتبي للتفاصيل', done: old && old.fireAt === fire ? old.done : false }));
  }
  const all = await idb('rem', 'readonly', st => st.getAll()); for (const r of all) if (!keep.has(r.id)) await idb('rem', 'readwrite', st => st.delete(r.id));
  try { const reg = await navigator.serviceWorker.ready; if (reg.periodicSync) await reg.periodicSync.register('agenda', { minInterval: 3 * 3600 * 1000 }); } catch (e) { }
}
async function askNotif() { if ('Notification' in window && Notification.permission === 'default') { try { await Notification.requestPermission(); } catch (e) { } } }
async function checkDueNow() {
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  const all = await idb('rem', 'readonly', st => st.getAll()); const reg = await navigator.serviceWorker.ready.catch(() => null); if (!reg) return;
  for (const r of all) if (!r.done && r.fireAt <= Date.now() && Date.now() - r.fireAt < 2 * 864e5) { await reg.showNotification('مكتبي - تذكير', { body: r.text, icon: 'icon-192.png', tag: r.id, dir: 'rtl', lang: 'ar' }); r.done = true; await idb('rem', 'readwrite', st => st.put(r)); }
}
function exportICS(list) {
  const L = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//awraq//AR', 'CALSCALE:GREGORIAN'];
  const ics = s => s.replace(/[\\;,]/g, m => '\\' + m).replace(/\n/g, '\\n');
  for (const s of list) {
    const [y, m, d] = s.date.split('-'); const [hh, mm] = (s.time || '09:00').split(':'); const st = y + m + d + 'T' + hh + mm + '00'; const en = new Date(+y, +m - 1, +d, +hh + 1, +mm); const e = en.getFullYear() + pad(en.getMonth() + 1) + pad(en.getDate()) + 'T' + pad(en.getHours()) + pad(en.getMinutes()) + '00';
    L.push('BEGIN:VEVENT', 'UID:' + s.id + '@awraq', 'DTSTAMP:' + new Date().toISOString().replace(/[-:]/g, '').slice(0, 15) + 'Z', 'DTSTART:' + st, 'DTEND:' + e, 'SUMMARY:' + ics(s.title), 'LOCATION:' + ics(s.court || ''), 'DESCRIPTION:' + ics([s.caseNo && 'قضية ' + s.caseNo, s.client, s.notes].filter(Boolean).join(' - ')),
      'BEGIN:VALARM', 'ACTION:DISPLAY', 'DESCRIPTION:تذكير', 'TRIGGER:-P1D', 'END:VALARM', 'BEGIN:VALARM', 'ACTION:DISPLAY', 'DESCRIPTION:تذكير', 'TRIGGER:-PT2H', 'END:VALARM', 'END:VEVENT');
  }
  L.push('END:VCALENDAR'); const blob = new Blob([L.join('\r\n')], { type: 'text/calendar' });
  const f = new File([blob], 'awraq-sessions.ics', { type: 'text/calendar' });
  if (navigator.canShare && navigator.canShare({ files: [f] })) navigator.share({ files: [f] }).catch(() => { }); else download(blob, 'awraq-sessions.ics');
  toast('افتح الملف بتطبيق التقويم (جوجل كاليندر) عشان التنبيه يشتغل حتى والتطبيق مقفول', 5000);
}
function download(blob, name) { const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 4000); }

/* appeal deadlines */
const PRESETS = [
  ['استئناف حكم مدني / تجاري (٤٠ يوم)', 40], ['استئناف في مسألة مستعجلة (١٥ يوم)', 15], ['استئناف أحوال شخصية (٤٠ يوم)', 40], ['نقض مدني (٦٠ يوم)', 60],
  ['استئناف حكم جنح (١٠ أيام)', 10], ['معارضة في حكم جنحة غيابي (١٠ أيام من الإعلان)', 10], ['نقض جنائي (٦٠ يوم)', 60], ['طعن أمام مجلس الدولة (٦٠ يوم)', 60], ['مدة أخرى بالأيام', 0]
];
function deadlineSheet() {
  const sh = sheet(`<h2>⏳ حاسبة ميعاد الطعن</h2><label>نوع الطعن</label><select id="k1">${PRESETS.map((p, i) => `<option value="${i}">${p[0]}</option>`).join('')}</select>
  <div id="kc" hidden><label>عدد الأيام</label><input type="number" id="k4" value="30"></div><label>تاريخ صدور الحكم (أو الإعلان لو الميعاد بيبدأ منه)</label><input type="date" id="k2" value="${ymd(new Date())}">
  <div id="kr" class="banner" style="margin-top:10px"></div><button class="btn block" id="k-add">➕ أضفه للأجندة بتنبيه</button>
  <p class="muted">⚠️ أداة مساعدة تقديرية: اليوم الأول بيتحسب من اليوم التالي للتاريخ. المدد المسجلة هنا عامة وممكن تختلف حسب نوع الدعوى أو التعديلات أو المواعيد المسافة، راجعها بنفسك في النص القانوني قبل الاعتماد.</p>`);
  const q = i => sh.querySelector(i); let end = null;
  const calc = () => {
    const p = PRESETS[+q('#k1').value]; q('#kc').hidden = p[1] !== 0; const days = p[1] || +q('#k4').value || 0; const v = q('#k2').value; if (!v) return;
    const [y, m, d] = v.split('-').map(Number); end = new Date(y, m - 1, d + days); const wd = end.getDay(); let note = '';
    let eff = new Date(end); if (wd === 5) { eff.setDate(eff.getDate() + 2); note = '<br>آخر يوم بيوافق جمعة (إجازة). لو اتأجل لأول يوم عمل يبقى: <b>' + eff.toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long' }) + '</b>. الأحوط تقدم قبل الجمعة.'; } else if (wd === 6) { eff.setDate(eff.getDate() + 1); note = '<br>آخر يوم بيوافق سبت. راجع إذا كان بيترحّل (إجازة رسمية/عطلة). الأحوط تقدم قبله.'; }
    q('#kr').innerHTML = `آخر يوم: <b>${end.toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })}</b> (باقي ${dayDiff(ymd(end))} يوم من النهارده)${note}`;
  };
  ['#k1', '#k2', '#k4'].forEach(i => q(i).oninput = calc); calc();
  q('#k-add').onclick = async () => { if (!end) return; const p = PRESETS[+q('#k1').value]; const s = { id: uid('s'), title: 'آخر ميعاد: ' + p[0].replace(/ \(.*\)/, ''), date: ymd(end), time: '', court: '', caseNo: '', client: '', notes: 'حكم بتاريخ ' + q('#k2').value }; await saveRec('s', s); S.sessions.push(s); await syncReminders(); closeSheet(q('#k-add')); view = { n: 'agenda' }; render(); toast('اتضاف. عدّل عليه رقم القضية والعميل'); askNotif(); };
}

/* ---------- PDF ---------- */
async function makePDF(docs) {
  const imgs = []; for (const d of docs) for (const p of d.pages) { const b = await getBlob(p.bid); if (b) imgs.push({ b: new Uint8Array(b), w: p.w, h: p.h }); }
  if (!imgs.length) throw new Error('no pages'); const parts = []; const offs = []; let off = 0;
  const push = s => { const b = typeof s === 'string' ? enc.encode(s) : s; parts.push(b); off += b.length; };
  const obj = (n, body) => { offs[n] = off; push(n + ' 0 obj\n'); if (typeof body === 'string') push(body); else for (const x of body) push(x); push('\nendobj\n'); };
  push('%PDF-1.4\n'); obj(1, '<</Type/Catalog/Pages 2 0 R>>'); obj(2, '<</Type/Pages/Kids[' + imgs.map((_, i) => (5 + i * 3) + ' 0 R').join(' ') + ']/Count ' + imgs.length + '>>');
  imgs.forEach((im, i) => {
    const land = im.w > im.h, PW = land ? 842 : 595, PH = land ? 595 : 842, mg = 24; const sc = Math.min((PW - 2 * mg) / im.w, (PH - 2 * mg) / im.h); const W = im.w * sc, H = im.h * sc, X = (PW - W) / 2, Y = (PH - H) / 2;
    obj(3 + i * 3, ['<</Type/XObject/Subtype/Image/Width ' + im.w + '/Height ' + im.h + '/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode/Length ' + im.b.length + '>>\nstream\n', im.b, '\nendstream']);
    const c = 'q ' + W.toFixed(2) + ' 0 0 ' + H.toFixed(2) + ' ' + X.toFixed(2) + ' ' + Y.toFixed(2) + ' cm /Im0 Do Q'; obj(4 + i * 3, '<</Length ' + c.length + '>>\nstream\n' + c + '\nendstream');
    obj(5 + i * 3, '<</Type/Page/Parent 2 0 R/MediaBox[0 0 ' + PW + ' ' + PH + ']/Resources<</XObject<</Im0 ' + (3 + i * 3) + ' 0 R>>>>/Contents ' + (4 + i * 3) + ' 0 R>>');
  });
  const n = 3 + imgs.length * 3; const xr = off; let x = 'xref\n0 ' + n + '\n0000000000 65535 f \n'; for (let i = 1; i < n; i++) x += String(offs[i]).padStart(10, '0') + ' 00000 n \n';
  push(x + 'trailer\n<</Size ' + n + '/Root 1 0 R>>\nstartxref\n' + xr + '\n%%EOF'); return new Blob(parts, { type: 'application/pdf' });
}
async function sharePDF(docs, name) {
  try {
    toast('جاري تجهيز الـ PDF…'); const blob = await makePDF(docs); const fn = (name || 'awraq').replace(/[\\/:*?"<>|]/g, '_').slice(0, 40) + '.pdf'; const f = new File([blob], fn, { type: 'application/pdf' });
    if (navigator.canShare && navigator.canShare({ files: [f] })) { try { await navigator.share({ files: [f], title: fn }); return; } catch (e) { if (e.name === 'AbortError') return; } }
    download(blob, fn); toast('اتنزل الـ PDF في التنزيلات');
  } catch (e) { toast('تعذر تجهيز الـ PDF'); console.warn(e); }
}
function bundleSheet() {
  const cases = [...new Set(S.docs.map(d => d.caseNo).filter(Boolean))], clients = [...new Set(S.docs.map(d => d.client).filter(Boolean))];
  const sh = sheet(`<h2>📎 تجميع أوراق في PDF واحد</h2><label>اختار قضية</label><select id="b1"><option value="">— الكل —</option>${cases.map(c => `<option value="c:${esc(c)}">قضية ${esc(c)}</option>`).join('')}${clients.map(c => `<option value="k:${esc(c)}">عميل ${esc(c)}</option>`).join('')}${S.folders.map(f => `<option value="f:${f.id}">مجلد ${esc(f.name)}</option>`).join('')}</select>
  <div id="bl"></div><button class="btn block" id="b-go">إنشاء PDF ومشاركته</button><p class="muted">الأوراق المختارة بالترتيب (الأقدم أولًا). بعد المشاركة الملف بيخرج من حماية التطبيق، فاختار المرسل له بعناية.</p>`);
  const q = i => sh.querySelector(i); const list = () => { const v = q('#b1').value; let ds = S.docs.filter(d => !v || (v[0] === 'c' ? d.caseNo === v.slice(2) : v[0] === 'k' ? d.client === v.slice(2) : d.folder === v.slice(2))); ds = ds.slice().reverse(); q('#bl').innerHTML = ds.map(d => `<label style="display:flex;gap:8px;align-items:center;margin:4px 0;font-size:15px;color:inherit"><input type="checkbox" style="width:auto;margin:0" value="${d.id}" checked> <img src="${d.thumb}" style="width:36px;height:36px;object-fit:cover;border-radius:6px"> ${esc(d.title)}</label>`).join('') || '<p class="muted">مفيش أوراق.</p>'; };
  q('#b1').onchange = list; list();
  q('#b-go').onclick = async () => { const ids = [...sh.querySelectorAll('#bl input:checked')].map(i => i.value); const ds = ids.map(i => S.docs.find(d => d.id === i)).filter(Boolean); if (!ds.length) return toast('اختار ورقة'); const v = q('#b1').value; await sharePDF(ds, v ? v.slice(2) : 'أوراق'); };
}

/* ---------- backup / PIN ---------- */
async function exportBackup() {
  const pin = prompt('اكتب الرقم السري للتأكيد'); if (!pin) return; const a = (await getMeta('auth')).v;
  let kk; try { kk = await deriveKey(pin, a.salt); await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.iv }, kk, a.ct); } catch (e) { return toast('الرقم السري غلط'); }
  toast('جاري التجهيز…', 8000); const recs = await idb('recs', 'readonly', s => s.getAll()); const bl = await idb('blobs', 'readonly', s => s.getAll());
  const j = r => JSON.stringify({ id: r.id, kind: r.kind, iv: b64(r.iv), ct: b64(new Uint8Array(r.ct)) });
  const parts = ['{"v":1,"auth":' + JSON.stringify({ salt: b64(a.salt), iv: b64(a.iv), ct: b64(new Uint8Array(a.ct)) }) + ',"recs":[' + recs.map(j).join(',') + '],"blobs":['];
  bl.forEach((r, i) => parts.push((i ? ',' : '') + j(r)));
  let wpart = ''; try { const w = localStorage.getItem(WKEY); if (w) { const we = await encBuf(enc.encode(w), kk); wpart = ',"wallet":' + JSON.stringify({ iv: b64(we.iv), ct: b64(new Uint8Array(we.ct)) }); } } catch (e) { }
  parts.push(']' + wpart + '}');
  const blob = new Blob(parts, { type: 'application/octet-stream' }); const fn = 'awraq-backup-' + ymd(new Date()) + '.awraq';
  await setMeta('lastBackup', { v: Date.now() });
  const f = new File([blob], fn, { type: 'application/octet-stream' });
  if (navigator.canShare && navigator.canShare({ files: [f] })) { try { await navigator.share({ files: [f] }); return; } catch (e) { if (e.name === 'AbortError') return; } }
  download(blob, fn); toast('اتنزلت النسخة في التنزيلات. ارفعها على Google Drive. النسخة مشفرة بالرقم السري.', 6000);
}
function importBackup() {
  const i = document.createElement('input'); i.type = 'file'; i.onchange = async () => {
    const f = i.files[0]; if (!f) return; let o; try { o = JSON.parse(await f.text()); } catch (e) { return toast('الملف مش نسخة صالحة'); }
    const pin = prompt('اكتب الرقم السري بتاع النسخة دي'); if (!pin) return;
    const a = { salt: unb64(o.auth.salt), iv: unb64(o.auth.iv), ct: unb64(o.auth.ct) }; let k;
    try { k = await deriveKey(pin, a.salt); if (dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.iv }, k, a.ct)) !== 'awraq-ok') throw 0; } catch (e) { return toast('الرقم السري غلط'); }
    if (!confirm('الاستيراد هيستبدل كل الأوراق الحالية بالنسخة (' + o.recs.filter(r => r.kind === 'd').length + ' ورقة). تكمل؟')) return;
    let wal = null; if (o.wallet) { try { wal = dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.wallet.iv) }, k, unb64(o.wallet.ct))); const n = JSON.parse(wal).length; if (!confirm('النسخة فيها بيانات تطبيق "محفظتي" (' + n + ' عملية). تستبدل بيانات محفظتي الحالية بيها؟\n(الحالية بتتحفظ احتياطي جوه الموبايل قبل الاستبدال)')) wal = null; } catch (e) { wal = null; } }
    toast('جاري الاستيراد…', 20000);
    for (const st of ['recs', 'blobs', 'rem']) await idb(st, 'readwrite', s => s.clear());
    for (const r of o.recs) await idb('recs', 'readwrite', s => s.put({ id: r.id, kind: r.kind, iv: unb64(r.iv), ct: unb64(r.ct).buffer }));
    for (const r of o.blobs) await idb('blobs', 'readwrite', s => s.put({ id: r.id, iv: unb64(r.iv), ct: unb64(r.ct).buffer }));
    if (wal) { try { const cur = localStorage.getItem(WKEY); if (cur) localStorage.setItem(WKEY + '_before_restore', cur); localStorage.setItem(WKEY, wal); } catch (e) { } }
    await setMeta('auth', { salt: a.salt, iv: a.iv, ct: a.ct.buffer }); KEY = k; await loadAll(); await syncReminders(); view = { n: 'home' }; render(); toast('تم الاستيراد. الرقم السري بقى بتاع النسخة.', 5000); kickOCR();
  }; i.click();
}
async function changePin() {
  const old = prompt('الرقم السري الحالي'); if (!old) return; const a = (await getMeta('auth')).v;
  try { const k = await deriveKey(old, a.salt); await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.iv }, k, a.ct); } catch (e) { return toast('الرقم السري غلط'); }
  const n1 = prompt('الرقم السري الجديد (٤ أرقام على الأقل)'); if (!n1 || n1.length < 4) return toast('قصير'); if (prompt('أعد كتابته') !== n1) return toast('مش متطابق');
  toast('جاري إعادة التشفير…', 30000); const salt = crypto.getRandomValues(new Uint8Array(16)); const nk = await deriveKey(n1, salt);
  const recs = await idb('recs', 'readonly', s => s.getAll()); const bl = await idb('blobs', 'readonly', s => s.getAll());
  const nr = [], nb = []; for (const r of recs) { const p = await decBuf(r); const e = await encBuf(p, nk); nr.push({ id: r.id, kind: r.kind, iv: e.iv, ct: e.ct }); }
  for (const r of bl) { const p = await decBuf(r); const e = await encBuf(p, nk); nb.push({ id: r.id, iv: e.iv, ct: e.ct }); }
  const t = await encBuf(enc.encode('awraq-ok'), nk);
  await new Promise((res, rej) => { const tx = db.transaction(['recs', 'blobs', 'meta'], 'readwrite'); nr.forEach(r => tx.objectStore('recs').put(r)); nb.forEach(r => tx.objectStore('blobs').put(r)); tx.objectStore('meta').put({ k: 'auth', v: { salt, iv: t.iv, ct: t.ct } }); tx.oncomplete = res; tx.onerror = () => rej(tx.error); });
  KEY = nk; toast('اتغير الرقم السري');
}

function vMore(m) {
  const notif = 'Notification' in window ? Notification.permission : 'unsupported';
  m.innerHTML = `<h3>أدوات</h3><button class="btn block" data-a="pet">📄 العرائض والقوالب</button><button class="btn block" data-a="bulk">🖼️ استيراد صور من المعرض (اختار كذا صورة)</button><button class="btn sec block" data-a="resort">🔄 إعادة ترتيب الأوراق المحفوظة</button><button class="btn sec block" data-a="dups">🔍 البحث عن أوراق مكررة</button><button class="btn sec block" data-a="expall">📤 تصدير أوراق (صور أو PDF)</button><button class="btn block" data-a="bundle">📎 تجميع أوراق قضية في PDF</button><button class="btn sec block" data-a="deadline">⏳ حاسبة ميعاد الطعن</button>
  <h3>النسخ الاحتياطي</h3><button class="btn sec block" data-a="backup">💾 نسخة احتياطية (مكتبي + محفظتي) ← Google Drive</button><button class="btn sec block" data-a="import">📥 استرجاع من نسخة احتياطية</button>
  <p class="muted">اضغط النسخة الاحتياطية واختار <b>Drive</b> من قايمة المشاركة (واختار حساب ahmedadel188166@gmail.com). الاسترجاع: اضغط 'استرجاع' واختار الملف من Drive. النسخة مشفرة بالرقم السري، وبتشمل بيانات محفظتي لو موجودة.</p>
  <h3>الأمان</h3><button class="btn sec block" data-a="lock">🔒 قفل التطبيق الآن</button><button class="btn sec block" data-a="pin">🔑 تغيير الرقم السري</button>
  <p class="muted">التطبيق بيقفل لوحده بعد ٣٠ ثانية من خروجك منه.</p>
  <h3>التنبيهات</h3><button class="btn sec block" data-a="notif">🔔 تفعيل الإشعارات (الحالة: ${notif === 'granted' ? 'مفعّلة' : notif === 'denied' ? 'مرفوضة' : notif === 'unsupported' ? 'غير مدعومة' : 'غير مفعّلة'})</button>
  <h3>حدود وصراحة</h3><div class="card muted" style="line-height:1.8">• كل الأوراق على موبايلك بس ومشفرة بالرقم السري. مفيش سيرفر ولا حساب. لو مسحت بيانات Chrome أو الموقع، أو نسيت الرقم، الأوراق بتروح. اعمل نسخة احتياطية بانتظام.<br>• مفيش فتح ببصمة الإصبع: متصفح Chrome بيمنع ربط البصمة بتشفير آمن للتطبيقات المثبتة. الحماية بالرقم السري.<br>• قراءة النص (OCR) بتشتغل على الموبايل ومن غير نت بعد أول تحميل. دقتها كويسة في المطبوع وضعيفة في الخط اليدوي، والتصنيف التلقائي تقديري وتقدر تصححه بضغطة.<br>• التنبيه: متصفح أندرويد مبيضمنش إشعار والتطبيق مقفول. استخدم "📲 تصدير للتقويم" عشان جوجل كاليندر ينبهك قبلها بيوم وقبلها بساعتين بضمان أعلى.<br>• البحث الصوتي بيحتاج نت.</div>`;
}

/* ---------- events ---------- */
const A = {
  pet: () => petHome(),
  nav: d => { view = { n: d.v }; render(); window.scrollTo(0, 0); },
  folder: d => { view = { n: 'folder', id: d.id }; render(); },
  bulk: pickBulk, dups: dupSheet, selstart: d => { view.sel = new Set(); render(); }, seltog: d => { view.sel.has(d.id) ? view.sel.delete(d.id) : view.sel.add(d.id); const y = window.scrollY; render(); window.scrollTo(0, y); }, selall: () => { (view.n === 'all' ? S.docs.filter(x => x.folder !== 'f_trash' && (!view.flt || x.folder === view.flt)).slice(0, view.lim || 120) : S.docs.filter(x => x.folder === view.id)).forEach(x => view.sel.add(x.id)); render(); }, allview: d => { view = { n: 'all', flt: d.flt || '', sel: view.sel || null, lim: 120 }; render(); }, allmore: () => { view.lim = (view.lim || 120) + 120; render(); }, selcancel: () => { view.sel = null; render(); }, selmove: () => movePicker([...view.sel], () => { view.sel = null; }), resort: resortSheet, expfolder: d => { const f = S.folders.find(x => x.id === d.id); exportSheet(S.docs.filter(x => x.folder === d.id), 'تصدير: ' + (f ? f.name : '')); }, expall: () => exportSheet(S.docs.slice(), 'تصدير أوراق'),
  cam: async () => { const r = await openCamera('doc'); if (r) scanSheet(r); },
  selhide: async () => { const ids = [...(view.sel || [])]; if (!ids.length) return toast('اختار ورقة الأول'); view.sel = null;
    if (view.id === 'f_trash') { if (!confirm('هتحذف ' + ids.length + ' ورقة نهائيًا ومش هينفع ترجعها. تأكيد؟')) { render(); return; } await purgeDocs(ids.map(i => S.docs.find(d => d.id === i)).filter(Boolean)); render(); toast('اتحذفت نهائيًا'); }
    else { if (!confirm('تنقل ' + ids.length + ' ورقة للمحذوفات؟ (تقدر ترجعها)')) { render(); return; } await trashDocs(ids); } },
  restoreall: async () => { for (const d of S.docs.filter(x => x.folder === 'f_trash')) { d.folder = 'f_oth'; d.manual = false; d.auto = false; await saveRec('d', d); } render(); toast('اترجعت لـ غير مصنف'); },
  emptytrash: async () => { const ds = S.docs.filter(x => x.folder === 'f_trash'); if (!ds.length) return; if (!confirm('هتحذف ' + ds.length + ' ورقة نهائيًا ومش هينفع ترجعها. تأكيد؟')) return; await purgeDocs(ds); render(); toast('اتفضّت المحذوفات'); },
  newfolder: () => clientSheet(), clientedit: d => clientSheet(d.id), sugg: suggSheet,
  renfolder: async d => { const f = S.folders.find(x => x.id === d.id); const n = prompt('الاسم الجديد', f.name); if (!n || !n.trim()) return; f.name = n.trim(); await saveRec('f', f); render(); },
  delfolder: async d => { if (!confirm('تحذف المجلد؟ الأوراق هترجع لـ "غير مصنف"')) return; for (const x of S.docs.filter(x => x.folder === d.id)) { x.folder = 'f_oth'; await saveRec('d', x); } S.folders = S.folders.filter(f => f.id !== d.id); await delRec(d.id); view = { n: 'home' }; render(); },
  doc: d => openDoc(d.id), close: (d, el) => closeSheet(el),
  mic: startMic, imgsearch: imageSearch, clearimg: () => { view.imgRes = null; render(); },
  newses: () => sesForm(), ses: d => sesForm(S.sessions.find(s => s.id === d.id)), ics: () => { const l = S.sessions.filter(s => dayDiff(s.date) >= 0 && s.date); if (!l.length) return toast('مفيش مواعيد قادمة'); exportICS(l); },
  deadline: deadlineSheet, bundle: bundleSheet, backup: exportBackup, import: importBackup, pin: changePin, lock: () => showLock(),
  notif: async () => { await askNotif(); render(); if (Notification.permission === 'granted') { checkDueNow(); toast('اتفعلت. (التنبيه بيوصل لما التطبيق يتفتح أو لما Chrome يشغله في الخلفية)', 5000); } }
};
document.addEventListener('click', e => { const t = e.target.closest('[data-a]'); if (t && A[t.dataset.a]) { e.preventDefault(); A[t.dataset.a](t.dataset, t); } });

/* ---------- boot ---------- */

/* ---------- moved-to-new-address notice (old address only) ---------- */
const NEWURL = 'https://maktabi-ahmed.github.io/';
function moveNotice() {
  const b = document.createElement('div'); b.id = 'mvbar';
  b.style.cssText = 'position:fixed;left:0;right:0;top:0;z-index:50;background:#b45309;color:#fff;padding:10px 12px;text-align:center;font-weight:700;font-size:15px';
  b.innerHTML = '📢 مكتبي انتقل لعنوان جديد. اضغط هنا لتعرف الخطوات';
  b.onclick = () => {
    const sh = sheet(`<h2>📢 مكتبي بقى له عنوان جديد</h2><p>العنوان الجديد (ده اللي هتثبته كتطبيق لوحده):</p><p dir="ltr" style="word-break:break-all"><b>${NEWURL}</b></p>
    <a class="btn block" href="${NEWURL}" style="display:block;text-align:center;text-decoration:none">فتح العنوان الجديد</a>
    <h3>نقل أوراقك (٣ خطوات)</h3><ol style="line-height:2"><li>هنا: افتح المزيد ← "نسخة احتياطية" وشاركها أو احفظها (Drive أو التنزيلات).</li><li>افتح العنوان الجديد واعمل رقم سري (أي رقم).</li><li>في الجديد: المزيد ← "استرجاع من نسخة احتياطية" واختار الملف واكتب الرقم السري بتاع القديم.</li></ol>
    <p class="muted">النسخة القديمة هنا هتفضل شغالة ومحفوظة لحد ما تتأكد إن كل حاجة اتنقلت. ما تمسحش بيانات المتصفح قبل كده.</p><button class="btn sec block" data-a="close">إغلاق</button>`);
  };
  document.body.appendChild(b); const pad = document.createElement('style'); pad.textContent = '#app,#lock{padding-top:44px}'; document.head.appendChild(pad);
}
/* ---------- petitions: editable pages (WYSIWYG). Templates and petitions live only on the phone, encrypted ---------- */
const PET_LOGO = 'data:image/png;base64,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';
const arD = n => String(n).replace(/\d/g, d => '٠١٢٣٤٥٦٧٨٩'[d]);
const PET_M0 = () => ({ lawyer: 'الأستاذ / أحمد عادل الخولي', titles: 'المحامي بالاستئناف العالي ومجلس الدولة\nماجستير في القانون العام والعلوم الإدارية', en: 'El-Kholy Legal Firm\nAhmed Adel El-Kholy\nAttorney at Law & Court of Appeal\nMaster of Public Law & Administrative Sciences', addr: '', footer: 'الخولي للمحاماة والاستشارات القانونية', day: '', date: '', intro: 'بناءً على طلب كل من :-', pl: ['', ''], residing: 'والمقيمان في:', plAddr: '', dom: 'ومحلهما المختار', domicile: 'مكتب الأستاذ / أحمد عادل الخولي - المحامي بالاستئناف العالي ومجلس الدولة', subject: '', requester: 'كطلب الطالبين\nوتحت مسئوليتهما\nوكيل الطالبين', who: 'المحامي', poaNo: '', poaYear: '٢٠٢٦', poaOffice: '', bailiff: 'أنا محضر', court: '', served: 'قد انتقلت حيث إقامة', df: [{ n: '', a: '' }, { n: '', a: '' }], allIn: 'والجميع يقيمون في:', defAddr: '', attnLbl: 'مخاطباً معهم /', attn: '', bodyTitle: 'الموضوع', paras: ['', ''], cardTitle: 'حدود القطعة رقم', cards: [] });
const PET_STARTER = () => Object.assign(PET_M0(), { subject: 'طرد للغصب مع التسليم', paras: ['يمتلك الطالبان (المدعيان) ما هو عبارة عن مساحة أرض زراعية إجمالية قدرها ........ ، كائنة في ........ ، مفرزة ومجنبة على الطبيعة وفقاً للكروكي المعتمد من ........ ، وتحدها الحدود الآتية:'], cards: [{ t: '', b: '', q: '', e: '', w: '' }, { t: '', b: '', q: '', e: '', w: '' }] });
const petClone = o => JSON.parse(JSON.stringify(o));
const PETCSS = '.pgx{width:794px;height:1123px;position:relative;background:#fff;color:#111;font-family:"Noto Naskh Arabic","Noto Sans Arabic","Segoe UI",Tahoma,Arial,sans-serif;font-size:15px;line-height:1.75;direction:rtl;box-sizing:border-box;overflow:hidden}.pgx *{box-sizing:border-box}.pgx p{margin:0}.pc{height:1079px;padding:34px 44px 0}.pft{position:absolute;bottom:0;left:0;right:0;height:44px;border-top:3px solid #a8893a;background:#0b1a3a;color:#fff;display:flex;align-items:center;justify-content:space-between;padding:0 44px;font-size:13px;direction:ltr}.lh{border-top:3px solid #111;display:flex;direction:rtl;border-bottom:1px solid #999}.lh>div{padding:8px 12px;flex:1}.l1{text-align:right}.l1 b{font-size:21px;color:#0b1a3a}.gd{color:#8a6d1f;font-size:13px;font-weight:700;line-height:1.5}.l2{flex:0 0 190px!important;text-align:center;border-right:1px solid #bbb;border-left:1px solid #bbb;display:flex;align-items:center;justify-content:center}.l3{direction:ltr;text-align:left;font-family:Georgia,"Times New Roman",serif;font-size:13px;line-height:1.5;color:#8a6d1f}.ls{background:#efe7cf;border-bottom:1px solid #b79a4a;text-align:center;font-size:12px;padding:3px;font-weight:700}.tr{display:flex;gap:14px;margin-top:10px;direction:rtl}.tt{flex:1}.tt p{margin-bottom:4px}.tb{flex:0 0 240px}.bx{border:1.5px solid #b79a4a;background:#faf6ea;text-align:center;padding:10px;margin-bottom:10px;font-size:14px;line-height:1.6}.bx h4{margin:0 0 4px;font-size:17px}.bx .g{color:#8a6d1f;font-weight:700}.bx hr{border:0;border-top:1px solid #b79a4a;margin:6px 0}.bar{background:#0b1a3a;color:#fff;text-align:center;font-weight:700;font-size:18px;padding:3px;margin:12px 0 8px}.tx{text-align:justify;margin:0 0 6px}.cr{display:flex;gap:12px;margin-bottom:10px;direction:rtl}.cd{flex:1;border:1px solid #cdbf93;padding:8px 10px;font-size:13.5px;line-height:1.6}.cd h5{margin:0 0 4px;font-size:14px;color:#0b1a3a;border-bottom:1px solid #b79a4a}.bl{display:flex;justify-content:space-between;font-weight:700;margin-top:12px}.dg{display:grid;grid-template-columns:1fr 1fr;gap:0 16px;margin:4px 0}';
const PETEDCSS = '.pgx-e{background:#fff;color:#111;font-size:16px;line-height:1.85;direction:rtl;padding:10px;border-radius:10px;box-shadow:0 1px 8px #0002}.pgx-e *{box-sizing:border-box}.pgx-e p{margin:0}.pgx-e .lh{flex-direction:column;text-align:center}.pgx-e .lh>div{border:0!important;flex:none!important;text-align:center}.pgx-e .l3{direction:rtl;text-align:center;font-family:inherit}.pgx-e .tr{flex-direction:column}.pgx-e .tb{flex:none}.pgx-e .bl{flex-direction:column;font-weight:700}.pgx-e .dg{grid-template-columns:1fr}.pgx-e .cr{flex-direction:column}.pgx-e [data-k]{outline:none;border-bottom:1px dashed #9fb3c8;display:inline-block;min-width:2.5em;white-space:pre-wrap;max-width:100%;word-break:break-word}.pgx-e div[data-k],.pgx-e p[data-k]{display:block}.pgx-e [data-k]:empty:before{content:attr(data-ph);color:#98a6b5;font-weight:400}.pgx-e [data-k]:focus{background:#fff6cc;border-bottom-color:#b79a4a}.pgx-e .x{display:inline-block;margin:0 6px;color:#b33;cursor:pointer;font-size:15px;padding:2px 6px;user-select:none}.pgx-e .addb{display:block;margin:6px auto;padding:5px 16px;border:1px dashed #0f766e;background:#f0fdfa;color:#0f766e;border-radius:8px;font:inherit;font-size:14px}.pgx-e .it{margin-bottom:4px}.pgx-e .pw{display:flex;align-items:flex-start}.pgx-e .pw .tx{flex:1}.pgx-e .pft2{margin-top:12px;background:#0b1a3a;color:#fff;text-align:center;padding:6px;font-size:13px}.pgx-e .pft2 [data-k]{color:#fff;border-bottom-color:#fff6}.pgx-e .pft2 [data-k]:empty:before{color:#cbd5e1}.pgx-e .l2 img{max-width:150px;max-height:100px}.pe-bar{position:sticky;bottom:0;display:flex;gap:6px;background:#f4f1ea;padding:8px 0;margin-top:8px;z-index:5}.pe-bar button{flex:1;padding:10px 2px;font-size:13px;margin:0}';
(function () { if (!document.getElementById('petcss')) { const s = document.createElement('style'); s.id = 'petcss'; s.textContent = PETCSS + PETEDCSS + '.prow{display:flex;gap:6px;align-items:center;margin-bottom:6px}.psec{margin:14px 0 4px;font-weight:700;color:#0f3d3e}'; document.head.appendChild(s); } })();
const pg = (m, k) => k.split('.').reduce((o, x) => (o == null ? o : o[x]), m);
const ps = (m, k, v) => { const a = k.split('.'); let o = m; for (let i = 0; i < a.length - 1; i++) o = o[a[i]]; o[a[a.length - 1]] = v; };

/* ----- render: ed=true gives the editable page, ed=false gives print blocks ----- */
function petRender(m, ed) {
  const D = '........', ln = s => esc(s).replace(/\n/g, '<br>');
  const L = (k, ph, o = {}) => { const v = pg(m, k) || ''; if (ed) { const tg = o.tag || 'span'; return '<' + tg + ' data-k="' + k + '" data-ph="' + esc(ph) + '" contenteditable="plaintext-only"' + (o.cls ? ' class="' + o.cls + '"' : '') + '>' + esc(v) + '</' + tg + '>'; } const e = o.blank ? '' : D; return o.ml ? ln(v || e) : (esc(v) || e); };
  const X = k => ed ? '<b class="x" data-ui="1" contenteditable="false" data-rm="' + k + '">✖</b>' : '';
  const AD = (k, t) => ed ? '<button class="addb" data-ui="1" contenteditable="false" data-add="' + k + '">＋ ' + t + '</button>' : '';
  const B = [];
  B.push({ h: '<div class="lh"><div class="l1"><b>' + L('lawyer', 'اسم المحامي') + '</b><div class="gd">' + L('titles', 'الألقاب', { tag: 'div', ml: 1, blank: 1 }) + '</div></div><div class="l2"><img src="' + PET_LOGO + '"' + (ed ? '' : ' style="max-width:165px;max-height:112px"') + '/></div><div class="l3">' + L('en', 'الاسم بالإنجليزي', { tag: 'div', ml: 1, blank: 1 }) + '</div></div>' + (ed ? '<div class="ls">' + L('addr', 'العنوان والتليفون (اكتبه مرة واحدة)', { tag: 'div' }) + '</div>' : (m.addr ? '<div class="ls">' + esc(m.addr) + '</div>' : '')) });
  let plH;
  if (ed) plH = '<div class="pl">' + m.pl.map((_, i) => '<div class="it"><b>' + arD(i + 1) + '-</b> ' + L('pl.' + i, 'اسم الطالب') + X('pl.' + i) + '</div>').join('') + AD('pl', 'طالب') + '</div>';
  else { const pl = m.pl.filter(x => x); plH = '<p><b>' + (pl.length ? pl.map((n, i) => arD(i + 1) + '- ' + esc(n)).join(' &#160; ') : D) + '</b></p>'; }
  B.push({ h: '<div class="tr"><div class="tt"><p>أنه في يوم ' + L('day', 'اليوم') + ' &#160; الموافق ' + L('date', 'التاريخ') + '</p><p>' + L('intro', 'عبارة') + '</p>' + plH + '<p>' + L('residing', 'عبارة') + ' ' + L('plAddr', 'عنوان إقامة الطالبين') + '</p><p>' + L('dom', 'عبارة') + ' ' + L('domicile', 'المحل المختار') + '</p></div><div class="tb"><div class="bx"><h4>الموضوع</h4><div>' + L('subject', 'موضوع العريضة', { tag: 'div' }) + '</div><hr/><div class="g">' + L('requester', 'نص المربع', { tag: 'div', ml: 1, blank: 1 }) + '</div><div class="g" style="margin-top:8px">' + L('who', 'الصفة') + '</div></div><div class="bx"><b>توكيل رقم ' + L('poaNo', 'رقم') + ' ت ' + L('poaYear', 'سنة') + ' توثيق</b><br/><b>' + L('poaOffice', 'مكتب التوثيق') + '</b></div></div></div>' });
  let dfH;
  if (ed) dfH = m.df.map((_, i) => '<div class="it"><b>' + arD(i + 1) + '-</b> السيد / <b>' + L('df.' + i + '.n', 'اسم المعلن إليه') + '</b> وشهرته (' + L('df.' + i + '.a', 'الشهرة') + ')' + X('df.' + i) + '</div>').join('') + AD('df', 'معلن إليه');
  else { const df = m.df.filter(x => x.n); dfH = (df.length ? df : [{ n: D }]).map((d, i) => '<div>' + arD(i + 1) + '- السيد / <b>' + esc(d.n) + '</b>' + (d.a ? ' وشهرته (' + esc(d.a) + ')' : '') + '</div>').join(''); }
  B.push({ h: '<div class="bl"><span>' + L('bailiff', 'عبارة') + '</span><span>محكمة ' + L('court', 'المحكمة') + '</span><span>' + L('served', 'عبارة') + '</span></div><div class="dg">' + dfH + '</div><p>' + L('allIn', 'عبارة') + ' <b>' + L('defAddr', 'عنوان المعلن إليهم') + '</b></p><p>' + L('attnLbl', 'عبارة') + ' ' + L('attn', 'اسم المخاطب') + '</p>' });
  B.push({ h: '<div class="bar">' + L('bodyTitle', 'عنوان') + '</div>' });
  if (ed) { m.paras.forEach((_, i) => B.push({ h: '<div class="pw">' + L('paras.' + i, 'اكتب الفقرة هنا… أو اضغط 🎤 واتكلم', { tag: 'p', cls: 'tx' }) + X('paras.' + i) + '</div>' })); B.push({ h: AD('para', 'فقرة') }); }
  else m.paras.filter(x => x.trim()).forEach(x => x.split('\n').filter(y => y.trim()).forEach(y => B.push({ h: '<p class="tx">' + esc(y) + '</p>', tx: true })));
  const cd = (c, i) => c ? '<div class="cd"><h5>' + L('cardTitle', 'عنوان') + ' ' + L('cards.' + i + '.t', 'رقم القطعة') + X('cards.' + i) + '</h5>' + [['الحد البحري', 'b'], ['الحد القبلي', 'q'], ['الحد الشرقي', 'e'], ['الحد الغربي', 'w']].map(a => '<div><b>' + a[0] + ':</b> ' + L('cards.' + i + '.' + a[1], a[0]) + '</div>').join('') + '</div>' : '<div class="cd" style="border:0"></div>';
  if (ed) { for (let i = 0; i < m.cards.length; i += 2) B.push({ h: '<div class="cr">' + cd(m.cards[i], i) + cd(m.cards[i + 1], i + 1) + '</div>' }); B.push({ h: AD('card', 'كارت حدود') + '<div class="pft2">أسفل الصفحة: ' + L('footer', 'اسم المكتب') + '</div>' }); }
  else { const cs = m.cards.map((c, i) => [c, i]).filter(x => x[0].t || x[0].b || x[0].q || x[0].e || x[0].w); for (let i = 0; i < cs.length; i += 2) B.push({ h: '<div class="cr">' + cd(cs[i][0], cs[i][1]) + cd(cs[i + 1] && cs[i + 1][0], cs[i + 1] && cs[i + 1][1]) + '</div>' }); }
  return B;
}
const petPages = m => petPaginate(petRender(m, false), m.footer);
const petDocxM = m => petDocx({ f: { day: m.day, date: m.date, poaNo: m.poaNo, poaYear: m.poaYear, poaOffice: m.poaOffice, plAddr: m.plAddr, domicile: m.domicile, court: m.court, defAddr: m.defAddr, attn: m.attn }, pl: m.pl, df: m.df, body: m.paras.join('\n'), cards: m.cards.filter(c => c.t || c.b || c.q || c.e || c.w) }, { intro: m.intro, residing: m.residing, dom: m.dom, bailiff: m.bailiff, served: m.served, allIn: m.allIn, attn: m.attnLbl, bodyTitle: m.bodyTitle, cardTitle: m.cardTitle, subject: m.subject, requester: m.requester, who: m.who }, { lawyer: m.lawyer, titles: m.titles, en: m.en, addr: m.addr, phone: '', footer: m.footer, domicile: m.domicile });

function petPaginate(B, footer) {
  const wrap = document.createElement('div'); wrap.style.cssText = 'position:absolute;left:-9999px;top:0;width:794px'; wrap.innerHTML = '<style>' + PETCSS + '</style>'; document.body.appendChild(wrap);
  const pages = []; const mk = () => { const d = document.createElement('div'); d.className = 'pgx'; d.innerHTML = '<div class="pc"></div>'; wrap.appendChild(d); pages.push(d); return d.firstChild; };
  let pc = mk(); const over = () => pc.scrollHeight > pc.clientHeight + 1; const q = B.slice();
  try {
    while (q.length) {
      const b = q.shift(), tmp = document.createElement('div'); tmp.innerHTML = b.h; const els = [...tmp.childNodes]; els.forEach(e => pc.appendChild(e));
      if (!over()) continue;
      if (b.tx && pc.children.length > 1) {
        const el = els[0], full = el.textContent, words = full.split(/\s+/); let lo = 0, hi = words.length - 1;
        while (lo < hi) { const m = (lo + hi + 1) >> 1; el.textContent = words.slice(0, m).join(' '); if (over()) hi = m - 1; else lo = m; }
        if (lo > 0) { el.textContent = words.slice(0, lo).join(' '); q.unshift({ h: '<p class="tx">' + esc(words.slice(lo).join(' ')) + '</p>', tx: true }); pc = mk(); continue; }
        el.textContent = full;
      }
      if (pc.children.length > els.length) { els.forEach(e => e.remove()); pc = mk(); els.forEach(e => pc.appendChild(e)); }
    }
    const n = pages.length; pages.forEach((d, i) => { const f = document.createElement('div'); f.className = 'pft'; f.innerHTML = '<span>Page ' + (i + 1) + ' of ' + n + '</span><span>' + esc(footer) + '</span>'; d.appendChild(f); });
    return pages.map(d => new XMLSerializer().serializeToString(d));
  } finally { wrap.remove(); }
}
function petPageImage(x, sc = 2) {
  return new Promise((res, rej) => {
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="794" height="1123"><foreignObject x="0" y="0" width="794" height="1123"><div xmlns="http://www.w3.org/1999/xhtml"><style>' + PETCSS + '</style>' + x + '</div></foreignObject></svg>';
    const im = new Image(); im.onload = () => { const c = document.createElement('canvas'); c.width = 794 * sc; c.height = 1123 * sc; const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.drawImage(im, 0, 0, c.width, c.height); c.toBlob(b => b ? res(b) : rej(new Error('blob')), 'image/jpeg', .92); };
    im.onerror = () => rej(new Error('svg')); im.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
  });
}
async function petPDF(m) {
  const pages = petPages(m), imgs = []; for (const x of pages) imgs.push(new Uint8Array(await (await petPageImage(x, 2)).arrayBuffer()));
  const W = 1588, H = 2246, PW = 595.28, PH = 841.89, parts = [], offs = []; let off = 0;
  const push = s => { const b = typeof s === 'string' ? enc.encode(s) : s; parts.push(b); off += b.length; };
  const obj = (n, body) => { offs[n] = off; push(n + ' 0 obj\n'); if (typeof body === 'string') push(body); else for (const x of body) push(x); push('\nendobj\n'); };
  push('%PDF-1.4\n'); obj(1, '<</Type/Catalog/Pages 2 0 R>>'); obj(2, '<</Type/Pages/Kids[' + imgs.map((_, i) => (5 + i * 3) + ' 0 R').join(' ') + ']/Count ' + imgs.length + '>>');
  imgs.forEach((b, i) => {
    obj(3 + i * 3, ['<</Type/XObject/Subtype/Image/Width ' + W + '/Height ' + H + '/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode/Length ' + b.length + '>>\nstream\n', b, '\nendstream']);
    const c = 'q ' + PW + ' 0 0 ' + PH + ' 0 0 cm /Im0 Do Q'; obj(4 + i * 3, '<</Length ' + c.length + '>>\nstream\n' + c + '\nendstream');
    obj(5 + i * 3, '<</Type/Page/Parent 2 0 R/MediaBox[0 0 ' + PW + ' ' + PH + ']/Resources<</XObject<</Im0 ' + (3 + i * 3) + ' 0 R>>>>/Contents ' + (4 + i * 3) + ' 0 R>>');
  });
  const n = 3 + imgs.length * 3, xr = off; let x = 'xref\n0 ' + n + '\n0000000000 65535 f \n'; for (let i = 1; i < n; i++) x += String(offs[i]).padStart(10, '0') + ' 00000 n \n';
  push(x + 'trailer\n<</Size ' + n + '/Root 1 0 R>>\nstartxref\n' + xr + '\n%%EOF'); return new Blob(parts, { type: 'application/pdf' });
}


/* ----- Word (.docx) ----- */
function petDocx(p, t, h) {
  const X = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'), FONT = 'Simplified Arabic', NAVY = '0B1A3A', GOLD = '8A6D1F';
  const rp = (o = {}) => '<w:rPr><w:rFonts w:ascii="' + (o.ltr ? 'Georgia' : FONT) + '" w:hAnsi="' + (o.ltr ? 'Georgia' : FONT) + '" w:cs="' + FONT + '"/>' + (o.b ? '<w:b/><w:bCs/>' : '') + (o.c ? '<w:color w:val="' + o.c + '"/>' : '') + '<w:sz w:val="' + (o.s || 28) + '"/><w:szCs w:val="' + (o.s || 28) + '"/>' + (o.ltr ? '' : '<w:rtl/>') + '</w:rPr>';
  const run = (s, o) => '<w:r>' + rp(o) + '<w:t xml:space="preserve">' + X(s) + '</w:t></w:r>';
  const par = (runs, o = {}) => '<w:p><w:pPr>' + (o.shd ? '<w:shd w:val="clear" w:color="auto" w:fill="' + o.shd + '"/>' : '') + (o.ltr ? '' : '<w:bidi/>') + '<w:spacing w:before="' + (o.sb || 0) + '" w:after="' + (o.sa == null ? 60 : o.sa) + '" w:line="' + (o.line || 330) + '" w:lineRule="auto"/>' + (o.jc ? '<w:jc w:val="' + o.jc + '"/>' : '') + '</w:pPr>' + runs + '</w:p>';
  const lines = (s, o) => String(s).split('\n').map(l => par(run(l, o), o)).join('');
  const bd = (c, sz) => ['top', 'left', 'bottom', 'right'].map(k => '<w:' + k + ' w:val="single" w:sz="' + (sz || 6) + '" w:space="0" w:color="' + c + '"/>').join('');
  const tc = (inner, o = {}) => '<w:tc><w:tcPr><w:tcW w:w="' + o.w + '" w:type="dxa"/>' + (o.vm ? '<w:vMerge' + (o.vm === 'r' ? ' w:val="restart"' : '') + '/>' : '') + (o.bd ? '<w:tcBorders>' + bd(o.bd) + '</w:tcBorders>' : '') + (o.shd ? '<w:shd w:val="clear" w:color="auto" w:fill="' + o.shd + '"/>' : '') + (o.va ? '<w:vAlign w:val="' + o.va + '"/>' : '') + '</w:tcPr>' + (inner || '<w:p/>') + '</w:tc>';
  const tbl = (cols, rows, o = {}) => '<w:tbl><w:tblPr><w:bidiVisual/><w:tblW w:w="' + cols.reduce((a, b) => a + b, 0) + '" w:type="dxa"/>' + (o.b ? '<w:tblBorders>' + o.b + '</w:tblBorders>' : '') + '<w:tblLayout w:type="fixed"/><w:tblCellMar><w:left w:w="100" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>' + cols.map(c => '<w:gridCol w:w="' + c + '"/>').join('') + '</w:tblGrid>' + rows.map(r => '<w:tr>' + r + '</w:tr>').join('') + '</w:tbl>';
  const sp = par('', { sa: 0, line: 120 });
  const f = p.f || {}, dots = '........', pl = (p.pl || []).filter(x => x), df = (p.df || []).filter(x => x.n);
  const logo = Uint8Array.from(atob(PET_LOGO.split(',')[1]), c => c.charCodeAt(0)); const lw = (logo[16] << 24 | logo[17] << 16 | logo[18] << 8 | logo[19]) || 300, lh = (logo[20] << 24 | logo[21] << 16 | logo[22] << 8 | logo[23]) || 300; const EH = 1000000, EW = Math.round(EH * lw / lh);
  const pic = '<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="' + EW + '" cy="' + EH + '"/><wp:docPr id="1" name="logo"/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="0" name="logo.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rId10"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="' + EW + '" cy="' + EH + '"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>';
  const en = String(h.en).split('\n'); let body = '';
  body += tbl([4100, 2300, 4100], [tc(par(run(h.lawyer, { b: 1, s: 28, c: NAVY }), { sa: 20 }) + lines(h.titles, { s: 22, c: GOLD, b: 1 }), { w: 4100, va: 'center' }) + tc(par(pic, { jc: 'center', sa: 0 }), { w: 2300, va: 'center' }) + tc(par(run(en[0] || '', { ltr: 1, b: 1, s: 24, c: NAVY }), { ltr: 1, sa: 20 }) + en.slice(1).map(l => par(run(l, { ltr: 1, s: 20, c: GOLD }), { ltr: 1, sa: 0 })).join(''), { w: 4100, va: 'center' })], { b: '<w:top w:val="single" w:sz="18" w:space="0" w:color="111111"/><w:bottom w:val="single" w:sz="6" w:space="0" w:color="999999"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="BBBBBB"/>' });
  if (h.addr || h.phone) body += tbl([10500], [tc(par(run((h.addr || '') + (h.addr && h.phone ? '   |   ' : '') + (h.phone ? 'هاتف: ' + h.phone : ''), { b: 1, s: 20 }), { jc: 'center', sa: 0 }), { w: 10500, shd: 'EFE7CF' })]);
  body += sp;
  const box = (inner) => ({ w: 3500, bd: 'B79A4A', shd: 'FAF6EA' });
  const rowA = tc(par(run('أنه في يوم ' + (f.day || dots) + '    الموافق ' + (f.date || '  /   / ٢٠٢٦'))) + par(run(t.intro)) + par(run(pl.length ? pl.map((n, i) => arD(i + 1) + '- ' + n).join('    ') : dots, { b: 1 })) + par(run(t.residing + ' ' + (f.plAddr || dots))) + par(run(t.dom + ' ' + (f.domicile || h.domicile))), { w: 6900, vm: 'r' }) + tc(par(run('الموضوع', { b: 1, s: 30 }), { jc: 'center', sa: 20 }) + par(run(t.subject || dots), { jc: 'center' }) + String(t.requester).split('\n').map(l => par(run(l, { b: 1, c: GOLD }), { jc: 'center', sa: 20 })).join('') + par(run(t.who, { b: 1, c: GOLD }), { jc: 'center' }), { w: 3600, bd: 'B79A4A', shd: 'FAF6EA' });
  const rowB = tc('<w:p/>', { w: 6900, vm: 'c' }) + tc(par(run('توكيل رقم ' + (f.poaNo || dots) + ' ت ' + (f.poaYear || '٢٠٢٦') + ' توثيق', { b: 1 }), { jc: 'center', sa: 20 }) + par(run(f.poaOffice || dots, { b: 1 }), { jc: 'center' }), { w: 3600, bd: 'B79A4A', shd: 'FAF6EA' });
  body += tbl([6900, 3600], [rowA, rowB]) + sp;
  body += tbl([3000, 4500, 3000], [tc(par(run(t.bailiff, { b: 1 })), { w: 3000 }) + tc(par(run('محكمة ' + (f.court || dots), { b: 1 }), { jc: 'center' }), { w: 4500 }) + tc(par(run(t.served, { b: 1 })), { w: 3000 })]);
  const dl = df.length ? df : [{ n: dots }], drows = []; for (let i = 0; i < dl.length; i += 2) drows.push([dl[i], dl[i + 1]].map(d => tc(d ? par(run(arD(dl.indexOf(d) + 1) + '- السيد / '), '') .replace('</w:p>', run(d.n, { b: 1 }) + (d.a ? run(' وشهرته (' + d.a + ')') : '') + '</w:p>') : '<w:p/>', { w: 5250 })).join(''));
  body += tbl([5250, 5250], drows);
  body += par(run(t.allIn + ' ') + run(f.defAddr || dots, { b: 1 })) + par(run(t.attn + ' ' + (f.attn || '')));
  body += par(run(t.bodyTitle, { b: 1, s: 34, c: 'FFFFFF' }), { shd: NAVY, jc: 'center', sb: 160, sa: 120 });
  String(p.body || '').split('\n').filter(x => x.trim()).forEach(x => { body += par(run(x), { jc: 'both', sa: 100, line: 380 }); });
  const cs = (p.cards || []).filter(c => c.t || c.b || c.q || c.e || c.w), crows = [];
  const cell = c => c ? tc(par(run(t.cardTitle + ' ' + c.t, { b: 1, s: 24, c: NAVY }), { sa: 40 }) + [['الحد البحري', c.b], ['الحد القبلي', c.q], ['الحد الشرقي', c.e], ['الحد الغربي', c.w]].map(a => par(run(a[0] + ': ', { b: 1, s: 24 }).replace('</w:r>', '</w:r>') + run(a[1] || '', { s: 24 }), { sa: 30 }).replace(/<w:p><w:pPr>/, '<w:p><w:pPr>')).join(''), { w: 5250, bd: 'CDBF93' }) : tc('<w:p/>', { w: 5250 });
  for (let i = 0; i < cs.length; i += 2) crows.push(cell(cs[i]) + cell(cs[i + 1]));
  if (crows.length) body += sp + tbl([5250, 5250], crows);
  const NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"';
  const fld = c => '<w:r><w:rPr><w:color w:val="FFFFFF"/><w:sz w:val="22"/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:rPr><w:color w:val="FFFFFF"/><w:sz w:val="22"/></w:rPr><w:instrText xml:space="preserve"> ' + c + ' </w:instrText></w:r><w:r><w:rPr><w:color w:val="FFFFFF"/><w:sz w:val="22"/></w:rPr><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:rPr><w:color w:val="FFFFFF"/><w:sz w:val="22"/></w:rPr><w:t>1</w:t></w:r><w:r><w:rPr><w:color w:val="FFFFFF"/><w:sz w:val="22"/></w:rPr><w:fldChar w:fldCharType="end"/></w:r>';
  const wt = s => '<w:r><w:rPr><w:rFonts w:ascii="' + FONT + '" w:hAnsi="' + FONT + '" w:cs="' + FONT + '"/><w:color w:val="FFFFFF"/><w:sz w:val="22"/><w:szCs w:val="22"/><w:rtl/></w:rPr><w:t xml:space="preserve">' + s + '</w:t></w:r>';
  const ftr = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:ftr ' + NS + '><w:p><w:pPr><w:pBdr><w:top w:val="single" w:sz="18" w:space="1" w:color="A8893A"/></w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="' + NAVY + '"/><w:bidi/><w:jc w:val="center"/></w:pPr>' + wt('صفحة ') + fld('PAGE') + wt(' من ') + fld('NUMPAGES') + '<w:r><w:rPr><w:rFonts w:ascii="' + FONT + '" w:hAnsi="' + FONT + '" w:cs="' + FONT + '"/><w:color w:val="FFFFFF"/><w:sz w:val="22"/><w:szCs w:val="22"/><w:rtl/></w:rPr><w:t xml:space="preserve">      |      ' + X(h.footer) + '</w:t></w:r></w:p></w:ftr>';
  const doc = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document ' + NS + '><w:body>' + body + '<w:sectPr><w:footerReference w:type="default" r:id="rId1"/><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="700" w:right="700" w:bottom="900" w:left="700" w:header="400" w:footer="300" w:gutter="0"/><w:bidi/></w:sectPr></w:body></w:document>';
  const u = s => enc.encode(s), H = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  const files = [
    { name: '[Content_Types].xml', data: u(H + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/></Types>') },
    { name: '_rels/.rels', data: u(H + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>') },
    { name: 'word/document.xml', data: u(doc) },
    { name: 'word/footer1.xml', data: u(ftr) },
    { name: 'word/_rels/document.xml.rels', data: u(H + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/><Relationship Id="rId10" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/logo.png"/></Relationships>') },
    { name: 'word/media/logo.png', data: logo }
  ];
  return new Blob([makeZip(files)], { type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' });
}


/* ----- UI ----- */
async function petShare(m, title, kind) {
  try {
    toast('جاري تجهيز الملف…', 6000); const ttl = (title || 'عريضة').replace(/[\\/:*?"<>|\n\r]/g, '_').slice(0, 50);
    const blob = kind === 'pdf' ? await petPDF(m) : petDocxM(m), fn = ttl + (kind === 'pdf' ? '.pdf' : '.docx'), file = new File([blob], fn, { type: blob.type });
    if (navigator.canShare && navigator.canShare({ files: [file] })) { try { await navigator.share({ files: [file], title: fn }); return; } catch (e) { if (e.name === 'AbortError') return; } }
    download(blob, fn); toast('اتنزل في التنزيلات');
  } catch (e) { console.warn('petShare', e); toast('تعذر تجهيز الملف'); }
}
const PET_START = [
  { sk: 'gasb', name: 'طرد للغصب مع التسليم', m: () => PET_STARTER() },
  { sk: 'indhar', name: 'إنذار على يد محضر', m: () => Object.assign(PET_M0(), { subject: 'انذار علي يد محضر', requester: 'كطلب الطالب\nوتحت مسئوليته\nوكيل الطالب', pl: [''], residing: 'والمقيم في:', dom: 'ومحله المختار', df: [{ n: '', a: '' }], allIn: 'والمقيم في:', attnLbl: 'مخاطباً معهم /', paras: ['بموجب إيصال أمانة ، تسلّم المنذر إليه مبلغاً وقدره ........ ( ........ جنيه مصري ) على سبيل الأمانة، وذلك لتوصيله وتسليمه إلى السيد / ........ إلا أن المنذر إليه قد أخلّ بالتزامه ولم يقم بتوصيل المبلغ أو رده حتى تاريخه رغم المطالبات الودية المتكررة، فإن امتناعه عن السداد أو الرد يُعد تبديداً لمبلغ الأمانة وإضراراً بحقوق الطالب.', 'بناء عليه', 'أنا المحضر سالف الذكر قد أنذرت المنذر إليه رسمياً بنص هذا الإنذار، ونبهت عليه بضرورة سداد وتأدية مبلغ الأمانة وقدره ........ ( ........ جنيه مصري ) إلى الطالب خلال مهلة أقصاها ........ يوم من تاريخ إعلان هذا الإنذار، وذلك في محله المختار أو عن طريق سداد المبلغ وإثبات ذلك رسمياً؛ وإلا سيضطر الطالب آسفاً لاتخاذ كافة الإجراءات القانونية والجزائية والمدنية قبله للمطالبة بحقه ومصاريف وأتعاب المحاماة، مع حفظ كافة الحقوق القانونية الأخرى للطالب.', 'ولأجل العلم ،،'], cards: [] }) }
];
async function petSeed() {
  let rec = S.pset.find(x => x.id === 'ps_seed'), seen = rec ? rec.v : [], ch = false;
  for (const s of PET_START) {
    if (seen.includes(s.sk)) continue;
    if (!S.pt.some(x => x.m && (x.sk === s.sk || x.name === s.name))) { const t = { id: uid('pt'), ts: Date.now(), name: s.name, sk: s.sk, m: s.m() }; S.pt.push(t); await saveRec('pt', t); }
    seen = seen.concat(s.sk); ch = true;
  }
  if (ch) { rec = { id: 'ps_seed', v: seen }; await saveRec('ps', rec); S.pset = S.pset.filter(x => x.id !== 'ps_seed'); S.pset.push(rec); }
}
const petTpls = () => S.pt.filter(x => x.m), petDocs = () => S.pp.filter(x => x.m);
async function petHome() {
  await petSeed();
  const sh = sheet('<h2>📄 العرائض</h2><div class="psec">القوالب</div><div id="pt-l"></div><button class="btn sec block" id="pt-new">➕ قالب جديد (فاضي)</button><div class="psec">عرائض محفوظة</div><div id="pp-l"></div><button class="btn sec block" data-a="close">إغلاق</button>', 'full');
  const q = i => sh.querySelector(i);
  const draw = () => {
    q('#pt-l').innerHTML = petTpls().map(t => '<div class="card" style="margin-bottom:8px"><b>' + esc(t.name || 'بدون اسم') + '</b><div class="row" style="gap:6px;margin-top:6px;flex-wrap:wrap"><button class="btn" data-u="' + t.id + '">▶ عريضة جديدة</button><button class="btn sec" data-e="' + t.id + '">✏️ تعديل القالب</button><button class="btn sec" data-c="' + t.id + '">📋 نسخة</button><button class="btn sec" data-d="' + t.id + '">🗑️</button></div></div>').join('');
    const L = [...petDocs()].sort((a, b) => b.ts - a.ts); q('#pp-l').innerHTML = L.length ? L.map(p => '<div class="card" style="margin-bottom:8px"><b>' + esc(p.title) + '</b><div class="muted">' + new Date(p.ts).toLocaleDateString('ar-EG') + '</div><div class="row" style="gap:6px;margin-top:6px"><button class="btn" data-o="' + p.id + '">فتح</button><button class="btn sec" data-x="' + p.id + '">🗑️ حذف</button></div></div>').join('') : '<p class="muted">لسه مفيش عرائض محفوظة.</p>';
  };
  draw();
  sh.onclick = async e => {
    const d = e.target.dataset || {}, T = id => S.pt.find(x => x.id === id);
    if (d.u) { const t = T(d.u), p = { id: uid('pp'), ts: Date.now(), title: 'عريضة - ' + t.name, tplId: t.id, m: petClone(t.m) }; S.pp.push(p); await saveRec('pp', p); closeSheet(sh.firstChild); petEditor(p, 'pp'); }
    else if (d.e) { closeSheet(sh.firstChild); petEditor(T(d.e), 'pt'); }
    else if (d.c) { const t = T(d.c), n = { id: uid('pt'), ts: Date.now(), name: t.name + ' (نسخة)', m: petClone(t.m) }; S.pt.push(n); await saveRec('pt', n); draw(); toast('اتعمل نسخة'); }
    else if (d.d) { const t = T(d.d); if (!confirm('تحذف القالب «' + t.name + '»؟ العرائض المحفوظة مش هتتمسح.')) return; await delRec(t.id); S.pt = S.pt.filter(x => x !== t); draw(); }
    else if (d.o) { const p = S.pp.find(x => x.id === d.o); closeSheet(sh.firstChild); petEditor(p, 'pp'); }
    else if (d.x) { const p = S.pp.find(x => x.id === d.x); if (!confirm('تحذف العريضة «' + p.title + '»؟')) return; await delRec(p.id); S.pp = S.pp.filter(x => x !== p); draw(); }
  };
  q('#pt-new').onclick = async () => { const n = { id: uid('pt'), ts: Date.now(), name: 'قالب جديد', m: PET_M0() }; S.pt.push(n); await saveRec('pt', n); closeSheet(sh.firstChild); petEditor(n, 'pt'); };
}
function petPreview(m, title) {
  const sh = sheet('<h2>👁 معاينة الصفحات</h2><div id="pv" style="background:#cbd5e1;padding:6px;border-radius:8px;text-align:center">جاري التجهيز…</div><div class="row" style="gap:6px;margin-top:8px"><button class="btn" id="v_pdf">📄 PDF</button><button class="btn" id="v_doc">📘 Word</button></div><button class="btn sec block" data-a="close">رجوع للتعديل</button>', 'full');
  try { const pages = petPages(m), z = Math.min(1, (Math.min(window.innerWidth, 560) - 40) / 794); sh.querySelector('#pv').innerHTML = pages.map(x => '<div style="zoom:' + z + ';margin:0 auto 8px;box-shadow:0 2px 10px #0004;width:794px;background:#fff">' + x + '</div>').join(''); } catch (e) { console.warn(e); sh.querySelector('#pv').textContent = 'تعذر عرض المعاينة'; }
  sh.querySelector('#v_pdf').onclick = () => petShare(m, title, 'pdf'); sh.querySelector('#v_doc').onclick = () => petShare(m, title, 'docx');
}
function petEditor(rec, kind) {
  const m = rec.m, nameK = kind === 'pt' ? 'name' : 'title';
  const sh = sheet('<div class="row" style="gap:6px;align-items:center"><input id="pe-name" value="' + esc(rec[nameK]) + '" placeholder="' + (kind === 'pt' ? 'اسم القالب' : 'اسم العريضة') + '" style="flex:1;margin:0"><button class="btn sec" id="pe-x" style="margin:0">رجوع</button></div><p class="muted" style="margin:6px 0">' + (kind === 'pt' ? '✏️ بتعدّل القالب' : '📝 عريضة') + ': اضغط على أي كلام في الصفحة واكتب أو اتكلم (🎤). بيتحفظ لوحده.</p><div class="pgx-e" id="pe-doc"></div>' + (kind === 'pp' ? '<button class="btn sec block" id="pe-tpl">📋 احفظها كقالب جديد</button>' : '') + '<div class="pe-bar"><button class="btn" id="pe-mic">🎤 إملاء</button><button class="btn sec" id="pe-pv">👁 معاينة</button><button class="btn sec" id="pe-pdf">📄 PDF</button><button class="btn sec" id="pe-doc2">📘 Word</button><button class="btn sec" id="pe-save">💾</button></div>', 'full');
  const q = i => sh.querySelector(i), doc = q('#pe-doc'), sc = doc.closest('.sheet');
  let tm = null, lastLeaf = null, lastRange = null;
  const save = async () => { clearTimeout(tm); tm = null; rec.ts = rec.ts || Date.now(); await saveRec(kind, rec); };
  const later = () => { clearTimeout(tm); tm = setTimeout(save, 1200); };
  const draw = focusK => { const y = sc.scrollTop; doc.innerHTML = petRender(m, true).map(b => b.h).join(''); sc.scrollTop = y; if (focusK) { const e = doc.querySelector('[data-k="' + focusK + '"]'); if (e) e.focus(); } };
  draw();
  doc.addEventListener('input', e => { const t = e.target.closest && e.target.closest('[data-k]'); if (t) { ps(m, t.dataset.k, t.textContent); later(); } });
  doc.addEventListener('focusin', e => { const t = e.target.closest && e.target.closest('[data-k]'); if (t) lastLeaf = t; });
  document.addEventListener('selectionchange', function f() { if (!sh.isConnected) return document.removeEventListener('selectionchange', f); const s = getSelection(); if (s.rangeCount && lastLeaf && lastLeaf.contains(s.anchorNode)) lastRange = s.getRangeAt(0).cloneRange(); });
  doc.addEventListener('click', e => {
    const r = e.target.closest('[data-rm]'), a = e.target.closest('[data-add]');
    if (r) { const [arr, i] = [r.dataset.rm.split('.')[0], +r.dataset.rm.split('.')[1]], it = m[arr][i], has = typeof it === 'string' ? it.trim() : JSON.stringify(Object.values(it).join('')).length > 2; if (has && !confirm('تمسح ده؟')) return; m[arr].splice(i, 1); draw(); later(); }
    else if (a) { const k = a.dataset.add; let fk; if (k === 'pl') { m.pl.push(''); fk = 'pl.' + (m.pl.length - 1); } else if (k === 'df') { m.df.push({ n: '', a: '' }); fk = 'df.' + (m.df.length - 1) + '.n'; } else if (k === 'para') { m.paras.push(''); fk = 'paras.' + (m.paras.length - 1); } else { m.cards.push({ t: '', b: '', q: '', e: '', w: '' }); fk = 'cards.' + (m.cards.length - 1) + '.t'; } draw(fk); later(); }
  });
  q('#pe-name').oninput = e => { rec[nameK] = e.target.value; later(); };
  q('#pe-x').onclick = async () => { await save(); closeSheet(sh.firstChild); petHome(); };
  q('#pe-save').onclick = async () => { await save(); toast('اتحفظ'); };
  q('#pe-pv').onclick = async () => { await save(); petPreview(m, rec[nameK]); };
  q('#pe-pdf').onclick = async () => { await save(); petShare(m, rec[nameK], 'pdf'); };
  q('#pe-doc2').onclick = async () => { await save(); petShare(m, rec[nameK], 'docx'); };
  if (q('#pe-tpl')) q('#pe-tpl').onclick = async () => { const n = { id: uid('pt'), ts: Date.now(), name: (rec.title || 'قالب') + ' (قالب)', m: petClone(m) }; S.pt.push(n); await saveRec('pt', n); toast('اتحفظت كقالب'); };
  const mic = q('#pe-mic'); ['pointerdown', 'mousedown', 'touchstart'].forEach(ev => mic.addEventListener(ev, e => e.preventDefault(), { passive: false }));
  mic.onclick = () => {
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition; if (!SR) return toast('المتصفح ده مبيدعمش الإملاء الصوتي'); if (!navigator.onLine) return toast('الإملاء الصوتي محتاج نت');
    if (!lastLeaf || !lastLeaf.isConnected) return toast('اضغط على المكان اللي عايز تكتب فيه الأول');
    const r = new SR(); r.lang = 'ar-EG'; r.interimResults = false; mic.textContent = '🔴 بسمع…';
    r.onresult = e => { const tx = e.results[0][0].transcript; lastLeaf.focus(); const s = getSelection(); if (lastRange && lastLeaf.contains(lastRange.startContainer)) { s.removeAllRanges(); s.addRange(lastRange); } else { const rg = document.createRange(); rg.selectNodeContents(lastLeaf); rg.collapse(false); s.removeAllRanges(); s.addRange(rg); } const pre = (lastLeaf.textContent && !/\s$/.test(lastLeaf.textContent.slice(0, s.anchorOffset || 0))) ? ' ' : ''; document.execCommand('insertText', false, (lastLeaf.textContent ? pre : '') + tx); };
    r.onerror = e => toast(e.error === 'not-allowed' ? 'اسمح للتطبيق بالميكروفون' : 'الإملاء مشتغلش، جرب تاني'); r.onend = () => { mic.textContent = '🎤 إملاء'; };
    try { r.start(); } catch (x) { mic.textContent = '🎤 إملاء'; }
  };
}

(async () => {
  try { if (location.hostname === 'mahfazti-ahmed-app.github.io') moveNotice(); } catch (e) { }
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => { });
  db = await openDB(); showLock();
})();
(function () { const b = document.createElement('div'); b.textContent = '🧪 نسخة تجريبية: العرائض (المزيد ← العرائض والقوالب)'; b.style.cssText = 'position:fixed;top:2px;left:8px;right:8px;z-index:99999;background:#0b1a3a;color:#fff;font:600 11px sans-serif;text-align:center;padding:2px;border-radius:6px;opacity:.9;pointer-events:none;direction:rtl'; document.body.appendChild(b); })();
