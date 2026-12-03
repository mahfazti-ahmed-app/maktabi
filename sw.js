const V='maktabi-v4';
const MAP={'icon-192.png':'6-icon-192.png','icon-512.png':'7-icon-512.png','ara.traineddata.gz':'10-ara.traineddata.gz','eng.traineddata.gz':'11-eng.traineddata.gz','tesseract-core-lstm.wasm.js':'12-tesseract-core-lstm.wasm.js','tesseract-core-simd-lstm.wasm.js':'13-tesseract-core-simd-lstm.wasm.js'};
const SHELL=['./','index.html','app.js','style.css','manifest.webmanifest','6-icon-192.png','7-icon-512.png','tesseract.min.js'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(V).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting()));});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==V).map(x=>caches.delete(x)))).then(()=>self.clients.claim()));});
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET'||new URL(e.request.url).origin!==location.origin)return;
  const u=new URL(e.request.url),nm=u.pathname.split('/').pop();let rq=e.request;if(MAP[nm]){u.pathname=u.pathname.slice(0,-nm.length)+MAP[nm];rq=new Request(u.href);}
  const net=()=>fetch(rq,{cache:'no-cache'}).then(res=>{if(res.ok){const cp=res.clone();caches.open(V).then(c=>c.put(rq,cp));}return res;});
  if(MAP[nm])e.respondWith(caches.match(rq).then(r=>r||net()));
  else e.respondWith(net().catch(()=>caches.match(rq,{ignoreSearch:true}).then(r=>r||caches.match('index.html'))));
});
function dueCheck(){
  return new Promise(res=>{const o=indexedDB.open('awraq');o.onerror=()=>res();o.onsuccess=()=>{const db=o.result;if(!db.objectStoreNames.contains('rem'))return res();const t=db.transaction('rem','readwrite');const s=t.objectStore('rem');s.getAll().onsuccess=async ev=>{for(const r of ev.target.result){if(!r.done&&r.fireAt<=Date.now()&&Date.now()-r.fireAt<2*864e5){await self.registration.showNotification('مكتبي - تذكير',{body:r.text,icon:'icon-192.png',tag:r.id,dir:'rtl',lang:'ar'});r.done=true;s.put(r);}}};t.oncomplete=()=>res();};});
}
self.addEventListener('periodicsync',e=>{if(e.tag==='agenda')e.waitUntil(dueCheck());});
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(clients.matchAll({type:'window'}).then(l=>l.length?l[0].focus():clients.openWindow('./')));});
