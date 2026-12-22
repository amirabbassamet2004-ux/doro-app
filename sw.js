const cacheName='doro-shell-v82'
self.oninstall=e=>e.waitUntil((async()=>{
 const c=await caches.open(cacheName)
 await c.addAll(['./','./index.html','./manifest.webmanifest','./icon.svg','./touch.png'])
 await self.skipWaiting()
})())
self.onactivate=e=>e.waitUntil((async()=>{
 await Promise.all(['doro-shell-v1','doro-shell-v2','doro-shell-v3','doro-shell-v4','doro-shell-v5','doro-shell-v6','doro-shell-v7','doro-shell-v71','doro-shell-v8','doro-shell-v81'].map(k=>caches.delete(k)))
 await self.clients.claim()
})())
self.onfetch=e=>{
 if(new URL(e.request.url).pathname==='/api'||e.request.method!=='GET'||!e.request.url.startsWith(self.registration.scope))return
 e.respondWith((async()=>{
  const c=await caches.open(cacheName)
  const key=e.request.mode==='navigate'?'./index.html':e.request
  try{
   const r=await fetch(e.request)
   if(r.ok)await c.put(key,r.clone())
   return r
  }catch(err){return await c.match(key)||Response.error()}
 })())
}
self.addEventListener('push',e=>e.waitUntil((async()=>{
 const labels={money:'وضعیت تسویه تغییر کرد',friend:'درخواست دوستی جدید داری',accepted:'درخواست دوستیت پذیرفته شد',invite:'دعوت به دورهمی داری',expense:'خرج جدید ثبت شد',poll:'رأی‌گیری شروع شد',enabled:'اعلان‌های دورو فعال شد'}
 let kind
 try{
  const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:'{"op":"pushEvent"}',signal:AbortSignal.timeout(2000)})
  if(res.ok)kind=(await res.json()).kind
 }catch{}
 await self.registration.showNotification('DORO',{body:labels[kind]||'خبر تازه‌ای در دورو داری',icon:'/touch.png',tag:'doro-'+kind})
})()))
self.addEventListener('notificationclick',e=>{
 e.notification.close()
 e.waitUntil(self.clients.openWindow('/#notifications'))
})
