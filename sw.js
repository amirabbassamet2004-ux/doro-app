const cacheName='doro-shell-v2'
self.oninstall=e=>e.waitUntil((async()=>{
 const c=await caches.open(cacheName)
 await c.addAll(['./','./index.html','./manifest.webmanifest','./icon.svg'])
 await self.skipWaiting()
})())
self.onactivate=e=>e.waitUntil((async()=>{
 await caches.delete('doro-shell-v1')
 await self.clients.claim()
})())
self.onfetch=e=>{
 if(e.request.method!=='GET'||!e.request.url.startsWith(self.registration.scope))return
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
