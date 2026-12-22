const extra=[
 'CREATE TABLE IF NOT EXISTS credentials(uid TEXT PRIMARY KEY,mail TEXT UNIQUE,salt TEXT,verifier TEXT)',
 'CREATE TABLE IF NOT EXISTS contacts(a TEXT,b TEXT,sender TEXT,accepted INTEGER,PRIMARY KEY(a,b))',
 'CREATE INDEX IF NOT EXISTS contact_b ON contacts(b)',
 'CREATE TABLE IF NOT EXISTS direct(outing TEXT,target TEXT,expires INTEGER,PRIMARY KEY(outing,target))',
 'CREATE INDEX IF NOT EXISTS direct_target ON direct(target)',
 'CREATE TABLE IF NOT EXISTS pushkey(k INTEGER PRIMARY KEY,priv TEXT,pub TEXT)',
 'CREATE TABLE IF NOT EXISTS devices(endpoint TEXT PRIMARY KEY,sid TEXT UNIQUE)',
 'CREATE TABLE IF NOT EXISTS updates8(uid TEXT PRIMARY KEY,kind TEXT,stamp INTEGER)'
]
async function verifier(password,salt){
 check(typeof password==='string'&&/^[0-9a-f]{64}$/.test(password))
 const key=await crypto.subtle.importKey('raw',bytes(password),'PBKDF2',false,['deriveBits'])
 return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:bytes(salt),iterations:100000},key,256))
}
async function emailId(b){
 check(typeof b.email==='string'&&b.email.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(b.email))
 return hash(b.email.toLowerCase())
}
const url64=buf=>btoa(String.fromCharCode(...new Uint8Array(buf))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
const ec={name:'ECDSA',namedCurve:'P-256'}
async function vapid(sql){
 const read=()=>sql('SELECT priv,pub FROM pushkey WHERE k=1').first()
 const key=await read()
 if(key)return key
 const pair=await crypto.subtle.generateKey(ec,true,['sign','verify'])
 await sql('INSERT OR IGNORE INTO pushkey VALUES(1,?,?)',JSON.stringify(await crypto.subtle.exportKey('jwk',pair.privateKey)),url64(await crypto.subtle.exportKey('raw',pair.publicKey))).run()
 return read()
}
function endpointOK(s){
 return typeof s==='string'&&s.length<2048&&/^https:\/\/(?:[a-z0-9-]+\.push\.apple\.com|push\.apple\.com|fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com)\/[a-zA-Z0-9_:.\-\/=%]+$/.test(s)
}
async function dispatch(sql,ids,kind){
 if(!ids.length)return
 const now=Date.now(),list=JSON.stringify(ids)
 await sql("INSERT OR REPLACE INTO updates8 SELECT value,?,? FROM json_each(?)",kind,now,list).run()
 const {results}=await sql('SELECT endpoint FROM devices JOIN sessions ON sid=digest WHERE expires>? AND uid IN (SELECT value FROM json_each(?)) LIMIT 40',now,list).all()
 if(!results.length)return
 const {priv,pub}=await vapid(sql)
 const key=await crypto.subtle.importKey('jwk',JSON.parse(priv),ec,false,['sign'])
 const send=async({endpoint})=>{
  if(!endpointOK(endpoint))return
  const head=url64(bytes(JSON.stringify({typ:'JWT',alg:'ES256'})))
  const data=url64(bytes(JSON.stringify({aud:new URL(endpoint).origin,sub:'https://doro-app.pages.dev/',exp:Math.floor(now/1000)+3600})))
  const msg=head+'.'+data
  const sig=url64(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,bytes(msg)))
  const res=await fetch(endpoint,{method:'POST',redirect:'manual',headers:{TTL:'3600',Authorization:'vapid t='+msg+'.'+sig+', k='+pub},body:''})
  if([410,404].includes(res.status))await sql('DELETE FROM devices WHERE endpoint=?',endpoint).run()
  await res.body?.cancel()
 }
 for(let i=0;i<results.length;i+=4)await Promise.allSettled(results.slice(i,i+4).map(send))
}
async function friends(sql,u,now){
 const {results:people}=await sql('SELECT accounts.id,name,handle,accepted,sender=? AS outgoing FROM contacts JOIN accounts ON accounts.id=CASE WHEN a=? THEN b ELSE a END JOIN profiles ON profiles.uid=accounts.id WHERE a=? OR b=?',u,u,u,u).all()
 const {results:invites}=await sql("SELECT outing,json_extract(doc,'$.name') title,accounts.name,handle FROM direct JOIN outings ON outing=outings.id JOIN accounts ON owner=accounts.id JOIN profiles ON profiles.uid=owner WHERE target=? AND expires>? AND NOT EXISTS(SELECT 1 FROM json_each(guests) WHERE value=target)",u,now).all()
 return {people,invites}
}
async function social(sql,b,u,now,notify){
 const target=b.target
 if(b.op==='friends')return friends(sql,u,now)
 if(b.op==='respond'){
  check(typeof b.id==='string'&&typeof b.yes==='boolean')
  if(b.yes){
   const row=await sql("UPDATE outings SET guests=json_insert(guests,'$[#]',?) WHERE id=? AND EXISTS(SELECT 1 FROM direct WHERE target=? AND outing=outings.id AND expires>?) AND json_array_length(guests)<50 AND NOT "+access+" RETURNING id",u,b.id,u,now,u,u).first()
   check(row,409)
  }
  await sql('DELETE FROM direct WHERE outing=? AND target=?',b.id,u).run()
  return friends(sql,u,now)
 }
 const mine=await sql('SELECT handle FROM profiles WHERE uid=?',u).first()
 check(mine?.handle,428)
 if(b.op==='lookup'){
  check(typeof b.handle==='string'&&/^[A-Za-z0-9_]{3,24}$/.test(b.handle))
  const person=await sql('SELECT id,name,handle FROM accounts JOIN profiles ON accounts.id=profiles.uid WHERE handle=? AND uid<>?',b.handle,u).first()
  return {person:person||null}
 }
 check(typeof target==='string'&&target!==u&&target.length===36)
 const [a,z]=[u,target].sort()
 const relation=await sql('SELECT * FROM contacts WHERE a=? AND b=?',a,z).first()
 if(b.op==='befriend'){
  check(!relation,409)
  const made=await sql('INSERT OR IGNORE INTO contacts SELECT ?,?,?,0 WHERE EXISTS(SELECT 1 FROM profiles WHERE uid=? AND handle=?) RETURNING a',a,z,u,target,b.handle||'').first()
  check(made,409);notify([target],'friend')
 }else if(b.op==='accept'){
  check(await sql('UPDATE contacts SET accepted=1 WHERE a=? AND b=? AND sender=? AND accepted=0 RETURNING a',a,z,target).first(),409)
  notify([target],'accepted')
 }else if(b.op==='unlink'){
  await sql('DELETE FROM contacts WHERE a=? AND b=?',a,z).run()
  await sql('DELETE FROM direct WHERE (target=? AND outing IN (SELECT id FROM outings WHERE owner=?)) OR (target=? AND outing IN (SELECT id FROM outings WHERE owner=?))',target,u,u,target).run()
 }else if(b.op==='direct'){
  check(relation?.accepted&&typeof b.id==='string',403)
  const made=await sql('INSERT INTO direct SELECT id,?,? FROM outings WHERE id=? AND owner=? AND NOT EXISTS(SELECT 1 FROM json_each(guests) WHERE value=?) ON CONFLICT(outing,target) DO UPDATE SET expires=excluded.expires WHERE direct.expires<=? RETURNING outing',target,now+86400000,b.id,u,target,now).first()
  check(made,412);notify([target],'invite')
 }else throw 400
 return friends(sql,u,now)
}
const photoOK=s=>typeof s==='string'&&(!s||s.length<=38000&&/^data:image\/jpeg;base64,\/9j\/[a-zA-Z0-9+/]+=*$/.test(s))
const schema=[...extra,
 'CREATE TABLE IF NOT EXISTS chat81(seq INTEGER PRIMARY KEY AUTOINCREMENT,room TEXT NOT NULL,author TEXT NOT NULL,txt TEXT NOT NULL,at INTEGER NOT NULL)',
 'CREATE INDEX IF NOT EXISTS chat_room81 ON chat81(room,seq)',
 'CREATE TABLE IF NOT EXISTS profiles (uid TEXT PRIMARY KEY, handle TEXT UNIQUE COLLATE NOCASE, photo TEXT NOT NULL)',
 'CREATE TABLE IF NOT EXISTS polls (outing TEXT PRIMARY KEY,body TEXT NOT NULL,version INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, name TEXT NOT NULL, digest TEXT UNIQUE NOT NULL)',
 'CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, uid TEXT NOT NULL, expires INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS outings (id TEXT PRIMARY KEY, owner TEXT NOT NULL, doc TEXT NOT NULL, revision INTEGER DEFAULT 1, guests TEXT DEFAULT \'[]\', invite TEXT UNIQUE, expiry INTEGER)',
 'CREATE TABLE IF NOT EXISTS limits (ip TEXT PRIMARY KEY, until INTEGER, hits INTEGER)'
]
let ready
const bytes=s=>new TextEncoder().encode(s)
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('')
const hash=async s=>hex(await crypto.subtle.digest('SHA-256',bytes(s)))
const token=()=>hex(crypto.getRandomValues(new Uint8Array(24)))
const access='(owner=? OR EXISTS (SELECT 1 FROM json_each(guests) WHERE value=?))'
function check(ok,status=400){if(!ok)throw status}
function calculate(p){
 const balances=p.people.map(()=>0)
 let total=0
 for(const c of p.costs){
  total+=c.amount
  balances[c.payer]+=c.amount
  const n=c.ids.length,base=Math.floor(c.amount/n)
  c.ids.forEach((id,i)=>balances[id]-=(c.shares?.[i]??(base+Number(i<c.amount%n))))
 }
 for(const x of p.book?.paid||[]){
  balances[p.people.indexOf(x.a)]+=x.n
  balances[p.people.indexOf(x.c)]-=x.n
 }
 const positive=[],negative=[],transfers=[]
 balances.forEach((value,i)=>{if(value)(value>0?positive:negative).push({i,left:Math.abs(value)})})
 const rank=(a,b)=>a.left-b.left
 while(positive.length&&negative.length){
  const a=negative.sort(rank).at(-1),b=positive.sort(rank).at(-1)
  const amount=Math.min(a.left,b.left)
  transfers.push([a.i,b.i,amount])
  if(!(a.left-=amount))negative.pop()
  if(!(b.left-=amount))positive.pop()
 }
 return {total,balances,transfers}
}
function validate(p){
 const str=(s,n)=>typeof s==='string'&&s.length<=n&&s.trim()
 check(p&&str(p.name,70)&&Array.isArray(p.people)&&p.people.length<=100&&p.people.every(s=>str(s,35))&&new Set(p.people).size===p.people.length)
 check(typeof p.place==='string'&&p.place.length<=100&&typeof p.date==='string'&&(!p.date||/^\d{4}-\d\d-\d\d$/.test(p.date)))
 check(Array.isArray(p.costs)&&p.costs.length<=500)
 const valid=i=>Number.isInteger(i)&&i>=0&&i<p.people.length
 let total=0
 const costs=p.costs.map(({name,payer,amount,ids,category,at,shares})=>{
  check(str(name,60)&&valid(payer)&&Number.isSafeInteger(amount)&&amount>0&&Number.isSafeInteger(total+=amount))
  check(Array.isArray(ids)&&ids.length&&ids.every(valid)&&new Set(ids).size===ids.length)
  if(shares!==undefined)check(Array.isArray(shares)&&shares.length===ids.length&&shares.every(n=>Number.isSafeInteger(n)&&n>0)&&shares.reduce((a,b)=>a+b,0)===amount)
  return {name,payer,amount,ids,shares,at:Number.isSafeInteger(at)&&at>0&&at<=8640000000000000?at:undefined,category:['food','ride','stay','fun','other'].includes(category)?category:'other'}
 })
 const doc=JSON.stringify({name:p.name,people:p.people,place:p.place,date:p.date,costs})
 check(bytes(doc).length<=65000,413)
 check(photoOK(p.cover??''))
 return JSON.stringify({...JSON.parse(doc),cover:p.cover??''})
}
function draw(n){
 const limit=Math.floor(4294967296/n)*n
 let x
 do{x=crypto.getRandomValues(new Uint32Array(1))[0]}while(x>=limit)
 return x%n
}
async function poll(b,u,sql,now){
 const id=b.id
 for(let retry=0;retry<5;retry++){
  const row=await sql('SELECT owner,guests,body,version FROM outings LEFT JOIN polls ON outing=id WHERE id=? AND '+access,id,u,u).first()
  check(row,403)
  const members=[row.owner,...JSON.parse(row.guests)],mine=row.owner===u
  const state=row.body?JSON.parse(row.body):{ideas:[],round:0,active:null,history:[]}
  const a=state.active, ideas=state.ideas
  const prices=state.prices??=ideas.map(()=>null)
  const price=s=>prices[ideas.indexOf(s)]??null
  const validPrice=x=>x==null||Number.isSafeInteger(x)&&x>=0&&x<=1e12
  if(a)for(const who of Object.keys(a.votes))if(!members.includes(who))delete a.votes[who]
  const counts=x=>x.options.map((_,i)=>Object.values(x.votes).filter(v=>v===i).length)
  async function view(){
   const x=state.active
   let names
   if(x?.visible){
    const {results}=await sql('SELECT id,name FROM accounts WHERE id IN (SELECT value FROM json_each(?))',JSON.stringify(Object.keys(x.votes))).all()
    names=x.options.map((_,i)=>results.filter(r=>x.votes[r.id]===i).map(r=>r.name))
   }
   return {ideas,prices,round:state.round,history:state.history,size:members.length,version:state.version||0,serverTime:Date.now(),expired:state.expired||false,
    active:x?{options:x.options,counts:counts(x),visible:!!x.visible,names,end:x.end||0,myVote:x.votes[u]??-1}:null}
  }
  function finish(winner,kind,at,options){
   state.history.unshift({round:state.round,winner,kind,at,price:price(winner),total:a?Object.keys(a.votes).length:0,count:a?counts(a)[a.options.indexOf(winner)]:0})
   state.history.length=Math.min(30,state.history.length)
   state.last={options,counts:a?counts(a):[],index:options.indexOf(winner)}
   state.active=null
  }
  const timedOut=a?.end&&a.end<=now
  if(timedOut){
   const tally=counts(a),max=Math.max(...tally),top=a.options.filter((_,i)=>tally[i]===max)
   if(max)finish(top[draw(top.length)],top.length>1?'tie':'timer',a.end,a.options)
   else {state.active=null;state.expired=true}
  }else{
   if(b.action==='read')return {...await view(),last:state.last}
   if(b.action!=='vote')check(b.version===(row.version||0),409)
   if(['start','close','cancel','remove','spin','price'].includes(b.action))check(mine,403)
   if(b.action==='add'){
    check(!a,409)
    check(typeof b.idea==='string'&&validPrice(b.price))
    const idea=b.idea.normalize('NFC').trim().replace(/\s+/gu,' ')
    check(idea&&idea.length<=50&&ideas.length<30&&!ideas.some(x=>x.toLowerCase()===idea.toLowerCase()),422)
    ideas.push(idea);prices.push(b.price??null)
   }else if(['remove','price'].includes(b.action)){
    check(!a&&ideas.includes(b.idea),409)
    const i=ideas.indexOf(b.idea)
    if(b.action==='price'){check(validPrice(b.price));prices[i]=b.price??null}
    else{ideas.splice(i,1);prices.splice(i,1)}
   }else if(['start','spin'].includes(b.action)){
    check(!a,409)
    const opts=b.options,minutes=b.minutes??0,skip=b.skip??0
    check([0,5,15,30,60,180,1440].includes(minutes)&&[0,1,3].includes(skip))
    const blocked=state.history.slice(0,skip).map(x=>x.winner.toLowerCase())
    check(Array.isArray(opts)&&opts.length>=2&&opts.length<=30&&opts.every(x=>ideas.includes(x)&&!blocked.includes(x.toLowerCase()))&&new Set(opts).size===opts.length,422)
    state.round++;state.expired=false
    if(b.action==='spin')finish(opts[draw(opts.length)],'spin',now,opts)
    else state.active={options:opts,votes:{},visible:b.visible===true,end:minutes?now+minutes*60000:0}
   }else{
    check(a&&state.round===b.round,409)
    if(b.action==='vote'){
     check(!a.visible||b.publicConsent===true,409)
     check(Number.isInteger(b.choice)&&b.choice>=0&&b.choice<a.options.length)
     a.votes[u]=b.choice
    }else if(b.action==='close'){
     const tally=counts(a),max=Math.max(...tally)
     check(max>0&&Number.isInteger(b.choice)&&tally[b.choice]===max,409)
     finish(a.options[b.choice],'vote',now,a.options)
    }else if(b.action==='cancel')state.active=null
    else check(false)
   }
  }
  state.version=(row.version||0)+1
  const doc=JSON.stringify(state)
  const saved=await sql('INSERT INTO polls(outing,body,version) SELECT id,?,? FROM outings WHERE id=? AND owner=? AND guests=? ON CONFLICT(outing) DO UPDATE SET body=excluded.body,version=excluded.version WHERE polls.version=? RETURNING version',doc,state.version,id,row.owner,row.guests,row.version||0).first()
  if(saved)return {...await view(),last:state.last,late:!!timedOut&&b.action!=='read'}
 }
 check(false,409)
}
async function handle(req,db,ctx){
 const now=Date.now()
 check(req.method==='POST'&&req.headers.get('Origin')===new URL(req.url).origin&&req.headers.get('Content-Type')==='application/json',403)
 check(db,503)
 check(Number(req.headers.get('Content-Length')||0)<110000,413)
 const body=await req.text()
 check(body.length<110000,413)
 let b
 try{b=JSON.parse(body)}catch{throw 400}
 const sql=(s,...args)=>args.length?db.prepare(s).bind(...args):db.prepare(s)
 if(!ready)ready=db.batch(schema.filter(s=>!s.startsWith('CREATE INDEX')).map(s=>sql(s))).then(()=>db.batch(schema.filter(s=>s.startsWith('CREATE INDEX')).map(s=>sql(s)))).catch(e=>{ready=null;throw e})
 await ready
 const cookie=(v,ttl)=>'__Host-doro='+v+'; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age='+ttl
 const result=(data={},session)=>Response.json(data,{headers:{'Cache-Control':'no-store',...(session?{'Set-Cookie':session}:{})}})
 const sid=await hash(req.headers.get('Cookie')?.match(/(?:^|; *)__Host-doro=([a-f0-9]{48})(?:;|$)/)?.[1]||'')
 if(b.op==='logout'){
  await sql('DELETE FROM devices WHERE sid=?',sid).run()
  await sql('DELETE FROM sessions WHERE digest=?',sid).run()
  return result({},cookie('',0))
 }
 if(['register','login','password','setup','lookup','befriend','direct','pushOn'].includes(b.op)){
  const ip=await hash(req.headers.get('CF-Connecting-IP')||'local')
  const count=await sql('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(ip) DO UPDATE SET hits=CASE WHEN until<? THEN 1 ELSE hits+1 END, until=CASE WHEN until<? THEN excluded.until ELSE until END RETURNING hits',ip,now+600000,now,now).first()
  check(count.hits<=20,429)
 }
 if(['register','login','password'].includes(b.op)){
  let user,secret
  if(b.op==='register'){
   check(typeof b.name==='string'&&b.name.trim()&&b.name.length<=35)
   user={id:crypto.randomUUID(),name:b.name.trim()}
   secret=token()
   await sql('INSERT INTO accounts VALUES(?,?,?)',user.id,user.name,await hash(secret)).run()
  }else if(b.op==='password'){
   const found=await sql('SELECT uid,salt,verifier FROM credentials WHERE mail=?',await emailId(b)).first()
   const candidate=await verifier(b.proof,found?.salt||token())
   check(found&&await hash(candidate)===await hash(found.verifier),401)
   user=await sql('SELECT id,name FROM accounts WHERE id=?',found.uid).first()
   check(user,401)
  }else{
   check(typeof b.secret==='string'&&/^[a-f0-9]{48}$/.test(b.secret),401)
   user=await sql('SELECT id,name FROM accounts WHERE digest=?',await hash(b.secret)).first()
   check(user,401)
  }
  const session=token(),ttl=2592000
  await sql('DELETE FROM devices WHERE sid=? OR sid NOT IN (SELECT digest FROM sessions WHERE expires>?)',sid,now).run()
  await db.batch([sql('DELETE FROM sessions WHERE expires<?',now),sql('DELETE FROM limits WHERE until<?',now),sql('DELETE FROM sessions WHERE digest=?',sid),sql('INSERT INTO sessions VALUES(?,?,?)',await hash(session),user.id,now+ttl*1000)])
  return result({user,secret},cookie(session,ttl))
 }
 const user=await sql('SELECT id,name FROM accounts JOIN sessions ON accounts.id=sessions.uid WHERE sessions.digest=? AND expires>?',sid,now).first()
 check(user,401)
 const u=user.id
 const notify=(ids,kind)=>{
  if(ctx?.waitUntil)ctx.waitUntil(dispatch(sql,ids,kind).catch(()=>{}))
 }
 const groupNotify=async kind=>{
  if(!ctx?.waitUntil)return
  const group=await sql('SELECT owner,guests FROM outings WHERE id=?',b.id).first()
  if(group)notify([group.owner,...JSON.parse(group.guests)].filter(x=>x!==u),kind)
 }
 if(b.op==='pushEvent')return result(await sql('SELECT kind FROM updates8 WHERE uid=?',u).first()||{})
 if(b.op==='setup'){
  check(u===b.uid&&typeof b.secret==='string'&&b.secret.length===48,403)
  const digest=await hash(b.secret)
  check(await sql('SELECT id FROM accounts WHERE id=? AND digest=?',u,digest).first(),403)
  const salt=token(),mail=await emailId(b),v=await verifier(b.proof,salt)
  try{
   await db.batch([sql('INSERT INTO credentials VALUES(?,?,?,?) ON CONFLICT(uid) DO UPDATE SET mail=excluded.mail,salt=excluded.salt,verifier=excluded.verifier',u,mail,salt,v),sql('DELETE FROM sessions WHERE uid=? AND digest<>?',u,sid)])
  }catch(e){if(String(e).includes('UNIQUE'))throw 406;throw e}
  return result()
 }
 if(b.op==='list')user.hasPassword=!!await sql('SELECT uid FROM credentials WHERE uid=?',u).first()
 if(['friends','lookup','befriend','accept','unlink','direct','respond','pushKey','pushOn','pushOff'].includes(b.op)){
  check(u===b.uid,401)
  if(b.op==='pushKey')return result({key:(await vapid(sql)).pub})
  if(b.op==='pushOn'){
   check(endpointOK(b.endpoint))
   await sql('INSERT OR REPLACE INTO devices VALUES(?,?)',b.endpoint,sid).run()
   notify([u],'enabled');return result()
  }
  if(b.op==='pushOff'){await sql('DELETE FROM devices WHERE sid=?',sid).run();return result()}
  return result(await social(sql,b,u,now,notify))
 }
 if(b.op==='profile'){
  check(b.uid===u,401)
  const {name,handle,photo}=b
  check(typeof name==='string'&&name.trim()&&name.length<=35&&typeof handle==='string'&&(!handle||/^[a-zA-Z0-9_]{3,24}$/.test(handle))&&photoOK(photo))
  try{
   await db.batch([sql('INSERT INTO profiles VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET handle=excluded.handle,photo=excluded.photo',u,handle||null,photo),sql('UPDATE accounts SET name=? WHERE id=?',name.trim(),u)])
  }catch(e){if(String(e).includes('UNIQUE'))throw 422;throw e}
  return result({user:{id:u,name:name.trim(),handle,photo}})
 }
 if(b.op==='pulse'){
  check(b.uid===u,401)
  const {results}=await sql("SELECT id,revision,json_array_length(guests) members,coalesce(version,0) pv,json_extract(body,'$.active.options[0]') IS NOT NULL live,coalesce(json_extract(body,'$.round'),0) round FROM outings LEFT JOIN polls ON outing=id WHERE "+access+' ORDER BY outings.rowid DESC',u,u).all()
  return result({results,socialState:await friends(sql,u,now)})
 }
 if(b.op==='list'){
  Object.assign(user,await sql('SELECT handle,photo FROM profiles WHERE uid=?',u).first()||{})
  const {results}=await sql('SELECT id,owner,revision,doc,json_array_length(guests) AS members FROM outings WHERE '+access+' ORDER BY rowid DESC',u,u).all()
  return result({network:await friends(sql,u,now),pushReady:!!await sql('SELECT sid FROM devices WHERE sid=?',sid).first(),user,plans:results.map(({doc,owner,...meta})=>({...JSON.parse(doc),...meta,mine:owner===u}))})
 }
 check(b.uid===u,401)
 if(b.op==='join'){
  check(typeof b.code==='string'&&b.code.length===48)
  const row=await sql("UPDATE outings SET guests=json_insert(guests,'$[#]',?),invite=NULL WHERE invite=? AND expiry>? AND NOT "+access+" AND json_array_length(guests)<50 RETURNING id",u,await hash(b.code),now,u,u).first()
  check(row,410)
  return result(row)
 }
 if(b.op==='create'){
  const id=crypto.randomUUID()
  await sql('INSERT INTO outings (id,owner,doc) VALUES(?,?,?)',id,u,validate(b.plan)).run()
  return result({id,revision:1,mine:true,members:0})
 }
 check(typeof b.id==='string')
 if(b.op==='money'){
  const row=await sql('SELECT doc,owner,guests FROM outings WHERE id=? AND revision=? AND '+access,b.id,b.revision,u,u).first()
  check(row,409)
  const p=JSON.parse(row.doc),book=p.book??={links:[],pending:[],paid:[]}
  book.links??=[];book.pending??=[]
  const {action,a,c,n}=b
  const link=name=>book.links.find(x=>x.name===name)?.uid
  const valid=name=>p.people.includes(name)
  let recipient
  if(action==='bind'){
   check(row.owner===u,403)
   check(valid(a)&&!book.pending.some(x=>x.a===a||x.c===a),409)
   check(typeof b.handle==='string'&&b.handle.length<=24)
   book.links=book.links.filter(x=>x.name!==a)
   if(b.handle){
    const who=b.handle==='@'?{uid:u}:await sql('SELECT uid FROM profiles WHERE handle=?',b.handle).first()
    check(who&&(who.uid===u||JSON.parse(row.guests).includes(who.uid))&&!book.links.some(x=>x.uid===who.uid),424)
    book.links.push({name:a,uid:who.uid,handle:b.handle})
   }
  }else if(action==='send'){
   check(valid(a)&&valid(c)&&link(a)===u&&link(c)&&link(c)!==u,403)
   check(!book.pending.some(x=>x.a===a||x.c===c),409)
   check(Number.isSafeInteger(n)&&n>0&&calculate(p).transfers.some(([i,j,max])=>p.people[i]===a&&p.people[j]===c&&n<=max))
   book.pending.push({a,c,n,id:crypto.randomUUID(),at:now})
   recipient=link(c)
  }else{
   const item=book.pending.find(x=>x.id===b.pid)
   check(item,409)
   check(action==='cancel'?link(item.a)===u:['confirm','reject'].includes(action)&&link(item.c)===u,403)
   book.pending=book.pending.filter(x=>x!==item)
   if(action==='confirm')book.paid.push({...item,at:now})
   recipient=link(action==='cancel'?item.c:item.a)
  }
  check(bytes(JSON.stringify(book)).length<=60000,413)
  check(await sql('UPDATE outings SET doc=?,revision=revision+1 WHERE id=? AND revision=? AND '+access+' RETURNING revision',JSON.stringify(p),b.id,b.revision,u,u).first(),409)
  if(recipient)notify([recipient],'money')
  return result()
 }
 if(b.op==='chat'){
  check(await sql('SELECT id FROM outings WHERE id=? AND '+access,b.id,u,u).first(),403)
  if(b.text!==undefined){
   check(typeof b.text==='string'&&b.text.trim()&&b.text.length<=600)
   const row=await sql('INSERT INTO chat81(room,author,txt,at) SELECT id,?,?,? FROM outings WHERE id=? AND '+access+' AND (SELECT count(*) FROM chat81 WHERE room=? AND author=? AND at>?)<12 RETURNING seq',u,b.text.trim(),now,b.id,u,u,b.id,u,now-30000).first()
   check(row,429)
   await sql('DELETE FROM chat81 WHERE room=? AND seq<(SELECT seq FROM chat81 WHERE room=? ORDER BY seq DESC LIMIT 1 OFFSET 59)',b.id,b.id).run()
  }
  const {results}=await sql('SELECT seq,name,txt,at,author=? mine FROM chat81 JOIN accounts ON author=accounts.id WHERE room=? AND EXISTS(SELECT 1 FROM outings WHERE id=? AND '+access+') ORDER BY seq DESC LIMIT 60',u,b.id,b.id,u,u).all()
  return result({messages:results.reverse()})
 }
 if(b.op==='poll'){
  const output=await poll(b,u,sql,now)
  if(b.action==='start'&&output.active)await groupNotify('poll')
  return result(output)
 }
 if(b.op==='invite'){
  const code=token()
  check(await sql('UPDATE outings SET invite=?,expiry=? WHERE id=? AND owner=? RETURNING id',await hash(code),now+86400000,b.id,u).first(),403)
  return result({code})
 }
 if(b.op==='reset'){
  check(await sql('SELECT id FROM outings WHERE id=? AND owner=?',b.id,u).first(),403)
  await db.batch([sql("UPDATE outings SET guests='[]',invite=NULL,doc=json_remove(doc,'$.book.links','$.book.pending'),revision=revision+1 WHERE id=? AND owner=?",b.id,u),sql('DELETE FROM direct WHERE outing=?',b.id)])
  return result()
 }
 check(b.op==='update'&&Number.isInteger(b.plan?.revision))
 const current=await sql('SELECT doc,owner FROM outings WHERE id=? AND revision=? AND '+access,b.id,b.plan.revision,u,u).first()
 check(current,409)
 const prev=JSON.parse(current.doc)
 if(current.owner!==u||b.plan.cover===undefined)b.plan.cover=prev.cover||''
 if(current.owner!==u){b.plan.date=prev.date;b.plan.place=prev.place}
 const next=JSON.parse(validate(b.plan))
 if(prev.book){
  check(!prev.book.pending?.length||JSON.stringify(prev.costs)===JSON.stringify(next.costs)&&JSON.stringify(prev.people)===JSON.stringify(next.people),423)
  for(const x of prev.book.paid)check(next.people.includes(x.a)&&next.people.includes(x.c),409)
  for(const x of prev.book.links||[])check(next.people.includes(x.name),409)
  next.book=prev.book
 }
 const row=await sql('UPDATE outings SET doc=?,revision=revision+1 WHERE id=? AND revision=? AND '+access+' RETURNING revision',JSON.stringify(next),b.id,b.plan.revision,u,u).first()
 check(row,409)
 if(b.plan.costs.length>prev.costs.length)await groupNotify("expense")
 return result(row)
}
export default {async fetch(req,env,ctx){
 if(new URL(req.url).pathname!=='/api')return env.ASSETS.fetch(req)
 try{return await handle(req,env.DB,ctx)}
 catch(e){return Response.json({error:true},{status:typeof e==='number'?e:500,headers:{'Cache-Control':'no-store'}})}
}}
