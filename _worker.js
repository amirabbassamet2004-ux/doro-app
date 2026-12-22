const photoOK=s=>typeof s==='string'&&(!s||s.length<=38000&&/^data:image\/jpeg;base64,\/9j\/[a-zA-Z0-9+/]+=*$/.test(s))
const schema=[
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
function validate(p){
 const str=(s,n)=>typeof s==='string'&&s.length<=n&&s.trim()
 check(p&&str(p.name,70)&&Array.isArray(p.people)&&p.people.length<=100&&p.people.every(s=>str(s,35))&&new Set(p.people).size===p.people.length)
 check(typeof p.place==='string'&&p.place.length<=100&&typeof p.date==='string'&&(!p.date||/^\d{4}-\d\d-\d\d$/.test(p.date)))
 check(Array.isArray(p.costs)&&p.costs.length<=500)
 const valid=i=>Number.isInteger(i)&&i>=0&&i<p.people.length
 let total=0
 const costs=p.costs.map(({name,payer,amount,ids,category,at})=>{
  check(str(name,60)&&valid(payer)&&Number.isSafeInteger(amount)&&amount>0&&Number.isSafeInteger(total+=amount))
  check(Array.isArray(ids)&&ids.length&&ids.every(valid)&&new Set(ids).size===ids.length)
  return {name,payer,amount,ids,at:Number.isSafeInteger(at)&&at>0&&at<=8640000000000000?at:undefined,category:['food','ride','stay','fun','other'].includes(category)?category:'other'}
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
async function handle(req,db){
 const now=Date.now()
 check(req.method==='POST'&&req.headers.get('Origin')===new URL(req.url).origin&&req.headers.get('Content-Type')==='application/json',403)
 check(db,503)
 check(Number(req.headers.get('Content-Length')||0)<110000,413)
 const body=await req.text()
 check(body.length<110000,413)
 let b
 try{b=JSON.parse(body)}catch{throw 400}
 const sql=(s,...args)=>args.length?db.prepare(s).bind(...args):db.prepare(s)
 if(!ready)ready=db.batch(schema.map(s=>sql(s))).catch(e=>{ready=null;throw e})
 await ready
 const cookie=(v,ttl)=>'__Host-doro='+v+'; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age='+ttl
 const result=(data={},session)=>Response.json(data,{headers:{'Cache-Control':'no-store',...(session?{'Set-Cookie':session}:{})}})
 const sid=await hash(req.headers.get('Cookie')?.match(/(?:^|; *)__Host-doro=([a-f0-9]{48})(?:;|$)/)?.[1]||'')
 if(b.op==='logout'){
  await sql('DELETE FROM sessions WHERE digest=?',sid).run()
  return result({},cookie('',0))
 }
 if(['register','login'].includes(b.op)){
  const ip=await hash(req.headers.get('CF-Connecting-IP')||'local')
  const count=await sql('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(ip) DO UPDATE SET hits=CASE WHEN until<? THEN 1 ELSE hits+1 END, until=CASE WHEN until<? THEN excluded.until ELSE until END RETURNING hits',ip,now+600000,now,now).first()
  check(count.hits<=20,429)
  let user,secret
  if(b.op==='register'){
   check(typeof b.name==='string'&&b.name.trim()&&b.name.length<=35)
   user={id:crypto.randomUUID(),name:b.name.trim()}
   secret=token()
   await sql('INSERT INTO accounts VALUES(?,?,?)',user.id,user.name,await hash(secret)).run()
  }else{
   check(typeof b.secret==='string'&&/^[a-f0-9]{48}$/.test(b.secret),401)
   user=await sql('SELECT id,name FROM accounts WHERE digest=?',await hash(b.secret)).first()
   check(user,401)
  }
  const session=token(),ttl=2592000
  await db.batch([sql('DELETE FROM sessions WHERE expires<?',now),sql('DELETE FROM limits WHERE until<?',now),sql('DELETE FROM sessions WHERE digest=?',sid),sql('INSERT INTO sessions VALUES(?,?,?)',await hash(session),user.id,now+ttl*1000)])
  return result({user,secret},cookie(session,ttl))
 }
 const user=await sql('SELECT id,name FROM accounts JOIN sessions ON accounts.id=sessions.uid WHERE sessions.digest=? AND expires>?',sid,now).first()
 check(user,401)
 const u=user.id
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
  return result({results})
 }
 if(b.op==='list'){
  Object.assign(user,await sql('SELECT handle,photo FROM profiles WHERE uid=?',u).first()||{})
  const {results}=await sql('SELECT id,owner,revision,doc,json_array_length(guests) AS members FROM outings WHERE '+access+' ORDER BY rowid DESC',u,u).all()
  return result({user,plans:results.map(({doc,owner,...meta})=>({...JSON.parse(doc),...meta,mine:owner===u}))})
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
 if(b.op==='poll')return result(await poll(b,u,sql,now))
 if(b.op==='invite'){
  const code=token()
  check(await sql('UPDATE outings SET invite=?,expiry=? WHERE id=? AND owner=? RETURNING id',await hash(code),now+86400000,b.id,u).first(),403)
  return result({code})
 }
 if(b.op==='reset'){
  check(await sql("UPDATE outings SET guests='[]',invite=NULL WHERE id=? AND owner=? RETURNING id",b.id,u).first(),403)
  return result()
 }
 check(b.op==='update'&&Number.isInteger(b.plan?.revision))
 const current=await sql('SELECT doc,owner FROM outings WHERE id=? AND revision=? AND '+access,b.id,b.plan.revision,u,u).first()
 check(current,409)
 const prev=JSON.parse(current.doc)
 if(current.owner!==u||b.plan.cover===undefined)b.plan.cover=prev.cover||''
 if(current.owner!==u){b.plan.date=prev.date;b.plan.place=prev.place}
 const row=await sql('UPDATE outings SET doc=?,revision=revision+1 WHERE id=? AND revision=? AND '+access+' RETURNING revision',validate(b.plan),b.id,b.plan.revision,u,u).first()
 check(row,409)
 return result(row)
}
export default {async fetch(req,env){
 if(new URL(req.url).pathname!=='/api')return env.ASSETS.fetch(req)
 try{return await handle(req,env.DB)}
 catch(e){return Response.json({error:true},{status:typeof e==='number'?e:500,headers:{'Cache-Control':'no-store'}})}
}}
