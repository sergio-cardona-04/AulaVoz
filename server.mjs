import http from 'node:http';
import {randomUUID,randomBytes,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {cloud,secret,openStore,initialize,roles,hash,verify,history,syncEvents} from './store.mjs';

const db=await openStore();
if(!cloud && !process.env.DATABASE_URL){
  const accounts=await initialize(db);
  if(accounts.length) console.table(accounts);
}
const originKey=cloud ? await secret(process.env.ORIGIN_SECRET) : null;
const sessions=new Map(), limits=new Map();
const files=new Map([['/',['index.html','text/html']],['/app.js',['app.js','text/javascript']],['/static/aula.css',['static/aula.css','text/css']]]);
function fail(code,message){throw Object.assign(new Error(message),{status:code});}
function field(value,min,max){
  if(typeof value!=='string' || value.includes('\0') || value.trim().length<min || value.length>max) fail(400,'Revisa los campos y su longitud.');
  return value.trim();
}
async function input(req){
  if(req.headers['x-csrf-token']!=='AulaVoz' || req.headers['content-type']?.split(';')[0]!=='application/json') fail(403,'Petición no autorizada.');
  const chunks=[];let size=0;
  for await(const chunk of req){size+=chunk.length;if(size>16384) fail(413,'Petición demasiado grande.');chunks.push(chunk);}
  try {const data=JSON.parse(Buffer.concat(chunks));if(data && typeof data==='object' && !Array.isArray(data)) return data;}catch{}
  fail(400,'Se esperaba un objeto JSON.');
}
const cleanup=setInterval(()=>{for(const map of [sessions,limits]) for(const [k,v] of map) if(v.until<=Date.now()) map.delete(k);},60000);
cleanup.unref();
const server=http.createServer(async(req,res)=>{
  const rid=randomUUID(), path=(req.url||'/').split('?')[0],method=req.method;
  const route=files.has(path)?path:(/^\/(health|api\/(login|registro|invitaciones|logout|yo|miembros|avisos)(\/[a-f\d-]{36}(\/historial)?)?)$/.test(path)?path:'desconocida');
  res.setHeader('X-Request-ID',rid);res.setHeader('Cache-Control','no-store');
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'");
  res.on('finish',()=>console.log(JSON.stringify({rid,route,method,status:res.statusCode})));
  function json(data,status=200){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(data));}
  try{
    if(cloud && req.headers['x-aula-origin']!==originKey) fail(403,'Origen no autorizado.');
    const ip=cloud ? String(req.headers['cloudfront-viewer-address']||'').replace(/:\d+$/,'') : req.socket.remoteAddress;
    const login=path==='/api/login', registration=path==='/api/registro';
    const key=ip+(login?' login':registration?' registro':' web');
    let bucket=limits.get(key);
    if(!bucket || bucket.until<=Date.now()){bucket={count:0,until:Date.now()+60000};limits.set(key,bucket);}
    if(++bucket.count>((login||registration)?12:180)) fail(429,'Espera un minuto antes de volver a intentar.');
    if(method==='GET' && files.has(path)){
      const [file,type]=files.get(path);res.setHeader('Content-Type',type+'; charset=utf-8');return res.end(readFileSync(new URL(file,import.meta.url)));
    }
    if(method==='GET' && path==='/health'){await db.query('SELECT 1');return json({status:'ok'});}
    const sid=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('aula='))?.slice(5);
    const cookie='; Path=/; HttpOnly; SameSite=Strict'+(cloud?'; Secure':'');
    if(login && method==='POST'){
      const data=await input(req),username=field(data.username,2,80);
      if(typeof data.password!=='string'||data.password.length>128) fail(400,'Contraseña inválida.');
      const [user]=await db.query('SELECT * FROM members WHERE username=$1',[username]);
      if(!user || !await verify(data.password,user.password_hash)) fail(401,'Usuario o contraseña incorrectos.');
      const token=randomBytes(32).toString('hex');sessions.delete(sid);sessions.set(token,{id:user.id,until:Date.now()+4*3600000});
      res.setHeader('Set-Cookie','aula='+token+'; Max-Age=14400'+cookie);return json({ok:true});
    }
    if(registration && method==='POST'){
      const data=await input(req);
      const username=field(data.username,2,80);
      field(data.password,12,128);
      const digest=createHash('sha256').update(field(data.code,32,32)).digest('hex');
      await db.transaction(async q=>{
        const [invitation]=await q('DELETE FROM invitations WHERE token_hash=$1 AND expires_at>$2 RETURNING school',[digest,Date.now()]);
        if(!invitation) fail(400,'La invitación es inválida, caducó o ya se utilizó.');
        const created=await q('INSERT INTO members VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING id',
          [randomUUID(),invitation.school,username,await hash(data.password),'lector']);
        if(!created.length) fail(409,'Elige otro nombre de usuario.');
      });
      return json({ok:true},201);
    }
    const session=sessions.get(sid);
    if(!session || session.until<=Date.now()) fail(401,'Inicia sesión.');
    const [me]=await db.query('SELECT id,school,username,role FROM members WHERE id=$1',[session.id]);
    if(!me) fail(401,'Inicia sesión.');
    const data=method==='GET'?{}:await input(req);
    if(path==='/api/yo' && method==='GET') return json(me);
    if(path==='/api/logout' && method==='POST'){sessions.delete(sid);res.setHeader('Set-Cookie','aula=; Max-Age=0'+cookie);return json({ok:true});}
    if(path==='/api/invitaciones' && method==='POST'){
      if(me.role!=='admin') fail(403,'Se requiere un administrador.');
      const code=randomBytes(24).toString('base64url');
      const digest=createHash('sha256').update(code).digest('hex');
      await db.query('INSERT INTO invitations(token_hash,school,expires_at) VALUES ($1,$2,$3)',[digest,me.school,Date.now()+86400000]);
      return json({code},201);
    }
    if(path==='/api/miembros'){
      if(me.role!=='admin') fail(403,'Se requiere un administrador.');
      if(method==='GET') return json(await db.query('SELECT id,username,role FROM members WHERE school=$1 ORDER BY username',[me.school]));
      if(!roles.includes(data.role)) fail(400,'Rol inválido.');
      if(method==='PATCH'){
        if(data.id===me.id) fail(400,'No puedes cambiar tu propio rol.');
        const target=field(data.id,1,80);
        await db.transaction(async q=>{
          // Serialize role edits within one school and recheck the acting administrator.
          // SQLite starts an immediate transaction; PostgreSQL locks the membership rows.
          const lock=cloud||process.env.DATABASE_URL?' FOR UPDATE':'';
          const members=await q('SELECT id,role FROM members WHERE school=$1 ORDER BY id'+lock,[me.school]);
          if(!members.some(m=>m.id===me.id && m.role==='admin')) fail(403,'Se requiere un administrador.');
          const member=members.find(m=>m.id===target);
          if(!member) fail(404,'Miembro no encontrado.');
          if(member.role==='admin' && data.role!=='admin') fail(403,'El rol de otro administrador está protegido.');
          await q('UPDATE members SET role=$1 WHERE school=$2 AND id=$3',[data.role,me.school,target]);
        });
        return json({ok:true});
      }
      if(method==='POST'){
        const name=field(data.username,2,80);
        field(data.password,12,128);
        const rows=await db.query('INSERT INTO members VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING id',[randomUUID(),me.school,name,await hash(data.password),data.role]);
        if(!rows.length) fail(409,'Ese nombre de usuario ya existe.');return json(rows[0],201);
      }
    }
    const match=path.match(/^\/api\/avisos(?:\/([a-f\d-]{36})(\/historial)?)?$/);
    if(!match) fail(404,'Ruta no encontrada.');
    const [,id,isHistory]=match,school=me.school;
    if(method==='GET'){
      if(!id) return json(await db.query('SELECT id,title,body FROM notices WHERE school=$1 AND retired=0 ORDER BY title,id',[school]));
      const [row]=await db.query('SELECT id,title,body,retired FROM notices WHERE school=$1 AND id=$2',[school,id]);
      if(!row||(!isHistory && row.retired)) fail(404,'Aviso no encontrado.');
      return json(isHistory?await history(db,school,id):row);
    }
    if(me.role!=='capturista') fail(403,'Se requiere un capturista para modificar avisos.');
    if(isHistory || !(id?['PATCH','DELETE']:['POST']).includes(method)) fail(405,'Método no permitido.');
    const notice=id||randomUUID(),action={POST:'Publicado',PATCH:'Editado',DELETE:'Retirado'}[method];
    await db.transaction(async q=>{
      if(method==='POST') await q('INSERT INTO notices(id,school,title,body) VALUES ($1,$2,$3,$4)',[notice,school,field(data.title,1,120),field(data.body,1,3000)]);
      else {
        let rows;
        if(method==='DELETE') rows=await q('UPDATE notices SET retired=1 WHERE school=$1 AND id=$2 AND retired=0 RETURNING id',[school,id]);
        else {
          const [old]=await q('SELECT title,body FROM notices WHERE school=$1 AND id=$2 AND retired=0'+(cloud||process.env.DATABASE_URL?' FOR UPDATE':''),[school,id]);
          if(!old) fail(404,'Aviso no encontrado.');
          rows=await q('UPDATE notices SET title=$1,body=$2 WHERE school=$3 AND id=$4 AND retired=0 RETURNING id',[field(data.title===undefined?old.title:data.title,1,120),field(data.body===undefined?old.body:data.body,1,3000),school,id]);
        }
        if(!rows.length) fail(404,'Aviso no encontrado.');
      }
      await q('INSERT INTO events(id,school,notice,happened,action,actor) VALUES ($1,$2,$3,$4,$5,$6)',[randomUUID(),school,notice,new Date().toISOString(),action,me.username]);
    });
    let pending=false;
    try{await syncEvents(db,school,notice);}catch{pending=true;console.error(JSON.stringify({rid,event:'historial_pendiente'}));}
    return json({id:notice,historialPendiente:pending},id?200:201);
  }catch(e){const status=e.status||503;return json({error:e.status?e.message:'Servicio temporalmente no disponible.',request_id:rid},status);}
});
server.listen(Number(process.env.PORT||(cloud?8080:5000)),cloud?'0.0.0.0':'127.0.0.1',()=>console.log('AulaVoz en puerto '+server.address().port));
