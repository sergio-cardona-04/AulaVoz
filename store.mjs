import { readFileSync } from 'node:fs';
import { randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
const derive = promisify(scrypt);
const run = promisify(execFile);
export const roles = ['admin','capturista','lector'];
export const cloud = process.env.AULA_ENV === 'aws';
export async function aws(...args) {
  const { stdout } = await run('aws', [...args,'--output','json','--no-cli-pager'], {maxBuffer: 8*1024*1024});
  return stdout.trim() ? JSON.parse(stdout) : {};
}
export async function secret(id) { return (await aws('secretsmanager','get-secret-value','--secret-id',id)).SecretString; }
export async function hash(password) {
  const salt = randomBytes(16).toString('hex');
  return 'scrypt:32768:8:1$'+salt+'$'+(await derive(password,salt,64,{N:32768,maxmem:67108864})).toString('hex');
}
export async function verify(password, encoded) {
  const [method,salt,key] = encoded.split('$');
  if(method !== 'scrypt:32768:8:1' || !/^[a-f0-9]{128}$/.test(key)) return false;
  return timingSafeEqual(Buffer.from(key,'hex'),await derive(password,salt,64,{N:32768,maxmem:67108864}));
}
const schema = readFileSync(new URL('schema.sql',import.meta.url),'utf8');
function pgAdapter(client) {
  return async (sql,args=[]) => (await client.query(sql,args)).rows;
}
export async function openStore(admin=false) {
  if (cloud || process.env.DATABASE_URL) {
    const {Pool} = await import('pg');
    let options={connectionString:process.env.DATABASE_URL};
    if(cloud) {
      const login=admin ? JSON.parse(await secret(process.env.ADMIN_SECRET)) :
        {username:'aula_runtime',password:await secret(process.env.DB_SECRET)};
      options={host:process.env.DB_HOST,database:'aulavoz',user:login.username,password:login.password,
        ssl:{ca:readFileSync(process.env.DB_CA,'utf8'),rejectUnauthorized:true}};
    }
    const pool=new Pool(options);
    return {query:pgAdapter(pool),schema:()=>pool.query(schema),close:()=>pool.end(),
      async transaction(fn) {
        const client=await pool.connect();
        try { await client.query('BEGIN'); const result=await fn(pgAdapter(client)); await client.query('COMMIT'); return result; }
        catch(err) {await client.query('ROLLBACK');throw err;} finally {client.release();}
      }};
  }
  const {DatabaseSync}=await import('node:sqlite');
  const db=new DatabaseSync(process.env.LOCAL_DB || new URL('aula.local.sqlite3',import.meta.url));
  db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000');
  const raw=(sql,args=[])=>db.prepare(sql.replace(/\$\d+/g,'?')).all(...args);
  let tail=Promise.resolve();
  function queued(fn){const task=tail.then(fn);tail=task.catch(()=>{});return task;}
  return {query:(sql,args)=>queued(()=>raw(sql,args)),schema:()=>db.exec(schema),close:()=>db.close(),
    transaction:fn=>queued(async()=>{db.exec('BEGIN IMMEDIATE');try {const result=await fn(raw);db.exec('COMMIT');return result;}
      catch(err){db.exec('ROLLBACK');throw err;}})};
}
export async function initialize(db) {
  await db.schema();
  const accounts=await db.transaction(async q=>{
    const created=[];
    for(const school of ['norte','sur']){
      await q('INSERT INTO schools VALUES ($1,$2) ON CONFLICT DO NOTHING',[school,'Escuela '+(school==='norte'?'Norte':'Sur')]);
      for(const role of roles){
        const username=role+'.'+school;
        if((await q('SELECT id FROM members WHERE username=$1',[username])).length) continue;
        const password=randomBytes(15).toString('base64url');
        const rows=await q('INSERT INTO members VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING id',
          [randomUUID(),school,username,await hash(password),role]);
        if(rows.length) created.push({username,password});
      }
    }
    return created;
  });
  return accounts;
}
export async function syncEvents(db,school,id) {
  if(!cloud) return;
  const rows=await db.query('SELECT * FROM events WHERE school=$1 AND notice=$2 AND sent=0',[school,id]);
  for(const row of rows) {
    const item={pk:'ESCUELA#'+school+'#AVISO#'+id,sk:row.happened+'#'+row.id,happened:row.happened,action:row.action,actor:row.actor};
    const encoded=Object.fromEntries(Object.entries(item).map(([k,v])=>[k,{S:v}]));
    await aws('dynamodb','put-item','--table-name',process.env.EVENT_TABLE,'--item',JSON.stringify(encoded));
    await db.query('UPDATE events SET sent=1 WHERE id=$1',[row.id]);
  }
}
export async function history(db,school,id){
  if(!cloud) return db.query('SELECT happened,actor,action FROM events WHERE school=$1 AND notice=$2 ORDER BY happened,id',[school,id]);
  await syncEvents(db,school,id);
  const data=await aws('dynamodb','query','--table-name',process.env.EVENT_TABLE,'--consistent-read','--key-condition-expression','pk = :p',
    '--expression-attribute-values',JSON.stringify({':p':{S:'ESCUELA#'+school+'#AVISO#'+id}}));
  return data.Items.map(row=>({happened:row.happened.S,actor:row.actor.S,action:row.action.S}));
}
