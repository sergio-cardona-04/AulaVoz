import {openStore, initialize, cloud, secret} from './store.mjs';
const db=await openStore(true);
try {
  const created=await initialize(db);
  if(cloud){
    const password=await secret(process.env.DB_SECRET);
    await db.transaction(async q=>{
      // PostgreSQL utility statements require literals. Let PostgreSQL quote the secret.
      const [{literal}]=await q('SELECT quote_literal($1::text) AS literal',[password]);
      if(!(await q("SELECT 1 FROM pg_roles WHERE rolname='aula_runtime'")).length) await q('CREATE ROLE aula_runtime LOGIN PASSWORD '+literal);
      await q('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
      await q('GRANT USAGE ON SCHEMA public TO aula_runtime');
      await q('GRANT SELECT ON schools TO aula_runtime');
      await q('GRANT SELECT,INSERT,DELETE ON invitations TO aula_runtime');
      await q('GRANT SELECT,INSERT,UPDATE ON members,notices,events TO aula_runtime');
    });
  }
  console.table(created);
} finally {await db.close();}
