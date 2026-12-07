const el=id=>document.getElementById(id);
let user,editing;
async function api(path,method='GET',data={}){
  const options={method};
  if(method!=='GET'){options.headers={'Content-Type':'application/json','X-CSRF-Token':'AulaVoz'};options.body=JSON.stringify(data);}
  const res=await fetch('/api/'+path,options),value=await res.json();
  if(!res.ok){if(res.status===401) signedOut();throw Error(value.error);}
  return value;
}
function signedOut(){el('inviteCode').textContent='';user=null;el('access').hidden=false;el('board').hidden=el('logout').hidden=true;el('identity').textContent='';el('history').hidden=el('editor').hidden=true;}
function handle(fn){return async e=>{e?.preventDefault();el('feedback').textContent='';try{await fn();}catch(err){el('feedback').textContent=err.message;}};}
function node(tag,text){const n=document.createElement(tag);n.textContent=text;return n;}
function button(label,fn){const b=node('button',label);b.onclick=handle(fn);return b;}
function editor(row){editing=row?.id;el('edit').elements.title.value=row?.title||'';el('edit').elements.body.value=row?.body||'';el('editorTitle').textContent=row?'Editar aviso':'Publicar aviso';el('editor').hidden=false;el('edit').elements.title.focus();}
async function board(){
  const rows=await api('avisos');el('notices').replaceChildren();el('history').hidden=true;
  if(!rows.length) el('notices').append(node('p','Todavía no hay avisos en esta escuela.'));
  for(const row of rows){
    const card=node('article',''),actions=node('div','');actions.className='actions';
    card.append(node('h2',row.title),node('p',row.body),actions);
    actions.append(button('Ver historial',async()=>{
      const events=await api('avisos/'+row.id+'/historial');
      el('historyTitle').textContent='Historial de '+row.title;
      el('events').replaceChildren(...events.map(v=>node('li',new Date(v.happened).toLocaleString()+' · '+v.action+' · '+v.actor)));
      el('history').hidden=false;el('history').scrollIntoView();
    }));
    if(user.role==='capturista') actions.append(button('Editar',()=>editor(row)),button('Retirar',async()=>{
      if(confirm('¿Retirar este aviso del tablero?')){await api('avisos/'+row.id,'DELETE');el('editor').hidden=true;await board();}
    }));
    el('notices').append(card);
  }
}
const roleNames={admin:'Administrador',capturista:'Capturista',lector:'Lector'};
function accountType(username,school){
  for(const role of Object.keys(roleNames)){
    if(username===role+'.'+school) return 'Inicial';
    if(username==='demo.'+role+'.'+school) return 'De prueba';
  }
  return 'Miembro';
}
async function members(){
  const rows=await api('miembros');
  const list=el('users');
  list.replaceChildren();
  for(const m of rows){
    const row=node('tr','');
    const name=node('th',m.username);
    name.scope='row';
    const roleCell=node('td','');
    const badge=node('span',roleNames[m.role]);
    badge.className='role-tag role-'+m.role;
    roleCell.append(badge);
    const action=node('td','');
    row.append(name,node('td',accountType(m.username,user.school)),roleCell,action);
    list.append(row);
    if(m.id===user.id){
      action.append(node('small','Tu cuenta'));
      continue;
    }
    if(m.role==='admin'){
      action.append(node('small','Rol protegido'));
      continue;
    }
    const edit=button('Cambiar rol',()=>{
      const select=el('add').elements.role.cloneNode(true);
      select.value=m.role;
      select.setAttribute('aria-label','Nuevo rol de '+m.username);
      const save=button('Guardar',async()=>{
        save.disabled=true;
        try{
          await api('miembros','PATCH',{id:m.id,role:select.value});
          await members();
          el('roleStatus').textContent='Rol de '+m.username+' actualizado a '+roleNames[select.value]+'.';
        }finally{save.disabled=select.value===m.role;}
      });
      save.disabled=true;
      select.onchange=()=>{save.disabled=select.value===m.role;};
      const cancel=button('Cancelar',()=>{action.replaceChildren(edit);edit.focus();});
      action.replaceChildren(select,save,cancel);
      select.focus();
    });
    edit.setAttribute('aria-label','Cambiar rol de '+m.username);
    action.append(edit);
  }
}
async function open(){
  user=await api('yo');el('access').hidden=true;el('board').hidden=el('logout').hidden=false;
  el('identity').textContent='Escuela '+user.school+' · '+user.username+' · '+user.role;
  el('members').hidden=user.role!=='admin';el('new').hidden=user.role!=='capturista';
  await board();if(user.role==='admin') await members();
}
const values=id=>Object.fromEntries(new FormData(el(id)));
el('invite').onclick=handle(async()=>{
  const {code}=await api('invitaciones','POST');
  el('inviteCode').textContent=code;
});
el('register').onsubmit=handle(async()=>{
  const account=values('register');
  await api('registro','POST',account);
  el('register').reset();
  el('signup').open=false;
  el('login').elements.username.value=account.username;
  el('login').elements.password.focus();
  el('feedback').textContent='Cuenta creada. Inicia sesión con tu contraseña.';
});
el('login').onsubmit=handle(async()=>{await api('login','POST',values('login'));el('login').reset();await open();});
el('logout').onclick=handle(async()=>{await api('logout','POST');signedOut();});
el('new').onclick=()=>editor();el('cancel').onclick=()=>el('editor').hidden=true;
el('edit').onsubmit=handle(async()=>{const result=await api(editing?'avisos/'+editing:'avisos',editing?'PATCH':'POST',values('edit'));el('editor').hidden=true;await board();el('feedback').textContent=result.historialPendiente?'Aviso guardado. Abre el historial para reintentar la sincronización.':'Aviso guardado.';});
el('add').onsubmit=handle(async()=>{await api('miembros','POST',values('add'));el('add').reset();await members();});
open().catch(e=>{if(e.message!=='Inicia sesión.') el('feedback').textContent=e.message;});
