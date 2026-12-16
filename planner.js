const endpoint = 'https://itetkpufrysvhhgtwbef.supabase.co/functions/v1/planner-sync';
const sections = 'votes suggestions orders done extras checked agreements coordComments themePitches themeOpen bookingDesk packingIdeas packingTicks'.split(' ');
const lists = new Set(['suggestions','done','extras','themePitches','bookingDesk']);
const prefix = 'ps2027-';
const local = (key, fallback) => JSON.parse(localStorage.getItem(prefix + key)) ?? fallback;
const remember = (key, value) => localStorage.setItem(prefix + key, JSON.stringify(value));
const ballot = local('anonymousBallot', null) || crypto.randomUUID();
remember('anonymousBallot', ballot);
const hex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2,'0')).join('');
let ticket, busy = false, timer;
const pending = new Map(local('uploadQueue', []));
const cache = new Map();
const stableId = value => {
  if (value?.id) return value.id;
  const text = JSON.stringify(value);
  let a = 2166136261, b = 5381;
  for (let i=0; i<text.length; i++) {
    a = Math.imul(a ^ text.charCodeAt(i),16777619);
    b = Math.imul(b,33) ^ text.charCodeAt(i);
  }
  return (a>>>0).toString(36)+'-'+(b>>>0).toString(36);
};
function rows(section, value) {
  const map = new Map();
  const put = (path, entry) => map.set(JSON.stringify([section,...path]),entry);
  if (lists.has(section)) {
    for (const item of value) put([stableId(item)],item);
  } else if(section==='orders') {
    for(const [name,order] of Object.entries(value))
      for(const [field,answer] of Object.entries(order)) put([name,field],answer);
  } else if(section==='themeOpen') put([],value);
  else for(const [key,entry] of Object.entries(value)) put([key],entry);
  return map;
}
async function request(data) {
  const response = await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json','x-planner-ticket':ticket},body:JSON.stringify(data)});
  if(!response.ok) throw Error('Shared planner unavailable ('+response.status+')');
  return response.json();
}
function status(message) {
  const label = document.getElementById('shared-status');
  if(label) label.textContent=message;
}
async function flush() {
  if(busy || !pending.size) return;
  busy=true;
  try {
    while(pending.size) {
      const batch = Array.from(pending).slice(0,20);
      await request({edits:batch.map(([storage_key,value])=>({storage_key,value}))});
      for(const [key,value] of batch) if(pending.get(key)===value) pending.delete(key);
      remember('uploadQueue',[...pending]);
    }
    status('Saved to the group planner');
  } catch {status('Waiting to sync · keep this page open');timer=setTimeout(flush,5000)}
  finally {busy=false}
}
function sharedSave(section,value) {
  if(!sections.includes(section)) return remember(section,value);
  const before = cache.get(section) || new Map();
  const after = rows(section,value);
  for(const [key,entry] of after) if(JSON.stringify(before.get(key))!==JSON.stringify(entry)) pending.set(key,structuredClone(entry));
  for(const key of before.keys()) if(!after.has(key)) pending.set(key,null);
  cache.set(section,structuredClone(after));
  if(pending.size) {
    status('Saving to the group…');
    clearTimeout(timer);
    timer=setTimeout(flush,300);
    remember('uploadQueue',[...pending]);
  }
  remember(section,value);
}
async function initialize() {
  if(!local('importedSharedV1',false)) {
    const oldVotes=local('votes',{});
    const themes=local('themePitches',[]), ideas=local('suggestions',[]);
    const migrated={};
    for(const [key,value] of Object.entries(oldVotes)) {
      let [name,id]=key.split('|');
      if(/^[gs]\d+$/.test(id)) {
        if(name!=='anonymous-device' && name!==local('voter','Vanessa')) continue;
        name=ballot;
      }
      if(/^s\d+$/.test(id) && ideas[+id.slice(1)]) id='s-'+stableId(ideas[+id.slice(1)]);
      if(/^theme\d+$/.test(id) && themes[+id.slice(5)]) id='theme-'+stableId(themes[+id.slice(5)]);
      migrated[name+'|'+id]=value;
    }
    const imports=[];
    for(const section of sections) {
      const value=section==='votes'?migrated:local(section,null);
      if(value!==null) for(const [storage_key,entry] of rows(section,value)) imports.push({storage_key,value:entry});
    }
    for(let i=0;i<imports.length;i+=20) await request({initial:true,edits:imports.slice(i,i+20)});
  }
  const snapshot=await request({snapshot:true});
  const merged=new Map(snapshot.map(row=>[row.storage_key,row.value]));
  for(const [key,value] of pending) merged.set(key,value);
  const values={};
  for(const [key,value] of merged) {
    if(value===null) continue;
    const [section,first,second]=JSON.parse(key);
    if(!sections.includes(section)) continue;
    if(lists.has(section)) (values[section]??=[]).push(value);
    else if(section==='themeOpen') values[section]=value;
    else if(section==='orders') ((values.orders??={})[first]??={})[second]=value;
    else (values[section]??={})[first]=value;
  }
  for(const section of sections) {
    const value=values[section];
    if(value===undefined) localStorage.removeItem(prefix+section);
    else {remember(section,value);cache.set(section,rows(section,value))}
  }
  remember('importedSharedV1',true);
}
document.querySelector('form').onsubmit=async event=>{
  event.preventDefault();
  const msg=document.querySelector('[role=alert]'), button=document.querySelector('button');
  button.disabled=true;
  let unlocked=false;
  try {
    msg.textContent='Opening…';
    const source=await (await fetch('./encrypted.html')).text();
    const bytes=Uint8Array.from(atob(source.match(/atob\("([^"]+)"/)[1]),c=>c.charCodeAt(0));
    const raw=await crypto.subtle.importKey('raw',new TextEncoder().encode(document.querySelector('input').value),'PBKDF2',false,['deriveKey','deriveBits']);
    const params={name:'PBKDF2',salt:bytes.slice(0,16),iterations:600000,hash:'SHA-256'};
    const key=await crypto.subtle.deriveKey(params,raw,{name:'AES-GCM',length:256},false,['decrypt']);
    const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(16,28)},key,bytes.slice(28));
    unlocked=true;
    ticket=hex(await crypto.subtle.deriveBits({...params,salt:new TextEncoder().encode('ps-trip-sync-2027')},raw,256));
    msg.textContent='Loading group answers…';
    await initialize();
    let html=new TextDecoder().decode(clear);
    const start=html.indexOf('for(const k of Object.keys(votes))'), end=html.indexOf('const golf=',start);
    if(start<0 || end<start) throw Error('Unexpected planner version');
    html=html.slice(0,start)+html.slice(end);
    Object.assign(window,{sharedSave,sharedBallot:ballot,sharedItemId:stableId});
    html=html.replaceAll("localStorage.setItem('ps2027-'+k,JSON.stringify(v))","window.sharedSave(k,v)")
      .replace("localStorage.setItem('ps2027-'+key,JSON.stringify(next))","window.sharedSave(key,next)")
      .replace("localStorage.setItem('ps2027-themePitches',JSON.stringify(next))","window.sharedSave('themePitches',next)")
      .replace("?'anonymous-device':","?window.sharedBallot:")
      .replace('/^[gs]\\d+$/.test(id)', '/^(g\\d+|s-.*)$/.test(id)')
      .replace("buttons('s'+i,","buttons('s-'+window.sharedItemId(d),")
      .replace("let id='theme'+i","let id='theme-'+window.sharedItemId(t)")
      .replace('hot|theme\\d+', 'hot|theme-.+')
      .replace('Private planning prototype · Data stays in this browser. Not yet a shared guest website.','Shared group planner.')
      .replaceAll('on this device only','in the group planner').replaceAll('totals on this device','group totals')
      .replaceAll('submitted on this device','submitted').replaceAll('votes on this device','group votes');
    document.open();document.write(html);document.close();
    const bar=document.createElement('aside');
    bar.style.cssText='position:fixed;z-index:100;right:8px;bottom:8px;background:#fff8eb;color:#552923;padding:6px 10px;border-radius:8px;font:12px Arial;box-shadow:0 1px 6px #0003';
    const label=document.createElement('span');label.id='shared-status';label.textContent='Group answers loaded';
    const refresh=document.createElement('button');refresh.textContent='Refresh answers';refresh.style.marginLeft='8px';
    refresh.onclick=async()=>{await flush();if(!busy&&!pending.size)location.reload()};
    bar.append(label,refresh);document.body.append(bar);
    window.addEventListener('beforeunload',e=>{if(pending.size){e.preventDefault();e.returnValue=''}});
    await flush();
  } catch {msg.textContent=unlocked?'Couldn’t load group answers. Please try again.':'Check the password and try again.';button.disabled=false}
};
