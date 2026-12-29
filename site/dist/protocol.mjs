export const GITHUB = 'https://github.com/Belnash3/tropoklad-plugins';
export const LIMIT = 32768;
const ID = /^[a-z](?:[a-z0-9-]{0,29}[a-z0-9])?\.[a-z](?:[a-z0-9-]{0,29}[a-z0-9])?$/;
const VER = /^(?:0|[1-9]\d{0,5})(?:\.(?:0|[1-9]\d{0,5})){2}$/;
const HEX = /^[0-9a-f]{64}$/;
export const PERMISSIONS=['menu.register','launcher.open_app','panel.read_system','theme.palette'];
const DESKTOP = ['org.xfce.Thunar.desktop','org.gnome.Nautilus.desktop','foot.desktop','org.gnome.Calculator.desktop','org.xfce.Mousepad.desktop','org.gnome.Evince.desktop','firefox.desktop'];
function requireThat(x,msg){if(!x)throw new Error(msg)}
function obj(x){return x!==null && typeof x==='object' && !Array.isArray(x)}
function exact(x,names) {return obj(x)&&Object.keys(x).length===names.length&&names.every(k=>Object.hasOwn(x,k))}
function human(s,max){return typeof s==='string' && s.length>0&&s===s.trim()&&[...s].length<=max&&!/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(s)}
// JSON.parse accepts duplicate properties. Scan JSON tokens structurally; never interpret strings as code.
function uniqueKeys(text) {
  const tokens=text.match(/"(?:\\[\s\S]|[^"\\])*"|[{}\[\]:,]|[^\s{}\[\]:,]+/g)||[];
  let i=0;
  function value(depth) {
    requireThat(depth<=15,'Слишком глубокая вложенность JSON.');
    const t=tokens[i++];if(t==='{'){const keys=new Set();while(tokens[i]!=='}'){const key=JSON.parse(tokens[i++]);requireThat(!keys.has(key),'Повторяющийся ключ в JSON.');keys.add(key);i++;if(depth===0&&key==='schema')requireThat(tokens[i]==='1','schema должен быть целым числом 1.');value(depth+1);if(tokens[i]!==',')break;i++}i++}
    else if(t==='['){while(tokens[i]!==']'){value(depth+1);if(tokens[i]!==',')break;i++}i++}
  }value(0)
}
export function parsePackage(bytes) {
  requireThat(bytes instanceof Uint8Array && bytes.length>0&&bytes.length<=LIMIT,'Допустим один файл размером от 1 байта до 32 КиБ.');
  let text,p;try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);p=JSON.parse(text)}catch{throw new Error('Пакет должен быть корректным JSON в UTF-8 без BOM.')}
  uniqueKeys(text);
  requireThat(exact(p,['schema','id','name','version','description','permissions','contributions'])&&p.schema===1,'Неизвестный формат или набор корневых полей.');
  requireThat(typeof p.id==='string'&&p.id===p.id.trim()&&ID.test(p.id)&&typeof p.version==='string'&&p.version===p.version.trim()&&VER.test(p.version),'Проверьте id и версию в формате MAJOR.MINOR.PATCH.');
  requireThat(human(p.name,80)&&human(p.description,600),'Нужны короткие читаемые имя и описание.');
  requireThat(Array.isArray(p.permissions)&&new Set(p.permissions).size===p.permissions.length&&p.permissions.every(x=>PERMISSIONS.includes(x)),'Обнаружено неизвестное или повторяющееся разрешение.');
  const c=p.contributions;
  requireThat(obj(c)&&Object.keys(c).length>0&&Object.keys(c).every(k=>['menu','panel','theme'].includes(k)),'Плагин должен описывать меню, панель или палитру.');
  const expected=[];
  if('menu'in c){expected.push('menu.register','launcher.open_app');requireThat(Array.isArray(c.menu)&&c.menu.length>0&&c.menu.length<=16&&c.menu.every(m=>exact(m,['label','action'])&&human(m.label,80)&&exact(m.action,['type','desktop_id'])&&m.action.type==='open_app'&&DESKTOP.includes(m.action.desktop_id)),'Недопустимый пункт меню или desktop_id.')}
  if('panel'in c){expected.push('panel.read_system');requireThat(Array.isArray(c.panel)&&c.panel.length>0&&c.panel.length<=16&&c.panel.every(m=>exact(m,['label','metric'])&&human(m.label,80)&&['cpu','memory','disk'].includes(m.metric)),'Допустимые показатели панели: cpu, memory, disk.')}
  if('theme'in c){expected.push('theme.palette');requireThat(exact(c.theme,['accent','background','foreground'])&&Object.values(c.theme).every(v=>typeof v==='string'&&v.length===7&&/^#[a-fA-F0-9]{6}$/.test(v)),'Палитра должна содержать accent, foreground, background в формате #RRGGBB.')}
  requireThat(expected.every(v=>p.permissions.includes(v))&&p.permissions.every(v=>expected.includes(v)),'Перечень разрешений должен точно соответствовать функциям пакета.');
  return p;
}
export function sourceURL(s){const m=String(s).trim().match(/^https:\/\/github\.com\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9_-][A-Za-z0-9_.-]{0,99})\/?$/);requireThat(m,'Укажите публичный репозиторий в формате https://github.com/автор/репозиторий.');return 'https://github.com/'+m[1]+'/'+m[2]}
export async function inspectBytes(bytes){const p=parsePackage(bytes);requireThat(globalThis.crypto?.subtle,'Проверка SHA-256 доступна только в безопасном контексте HTTPS.');const digest=await crypto.subtle.digest('SHA-256',bytes);const sha=Array.from(new Uint8Array(digest),n=>n.toString(16).padStart(2,'0')).join('');return{p,sha,bytes}}
export function issueDraft(pkg,source,consent){requireThat(consent===true,'Нужно согласие на публичную заявку.');const url=sourceURL(source);const {p,sha,bytes}=pkg;requireThat(HEX.test(sha),'Нет SHA-256 пакета.');let raw='';for(const b of bytes)raw+=String.fromCharCode(b);const packet={schema:1,id:p.id,version:p.version,source:url,sha256:sha,package_base64:btoa(raw)};const body='TROPO-SUBMISSION/1\n\n```json\n'+JSON.stringify(packet,null,2)+'\n```\n';const newIssue=new URL(GITHUB+'/issues/new');newIssue.searchParams.set('title','[plugin] '+p.id+' '+p.version);newIssue.searchParams.set('body',body);const manual=newIssue.href.length>6800;if(manual)newIssue.searchParams.delete('body');return{body,url:newIssue.href,manual}}
export const REGISTRY_LIMIT = 1024 * 1024;
export const REVIEW_KEY_SHA256 = 'f5efc3f9b9b684cc191d65bbd4d35876a3868f0d8b09240f18dfdf6fa527454c';
function utcTimestamp(s){
  requireThat(typeof s==='string'&&/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(s),'Некорректная дата каталога.');
  const date=new Date(s);requireThat(Number.isFinite(+date)&&date.toISOString().replace('.000Z','Z')===s,'Некорректная дата каталога.');return +date;
}
export function readRegistry(r,now=new Date()){
  requireThat(exact(r,['schema','sequence','published_at','expires_at','plugins','revoked'])&&r.schema===1&&Number.isSafeInteger(r.sequence)&&r.sequence>0&&Array.isArray(r.plugins)&&r.plugins.length<=2048&&Array.isArray(r.revoked)&&r.revoked.length<=4096&&new Set(r.revoked).size===r.revoked.length&&r.revoked.every(x=>typeof x==='string'&&HEX.test(x)&&x.length===64),'Неверный формат реестра.');
  const published=utcTimestamp(r.published_at),expires=utcTimestamp(r.expires_at);
  requireThat(published<=now&&now<expires&&expires-published<=30*24*60*60*1000,'Реестр просрочен или ещё не вступил в силу.');
  const seen=new Set(),hashes=new Set(),revoked=new Set(r.revoked);
  for(const p of r.plugins){
    requireThat(exact(p,['id','version','sha256','size','path','name','description','permissions','reviewed_at','review_id'])&&typeof p.id==='string'&&p.id===p.id.trim()&&ID.test(p.id)&&typeof p.version==='string'&&p.version===p.version.trim()&&VER.test(p.version)&&human(p.name,80)&&human(p.description,600)&&typeof p.sha256==='string'&&HEX.test(p.sha256)&&p.sha256.length===64&&Number.isInteger(p.size)&&p.size>0&&p.size<=LIMIT&&p.path==='packages/'+p.sha256+'.tropoplugin'&&typeof p.review_id==='string'&&/^GH-[1-9][0-9]{0,9}$/.test(p.review_id)&&p.review_id===p.review_id.trim()&&utcTimestamp(p.reviewed_at)<=published&&Array.isArray(p.permissions)&&new Set(p.permissions).size===p.permissions.length&&p.permissions.every(x=>PERMISSIONS.includes(x)),'Реестр содержит недопустимую запись.');
    requireThat(!seen.has(p.id)&&!hashes.has(p.sha256)&&!revoked.has(p.sha256),'Реестр содержит повтор или отозванный пакет.');seen.add(p.id);hashes.add(p.sha256)
  }
  return r.plugins;
}
// Verify the exact immutable bytes, including whitespace and terminal newline, before parsing any registry data.
// This trust anchor is valid for this website build; installed OS verifies separately using its root-owned key.
export async function verifyRegistry(raw,signature,publicKey,now=new Date()){
  requireThat(globalThis.crypto?.subtle,'Проверка подписи требует HTTPS или localhost.');
  requireThat(raw instanceof Uint8Array&&raw.length>0&&raw.length<=REGISTRY_LIMIT&&signature instanceof Uint8Array&&signature.length===384&&publicKey instanceof Uint8Array&&publicKey.length>0&&publicKey.length<=8192,'Отсутствует реестр, подпись или ключ, либо превышен размер.');
  const keyDigest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',publicKey)),n=>n.toString(16).padStart(2,'0')).join('');
  requireThat(keyDigest===REVIEW_KEY_SHA256,'Открытый ключ не соответствует доверенному отпечатку.');
  const pem=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(publicKey);
  const match=pem.match(/^-----BEGIN PUBLIC KEY-----\r?\n([a-zA-Z0-9+/=\r\n]+)\r?\n-----END PUBLIC KEY-----\r?\n?$/);
  requireThat(match,'Неподдерживаемый открытый ключ.');
  const der=Uint8Array.from(atob(match[1].replace(/\s/g,'')), x=>x.charCodeAt(0));
  const key=await crypto.subtle.importKey('spki',der,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  requireThat(key.algorithm.modulusLength===3072,'Требуется RSA-3072.');
  requireThat(await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,signature,raw),'Подпись каталога недействительна.');
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
  const data=JSON.parse(text);uniqueKeys(text);
  return {plugins:readRegistry(data,now),sequence:data.sequence,expiresAt:utcTimestamp(data.expires_at)};
}
export function selectPlugins(rows,query,category){const needle=String(query).toLocaleLowerCase('ru').trim();const scope={menu:'menu.register',panel:'panel.read_system',theme:'theme.palette'};return rows.filter(r=>(category==='all'||r.permissions.includes(scope[category]))&&[r.name,r.id,r.description].join(' ').toLocaleLowerCase('ru').includes(needle))}
