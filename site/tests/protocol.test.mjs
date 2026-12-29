import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createHash,webcrypto} from 'node:crypto';
import {parsePackage,inspectBytes,issueDraft,readRegistry,selectPlugins,sourceURL,verifyRegistry,REVIEW_KEY_SHA256} from '../dist/protocol.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const bytes=new Uint8Array(await readFile(new URL('../dist/forest-palette.tropoplugin',import.meta.url)));const base=parsePackage(bytes);const encode=x=>new TextEncoder().encode(x);
const prep=await inspectBytes(bytes);const github='https://github.com/Belnash3/tropoklad-plugins';const hash=createHash('sha256').update(bytes).digest('hex');
test('sample matches published SDK, SHA calculated over original bytes',()=>{assert.equal(base.id,'northstar.alpine');assert.equal(prep.sha,hash)});
test('submission consent required, no secrets in URL',()=>{assert.throws(()=>issueDraft(prep,github,false));assert.throws(()=>sourceURL('https://x:pw@github.com/u/r'))});
test('short issue draft has exact envelope and original bytes',()=>{const d=issueDraft(prep,github,true);const u=new URL(d.url);assert.equal(d.manual,false);assert.equal(u.origin,'https://github.com');assert.equal(u.searchParams.get('body'),d.body);const obj=JSON.parse(d.body.split('\n').slice(3,-2).join('\n'));assert.equal(obj.sha256,hash);assert.deepEqual(new Uint8Array(Buffer.from(obj.package_base64,'base64')),bytes)});
test('32 KiB package can be submitted without oversized GET',async()=>{const padded=encode(new TextDecoder().decode(bytes).padEnd(32768-(bytes.length-new TextDecoder().decode(bytes).length),' '));assert.equal(padded.length,32768);const d=issueDraft(await inspectBytes(padded),github,true);assert(d.manual);assert(d.url.length<6800);assert(d.body.length<65536)});
test('path scope and odd external URLs rejected',()=>{for(const s of ['http://github.com/u/r','https://github.com/u/r/issues','https://github.com/u/r?token=x','https://x.com/u/r','https://github.com/u/r#abc','javascript:abc'])assert.throws(()=>sourceURL(s));assert.equal(sourceURL(github+'/'),github)});
test('only strict valid JSON; no BOM, malformed bytes, duplicate or fractional schema',()=>{let s=new TextDecoder().decode(bytes);for(const data of [encode('\ufeff'+s),new Uint8Array([0xe5]),encode(s.replace('"schema": 1','"schema": 1,"schema":1')),encode(s.replace('"schema": 1','"schema": 1.0'))])assert.throws(()=>parsePackage(data));assert.throws(()=>parsePackage(new Uint8Array(32769)))});
test('strict capabilities, field set, labels and theme codes',()=>{for(const edit of [m=>m.x='no',m=>m.name=' x ',m=>m.name='x'.repeat(81),m=>m.name='x\u200ey',m=>m.id+='\n',m=>m.permissions.push('launcher.open_app'),m=>m.permissions=[],m=>m.contributions.theme.accent='#123456\n',m=>m.version='01.0.0',m=>m.contributions={'exec':'x'}]){const m=structuredClone(base);edit(m);assert.throws(()=>parsePackage(encode(JSON.stringify(m))))}});
test('reject non-allowlisted launchers and unknown panel metric',()=>{const c=structuredClone(base);c.contributions={menu:[{label:'Тест',action:{type:'open_app',desktop_id:'foot.desktop'}}],panel:[{label:'CPU',metric:'cpu'}]};c.permissions=['menu.register','launcher.open_app','panel.read_system'];assert(parsePackage(encode(JSON.stringify(c))));c.contributions.menu[0].action.desktop_id='other.desktop';assert.throws(()=>parsePackage(encode(JSON.stringify(c))));c.contributions.menu[0].action.desktop_id='foot.desktop';c.contributions.panel[0].metric='user';assert.throws(()=>parsePackage(encode(JSON.stringify(c))))});
const item={id:base.id,name:base.name,description:base.description,version:base.version,sha256:hash,permissions:base.permissions,size:bytes.length,path:'packages/'+hash+'.tropoplugin',review_id:'GH-17',reviewed_at:'2026-03-01T10:00:00Z'};const reg={schema:1,sequence:1,published_at:'2026-03-01T10:00:00Z',expires_at:'2026-03-31T10:00:00Z',plugins:[item],revoked:[]},now=new Date('2026-03-02T10:00:00Z');
test('only review registry can list plugins; malformed/future/expired/revoked fail closed',()=>{assert.deepEqual(readRegistry(reg,now),[item]);assert.throws(()=>readRegistry({...reg,revoked:[hash]},now));for(const edit of [r=>r.sequence=0,r=>r.published_at='2099-01-01',r=>r.expires_at='1900-01-01',r=>r.plugins[0].path='https://example.test/a',r=>r.plugins.push({...item})]){const r=structuredClone(reg);edit(r);assert.throws(()=>readRegistry(r,now))}});
test('unsigned draft cannot be displayed; empty and category filters',()=>{assert.throws(()=>readRegistry({schema:1,sequence:0,published_at:null,expires_at:null,plugins:[],revoked:[]}));assert.deepEqual(selectPlugins([item],'АЛЬП','theme'),[item]);assert.deepEqual(selectPlugins([item],'northstar','all'),[item]);assert.deepEqual(selectPlugins([item],'','panel'),[])});

const registryRaw=new Uint8Array(await readFile(new URL('../dist/registry.json',import.meta.url)));
const registrySig=new Uint8Array(await readFile(new URL('../dist/registry.sig',import.meta.url)));
const reviewPub=new Uint8Array(await readFile(new URL('../dist/review-public.pub',import.meta.url)));
const current=JSON.parse(new TextDecoder().decode(registryRaw));
const validTime=new Date(Date.parse(current.published_at)+1000);
test('genuine signed registry fixture verifies exact bytes and pinned key',async()=>{
 assert.equal(createHash('sha256').update(reviewPub).digest('hex'),REVIEW_KEY_SHA256);
 const verified=await verifyRegistry(registryRaw,registrySig,reviewPub,validTime);
 assert.equal(verified.sequence,current.sequence);assert.deepEqual(verified.plugins,current.plugins);assert.equal(verified.expiresAt,Date.parse(current.expires_at));
});
test('modified registry byte, signature, key and absent signature never display catalog',async()=>{
 const raw=new Uint8Array(registryRaw.length+1);raw.set(registryRaw);raw[raw.length-1]=32;
 const sig=registrySig.slice();sig[0]^=1;
 const key=reviewPub.slice();key[0]^=1;
 await assert.rejects(verifyRegistry(raw,registrySig,reviewPub,validTime),/Подпись/);
 await assert.rejects(verifyRegistry(registryRaw,sig,reviewPub,validTime),/Подпись/);
 await assert.rejects(verifyRegistry(registryRaw,registrySig,key,validTime),/отпечатку/);
 await assert.rejects(verifyRegistry(registryRaw,new Uint8Array(0),reviewPub,validTime));
 await assert.rejects(verifyRegistry(registryRaw,registrySig,new Uint8Array(0),validTime));
});
test('signed registry fails closed outside its validity window',async()=>{
 await assert.rejects(verifyRegistry(registryRaw,registrySig,reviewPub,new Date(current.expires_at)),/просрочен/);
 await assert.rejects(verifyRegistry(registryRaw,registrySig,reviewPub,new Date(Date.parse(current.published_at)-1000)),/просрочен/);
});
