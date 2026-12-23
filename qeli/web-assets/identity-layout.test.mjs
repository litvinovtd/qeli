import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
const html=read('../src/web/templates/config.html');
const script=html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const A='a'.repeat(64),B='b'.repeat(64);
function fixture(){
  const copied=[],requests=[];
  const context={window:{},document:{addEventListener(){}},qeliT:value=>value,qeliTf:value=>value,qeliConfirm:async()=>false,
    apiFetch:async(url,options)=>{requests.push([url,options]);return {ok:true,profiles:[{name:'fixture',bind:'udp://[2001:db8::1]:443',public_key:A,active_public_key:A,active_state:'active'}]};}};
  vm.runInNewContext(script,context);const model=context.configPage();model.identityLoaded=true;model.copyText=async value=>copied.push(value);model.$dispatch=()=>{};return {model,copied,requests};
}

test('identity section has one compact header action, shared table styles and no obsolete cards',()=>{
  assert.match(html,/<div class="identity-section-header qeli-section-head">[\s\S]*?@click="loadIdentity\(\)"/);
  assert.match(html,/<table class="identity-table qeli-table responsive-table/);
  assert.doesNotMatch(html,/identity-card-(?:details|head|key)/);
  assert.match(html,/@click="rotateIdentity\(id.name\)"[^>]*:disabled="!!action \|\| identityLoading \|\| !!identityError"/);
  for(const css of [read('./input.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/\.identity-inline-value\s*\{[^}]*max-width:\s*100%/);
    assert.match(css,/\.identity-inline-value\s+code\s*\{[^}]*overflow-wrap:\s*anywhere/);
    assert.doesNotMatch(css,/\.identity-card(?:-|\s*\{)/);
  }
});

test('a confirmed equal saved and active key is shown once, with the active key copy action',async()=>{
  const {model,copied,requests}=fixture();assert.equal(await model.loadIdentity(),true);
  const id=model.identity[0],keys=model.identityKeyRows(id);
  assert.equal(keys.length,1);assert.equal(keys[0].kind,'shared');assert.equal(keys[0].value,A);assert.equal(keys[0].active,true);
  assert.equal(model.identityKeyStatus(id).label,'Active');assert.equal(model.identityKeyStatus(id).badge,'badge-on');
  await model.copyIdentityKey(id,keys[0].active);assert.deepEqual(copied,[A]);
  assert.equal(model.identityKeyRows({...id,active_public_key:A.toUpperCase()}).length,1);
  assert.equal(await model.rotateIdentity(id.name),false);assert.equal(requests.length,1,'cancelled rotation must not write');
});

test('differing saved and running keys retain separate labels, copy actions and a restart warning',async()=>{
  const {model,copied}=fixture();const id={name:'fixture',public_key:B,active_public_key:A,active_state:'active'};model.identity=[id];
  const keys=model.identityKeyRows(id);assert.equal(keys.length,2);
  assert.equal(keys[0].label,'Active public key');assert.equal(keys[0].value,A);assert.equal(keys[1].label,'Saved public key');assert.equal(keys[1].value,B);
  assert.equal(model.identityKeyStatus(id).label,'Restart required');assert.equal(model.identityKeyStatus(id).badge,'badge-warning');
  for(const key of keys) await model.copyIdentityKey(id,key.active);assert.deepEqual(copied,[A,B]);
});

test('inactive, unconfirmed, read-error and stale snapshots are never marked active',async()=>{
  const {model,copied}=fixture();
  for(const [id,status,count] of [
    [{public_key:A,active_state:'inactive'},'Not running',1],
    [{public_key:A,active_public_key:A,active_state:'unknown'},'Unconfirmed',1],
    [{public_key:'',active_public_key:A,active_state:'active',error:'fixture read error'},'Read error',1],
    [{error:'fixture read error',active_state:'unknown'},'Read error',0],
  ]){assert.equal(model.identityKeyStatus(id).label,status);assert.equal(model.identityKeyRows(id).length,count);}
  const id={public_key:A,active_public_key:A,active_state:'active'};model.identity=[id];model.identityError='fixture';assert.equal(model.identityKeyStatus(id).label,'Unknown');
  await model.copyIdentityKey(id,true);assert.equal(copied.length,0);
});

test('new identity state and copy labels are localized',()=>{
  const ctx={window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem:()=> 'ru'}};
  vm.runInNewContext(read('../src/web/assets/i18n.js'),ctx);
  for(const [en,ru] of [['Rotate key','Сменить ключ'],['Restart required','Нужен перезапуск'],['Unconfirmed','Не подтверждён'],['Copy public key','Скопировать публичный ключ']]) assert.equal(ctx.window.qeliT(en),ru);
});
