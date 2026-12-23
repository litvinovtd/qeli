import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const html=readFileSync(new URL('../src/web/templates/api_access.html',import.meta.url),'utf8');
const script=html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const i18n=readFileSync(new URL('../src/web/assets/i18n.js',import.meta.url),'utf8');

function fixture(lang='en'){
  let factory,now=1700000000000,reads=0,reply={ok:true,tokens:[]};
  const timers=new Map();let sequence=0;
  class Clock extends Date { static now(){return now;} }
  const translations=vm.createContext({window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem:()=>lang}});
  vm.runInContext(i18n,translations);
  const context={qeliManagedPage:(_name,model)=>model,Date:Clock,qeliLang:()=>lang,qeliT:value=>translations.window.qeliT(value),qeliTf:(...args)=>translations.window.qeliTf(...args),
    document:{addEventListener:(name,fn)=>{if(name==='alpine:init')fn();}},Alpine:{data:(_name,fn)=>{factory=fn;}},
    setTimeout:(fn,delay)=>{const id=++sequence;timers.set(id,{fn,delay});return id;},clearTimeout:id=>timers.delete(id),
    apiFetch:async url=>{assert.equal(url,'api/tokens');reads++;return reply;},
  };
  vm.runInNewContext(script,context);
  const model=factory();
  return {model,timers,get now(){return now;},get reads(){return reads;},setReply:value=>reply=value,advance:ms=>{now+=ms;}};
}

test('API token table has an independently localized status badge',()=>{
  assert.match(html,/<th[^>]+>State<\/th>/);
  assert.match(html,/<td[^>]+data-label="State">\s*<span[^>]+:class="tokenStateClass\(entry\)"[^>]+x-text="tokenStateLabel\(entry\)"/);
});

test('active, expired and unknown badge states reflect metadata, not last use',()=>{
  const {model,now}=fixture();model.loaded=true;
  const cases=[[{expires_at:null,last_used_at:null},'active','badge-on','Active'],[{expires_at:now/1000+60},'active','badge-on','Active'],[{expires_at:now/1000,last_used_at:now/1000},'expired','badge-red','Expired'],[{expires_at:0},'expired','badge-red','Expired'],[{},'unknown','badge-off','Unknown'],[{expires_at:'invalid'},'unknown','badge-off','Unknown']];
  for(const [entry,state,css,label] of cases){assert.equal(model.tokenState(entry),state);assert.equal(model.tokenStateClass(entry),css);assert.equal(model.tokenStateLabel(entry),label);}
  assert.equal(model.tokenExpiry({expires_at:null}),'No expiry');
  assert.match(model.tokenExpiry({expires_at:now/1000-1}),/^Expired at: /);
  assert.equal(model.tokenExpiry({}),'Unknown');
  model.loaded=false;assert.equal(model.tokenState({expires_at:null}),'unknown');
});

test('a token changes to expired at its deadline without querying the server',async()=>{
  const f=fixture(),{model,timers}=f;
  const reply={ok:true,tokens:[{name:'first',expires_at:f.now/1000+5},{name:'second',expires_at:f.now/1000+12},{name:'unlimited',expires_at:null}]};
  f.setReply(reply);await model.loadTokens();assert.equal(f.reads,1);assert.equal(timers.size,1);
  const first=timers.get(model.tokenExpiryTimer);assert.equal(first.delay,5000);
  f.advance(5000);first.fn();assert.equal(model.tokenState(reply.tokens[0]),'expired');assert.equal(model.tokenExpired(reply.tokens[0]),true);
  assert.equal(model.tokenState(reply.tokens[1]),'active');assert.equal(timers.size,1);assert.equal(timers.get(model.tokenExpiryTimer).delay,7000);
  assert.equal(f.reads,1);
  model.destroy();assert.equal(timers.size,0);
});

test('failed list refresh does not mark cached tokens active and a revoked token disappears',async()=>{
  const f=fixture(),{model,timers}=f;
  f.setReply({ok:true,tokens:[{name:'fixture',expires_at:f.now/1000+100}]});await model.loadTokens();assert.equal(timers.size,1);
  f.setReply({ok:false,error:'fixture'});await model.loadTokens();assert.equal(model.tokens.length,1);assert.equal(model.tokenState(model.tokens[0]),'unknown');assert.equal(timers.size,0);
  f.setReply({ok:true,tokens:[]});await model.loadTokens();assert.equal(model.tokens.length,0);assert.equal(timers.size,0);
});

test('Russian badge labels and expiry date are translated',()=>{
  const {model}=fixture('ru');model.loaded=true;
  assert.equal(model.tokenStateLabel({expires_at:null}),'Активен');
  assert.equal(model.tokenStateLabel({expires_at:0}),'Срок истёк');
  assert.equal(model.tokenStateLabel({}),'Неизвестно');
  assert.match(model.tokenExpiry({expires_at:0}),/^Истёк: /);
  assert.match(model.t('Token status is based on expiry. Revoked tokens are removed from the list.'),/Отозванные токены/);
});
