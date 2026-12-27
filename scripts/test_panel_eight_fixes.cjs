/* Regression coverage for stale drafts, reservation precedence and restart outcomes. */
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');

async function run(component){
 let passed=0;
 const check=async(name,test)=>{await test();passed++;console.log('PASS '+name);};
 const bounded=async operation=>{
  let timer;
  try{return await Promise.race([operation,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('operation failed to settle')),1000);})]);}
  finally{clearTimeout(timer);}
 };

 for(const language of ['ru','en'])await check('configuration and restart notices use the actual '+language+' locale',()=>{
  const context={window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem:()=>language}};
  vm.createContext(context);vm.runInContext(fs.readFileSync(path.join(__dirname,'../qeli/src/web/assets/i18n.js'),'utf8'),context);
  const t=context.window.qeliT;
  const label='Saved profile settings differ from the running worker. Restart to apply them.';
  assert.equal(t(label),language==='en'?label:'Сохранённые настройки профиля отличаются от действующих. Для применения нужен перезапуск.');
  assert.equal(t('Pending restart'),language==='en'?'Pending restart':'Ожидает перезапуска');
  assert.equal(t('Unverified'),language==='en'?'Unverified':'Не проверен');
  assert.equal(t('Profile saved. Restart failed: '),language==='en'?'Profile saved. Restart failed: ':'Профиль сохранён. Перезапуск отклонён: ');
 });
 await check('full restart aborts a stuck POST and confirms replacement without resending',async()=>{
  let now=0,posts=0,statusReads=0;const budgets=[];
  const {context}=component('layout.html','app',{
   Date:{now:()=>now},setTimeout(fn,delay){now+=delay;queueMicrotask(fn);},
   AbortSignal:{timeout(ms){budgets.push(ms);return AbortSignal.timeout(10);}},
   fetch:async(_,options)=>{posts++;assert(options.signal);return new Promise((_,reject)=>options.signal.addEventListener('abort',()=>reject(Error('lost response')),{once:true}));},
   apiFetch:async(url,options)=>{
    assert(options.signal);
    if(url==='api/status')return statusReads++?{ok:true,supervisor_instance:'new',config_revision:'r1'}:{ok:true,supervisor_instance:'old'};
    assert.equal(url,'api/ready');return {ok:true,worker_ok:true,worker_pid:12,supervisor_instance:'new',config_revision:'r1'};
   },
  });
  assert.equal((await bounded(context.fullRestartServer(3000,'r1'))).cameBack,true);
  assert.equal(posts,1);assert(budgets.every(ms=>ms>0&&ms<=3000));
 });
 await check('full restart never dispatches after the initial read exhausted its budget',async()=>{
  let now=0,posts=0;
  const {context}=component('layout.html','app',{
   Date:{now:()=>now},apiFetch:async(_,options)=>{assert(options.signal);now=100;return {ok:false};},
   fetch:async()=>{posts++;return {json:async()=>({ok:true})};},
  });
  const result=await context.fullRestartServer(50);assert.equal(result.ok,false);assert.equal(posts,0);
 });
 await check('worker restart distinguishes a definite refusal from unknown dispatch',async()=>{
  const {context}=component('layout.html','app',{apiFetch:async()=>({ok:false,confirmation_unknown:true})});
  assert.equal(await context.restartServer(),false);
  context.apiFetch=async()=>({ok:false,kind:'full_restart_required',error:'full restart required'});
  await assert.rejects(context.restartServer(),/full restart required/);
 });
 await check('quickstart preserves a definite refusal after the profile was saved',async()=>{
  const profile={name:'plain',bind:{port:8447,transport:'tcp'}};
  const {model,events}=component('quickstart.html','quickstartPage',{
   apiFetch:async url=>url.startsWith('api/config/quickstart/')?{ok:true,profile,revision:'r2'}:{ok:true,revision:'r1',config:{profiles:[]}},
   restartServer:async()=>{throw Error('full restart required');},
  });
  await model.quickStart(model.modes.find(mode=>mode.id==='plain'));
  await model.confirmLaunch();
  assert.equal(model.qs.done.profile,'plain');assert.equal(model.qs.done.ok,false);
  assert.equal(model.qs.done.restartError,'full restart required');
  assert.equal(events.at(-1)[1].type,'error');assert.match(events.at(-1)[1].msg,/full restart required/);
 });
 await check('profile reservations shadow legacy IPv4 and IPv6 while active old addresses stay visible',()=>{
  const {model}=component('users.html','usersPage');
  const p={name:'p',enabled:true,tun:{ip_mode:'dual'},pool:{cidr:'10.9.0.0/24',static_reservations:{alice:'10.9.0.11'},ipv6:{cidr:'fd42::/64',static_reservations:{alice:'fd42::11'}}}};
  model.reservationConfig={profiles:[p]};
  const user={username:'alice',profiles:[],static_ip:'10.9.0.10',static_ipv6:'fd42::10'};
  assert.deepEqual(JSON.parse(JSON.stringify(model.addressRows(user))),[
   {address:'10.9.0.11',active:false,fixed:true},{address:'fd42::11',active:false,fixed:true}]);
  model.activeAddressesByUser.alice=['10.9.0.10'];
  assert.deepEqual(JSON.parse(JSON.stringify(model.addressRows(user)[0])),{address:'10.9.0.10',active:true,fixed:false});
  model.reservationConfig.profiles.push({name:'second',enabled:true,tun:{ip_mode:'ipv4'},pool:{cidr:'10.9.0.0/24'}});
  assert.equal(model.addressRows(user).find(row=>row.address==='10.9.0.10').fixed,true);
  assert(!model.addressRows(user).some(row=>row.address==='fd42::10'));
  model.reservationConfig.profiles[1].enabled=false;
  assert.equal(model.addressRows(user).find(row=>row.address==='10.9.0.10').fixed,false);
 });
 for(const change of [false,'link','name','gateway'])await check('import response preserves the current draft: '+change,async()=>{
  let finish,body;
  const {model}=component('client.html','clientPage',{apiFetch:async(_,options)=>{
   body=JSON.parse(options.body);return new Promise(resolve=>finish=resolve);
  }});
  model.notify=()=>{};model.refresh=async()=>{};model.openImport();
  model.importLink='qeli://first';model.importName='first';
  const operation=model.doImport();
  if(change==='link')model.importLink='qeli://second';
  if(change==='name')model.importName='second';
  if(change==='gateway')model.importGateway=true;
  finish({ok:true,name:'first'});await operation;
  assert.equal(body.link,'qeli://first');assert.equal(body.gateway,false);
  assert.equal(model.importOpen,!!change);assert.equal(model.importSaving,false);
 });
 return passed;
}
module.exports={run};
