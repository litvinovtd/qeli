import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';
const directory=new URL('../src/web/templates/',import.meta.url);
const read=name=>readFileSync(new URL(name+'.html',directory),'utf8').replace('{{kick_dialog}}',()=>read('kick_dialog'));
const script=name=>read(name).match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const layout=read('layout');
const tr=(s,...args)=>s.replace(/\{\}/g,()=>String(args.shift()));
function page(name,factory,extra={}){
  const c={window:{},document:{addEventListener(){},removeEventListener(){},hidden:false},URL,URLSearchParams,
    qeliT:s=>s,qeliTf:tr,qeliRowMenu:()=>({}),qeliStatusRefreshMs:()=>10000,qeliPolling:{paused:false},
    qeliStopPoll:()=>{},qeliConfirm:async()=>true,...extra};
  vm.runInNewContext(layout.slice(layout.indexOf('const qeliPageSchemas'),layout.indexOf('function qeliRowMenu()')),c);
  vm.runInNewContext(script(name),c);
  const model=c[factory]();
  return name==='blocked'?c.qeliManagedPage(name,model):model;
}

test('sidebar follows monitoring, accounts, setup and administration in keyboard order',()=>{
  const nav=layout.slice(layout.indexOf('<nav class="flex-1'),layout.indexOf('</nav>'));
  const routes=Array.from(nav.matchAll(/<a href="([^"]+)" class="nav-link"/g),m=>m[1]);
  assert.deepEqual(routes,["{{baseroot}}","transport","statistics","users","client","quickstart","config","blocked","logs","notifications","api-access"]);
  assert.equal((nav.match(/:aria-current=/g)||[]).length,routes.length);
});

test('all table controls use the shared pager, search and row-count templates',()=>{
  const files=readdirSync(directory).filter(name=>name.endsWith('.html')&&name!=='layout.html');
  for(const name of files){
    const markup=read(name.slice(0,-5));
    assert.doesNotMatch(markup,/class="qeli-page-step|class="qeli-search-clear|<option value="25">25 rows/);
    for(const [nav] of markup.matchAll(/<nav class="qeli-page-nav"[^>]+>/g)){
      assert.match(nav,/x-data="qeliPager" data-pager="\w+"/);
      assert.match(markup,/tablePager\(/);
    }
    for(const [select] of markup.matchAll(/<select [^\n]*class="qeli-page-size"[^\n]*<\/select>/g)){
      assert.match(select,/x-model.number="[^"]+" @change="[^"]+"/);
      assert.ok(select.endsWith('></select>'));
    }
  }
  assert.equal(layout.match(/class="qeli-page-step /g).length,2);
  assert.equal(layout.match(/class="qeli-search-clear"/g).length,1);
  assert.equal(layout.match(/<option value="25">25 rows/g).length,1);
});

test('all eight pagers enforce the same boundaries and route steps to their own table',()=>{
  const c={qeliTf:tr};
  vm.runInNewContext(layout.slice(layout.indexOf('function qeliPager()'),layout.indexOf('function qeliMountTableControls(')),c);
  const cases=[
    ['dashboard','dashboard','sessions',{page:1,matchingCount:80,loadedPageSize:50},'setPage',2],
    ['dashboard','dashboard','peers',{peerData:{offset:0,total:50,page_size:24}},'peerPage',1],
    ['transport','transportHealthPage','peers',{workerOk:true,peers:{offset:0,total:50,page_size:24}},'peerPage',1],
    ['users','usersPage','users',{page:1,pageSize:50,filteredUsers:Array(80)},'setPage',2],
    ['logs','logsPage','operations',{operationPage:1,operationPageSize:50,filteredOperations:Array(80)},'setOperationPage',2],
    ['statistics','statisticsPage','users',{statsData:{page:1,pages:3}},'setStatsPage',1],
    ['statistics','statisticsPage','profiles',{statsData:{page:1,pages:3}},'setProfilePage',1],
    ['statistics','statisticsPage','history',{historyTab:'sessions',historyData:{has_more:true}},'historyPage',1]
  ];
  for(const [name,factory,key,fixture,method,expected] of cases){
    const calls=[];
    const model=page(name,factory);
    for(const [field,value] of Object.entries(fixture))Object.defineProperty(model,field,{value,writable:true});
    model[method]=value=>calls.push(value);
    const pager=c.qeliPager();
    pager.$root={dataset:{pager:key}};
    pager.tablePager=model.tablePager.bind(model);
    assert.ok(pager.pagerFirst,name+' '+key);
    assert.equal(pager.pagerLast,false);
    assert.match(pager.pagerLabel,key==='history'?/^Page 1$/:/^1 \/ [23]$/);
    pager.stepPage(-1);pager.stepPage(1);
    assert.deepEqual(calls,[expected]);
    if(key==='history')model.historyData.has_more=false;
    else if(key==='peers')(model.peers||model.peerData).offset=48;
    else if(name==='statistics')model.statsData.page=3;
    else if(key==='operations')model.operationPage=2;
    else model.page=2;
    assert.ok(pager.pagerLast);
    pager.stepPage(1);
    assert.deepEqual(calls,[expected]);
  }
});

test('every page template has wired buttons and valid action expressions; local page links resolve with a base path',()=>{
  const files=readdirSync(directory).filter(name=>name.endsWith('.html')&&name!=='kick_dialog.html').sort();
  assert.equal(files.length,13);
  const routes=new Set(['','transport','quickstart','statistics','users','config','client','logs','blocked','notifications','api-access','login']);
  let buttons=0,actions=0;
  const decode=s=>s.replace(/&(?:amp|lt|gt|quot|apos|#39);/g,m=>({'&amp;':'&','&lt;':'<','&gt;':'>','&quot;':'"','&apos;':"'",'&#39;':"'"})[m]);
  const AsyncFunction=Object.getPrototypeOf(async function(){}).constructor;
  for(const name of files){
    const template=read(name.slice(0,-5));
    const markup=template.replace(/<script\b[^>]*>[\s\S]*?<\/script>/g,'');
    const implementations=(template+layout).match(/<script\b[^>]*>[\s\S]*?<\/script>/g)?.join('\n')||'';
    const ids=[...markup.matchAll(/(?<![:\w-])id="([^"]*)"/g)].map(m=>m[1]);
    assert.equal(new Set(ids).size,ids.length,name+' duplicate static id');
    for(const [,label] of markup.matchAll(/(?<![:\w-])for="([^"]*)"/g))assert.ok(ids.includes(label),name+' missing label target '+label);
    for(const [tag] of markup.matchAll(/<button\b(?:"[^"]*"|'[^']*'|[^'">])*?>/g)){
      buttons++;
      assert.match(tag,/@click(?:\.[\w-]+)*=|x-on:click=|type="submit"|type="reset"/,name+' '+tag.slice(0,200));
    }
    for(const match of markup.matchAll(/@(click|submit|change)(?:\.[\w-]+)*="([^"]*)"/g)){
      actions++;
      assert.doesNotThrow(()=>new AsyncFunction('$event',decode(match[2])),name+' '+match[2]);
      const direct=decode(match[2]).trim().match(/^([A-Za-z_$][\w$]*)\(/)?.[1];
      if(direct&&!direct.startsWith('$')){
        const definition=new RegExp('(?:^|[^\\w$.])'+direct+'\\s*\\([^)]*\\)\\s*\\{','m');
        assert.match(implementations,definition,name+' missing handler '+direct);
      }
    }
    for(const [tag] of markup.matchAll(/<a\b(?:"[^"]*"|'[^']*'|[^'">])*?>/g)){
      const href=tag.match(/\shref="([^"]*)"/)?.[1];
      if(!href||href.startsWith('https://'))continue;
      const actual=href==='{{baseroot}}'?'/qeli/':href;
      const url=new URL(actual,'https://panel.example.test/qeli/');
      assert.equal(url.origin,'https://panel.example.test');
      assert.ok(url.pathname.startsWith('/qeli/'),name+' '+href);
      assert.ok(routes.has(url.pathname.slice(6)),name+' '+href);
    }
  }
  assert.ok(buttons>250&&actions>250);
});

test('server log loads on first switch from the administrative journal and the URL follows the tab',async()=>{
  const location={href:'https://panel.example.test/qeli/logs?keep=1&view=operations',search:'?keep=1&view=operations'};
  const history={state:{},replaceState(_state,_title,href){location.href=href;}};
  const m=page('logs','logsPage',{window:{location,history}});let load=0,scroll=0,ops=0;
  m.load=async()=>{load++;m.loaded=true;};m.scrollBottom=()=>scroll++;m.loadOperations=async()=>{ops++;};
  await m.showOperations();
  await m.showLogs();
  assert.equal(load,1);assert.equal(scroll,1);assert.equal(ops,1);
  assert.equal(location.href,'https://panel.example.test/qeli/logs?keep=1');
  await m.showLogs();assert.equal(load,1);
  await m.showOperations();assert.equal(ops,2);
  assert.equal(new URL(location.href).searchParams.get('view'),'operations');
});

test('transport deep link survives temporary failure, selects the requested tab once, and warns for missing profile',async()=>{
  let reply={ok:false,error:'temporary'},opened=[],peers=0,warnings=[];
  const m=page('transport','transportHealthPage',{apiFetch:async()=>reply});
  m.requestedProfile={name:'profile with space',peers:true};m.rememberDrops=()=>{};m.keepRecentSnapshot=()=>{};m.clearRecentSnapshot=()=>{};
  m.openDetails=p=>opened.push(p.name);m.selectPeers=()=>peers++;m.$dispatch=(_,e)=>warnings.push(e);
  await m.refresh();assert.ok(m.requestedProfile);assert.equal(opened.length,0);
  reply={ok:true,profiles:[{name:'profile with space',alerts:[]}],worker_ok:true};
  await m.refresh();await m.refresh();
  assert.deepEqual(opened,['profile with space']);assert.equal(peers,1);assert.equal(m.requestedProfile,null);
  m.requestedProfile={name:'removed',peers:false};await m.refresh();await m.refresh();
  assert.equal(warnings.length,1);assert.match(warnings[0].msg,/removed/);
});

test('client deep link waits through an incomplete list; manual editor navigation wins; clipboard uses common fallback',async()=>{
  let reply={ok:true,profiles:[],listing_error:'partial'},opened=[],warnings=[],copied=[];
  const m=page('client','clientPage',{apiFetch:async()=>reply,qeliCopyText:async text=>{copied.push(text);return true;}});
  m.notify=(msg,type)=>warnings.push({msg,type});m.openDiagnostics=p=>opened.push(p.name);
  m.requestedProfile='outbound one';await m.refresh();assert.equal(m.requestedProfile,'outbound one');
  reply={ok:true,profiles:[{name:'outbound one'}]};await m.refresh();await m.refresh();
  assert.deepEqual(opened,['outbound one']);assert.equal(m.requestedProfile,null);
  m.requestedProfile='missing';await m.refresh();assert.equal(warnings.length,1);
  m.requestedProfile='outbound one';m.openCreate();await m.refresh();assert.equal(opened.length,1);
  m.diagOpen=true;m.diagProfile={name:'outbound one'};m.logText='fixture log';m.logLoading=false;m.logError='';
  await m.copyClientLog();assert.deepEqual(copied,['fixture log']);assert.equal(m.logActionMessage,'Shown log copied');
});

test('row action menus focus the first enabled action and ArrowUp from an external focus chooses the last',()=>{
  const source=layout.slice(layout.indexOf('function qeliRowMenu()'),layout.indexOf('async function apiFetch('));
  let focused='',open=false,prevented=0;
  const first={focus(){focused='first';}},last={focus(){focused='last';}};
  const menu={matches:()=>open,showPopover(){open=true;},querySelector(s){assert.equal(s,'button:not(:disabled)');return first;},querySelectorAll:()=>[first,last]};
  const c={document:{activeElement:{}}};vm.runInNewContext(source,c);
  const m=c.qeliRowMenu();m.positionRowMenu=()=>{};
  m.openRowMenu({currentTarget:{popoverTargetElement:menu}});assert.equal(focused,'first');
  m.handleRowMenuKeys({currentTarget:menu,key:'ArrowUp',preventDefault(){prevented++;}});
  assert.equal(focused,'last');assert.equal(prevented,1);
  menu.querySelectorAll=()=>[];assert.doesNotThrow(()=>m.handleRowMenuKeys({currentTarget:menu,key:'ArrowUp',preventDefault(){}}));
});

test('configuration jump accounts for the wrapped sticky toolbar and reduced motion',()=>{
  let scroll;
  const main={scrollTop:100,clientTop:1,getBoundingClientRect:()=>({top:50}),scrollTo:v=>{scroll=v;}};
  const target={getClientRects:()=>[{}],closest:()=>main,getBoundingClientRect:()=>({top:400})};
  const m=page('config','configPage',{window:{matchMedia:()=>({matches:true})},document:{addEventListener(){},getElementById:()=>target}});
  m.$refs={configJumpNav:{getBoundingClientRect:()=>({height:110})}};m.jumpTo('bind');
  assert.equal(scroll.top,331);assert.equal(scroll.behavior,'auto');
  assert.match(read('config'),/<button type="button" class="cfg-jump" @click="jumpTo\(j.id\)"/);
});

test('lockout policy guards unsaved navigation and clears the draft marker only after confirmed save',async()=>{
  let guard,removed=false,prevented=0,reply={ok:true,settings:{vpn:{max_attempts:5},panel:{max_attempts:5}},revision:'r1'};
  const m=page('blocked','blockedPage',{window:{addEventListener:(name,fn)=>{if(name==='beforeunload')guard=fn;},removeEventListener:()=>removed=true},apiFetch:async()=>reply,clearInterval(){}});
  m.load=()=>{};m.startAuto=()=>{};
  const loadPolicy=m.loadPolicy.bind(m);let pending;
  m.loadPolicy=()=>pending=loadPolicy();m.init();await pending;assert.ok(guard);
  assert.equal(m.policyDirty,false);m.policy.vpn.max_attempts=6;assert.equal(m.policyDirty,true);
  guard({preventDefault:()=>prevented++});assert.equal(prevented,1);
  reply={ok:true,revision:'r2'};await m.savePolicy();assert.equal(m.policyDirty,false);
  guard({preventDefault:()=>prevented++});assert.equal(prevented,1);
  m.destroy();assert.ok(removed);
});

test('bandwidth dialog cannot be dismissed during save and client editor buttons match their guards',async()=>{
  const m=page('dashboard','dashboard');
  m.bwModal={show:true,saving:true};await m.closeBw();assert.equal(m.bwModal.show,true);
  m.bwModal.saving=false;await m.closeBw();assert.equal(m.bwModal.show,false);
  assert.match(read('dashboard'),/@cancel.prevent="closeBw\(\)" @click.self="closeBw\(\)"/);
  assert.match(read('client'),/@click="save\(\)" :disabled="form.saving \|\| formConverting \|\| saveUnconfirmed"/);
});

test('logout is single-flight, blocks a repeated click and unlocks after network failure',async()=>{
  let resolve,count=0,errors=0;
  const body=layout.match(/    async logout\(\) \{[\s\S]*?\n    \}/)?.[0];assert.ok(body);
  const ctx={qeliDrafts:{hasChanges:()=>false,permitOnce(){}},qeliClearPageState(){},fetch:()=>{count++;return new Promise(r=>resolve=r);},AbortSignal,window:{location:{href:'/qeli/'}}};
  const model=vm.runInNewContext('({'+body+'})',ctx);model.notify=()=>errors++;
  const first=model.logout();await model.logout();assert.equal(count,1);
  resolve({ok:false,json:async()=>({error:'fixture failure'})});await first;
  assert.equal(model.loggingOut,false);assert.equal(errors,1);
  const second=model.logout();resolve({ok:true});await second;
  assert.equal(model.loggingOut,false);assert.equal(ctx.window.location.href,'login');
});
