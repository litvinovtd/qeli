import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';
const read=n=>readFileSync(new URL('../src/web/templates/'+n+'.html',import.meta.url),'utf8');
const layout=read('layout');
const helper=layout.slice(layout.indexOf('const qeliPageSchemas'),layout.indexOf('function qeliRowMenu()'));
const translate=(s,...args)=>s.replace(/\{\}/g,()=>String(args.shift()));
function fixture(extra={}){
  const values=new Map(), listeners=new Map();
  const window={addEventListener:(k,fn)=>listeners.set(k,fn),removeEventListener:k=>listeners.delete(k),qeliT:s=>s,location:{href:'https://fixture.test/qeli/'}};
  const c={window,document:{baseURI:'https://fixture.test/qeli/',hidden:false,addEventListener(){},removeEventListener(){}},
    URL,URLSearchParams,AbortController,AbortSignal,setTimeout,clearTimeout,sessionStorage:{getItem:k=>values.get(k),setItem:(k,v)=>values.set(k,v),removeItem:k=>values.delete(k)},
    qeliT:s=>s,qeliTf:translate,qeliConfirm:async()=>true,qeliRowMenu:()=>({}),qeliPolling:{paused:false},qeliRefreshSeconds:10,qeliReadRestoreState:()=>null,qeliStatusRefreshMs:()=>10000,apiFetch:async()=>({ok:false}),...extra};
  vm.runInNewContext(helper,c);
  return {c,values,listeners};
}
function model(name,factory,c){
  const script=read(name).match(/<script>\s*([\s\S]*?)<\/script>/)[1];vm.runInNewContext(script,c);
  const m=c[factory]();m.$dispatch=()=>{};return m;
}
function app(c){const start=layout.indexOf('function qeliHistoryPeriod()'),end=layout.indexOf("document.addEventListener('alpine:init', () => Alpine.data('app',");vm.runInNewContext(layout.slice(start,end),c);const m=c.app();m.$dispatch=()=>{};m.notify=()=>{};return m;}
// Use the very same Alpine reactivity engine that the browser uses. Do not
// start its DOM walker: these are component/lifecycle tests without a document.
const Element=class {};
const alpineContext={window:{Element},Element,document:{createElement:()=>new Element()},
  HTMLIFrameElement:class extends Element{},HTMLScriptElement:class extends Element{},ShadowRoot:class{},
  MutationObserver:class {},queueMicrotask(){},console};
vm.runInNewContext(readFileSync(new URL('../src/web/assets/alpine.js',import.meta.url),'utf8'),alpineContext);
const reactive=value=>alpineContext.window.Alpine.reactive(value);
function evaluateBinding(expression,scope){
  const element=new Element();element._x_dataStack=[scope];
  return alpineContext.window.Alpine.evaluate(element,expression);
}

test('shared state persists only allowlisted display preferences and isolates panel paths',()=>{
  const {c,values}=fixture();
  c.qeliWritePageState('users',{search:'alice',statusFilter:'online',page:3,pageSize:100,sortMode:'username_asc',historyDays:30,plainPassword:'fixture-secret',form:{pass:'fixture-secret'},secret:'fixture-secret'});
  assert.equal(values.size,1);const saved=values.values().next().value;assert.ok(!saved.includes('fixture-secret'));
  const r=c.qeliReadPageState('users');assert.equal(r.page,3);assert.equal(r.historyDays,30);
  values.set('qeli_view_v1:/qeli/:users',JSON.stringify({page:-1,pageSize:999,sortMode:'bad',statusFilter:'bad',historyDays:90,search:'x'.repeat(257)}));
  assert.deepEqual(Object.keys(c.qeliReadPageState('users')),['historyDays']);
  c.document.baseURI='https://fixture.test/other/';assert.equal(Object.keys(c.qeliReadPageState('users')).length,0);
});

test('one managed draft guard protects multiple editors and unregisters on destroy',()=>{
  const {c,listeners}=fixture();const x=c.qeliManagedPage('client',{dirty:false,hasUnsavedChanges(){return this.dirty;}});
  const y=c.qeliManagedPage('config',{dirty:false,hasUnsavedChanges(){return this.dirty;}});
  x.init();y.init();assert.equal(listeners.size,1);let prevented=0;const ev={preventDefault(){prevented++;}};
  listeners.get('beforeunload')(ev);assert.equal(prevented,0);
  y.dirty=true;listeners.get('beforeunload')(ev);assert.equal(prevented,1);
  y.destroy();x.dirty=true;listeners.get('beforeunload')(ev);assert.equal(prevented,2);
  x.destroy();assert.equal(listeners.size,0);
});

test('user, group, and client draft guards preserve unsaved input when dismissal is declined',async()=>{
  const {c}=fixture({qeliConfirm:async()=>false});
  const u=model('users','usersPage',c);u.openCreate();u.form.username='fixture-user';assert.equal(u.hasUnsavedChanges(),true);
  await u.closeUserModal();assert.equal(u.modal,'create');assert.equal(u.form.username,'fixture-user');
  u.closeModal();u.openGroup();u.groupForm.name='fixture-group';await u.requestCloseModal();assert.equal(u.modal,'group');
  const cl=model('client','clientPage',c);cl.openCreate();cl.form.name='fixture-client';await cl.closeForm();assert.equal(cl.formOpen,true);
  cl.form.name='';await cl.closeForm();assert.equal(cl.formOpen,false);
});

test('real Alpine CSP evaluator permits healthy account actions and preserves error guards',()=>{
  const {c}=fixture();
  const u=reactive(model('users','usersPage',c));
  const controls=[...read('users').matchAll(/<button\b[^>]*>/g)]
    .map(([tag])=>tag)
    .filter(tag=>/@click="(?:bulkAction|runUserMenuAction)/.test(tag)&&tag.includes(':disabled='));
  assert.equal(controls.length,5);
  const expressions=controls.map(tag=>tag.match(/:disabled="([^"]+)"/)[1]);
  for(const expr of expressions)assert.equal(evaluateBinding(expr,u),false);
  u.readErrors.users='fixture unavailable';
  for(const expr of expressions)assert.equal(evaluateBinding(expr,u),true);
  u.readErrors.users='';u.bulkBusy=true;
  for(const expr of expressions)assert.equal(evaluateBinding(expr,u),true);
});

test('latest reader discards an out-of-order response after a newer request',async()=>{
  const {c}=fixture();const pending=[];
  const reader=c.qeliLatestReader((url,opts)=>new Promise(resolve=>pending.push({url,signal:opts.signal,resolve})));
  const first=reader.read('old'),second=reader.read('new');assert.equal(pending[0].signal.aborted,true);
  pending[1].resolve({ok:true,id:2});pending[0].resolve({ok:true,id:1});
  assert.equal((await second).current,true);assert.equal((await first).current,false);
});

test('Quick Start defaults to saved or preset port, validates preview and sends explicit port only on confirmation',async()=>{
  let posts=[],queries=[];
  const {c}=fixture({apiFetch:async(url,opts)=>{
    if(url==='api/config')return {ok:true,config:{profiles:[]},revision:'fixture'};
    if(opts?.method==='POST'){const body=JSON.parse(opts.body);posts.push(body);return {ok:true,revision:'next',profile:{name:'fake-tls',bind:{port:body.port,transport:'tcp',address:'127.0.0.1'}}};}
    const port=Number(new URL(url,'https://fixture.test/').searchParams.get('port'));queries.push(port);
    return {ok:true,profile:{name:'fake-tls',bind:{port,transport:'tcp'}}};
  },restartServer:async()=>true});
  const m=reactive(model('quickstart','quickstartPage',c));
  await m.quickStart(m.modes.find(v=>v.id==='fake-tls'));assert.equal(m.launch.port,8444);assert.equal(m.canConfirmLaunch,true);
  m.launch.port=25000;assert.equal(m.canConfirmLaunch,false);
  await m.prepareLaunch('auto');assert.equal(m.canConfirmLaunch,true);assert.deepEqual(queries,[8444,25000]);assert.equal(posts.length,0);
  await m.confirmLaunch();assert.equal(posts.length,1);assert.equal(posts[0].port,25000);
});

test('per-user history uses current selected account, fixed paging window and server observations',async()=>{
  const calls=[];
  const {c}=fixture({apiFetch:async url=>{calls.push(url);return {ok:true,since:0,until:100000000,recording:false,has_more:calls.length===1,sessions:[{session_id:'fixture1',profile:'udp',started:100,ended:200,down_bytes:123,up_bytes:45}],traffic:{points:[{t:0,down_bytes:120,up_bytes:40,discontinuities:1}]}};}});
  const m=reactive(model('users','usersPage',c));m.historyDays=730;
  await m.openUserHistory('fixture space');assert.match(calls[0],/fixture%20space\?/);
  assert.equal(m.historySessions[0].down_bytes,123);assert.equal(m.historyTrafficTotals.gaps,1);
  await m.historyPage(1);const first=new URL(calls[0],'https://fixture.test'),second=new URL(calls[1],'https://fixture.test');
  assert.equal(first.searchParams.get('days'),'730');assert.equal(first.searchParams.get('until'),null);assert.equal(second.searchParams.get('until'),'100000000');assert.equal(second.searchParams.get('offset'),'50');
  m.closeUserHistory();assert.equal(m.historyData,null);
});

test('calendar statistics pins the month and pages, bounds chart data, and ignores stale reads',async()=>{
  const pending=[],monthStart=Date.UTC(2024,1,1)/1000,monthEnd=Date.UTC(2024,2,1)/1000-1;
  const {c}=fixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({url,signal:opts.signal,resolve}))});
  const m=reactive(model('users','usersPage',c));m.usersView='statistics';m.statsPeriod='month';m.statsMonth='2024-02';m.statsPageSize=25;
  const result=(page=1)=>({ok:true,since:monthStart,until:monthEnd,server_time:monthEnd+60,recording:true,database_exists:true,
    capacity_eviction:{last_eviction:monthEnd,deleted_rows:10},summary:{accounts:80,recorded_users:1,down_bytes:123,up_bytes:45,completed_sessions:1,duration_secs:90},chart:{bucket:'day',points:[{t:monthStart,down_bytes:123,up_bytes:45}]},
    rows:[{username:'alice',down_bytes:123,up_bytes:45,completed_sessions:1,duration_secs:90}],page,page_size:25,pages:4,matching_count:80});
  const first=m.refreshUserStatistics();assert.match(pending[0].url,/month=2024-02/);
  pending[0].resolve(result());await first;
  assert.equal(m.statsUntil,monthEnd);assert.equal(m.statsChart.bars.length,1);assert.equal(m.statsCapacityEvicted,true);
  assert.equal(m.statsMonths[1].value,'2024-02');
  const next=m.setStatsPage(1);const pageUrl=new URL(pending[1].url,'https://fixture.test');
  assert.equal(pageUrl.searchParams.get('page'),'2');assert.equal(pageUrl.searchParams.get('until'),String(monthEnd));
  m.statsSearch='alice';const filtered=m.changeStatsTable();assert.equal(pending[1].signal.aborted,true);
  pending[2].resolve(result());await filtered;pending[1].resolve(result(2));await next;
  assert.equal(m.statsPage,1);
  const detail=m.openStatsUser(m.statsRows[0]);const path=new URL(pending[3].url,'https://fixture.test');
  assert.equal(path.searchParams.get('since'),String(monthStart));assert.equal(path.searchParams.get('until'),String(monthEnd));assert.equal(path.searchParams.get('rollup'),'true');
  pending[3].resolve({ok:true,since:monthStart,until:monthEnd,sessions:[],has_more:false,traffic:{bucket:'day',points:[]}});await detail;
  assert.equal(m.historyRangeLocked,true);m.closeUserHistory();
  const old=m.changeStatsTable();m.cancelUserStatistics();pending[4].resolve(result(4));await old;assert.equal(m.statsPage,1);
  const automatic=m.refreshLive();assert.equal(new URL(pending[5].url,'https://fixture.test').searchParams.get('until'),String(monthEnd));
  pending[5].resolve(result());assert.equal(await automatic,true);assert.equal(m.statsMonth,'2024-02');
});

test('statistics shares header polling and preserves filters, pinned pages and exports',async()=>{
  const pending=[],end=Date.UTC(2024,2,15,12)/1000;
  const {c}=fixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({url,signal:opts.signal,resolve}))});
  const m=reactive(model('users','usersPage',c));
  m.usersView='statistics';m.statsSearch='alice';m.statsSelectedUsers=['alice'];m.statsFilter='recorded';m.statsChartGroup='week';m.statsSort='username_asc';
  const query=()=>new URL(pending.at(-1).url,'https://fixture.test').searchParams;
  const result=(until=end,page=1)=>({ok:true,since:end-29*86400,until,server_time:until,recording:true,database_exists:true,
    summary:{accounts:80,recorded_users:1,down_bytes:123,up_bytes:45,completed_sessions:1,duration_secs:90},chart:{bucket:'week',points:[]},
    rows:[{username:'alice',down_bytes:123,up_bytes:45,completed_sessions:1,duration_secs:90}],page,page_size:50,pages:2,matching_count:80});
  const initial=m.refreshUserStatistics();pending[0].resolve(result());await initial;
  const automatic=m.refreshLive();assert.equal(m.statsAutoLoading,true);assert.equal(m.statsLoading,false);
  assert.equal(query().has('until'),false);assert.equal(query().get('selected'),'["alice"]');assert.equal(query().get('search'),'alice');
  assert.equal(query().get('recorded_only'),'true');assert.equal(query().get('chart_group'),'week');assert.equal(query().get('sort'),'username_asc');
  await m.refreshLive();assert.equal(pending.length,2);
  pending[1].resolve(result(end+60));assert.equal(await automatic,true);assert.equal(m.statsUntil,end+60);
  const next=m.setStatsPage(1);assert.equal(query().get('until'),String(end+60));pending[2].resolve(result(end+60,2));await next;
  const pinned=m.refreshLive();assert.equal(query().get('page'),'2');assert.equal(query().get('until'),String(end+60));pending[3].resolve(result(end+60,2));await pinned;
  for(const key of ['statsExportLoading','historyOpen','statsHover']){m[key]=true;await m.refreshLive();assert.equal(pending.length,4);m[key]=false;}
  c.qeliPolling.paused=true;await m.refreshLive();assert.equal(pending.length,4);c.qeliPolling.paused=false;
  c.document.hidden=true;await m.refreshLive();assert.equal(pending.length,4);c.document.hidden=false;
  const failed=m.refreshLive();pending[4].resolve({ok:false,error:'fixture error'});assert.equal(await failed,false);assert.equal(m.statsData.page,2);assert.equal(m.statsUntil,end+60);
  const retry=m.refreshLive();pending[5].resolve(result(end+60,2));await retry;assert.equal(m.statsError,'');
  const background=m.refreshLive();const exportRequest=m.exportUserStatistics();assert.equal(pending[6].signal.aborted,true);
  assert.match(pending[7].url,/statistics\/users\/export\?/);assert.equal(query().get('until'),String(end+60));
  await m.refreshLive();assert.equal(pending.length,8);assert.equal(pending[7].signal.aborted,false);
  m.cancelStatsExport();pending[7].resolve({ok:false});await exportRequest;pending[6].resolve(result(end+60,2));await background;
  const paused=m.refreshLive();m.usersPollingChanged(true);assert.equal(pending[8].signal.aborted,true);pending[8].resolve(result(end+60,1));await paused;
  assert.equal(m.statsPage,2);assert.equal(m.statsAutoLoading,false);
  m.statsPeriod='custom';m.statsFrom='2024-03-01';m.statsTo='2024-03-15';m.statsDraftFrom='2024-03-02';m.statsDraftTo=m.statsTo;
  await m.refreshLive();assert.equal(pending.length,9);
});

test('personal report keeps calendar dates, table grouping, chart grouping and exact user filter independent',async()=>{
  const calls=[],start=Date.UTC(2024,1,1)/1000,end=Date.UTC(2024,2,1)/1000-1;
  const {c}=fixture({apiFetch:async url=>{
    const q=new URL(url,'https://fixture.test').searchParams;calls.push(q);
    if(url.includes('/sessions/'))return {ok:true,since:Number(q.get('since')),until:Number(q.get('until')),sessions:[],has_more:false,traffic:{bucket:'day',points:[]}};
    return {ok:true,since:start,until:end,server_time:end+86400,recording:true,database_exists:true,summary:{accounts:1,recorded_users:1,down_bytes:100,up_bytes:50,completed_sessions:1,duration_secs:60},
      chart:{bucket:'day',points:[{t:start,down_bytes:100,up_bytes:50}]},report:{mode:q.get('mode'),bucket:q.get('group')==='month'?'month':'day'},
      rows:[{username:'alice',t:start,since:start,until:start+86399,down_bytes:100,up_bytes:50,completed_sessions:1,duration_secs:60}],page:1,page_size:50,pages:1,matching_count:1};
  }});
  const m=reactive(model('users','usersPage',c));m.usersView='statistics';m.users=[{username:'alice'},{username:'bob'}];m.statsServerTime=end+86400;
  m.statsPeriod='custom';m.statsDraftFrom='2024-02-30';m.statsDraftTo='2024-03-01';
  assert.equal(m.statsCustomValid,false);await m.applyStatsDates();assert.equal(calls.length,0);
  m.statsDraftFrom='2024-02-01';m.statsDraftTo='2024-02-29';await m.applyStatsDates();
  assert.equal(calls[0].get('from'),'2024-02-01');assert.equal(calls[0].get('to'),'2024-02-29');
  m.statsUserPick='alice';await m.addStatsUser();assert.equal(calls[1].get('selected'),'["alice"]');
  assert.equal(m.statsScopeLabel,'Statistics for alice');
  await m.setStatsMode('user_periods');m.statsGroup='month';m.statsChartGroup='day';await m.changeStatsTable();
  assert.equal(calls.at(-1).get('group'),'month');assert.equal(calls.at(-1).get('chart_group'),'day');
  assert.equal(m.statsLoadedMode,'user_periods');assert.equal(m.statsReportBucket,'month');
  assert.equal(m.statsChart.bars.length,1);assert.match(m.statsChart.bars[0].style,/left:50%/);
  await m.openStatsUser(m.statsRows[0]);assert.equal(calls.at(-1).get('since'),String(start));assert.equal(calls.at(-1).get('until'),String(start+86399));assert.equal(calls.at(-1).get('calendar'),'true');
  m.closeUserHistory();await m.clearStatsUsers();assert.equal(calls.at(-1).has('selected'),false);
});

test('statistics dates and drill-down use UTC without repeating the time zone in report rows',()=>{
  const {c}=fixture(),m=reactive(model('users','usersPage',c));
  const start=Date.UTC(2026,11,1,0,15)/1000,end=start+3600,zone=process.env.TZ;
  // The local date is still November in this time zone; report buckets must not shift.
  process.env.TZ='America/Los_Angeles';
  try{
    assert.equal(new Date(start*1000).getMonth(),10);
    for(const lang of ['ru','en']){
      c.window.qeliLang=()=>lang;
      const format=(t,options={})=>new Date(t*1000).toLocaleString(lang,{timeZone:'UTC',...options});
      const row={t:start,since:start,until:end};
      const expected={month:format(start,{month:'long',year:'numeric'}),week:format(start,{dateStyle:'short'})+' – '+format(start+6*86400,{dateStyle:'short'}),day:format(start,{dateStyle:'short'}),hour:format(start,{dateStyle:'short',timeStyle:'short'})};
      for(const bucket of Object.keys(expected)){
        m.statsData={since:start,until:end,report:{bucket},summary:{traffic_first:start,traffic_last:end}};
        assert.equal(m.statsReportPeriod(row),expected[bucket]);
        assert.doesNotMatch(m.statsReportPeriod(row),/UTC/);
        assert.doesNotMatch(m.statsReportRange(row),/UTC/);
        assert.doesNotMatch(m.statsRangeLabel,/UTC/);assert.doesNotMatch(m.statsCoverageLabel,/UTC/);
        m.historyData={since:start,until:end,traffic:{bucket}};
        assert.equal(m.historyBucketTime(start),expected[bucket]);
        assert.doesNotMatch(m.historyRangeLabel,/UTC/);
      }
      assert.equal(m.historyTime(start),format(start));
      m.historyData={traffic:{step_secs:86400}};assert.equal(m.historyBucketTime(start),expected.day);
      m.historyData={traffic:{step_secs:3600}};
      assert.equal(m.historyBucketTime(start),format(start)+' – '+new Date(end*1000).toLocaleTimeString(lang,{timeZone:'UTC',hour:'2-digit',minute:'2-digit'}));
    }
  }finally{if(zone===undefined)delete process.env.TZ;else process.env.TZ=zone;}
  const users=read('users'),report=users.slice(users.indexOf('class="user-stats-dashboard"'),users.indexOf('id="qeli-user-history-dialog"'));
  assert.equal((report.match(/id="user-stats-time-zone"/g)||[]).length,1);
  assert.match(report,/class="qeli-section-head user-stats-heading"[\s\S]*?id="user-stats-time-zone"/);
  assert.match(report,/aria-describedby="user-stats-time-zone"/);
});

test('configured report offset shifts dates, chart boundaries and drill-down, while UTC archive is explicit',async()=>{
  const {c}=fixture(),m=reactive(model('users','usersPage',c));
  const localMidnight=Date.UTC(2026,10,30,18,15)/1000;
  m.statsLoadedOffset=345;m.statsConfiguredOffset=345;m.statsZoneKnown=true;m.statsServerTime=localMidnight;
  assert.equal(m.statsDateMax,'2026-12-01');assert.equal(m.statsMonths[0].value,'2026-12');
  assert.equal(m.statsZoneLabel,'Report time zone: UTC+05:45');assert.equal(m.statsBucketEnd(localMidnight,'month'),Date.UTC(2026,11,31,18,15)/1000);
  assert.equal(m.statsParsedDate('2026-12-01'),Date.UTC(2026,11,1)/1000);
  m.statsUntil=localMidnight+3600;assert.equal(m.statsParams().get('utc_offset_minutes'),'345');
  m.historyZoneOffset=345;c.window.qeliLang=()=> 'en';
  assert.equal(m.historyTime(localMidnight),new Date(Date.UTC(2026,11,1)).toLocaleString('en',{timeZone:'UTC'}));
  // Archive is an actual UTC query, not formatting the local totals as UTC.
  m.usersView='accounts';await m.toggleStatsArchive();assert.equal(m.statsParams().get('utc_offset_minutes'),'0');assert.equal(m.statsDateMax,'2026-11-30');
});

test('diagnostic tab reads readiness, restart capability and storage without performing any writes',async()=>{
  const calls=[];
  const {c}=fixture({apiFetch:async(url,opts)=>{calls.push([url,opts?.method]);if(url.includes('restart-advisory'))return {ok:true,capability:'denied',install_cmd:'fixture manual advice'};
    if(url==='api/ready')return {ok:false,kind:'profiles_not_ready'};
    return {ok:true,settings:{enabled:false}};
  }});
  const m=reactive(app(c));m.settingsOpen=true;await m.loadPanelDiagnostics(true);
  assert.equal(calls.length,3);assert.ok(calls.every(([,method])=>!method||method==='GET'));
  assert.equal(m.diagnosticRows[0].value,'Profiles not ready');assert.equal(m.diagnosticRows[1].value,'Permission denied');assert.equal(m.diagnosticCommand,'fixture manual advice');
  assert.equal(m.diagnosticRows[0].href,'transport');
  assert.equal(m.diagnosticRows[1].command,m.diagnosticCommand);
  assert.equal(m.diagnosticRows[1].commandLabel,'Administrator command');
  assert.equal(m.diagnosticRows[2].tone,'qeli-tone-unknown');assert.equal(m.diagnosticRows[2].settingsLink,true);
  assert.ok(m.diagnosticCheckedAt>0);assert.match(m.diagnosticSummary,/^Updated:/);
  assert.equal(m.diagnosticLoading,false);assert.equal(m.diagnosticReader,null);
});

test('diagnostic reason replaces the unknown label, shows a safe command and clears after recheck',async()=>{
  let reply={ok:true,capability:'unknown',reason:'polkit_unavailable',exit_code:127,install_cmd:'sudo forbidden'};
  const calls=[];
  const {c}=fixture({apiFetch:async(url,opts)=>{
    calls.push([url,opts?.method]);return url.includes('restart-advisory')?reply:{ok:true,settings:{enabled:false}};
  }});
  const m=reactive(app(c));m.settingsOpen=true;await m.loadPanelDiagnostics();
  assert.equal(m.diagnosticRows[1].value,'Polkit unavailable');
  assert.match(m.diagnosticProbe.message,/Polkit D-Bus service is unavailable/);
  assert.equal(m.diagnosticProbe.exitCode,127);
  assert.equal(m.diagnosticCommand,'systemctl status polkit --no-pager');
  assert.equal(m.diagnosticRows[1].commandLabel,'Read-only diagnostic command');
  assert.match(m.diagnosticRows[1].meta,/127/);
  assert.ok(m.diagnosticRows[1].note);
  assert.equal(evaluateBinding("diagnosticCapability === 'unknown'",m),true);
  assert.equal(evaluateBinding("diagnosticProbe.exitCode !== null",m),true);
  reply={ok:true,capability:'unknown'};
  await m.loadPanelDiagnostics(true);
  assert.equal(m.diagnosticRows[1].value,'Check details unavailable');
  assert.equal(evaluateBinding("diagnosticProbe.exitCode !== null",m),false);
  reply={ok:true,capability:'authorized'};
  await m.loadPanelDiagnostics(true);
  assert.equal(m.diagnosticRows[1].value,'Restart permitted');
  assert.equal(m.diagnosticCommand,'');
  assert.equal(m.diagnosticRows[1].command,'');assert.equal(m.diagnosticRows[1].note,'');
  assert.equal(evaluateBinding("diagnosticCapability === 'unknown'",m),false);
  assert(calls.every(([,method])=>!method||method==='GET'));
});

test('diagnostic timeout preserves successful checks, releases loading and permits retry',async()=>{
  let deadline, timedOut=false, block=true;
  const {c}=fixture({
    setTimeout(fn,ms){assert.equal(ms,15000);deadline=fn;return 1;},clearTimeout(){},
    apiFetch:async(url,opts)=>{
      if(url==='api/ready')return {ok:true};
      if(url.includes('restart-advisory')){
        if(!block)return {ok:true,capability:'authorized'};
        return new Promise(resolve=>opts.signal.addEventListener('abort',()=>{timedOut=true;resolve({ok:false,error:'timeout'});},{once:true}));
      }
      return {ok:true,settings:{enabled:false}};
    },
  });
  const m=reactive(app(c));m.settingsOpen=true;
  const check=m.loadPanelDiagnostics();
  assert.equal(m.diagnosticLoading,true);deadline();await check;
  assert(timedOut);assert.equal(m.diagnosticLoading,false);
  assert.equal(m.diagnosticRows[0].value,'Ready');
  assert.equal(m.diagnosticRows[1].value,'Unavailable');
  assert.equal(m.diagnosticRows[2].value,'Recording disabled');
  assert.equal(m.diagnosticError,'Some diagnostic checks are unavailable.');
  block=false;await m.loadPanelDiagnostics(true);assert.equal(m.diagnosticRows[1].value,'Restart permitted');
  assert.equal(m.diagnosticLoading,false);assert.equal(m.diagnosticError,'');
});

test('diagnostic cancellation on tab change or close cannot publish stale results',async()=>{
  const pending=[];let deferred=true;
  const {c}=fixture({apiFetch:(url,opts)=>{
    if(deferred)return new Promise(resolve=>pending.push({url,signal:opts.signal,resolve}));
    if(url.includes('restart-advisory'))return Promise.resolve({ok:true,capability:'authorized'});
    return Promise.resolve({ok:true,settings:{enabled:true}});
  }});
  const m=reactive(app(c));m.settingsOpen=true;m.settingsTab='diagnostics';
  const old=m.loadPanelDiagnostics();
  assert.equal(pending.length,3);m.setSettingsTab('backup');
  assert(pending.every(call=>call.signal.aborted));assert.equal(m.diagnosticLoading,false);
  deferred=false;m.settingsTab='diagnostics';await m.loadPanelDiagnostics(true);
  assert.equal(m.diagnosticRows[1].value,'Restart permitted');
  for(const call of pending)call.resolve({ok:true,capability:'denied',settings:{enabled:false}});
  await old;assert.equal(m.diagnosticRows[1].value,'Restart permitted');
  pending.length=0;deferred=true;const closing=m.loadPanelDiagnostics(true);await m.closeSettings();
  assert.equal(m.settingsOpen,false);assert.equal(m.diagnosticLoading,false);
  assert(pending.every(call=>call.signal.aborted));
  for(const call of pending)call.resolve({ok:true,capability:'denied'});
  await closing;assert.equal(m.diagnosticRows[1].value,'Restart permitted');
});

test('diagnostic rows distinguish normal deployment modes, unavailable checks and storage errors',()=>{
  const {c}=fixture();const m=reactive(app(c));
  assert.equal(m.diagnosticRows.length,3);
  assert.ok(m.diagnosticRows.every(row=>row.value==='Not checked yet'&&row.tone==='qeli-tone-unknown'));
  m.diagnosticLoading=true;
  assert.ok(m.diagnosticRows.every(row=>row.value==='Checking…'));
  assert.equal(m.diagnosticSummary,'Checking…');
  m.diagnosticLoading=false;
  m.diagnosticReport={
    ready:{ok:false,kind:'profiles_not_ready',enabled_profiles:false,worker_pid:123},
    restart:{ok:true,capability:'container'},
    statistics:{ok:true,settings:{enabled:true},database_exists:false}
  };
  assert.equal(m.diagnosticRows[0].href,'config');assert.equal(m.diagnosticRows[0].meta,'PID 123');
  assert.equal(m.diagnosticRows[1].tone,'qeli-tone-unknown');assert.equal(m.diagnosticRows[1].value,'Container host');
  assert.equal(m.diagnosticRows[2].value,'Storage error');assert.equal(m.diagnosticRows[2].href,'logs');
  m.diagnosticReport={ready:{ok:false,kind:'worker_unavailable'},restart:{ok:true,capability:'manual'},statistics:{ok:true,settings:{enabled:true},database_exists:true}};
  assert.equal(m.diagnosticRows[0].tone,'qeli-tone-critical');assert.equal(m.diagnosticRows[0].href,'logs');
  assert.equal(m.diagnosticRows[1].tone,'qeli-tone-unknown');assert.equal(m.diagnosticRows[2].tone,'qeli-tone-success');
  m.diagnosticReport={ready:{ok:true},restart:{ok:true,capability:'missing_systemctl'},statistics:{ok:true,settings:{}}};
  assert.equal(m.diagnosticRows[1].value,'systemctl missing');assert.equal(m.diagnosticRows[2].value,'Unavailable');
  assert.equal(m.diagnosticRows[2].settingsLink,false);
});

test('returning to diagnostics refreshes changed statistics without stale commands or writes',async()=>{
  let enabled=false;const calls=[],copies=[];
  const {c}=fixture({qeliCopyText:async text=>{copies.push(text);return true;},apiFetch:async(url,opts)=>{
    calls.push([url,opts?.method]);
    if(url.includes('restart-advisory'))return enabled?{ok:true,capability:'authorized'}:{ok:true,capability:'unknown',reason:'pkcheck_timeout'};
    if(url==='api/ready')return {ok:true};
    return {ok:true,settings:{enabled},database_exists:enabled};
  }});
  const m=reactive(app(c));m.settingsOpen=true;
  await m.setSettingsTab('diagnostics');
  assert.equal(m.diagnosticRows[2].value,'Recording disabled');
  await m.copyDiagnosticCommand();assert.deepEqual(copies,['systemctl status polkit --no-pager']);
  m.setSettingsTab('statistics');enabled=true;
  const refresh=m.setSettingsTab('diagnostics');assert.equal(m.diagnosticLoading,true);
  await m.copyDiagnosticCommand();assert.equal(copies.length,1);
  await refresh;
  assert.equal(m.diagnosticRows[2].value,'Recording enabled');assert.equal(m.diagnosticCommand,'');
  assert.equal(calls.length,6);assert.ok(calls.every(([,method])=>!method||method==='GET'));
});

test('reactive session history ignores obsolete user queries and clears loading on close',async()=>{
  const pending=[];
  const {c}=fixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({url,signal:opts.signal,resolve}))});
  const m=reactive(model('users','usersPage',c));
  const result=id=>({ok:true,since:0,until:1000,has_more:false,sessions:[{session_id:id,profile:'fixture',started:100,ended:200,down_bytes:1,up_bytes:2}]});
  const old=m.openUserHistory('old');const next=m.openUserHistory('new');
  assert(pending[0].signal.aborted);pending[1].resolve(result('new'));await next;
  pending[0].resolve(result('old'));await old;
  assert.equal(m.historyUser,'new');assert.equal(m.historySessions[0].session_id,'new');
  assert.equal(m.historyLoading,false);assert.equal(m.historyReader,null);
  const closing=m.refreshUserHistory();m.closeUserHistory();
  assert(pending[2].signal.aborted);pending[2].resolve(result('late'));await closing;
  assert.equal(m.historyData,null);assert.equal(m.historyLoading,false);
});

test('all inline scripts on the twelve pages parse after lifecycle integration',()=>{
  const names=readdirSync(new URL('../src/web/templates/',import.meta.url)).filter(n=>n.endsWith('.html'));
  assert.equal(names.length,12);
  for(const name of names)for(const [,script] of read(name.slice(0,-5)).matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g))assert.doesNotThrow(()=>new vm.Script(script),name);
});
