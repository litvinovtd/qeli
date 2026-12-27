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
  const m=c[factory]();if(factory==='statisticsPage')m.restoringUserPage=false;m.$dispatch=()=>{};return m;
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

test('statistics only shows recording warnings, not a success badge',()=>{
  const {c}=fixture(),m=reactive(model('statistics','statisticsPage',c));
  for(const name of ['users','profiles']){
    m.reportTab=name;m.statsData={recording:true,database_exists:true};
    assert.equal(m.statsRecordingLabel,'');
    m.statsData.recording=false;assert.equal(m.statsRecordingLabel,'Recording disabled');
    m.statsData.storage_error='unavailable';assert.equal(m.statsRecordingLabel,'Storage error');
  }
  assert.doesNotMatch(read('statistics')+layout,/Recording enabled/);
  assert.match(read('statistics'),/x-show="historyData && !historyRecording"/);
});
test('traffic and binary sizes use separate units with the same locale',()=>{
  const {c}=fixture();
  for(const [lang,expected] of [['ru','1,07 GB'],['en','1.07 GB']]){
    c.window.qeliLang=()=>lang;
    assert.equal(c.qeliBytes(2**30),expected);
    assert.equal(c.qeliBytes(2**30,true),'1 GiB');
    assert.equal(c.qeliBytes(1000),'1 KB');
    assert.equal(c.qeliBytes(1024,true),'1 KiB');
    assert.equal(c.qeliBytes(null),'—');
  }
});
test('pending, overly long and cleared searches cannot export stale rows',async()=>{
  const requests=[],{c}=fixture({apiFetch:async url=>{requests.push(url);return {ok:false};}});
  const m=reactive(model('statistics','statisticsPage',c));
  m.statsData={since:10,until:20};m.statsAppliedQuery='search=old';
  for(const char of ['x','я','😀']){
    m.statsSearch=char.repeat(256);assert(!m.statsSearchTooLong);
    m.statsSearchChanged();assert(m.statsQueryPending);
    await m.exportUserStatistics();
    m.statsSearch+=char;m.statsSearchChanged();assert(m.statsSearchTooLong);
    await m.loadUserStatistics();
  }
  m.statsSearch='';m.statsSearchChanged();await m.exportUserStatistics();
  assert(m.statsQueryPending);assert.deepEqual(requests,[]);
  clearTimeout(m.statsSearchTimer);m.statsAppliedQuery='search=';assert(!m.statsQueryPending);
});
test('monthly profile calendar is scoped even when no month has data',async()=>{
  const calls=[],{c}=fixture({apiFetch:async url=>{
    calls.push(new URL(url,'https://fixture.test').searchParams);
    return {ok:true,server_time:1798000000,utc_offset_minutes:0,profiles:['udp','tcp'],
      report:{mode:'periods',bucket:'month'},rows:[],pages:1};
  }});
  const m=reactive(model('statistics','statisticsPage',c));
  m.reportTab='profiles';m.statsPeriod='month';m.statsMonth='2026-11';m.profileFilter='udp';
  await m.profileChanged();
  assert.equal(calls[0].get('profile'),'udp');assert.equal(m.statsMonth,'');
  assert.deepEqual(Array.from(m.profileNames),['tcp','udp']);
  m.profileFilter='';await m.profileChanged();assert(!calls[1].has('profile'));
});
test('last reachable session page shows real count without requesting invalid offsets',async()=>{
  const {c}=fixture(),m=reactive(model('statistics','statisticsPage',c));
  m.historyOpen=true;m.historyTab='sessions';m.historyOffset=100000;
  m.historyData={matching_count:110000,sessions:[{}],capacity_eviction:{last_eviction:123},
    session_quality:{dropped_sessions:1}};
  assert(m.statsCapacityEvicted&&m.statsSessionWarning);
  assert(m.historyMoreRecords&&!m.historyHasMore);
  assert.equal(m.tablePager('history').pages,2001);
  assert.match(m.historyPageRange,/100001.*110000/);
  m.loadUserHistory=()=>assert.fail('requested invalid offset');
  await m.historyPage(1);
  m.historyOpen=false;assert(!m.statsCapacityEvicted&&!m.statsSessionWarning);
});
test('calendar ticks are distinct, chart labels and tooltips reflect the selected series',()=>{
  const {c}=fixture(),m=reactive(model('statistics','statisticsPage',c));
  const since=Date.UTC(2025,9,1)/1000,next=Date.UTC(2025,10,1)/1000;
  m.statsData={since,until:Date.UTC(2025,11,1)/1000-1,chart:{bucket:'month',
    points:[since,next].map(t=>({t,down_bytes:700000,up_bytes:300000}))}};
  assert.equal(m.chartTimes.length,2);
  assert.equal(new Set(m.chartTimes.map(t=>t.label)).size,2);
  for(const [series,value] of [['total','1 MB'],['down','700 KB'],['up','300 KB']]){
    m.statsSeries=series;
    const bar=m.statsChart.bars[0];m.inspectStatsBar(bar);
    assert.equal(m.chartHoverView.rows.length,1);assert.equal(m.chartHoverView.rows[0].value,value);
    assert(bar.title.includes(value));
  }
});
test('calendar lists only observed months for the current scope and report timezone',async()=>{
  const zone=345, stamp=(month)=>Date.UTC(2026,month-1,1)/1000-zone*60, calls=[];
  const data={ok:true,server_time:stamp(12)+100,utc_offset_minutes:zone,configured_utc_offset_minutes:zone,report:{mode:'periods',bucket:'month'},pages:1,
    rows:[{t:stamp(2),down_bytes:0,up_bytes:0,completed_sessions:0},{t:stamp(8),down_bytes:null,up_bytes:null,completed_sessions:2},{t:stamp(9),down_bytes:null,up_bytes:null,completed_sessions:0}]};
  const {c}=fixture({apiFetch:async url=>{calls.push(new URL(url,'https://fixture.test').searchParams);return data;}});
  const m=reactive(model('statistics','statisticsPage',c));m.statsPeriod='month';m.statsSelectedUsers=['alice'];m.statsMonth='2026-12';
  m.loadUserStatistics=async()=>calls.push(m.statsMonth);
  await m.changeStatsPeriod();
  assert.deepEqual(Array.from(m.statsMonths,x=>x.value),['2026-08','2026-02']);
  assert.equal(calls[0].get('days'),'730');assert.equal(calls[0].get('group'),'month');assert.equal(calls[0].get('recorded_only'),'true');
  assert.equal(calls[0].get('selected'),'["alice"]');assert.equal(calls[1],'2026-08');
  m.statsMonth='2026-02';await m.refreshUserStatistics();assert.equal(calls.length,3);
  await m.selectReport('profiles');assert.deepEqual(Array.from(m.monthValues),['2026-08']);
  assert.equal(calls[3].get('utc_offset_minutes'),'345');assert.equal(m.statsMonth,'2026-08');
  m.historyOpen=true;m.historyUser='bob';m.historyPeriod='month';m.historyZoneOffset=zone;
  m.refreshUserHistory=async()=>{};await m.changeHistoryPeriod();assert.equal(calls.at(-1).get('selected'),'["bob"]');
  assert.equal(m.historyMonth,'2026-08');assert.equal(m.historySelectedRange.since,stamp(8));
  assert.equal(calls[3].has('recorded_only'),false);
  assert.deepEqual(Array.from(m.personalMonths),['2026-08','2026-02']);
  m.closeUserHistory();
  assert.deepEqual(Array.from(m.statsMonths,x=>x.value),['2026-08']);
});
test('a missing profile remains selected and does not expand the report on refresh',async()=>{
  const calls=[],until=Date.UTC(2026,10,30)/1000;
  const {c}=fixture({apiFetch:async url=>{
    calls.push(new URL(url,'https://fixture.test'));
    return {ok:true,since:until-86400,until,server_time:until,utc_offset_minutes:0,configured_utc_offset_minutes:0,
      page:1,pages:1,page_size:50,matching_count:0,rows:[],profiles:['beta'],
      report:{mode:'profiles',bucket:'day'},chart:{bucket:'day',points:[]},
      summary:{accounts:101,profiles:0,down_bytes:0,up_bytes:0,duration_secs:0,completed_sessions:0}};
  }});
  const m=reactive(model('statistics','statisticsPage',c));
  m.reportTab='profiles';m.profileFilter='alpha';m.statsPeriod='month';m.statsMonth='2026-11';m.monthValues=['2026-11'];
  await m.refreshUserStatistics();
  assert.equal(m.statsError,'');assert.equal(m.profileFilter,'alpha');
  assert.deepEqual(Array.from(m.profileNames),['alpha','beta']);
  assert.equal(m.profileRows.length,0);assert.equal(m.statsSummary.down_bytes,0);
  await m.refreshLive();
  assert.equal(calls.length,2);
  for(const url of calls){
    assert.equal(url.pathname,'/api/statistics/profiles');
    assert.equal(url.searchParams.get('profile'),'alpha');
    assert.equal(url.searchParams.get('month'),'2026-11');
  }
});
test('calendar handles empty reports and cancels outdated month requests',async()=>{
  const pending=[],{c}=fixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({resolve,signal:opts.signal}))});
  const m=reactive(model('statistics','statisticsPage',c));m.statsPeriod='month';m.statsMonth='2026-01';
  const first=m.changeStatsPeriod(),second=m.selectReport('profiles');
  assert.equal(pending[0].signal.aborted,true);
  const empty={ok:true,server_time:Date.UTC(2026,11,1)/1000,report:{mode:'periods',bucket:'month'},rows:[],pages:1};
  pending[1].resolve(empty);await second;pending[0].resolve({...empty,rows:[{t:empty.server_time,down_bytes:10,up_bytes:0,completed_sessions:1}]});await first;
  assert.equal(m.monthsLoading,false);assert.equal(m.statsMonth,'');assert.equal(m.statsMonths.length,0);assert.equal(m.statsData,null);
  assert.equal(pending.length,2);
  assert.equal(m.monthStatus,'No months with data');
  const retry=m.changeStatsPeriod();pending[2].resolve({...empty,pages:2});await retry;
  assert.match(m.statsError,/available months/);assert.equal(m.statsMonth,'');
  assert.equal(m.monthStatus,'Unavailable');
});
test('hourly traffic aligns ticks and columns to civil hours while clipping the tooltip',()=>{
  const {c}=fixture(),m=reactive(model('statistics','statisticsPage',c));
  c.window.qeliLang=()=> 'ru';
  const zone=345, first=Date.UTC(2026,11,23,14)/1000-zone*60, hour=3600;
  const point=t=>({t,down_bytes:100,up_bytes:50});
  const data={since:first-120,until:first+24*hour-120,chart:{bucket:'hour',points:[point(first),point(first+5*hour),point(first+23*hour)]}};
  m.statsLoadedOffset=zone;m.statsData=data;
  const {bars,times}=m.statsChart;
  assert.deepEqual(Array.from(times,t=>t.label),['14:00','20:00','02:00','08:00','14:00']);
  assert.deepEqual(Array.from(times,t=>t.style),['left:0%','left:25%','left:50%','left:75%','left:100%']);
  assert.equal(bars.length,3);assert.equal(bars[0].style.split('width:')[1],bars[2].style.split('width:')[1]);
  assert.match(bars[2].label,/13:00–13:58$/);assert.match(bars[2].title,/100 B.*50 B/);
  assert.match(bars[1].label,/19:00–20:00$/);
  m.statsChartRange='period';m.statsData.chart.points.unshift(point(first-hour));
  assert.match(m.statsChart.bars[0].label,/13:58–14:00$/);
  assert.ok(m.statsChart.times.every(t=>t.label.endsWith(':00')));
  m.statsChartRange='recorded';m.historyOpen=true;m.historyZoneOffset=zone;
  m.historyData={since:first,until:first+1800,traffic:{step_secs:3600,points:[point(first)]}};
  assert.deepEqual(Array.from(m.statsChart.times,t=>t.label),['14:00','15:00']);
  assert.match(m.statsChart.bars[0].label,/14:00–14:30$/);
  m.historyOpen=false;m.reportTab='profiles';m.statsChartGroup='hour';
  m.statsData.chart={bucket:'hour',points:[{t:first+hour,down_bytes:100,up_bytes:50}]};
  assert.deepEqual(Array.from(m.statsChart.times,t=>t.label),['15:00','16:00']);
});
test('daily traffic uses one centered slot per date, leaves gaps and treats all days equally',()=>{
  const {c}=fixture(),m=reactive(model('statistics','statisticsPage',c));
  c.window.qeliLang=()=> 'ru';
  const day=86400,start=Date.UTC(2026,11,22,21)/1000;
  m.statsLoadedOffset=180;
  const point=t=>({t,down_bytes:100,up_bytes:50});
  m.statsData={since:start-28*day,until:start+day+3600,server_time:start+day+3600,chart:{bucket:'day',points:[point(start),point(start+day)]}};
  const {bars,times}=m.statsChart;
  assert.equal(times.length,2);
  assert.equal(times[0].label,'23.12');assert.equal(times[1].label,'24.12');
  assert.equal(times[1].className,times[0].className);
  assert.doesNotMatch(bars[1].title,/Incomplete day/);
  assert.equal(bars[0].position,'calc(50% + -0.5 * min(6rem, 50%))');
  assert.equal(bars[1].position,'calc(50% + 0.5 * min(6rem, 50%))');
  bars.forEach((bar,i)=>assert.equal(times[i].style,'left:'+bar.position));
  m.inspectStatsBar(bars[1]);assert.equal(m.statsHoverStyle,'--dash-inspect-x:'+bars[1].position);
  m.statsData.server_time=start+2*day;assert.equal(m.statsChart.times[1].className,times[1].className);
  m.statsData.until=start+2*day+3600;m.statsData.chart.points=[point(start),point(start+2*day)];
  assert.equal(m.statsChart.times.length,3);assert.equal(m.statsChart.times[1].style,'left:50%');
  assert.equal(m.statsChart.bars.length,2);assert.equal(m.statsChart.bars[1].t,start+2*day);
  m.statsChartRange='period';assert.equal(m.statsChart.times.length,5);
  assert.equal(new Set(m.statsChart.times.map(t=>t.label)).size,5);
  m.statsChartRange='recorded';m.statsData.chart.points=[point(start+2*day)];
  assert.equal(m.statsChart.bars[0].position,'50%');assert.equal(m.statsChart.times.length,1);
  m.statsData.summary={traffic_first:start+60,traffic_last:start+2*day};
  m.statsData.since=start;
  assert.equal(m.statsCoverageLabel,'');
  m.statsData.summary.traffic_first=start+day;
  assert.match(m.statsCoverageLabel,/Observed traffic: .* – /);
  m.statsData.summary.traffic_last=start+day+60;
  assert.doesNotMatch(m.statsCoverageLabel,/ – /);
  assert.match(m.statsCoverageLabel,/Observed traffic: /);
});

test('shared state persists only allowlisted display preferences and isolates panel paths',()=>{
  const {c,values}=fixture();
  c.qeliWritePageState('users',{search:'alice',statusFilter:'online',page:3,pageSize:100,sortMode:'username_asc',plainPassword:'fixture-secret',form:{pass:'fixture-secret'},secret:'fixture-secret'});
  c.qeliWritePageState('statistics',{historyDays:30,reportTab:'profiles',statsPeriod:'7',search:'alice'});
  assert.equal(values.size,2);const saved=values.values().next().value;assert.ok(!saved.includes('fixture-secret'));
  const r=c.qeliReadPageState('users');assert.equal(r.page,3);assert.equal(r.historyDays,undefined);assert.equal(c.qeliReadPageState('statistics').historyDays,30);
  values.set('qeli_view_v1:/qeli/:statistics',JSON.stringify({page:-1,pageSize:999,sortMode:'bad',statusFilter:'bad',historyDays:90,search:'x'.repeat(257)}));
  assert.deepEqual(Object.keys(c.qeliReadPageState('statistics')),['historyDays']);
  c.document.baseURI='https://fixture.test/other/';assert.equal(Object.keys(c.qeliReadPageState('users')).length,0);
});

test('one managed draft guard protects multiple editors and unregisters on destroy',()=>{
  const {c,listeners}=fixture();const x=c.qeliManagedPage('client',{dirty:false,hasUnsavedChanges(){return this.dirty;}});
  const y=c.qeliManagedPage('config',{dirty:false,hasUnsavedChanges(){return this.dirty;}});
  const username='user+name & #1';
  const link=new URL(x.userStatisticsLink(username),'https://fixture.invalid/qeli/');
  assert.equal(link.pathname,'/qeli/statistics');
  assert.equal(new URLSearchParams(link.hash.slice(9)).get('user'),username);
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
  assert.equal(controls.length,6);
  u.users=[{enabled:true,username:'fixture'}];
  u.presenceAvailable=true;u.usageByUser={fixture:{online:true}};
  u.u=u.users[0];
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

test('personal history page filters the full pinned period and keeps traffic independent',async()=>{
  const calls=[],until=Date.UTC(2026,3,1)/1000,since=until-86400;
  const rows=Array.from({length:5100},(_,i)=>({session_id:String(i),profile:i===5099?'last':'udp',started:until-10*i-(i===5099?600:59),ended:until-10*i,down_bytes:i,up_bytes:1}));
  const {c}=fixture({apiFetch:async url=>{
    const q=new URL(url,'https://fixture.test').searchParams;calls.push(q);
    const offset=Number(q.get('offset')),limit=Number(q.get('limit'));
    const matches=rows.filter(s=>q.get('duration')!=='long'||s.ended-s.started>=600);
    if(q.get('sort')==='traffic')matches.reverse();
    return {ok:true,profiles:["last","udp"],matching_count:matches.length,duration_secs:matches.reduce((n,s)=>n+s.ended-s.started,0),since,until,server_time:until,utc_offset_minutes:180,has_more:offset+limit<matches.length,sessions:matches.slice(offset,offset+limit),traffic:{bucket:'day',points:[{t:since,down_bytes:50,up_bytes:2,discontinuities:0}]}};
  }});
  const m=reactive(model('statistics','statisticsPage',c));await m.openUserHistory('alice',{since,until,utcOffset:180,calendar:true});
  assert.equal(m.historyOpen,true);assert.equal(m.statsChart.bars.length,1);m.setHistoryTab('sessions');
  await m.historyPage(1);assert.equal(m.historySessions[0].session_id,'50');
  m.historyPageSize=25;await m.changeHistoryPageSize();
  assert.equal(m.historyOffset,0);assert.equal(m.historySessions.length,25);
  assert.equal(calls.at(-1).get('limit'),'25');assert.equal(calls.at(-1).get('until'),String(until));
  await m.historyPage(1);assert.equal(m.historySessions[0].session_id,'25');
  assert.deepEqual([...m.historyProfiles],['last','udp']);
  const before=calls.length;
  m.historyDuration='long';await m.filterHistory();assert.equal(m.historySessions.length,1);assert.equal(m.historySessions[0].profile,'last');
  assert.equal(calls.length,before+1);
  assert.equal(calls.at(-1).get('duration'),'long');assert.equal(m.historyTotal,1);
  assert.ok(calls.slice(1).every(q=>q.get('until')===String(until)&&q.get('rollup')==='true'&&q.get('utc_offset_minutes')==='180'));
  assert.ok(calls.slice(1).every(q=>q.get('traffic')==='false'),'paging and filtering reuse traffic data');
  await m.resetHistoryFilters();m.historySort='traffic';await m.filterHistory();assert.equal(m.historySessions[0].session_id,'5099');
  m.setHistoryTab('traffic');assert.equal(m.historyTrafficTotals.down,50);
  m.historyData.traffic.points=Array.from({length:75},(_,i)=>({t:i,down_bytes:1,up_bytes:1}));
  m.historyTrafficPageSize=25;assert.equal(m.historyTrafficRows.length,25);
  await m.historyPage(1);assert.equal(m.historyTrafficOffset,25);
  assert.deepEqual([m.tablePager('history').page,m.tablePager('history').pages],[2,3]);
  m.historyPeriod='month';m.historyMonth='2024-02';assert.equal(m.historyDraftRange.until-m.historyDraftRange.since+1,29*86400);
  assert.equal(m.historyDraftRange.since,Date.UTC(2024,0,31,21)/1000);
  m.closeUserHistory();assert.equal(m.historyData,null);
});
test('personal history cancels a stale server request and refuses partial filters',async()=>{
  let pending;const result={ok:true,since:0,until:500,has_more:false,profiles:['udp'],matching_count:1,duration_secs:199,sessions:[{session_id:'s',started:1,ended:200,profile:'udp',down_bytes:1,up_bytes:2}]};
  const {c}=fixture({apiFetch:async(url,opts)=>url.includes('traffic=false')?new Promise(resolve=>{pending={resolve,signal:opts.signal};}):result});
  const m=reactive(model('statistics','statisticsPage',c));m.users=[{username:'alice'},{username:'bob'}];await m.openUserHistory('alice');m.setHistoryTab('sessions');m.historySort='oldest';
  const loading=m.filterHistory();await m.changeHistoryUser('bob');assert.equal(pending.signal.aborted,true);
  pending.resolve(result);await loading;assert.equal(m.historyUser,'bob');assert.equal(m.historyLoading,false);
  m.historySort='oldest';const failed=m.filterHistory();pending.resolve({...result,sessions:[]});await failed;
  assert.equal(m.historyFiltered,false);assert.ok(m.historyError);assert.equal(m.historySessions.length,1);
  assert.doesNotMatch(read('statistics'),/id="qeli-user-history-dialog"/);
});
test('per-user history uses current selected account, fixed paging window and server observations',async()=>{
  const calls=[];
  const {c}=fixture({apiFetch:async url=>{calls.push(url);return {ok:true,since:0,until:500,recording:false,has_more:calls.length===1,sessions:[{session_id:'fixture1',profile:'udp',started:100,ended:200,down_bytes:123,up_bytes:45}],traffic:{points:[{t:0,down_bytes:120,up_bytes:40,discontinuities:1}]}};}});
  const m=reactive(model('statistics','statisticsPage',c));m.historyDays=30;
  await m.openUserHistory('fixture space');assert.match(calls[0],/fixture%20space\?/);
  assert.equal(m.historySessions[0].down_bytes,123);assert.equal(m.historyTrafficTotals.gaps,1);
  m.setHistoryTab('sessions');await m.historyPage(1);const first=new URL(calls[0],'https://fixture.test'),second=new URL(calls[1],'https://fixture.test');
  assert.equal(first.searchParams.get('until'),null);assert.equal(second.searchParams.get('until'),'500');assert.equal(second.searchParams.get('offset'),'50');
  m.closeUserHistory();assert.equal(m.historyData,null);
});

test('calendar statistics pins the month and pages, bounds chart data, and ignores stale reads',async()=>{
  const pending=[],monthStart=Date.UTC(2024,1,1)/1000,monthEnd=Date.UTC(2024,2,1)/1000-1;
  const {c}=fixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({url,signal:opts.signal,resolve}))});
  const m=reactive(model('statistics','statisticsPage',c));m.statsPeriod='month';m.statsMonth='2024-02';m.monthValues=['2024-03','2024-02'];m.statsPageSize=25;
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

test('statistics renews an expired page once and never exports a replacement silently',async()=>{
  const requests=[],notices=[];
  const now=1800000000;
  let alwaysExpire=false;
  const {c}=fixture({apiFetch:async url=>{
    const {pathname,searchParams:q}=new URL(url,'https://fixture.test/');
    requests.push({pathname,q});
    if(alwaysExpire||q.has('snapshot'))return {ok:false,snapshot_expired:true,error:'expired'};
    return {ok:true,snapshot:'slice'+requests.length,since:now-86400,until:now,server_time:now,utc_offset_minutes:180,configured_utc_offset_minutes:180,
      summary:{accounts:70,recorded_users:70,down_bytes:50,up_bytes:5,completed_sessions:2,duration_secs:59},
      chart:{bucket:'day',points:[]},rows:[],page:Number(q.get('page')),page_size:50,pages:2,matching_count:70};
  }});
  const m=reactive(model('statistics','statisticsPage',c));m.$dispatch=(_,e)=>notices.push(e.msg);
  m.statsSearch='office';await m.refreshUserStatistics();await m.setStatsPage(1);
  assert.equal(requests.length,3);assert.equal(requests[1].q.get('snapshot'),'slice1');
  const retry=requests[2].q;
  assert.equal(retry.has('snapshot'),false);assert.equal(retry.get('page'),'2');
  assert.equal(retry.get('search'),'office');assert.equal(retry.get('until'),String(now));
  assert.equal(retry.get('utc_offset_minutes'),'180');assert.equal(notices.length,1);
  await m.exportUserStatistics();
  assert.equal(requests.filter(r=>r.pathname.endsWith('/export')).length,1);
  assert.equal(m.statsData.snapshot,'slice5');assert.equal(m.statsExportLoading,false);assert.equal(notices.length,2);
  alwaysExpire=true;await m.setStatsPage(-1);
  assert.equal(requests.length,7);assert.equal(m.statsData.snapshot,'slice5');assert.equal(m.statsError,'expired');
});

test('settings preserve the visited period and invalidate calendar data before changing zone',async()=>{
  const {c}=fixture();const m=reactive(model('statistics','statisticsPage',c));
  const since=Date.UTC(2026,1,1)/1000,until=since+30*86400-1;
  m.statsData={utc_offset_minutes:0,snapshot:'old'};m.statsZoneKnown=true;m.statsServerTime=until+86400;
  m.historyZoneOffset=0;m.historyOpen=true;m.historyPeriod='report';m.historyProfile='p';
  m.historyOriginRange=m.historySelectedRange={since,until,calendar:true,utcOffset:0};
  m.historyData={until,since};m.historyUser='alice';m.statsAppliedQuery='snapshot=old';
  let reads=0;m.loadUserHistory=()=>{reads++;assert.equal(m.historyData,null);assert.equal(m.statsData,null);};
  await m.statisticsSettingsChanged(0);assert.equal(reads,0);assert.equal(m.historyPeriod,'report');
  await m.statisticsSettingsChanged(180);assert.equal(reads,1);
  assert.equal(m.statsAppliedQuery,'');assert.equal(m.historyProfile,'p');
  assert.equal(m.historySelectedRange.since,since-10800);assert.equal(m.historyUntil,until-10800);
  assert.equal(m.historyOriginRange.utcOffset,180);
  m.refreshUserStatistics=reload=>{assert.equal(reload,true);reads++;};
  await m.backToStatistics();assert.equal(reads,2);
});

test('a transient directory failure retries the personal link without opening the overall report',async()=>{
  let reads=0;
  const {c}=fixture({qeliPoll:()=>null,apiFetch:async url=>{
    assert.equal(url,'api/users');return ++reads===1?{ok:false}:{ok:true,users:[{username:'alice'}]};
  }});
  c.window.location.hash='#history?user=alice&days=30&tab=sessions';
  const m=reactive(model('statistics','statisticsPage',c));
  m.refreshUserStatistics=()=>assert.fail('wrong report');m.loadUserHistory=()=>{};
  await m.init();assert.ok(m.readErrors.users);assert.equal(m.directoryPending,true);
  await m.refreshLive();assert.equal(reads,2);assert.equal(m.readErrors.users,'');
  assert.equal(m.historyUser,'alice');assert.equal(m.historyTab,'sessions');assert.equal(m.historyDays,30);
});

test('statistics shares header polling and preserves filters, pinned pages and exports',async()=>{
  const pending=[],end=Date.UTC(2024,2,15,12)/1000;
  const {c}=fixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({url,signal:opts.signal,resolve}))});
  const m=reactive(model('statistics','statisticsPage',c));
  m.statsSearch='alice';m.statsSelectedUsers=['alice'];m.statsFilter='recorded';m.statsChartGroup='week';m.statsSort='username_asc';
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
  const paused=m.refreshLive();m.statisticsPollingChanged(true);assert.equal(pending[8].signal.aborted,true);pending[8].resolve(result(end+60,1));await paused;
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
  const m=reactive(model('statistics','statisticsPage',c));m.users=[{username:'alice'},{username:'bob'}];m.statsServerTime=end+86400;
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
  const {c}=fixture(),m=reactive(model('statistics','statisticsPage',c));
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
  const users=read('statistics'),report=users.slice(users.indexOf('class="user-stats-dashboard"'),users.indexOf('<section class="user-history-page"'));
  assert.equal((report.match(/id="user-stats-time-zone"/g)||[]).length,1);
  assert.match(report,/class="qeli-section-head user-stats-heading"[\s\S]*?id="user-stats-time-zone"/);
  assert.match(report,/aria-describedby="user-stats-time-zone"/);
});

test('configured report offset shifts dates, chart boundaries and drill-down, while UTC archive is explicit',async()=>{
  const {c}=fixture(),m=reactive(model('statistics','statisticsPage',c));
  const localMidnight=Date.UTC(2026,10,30,18,15)/1000;
  m.statsLoadedOffset=345;m.statsConfiguredOffset=345;m.statsZoneKnown=true;m.statsServerTime=localMidnight;m.monthValues=['2026-12'];
  assert.equal(m.statsDateMax,'2026-12-01');assert.equal(m.statsMonths[0].value,'2026-12');
  assert.equal(m.statsZoneLabel,'Report time zone: UTC+05:45');assert.equal(m.statsBucketEnd(localMidnight,'month'),Date.UTC(2026,11,31,18,15)/1000);
  assert.equal(m.statsParsedDate('2026-12-01'),Date.UTC(2026,11,1)/1000);
  m.statsUntil=localMidnight+3600;assert.equal(m.statsParams().get('utc_offset_minutes'),'345');
  m.historyZoneOffset=345;c.window.qeliLang=()=> 'en';
  assert.equal(m.historyTime(localMidnight),new Date(Date.UTC(2026,11,1)).toLocaleString('en',{timeZone:'UTC'}));
  // Archive is an actual UTC query, not formatting the local totals as UTC.
  await m.toggleStatsArchive();assert.equal(m.statsParams().get('utc_offset_minutes'),'0');assert.equal(m.statsDateMax,'2026-11-30');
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
  assert.equal(m.diagnosticRows[2].value,'No errors');assert.equal(m.diagnosticCommand,'');
  assert.equal(calls.length,6);assert.ok(calls.every(([,method])=>!method||method==='GET'));
});

test('live personal history keeps the last snapshot visible until new sessions arrive',async()=>{
  const pending=[];
  const {c}=fixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({url,signal:opts.signal,resolve}))});
  const m=reactive(model('statistics','statisticsPage',c));
  const result=until=>({ok:true,since:0,until,has_more:false,profiles:['fixture'],matching_count:1,duration_secs:100,
    sessions:[{session_id:String(until),profile:'fixture',started:100,ended:200,down_bytes:1,up_bytes:2}],
    traffic:{bucket:'day',points:[{t:0,down_bytes:until,up_bytes:2,discontinuities:0}]}});
  const initial=m.openUserHistory('alice');
  pending[0].resolve(result(500));await initial;
  m.setHistoryTab('sessions');
  const snapshot=m.historyData;
  const loading=m.refreshLive();
  await m.refreshLive();
  assert.equal(pending.length,2);
  assert.equal(m.historyAutoLoading,true);assert.equal(m.historyLoading,false);
  assert.equal(m.historyData,snapshot);assert.equal(m.historyUntil,500);
  assert.equal(m.historySessions[0].session_id,'500');
  assert.equal(new URL(pending[1].url,c.document.baseURI).searchParams.has('until'),false);
  pending[1].resolve({ok:false,error:'offline'});await loading;
  assert.equal(m.historyData,snapshot);assert.equal(m.historyError,'offline');
  const fresh=m.refreshLive();pending[2].resolve(result(600));await fresh;
  assert.equal(m.historyError,'');assert.equal(m.historyUntil,600);
  assert.equal(m.historySessions[0].session_id,'600');
  const stale=m.refreshLive();
  m.historyProfile='fixture';const filtered=m.filterHistory();
  assert.equal(new URL(pending[4].url,c.document.baseURI).searchParams.get('profile'),'fixture');
  pending[4].resolve(result(600));await filtered;
  assert.ok(pending[3].signal.aborted);pending[3].resolve(result(700));await stale;
  assert.equal(m.historyUntil,600);assert.equal(m.historyProfile,'fixture');
  assert.equal(m.historyAutoLoading,false);
  const reset=m.resetHistoryFilters();pending[5].resolve(result(600));await reset;
  const paused=m.refreshLive();m.statisticsPollingChanged(true);
  assert.ok(pending[6].signal.aborted);pending[6].resolve(result(800));await paused;
  assert.equal(m.historyUntil,600);
});

test('reactive session history ignores obsolete user queries and clears loading on close',async()=>{
  const pending=[];
  const {c}=fixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({url,signal:opts.signal,resolve}))});
  const m=reactive(model('statistics','statisticsPage',c));
  const result=id=>({ok:true,since:0,until:500,has_more:false,sessions:[{session_id:id,profile:'fixture',started:100,ended:200,down_bytes:1,up_bytes:2}]});
  const old=m.openUserHistory('old');const next=m.openUserHistory('new');
  assert(pending[0].signal.aborted);pending[1].resolve(result('new'));await next;
  pending[0].resolve(result('old'));await old;
  assert.equal(m.historyUser,'new');assert.equal(m.historySessions[0].session_id,'new');
  assert.equal(m.historyLoading,false);assert.equal(m.historyReader,null);
  const closing=m.refreshUserHistory();m.closeUserHistory();
  assert(pending[2].signal.aborted);pending[2].resolve(result('late'));await closing;
  assert.equal(m.historyData,null);assert.equal(m.historyLoading,false);
});

test('all inline scripts on the thirteen pages parse after lifecycle integration',()=>{
  const names=readdirSync(new URL('../src/web/templates/',import.meta.url)).filter(n=>n.endsWith('.html')&&n!=='kick_dialog.html');
  assert.equal(names.length,13);
  for(const name of names)for(const [,script] of read(name.slice(0,-5)).matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g))assert.doesNotThrow(()=>new vm.Script(script),name);
});
