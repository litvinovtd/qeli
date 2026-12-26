/* Audit regressions: run real panel components against non-mutating API fixtures. */
const assert = require('node:assert/strict');
const {component} = require('./test_panel_editors.cjs');
let passed = 0;
async function check(name, run) { await run(); passed++; console.log('PASS ' + name); }
async function main() {
  await check('empty inbound connection list uses the shared text-only status style',()=>{
    const {html}=component('dashboard.html','dashboard');
    assert.match(html,/<p x-show="loaded && !loading && inboundFresh && clients.length === 0" class="qeli-empty" role="status" x-text="[^"]*No matching clients[^"]*No clients connected[^"]*"><\/p>/);
    assert(!html.includes('w-10 h-10 mx-auto mb-3 opacity-30'));
  });
  await check('incoming sessions do not repeat the tab count and retain useful filters and pagination',()=>{
    const {model,html}=component('dashboard.html','dashboard',{qeliTf:(s,...args)=>s.replace(/\{\}/g,()=>args.shift())});
    assert.match(html,/<div x-show="showSessionFooter" x-cloak class="qeli-pagination dash-pagination">\s*<span x-show="showSessionRange"/);
    assert.equal(model.showSessionFooter,false);
    Object.assign(model,{loaded:true,inboundFresh:true,statusFresh:true,statusAt:Date.now(),sessionTotalsAvailable:true,clientCount:1,matchingCount:1,loadedPageSize:50});
    assert.equal(model.sessionCountLabel,'1');
    assert.equal(model.showSessionRange,false);assert.equal(model.showSessionFooter,false);
    model.search='alice';model.clientCount=4;
    assert.equal(model.showSessionRange,true);assert.equal(model.showSessionFooter,true);assert.equal(model.pageRangeLabel,'Matching sessions: 1');
    model.clientCount=1;assert.equal(model.showSessionFooter,false);
    model.search='';model.clientCount=30;model.matchingCount=30;
    assert.equal(model.showSessionRange,false);assert.equal(model.showSessionFooter,false,'page-size selector belongs above the table');
    assert(html.indexOf('class="qeli-page-size"')<html.indexOf('class="qeli-pagination dash-pagination"'));
    model.loadedPageSize=25;model.clients=Array(25).fill({});
    assert.equal(model.showSessionRange,true);assert.equal(model.pageRangeLabel,'Showing 1–25 of 30 sessions');
    model.matchingCount=1;model.clientCount=1;model.loadedPageSize=50;model.statusFresh=false;
    assert.equal(model.showSessionFooter,true,'valid sessions count replaces unavailable tab total');
    model.loading=true;assert.equal(model.showSessionFooter,false,'do not flash an extra count during initial load');model.loading=false;
    model.inboundFresh=false;assert.equal(model.showSessionFooter,false);
    model.matchingCount=0;assert.equal(model.showSessionFooter,false);
  });
  await check('service uptime uses server timestamps and compact minute/hour/day labels',()=>{
    const {model,html}=component('dashboard.html','dashboard',{qeliTf:(s,...args)=>s.replace(/\{\}/g,()=>args.shift())});
    model.systemMetricsErr=false;model.sys={uptime_secs:86400,service_started_at:1700000000};
    assert.match(html,/<dd class="whitespace-nowrap" x-text="serviceUptimeLabel"/);
    for(const [seconds,label] of [[0,'0m'],[59,'0m'],[600,'10m'],[3600,'1h 0m'],[18780,'5h 13m'],[86400,'1d 0h 0m'],[191820,'2d 5h 17m']]){
      model.sys.t=1700000000+seconds;assert.equal(model.serviceUptimeLabel,label);
    }
    for(const invalid of [undefined,null,0,-1,'1700000000',Infinity,Number.MAX_SAFE_INTEGER]){
      model.sys.service_started_at=invalid;assert.equal(model.serviceUptimeLabel,'—');
    }
    model.sys.service_started_at=1700000000;
    for(const invalid of [undefined,null,1699999999,'1700000000',Infinity,Number.MAX_SAFE_INTEGER]){
      model.sys.t=invalid;assert.equal(model.serviceUptimeLabel,'—');
    }
    model.sys.t=1700000600;model.systemMetricsErr=true;
    assert.equal(model.serviceUptimeLabel,'—');
  });
  await check('resource graph selector is an overlay and preserves header shortcuts, selection and keyboard focus', () => {
    const fs=require('node:fs'),path=require('node:path');
    const {model,html,events}=component('dashboard.html','dashboard');
    let focused=0;
    model.$refs={resourceMenuTrigger:{focus(){focused++;}}};
    assert.equal(model.chartView,'vpn');
    assert.equal(model.resourceMenuLabel,'Resources');
    model.toggleResourceMenu();
    assert(model.resourceMenuOpen);
    assert.equal(model.chartView,'vpn','opening the menu must not select a different graph');
    model.chooseResource('invalid');assert(model.resourceMenuOpen);
    for (const [view,label] of [['cpu','CPU'],['ram','RAM'],['disk','Disk'],['rss','RSS'],['sessions','Sessions']]) {
      if(!model.resourceMenuOpen) model.toggleResourceMenu();
      model.chooseResource(view);
      assert.equal(model.chartView,view);assert.equal(model.resourceMenuLabel,label);
      assert(!model.resourceMenuOpen);
      assert.equal(events.at(-1)[0],'qeli-dashboard-selected');
      assert.equal(events.at(-1)[1],view);
    }
    assert.equal(focused,5);
    model.toggleResourceMenu();
    model.selectChart('disk');assert(!model.resourceMenuOpen);
    model.selectChart('wan');assert.equal(model.resourceMenuLabel,'Resources');
    model.toggleResourceMenu();
    model.resourceMenuFocusOut({relatedTarget:{},currentTarget:{contains:()=>true}});
    assert(model.resourceMenuOpen);
    model.resourceMenuFocusOut({relatedTarget:{},currentTarget:{contains:()=>false}});
    assert(!model.resourceMenuOpen);
    model.toggleResourceMenu();model.closeResourceMenu(true);assert.equal(focused,6);
    assert(html.includes('@qeli-dashboard-chart.window="selectChart($event.detail)"'));
    assert(html.includes('aria-controls="dash-resource-menu"'));
    assert(html.includes(':aria-expanded="resourceMenuOpen"'));
    assert(html.includes('@click.outside="closeResourceMenu()"'));
    assert(html.includes('@click="chooseResource(resource.key)"'));
    assert(!html.includes('dash-chart-choices'));
    const css=fs.readFileSync(path.join(__dirname,'../qeli/web-assets/dashboard.css'),'utf8');
    assert.match(css,/\.dash-graph-picker\s*\{[^}]*position:relative/);
    assert.match(css,/\.dash-graph-picker \.dash-resource-trigger\s*\{\s*width:5\.5rem/);
    assert.match(css,/\.dash-chart-body\s*\{[^}]*grid-template-columns:5\.25rem minmax\(0,1fr\)/);
    assert.match(css,/@container \(max-width:38rem\)\s*\{[\s\S]*?grid-template-rows:repeat\(2,2rem\)/);
  });
  await check('dashboard direct-pair view opens a profile with pairs and respects manual selection', async () => {
    const makeProfile=(name,direct_pairs,runtime_available=true)=>({
      name,status:'active',runtime_available,routing:{peer_direct:true},direct_pairs,alerts:[]
    });
    let profiles=[makeProfile('msk-direct',0),makeProfile('udp-quic',1)];
    let workerOk=true;
    const requests=[];
    const {model,html}=component('dashboard.html','dashboard',{apiFetch:async url=>{
      requests.push(url);
      if(url==='api/transport/health') return {ok:true,worker_ok:workerOk,profiles,summary:{dropped_last_60s:0}};
      const query=new URLSearchParams(url.split('?')[1]);
      const count=profiles.find(p=>p.name===query.get('profile'))?.direct_pairs || 0;
      const total=query.get('search') ? 0 : count;
      return {ok:true,status:{offset:Number(query.get('offset')),total,page_size:50,paused:[],pairs:total?[{id:'fixture'}]:[]}};
    }});
    model.statusFresh=true;model.statusAt=Date.now();model.workerOk=true;
    await model.loadOverview();assert.equal(model.directPairsLabel,'1');
    await model.selectConnections('peers');
    assert.equal(model.peerProfile,'udp-quic');
    assert.equal(model.peerRows.length,1);
    assert(requests.at(-1).includes('profile=udp-quic'));
    assert.equal(model.peerProfileLabel(profiles[0]),'msk-direct (0)');
    assert.equal(model.peerProfileLabel(profiles[1]),'udp-quic (1)');
    assert.equal(model.peerProfileLabel(makeProfile('pending',null)),'pending (—)');

    model.peerProfile='msk-direct';await model.changePeerProfile();
    assert(model.peerProfilePinned);assert.equal(model.directPairsLabel,'1');
    assert.equal(model.peerListMessage,'No direct peer records in the selected profile');
    await model.loadOverview();
    assert.equal(model.peerProfile,'msk-direct','keep manual selection on background refresh');
    model.peerSearch='fixture';await model.resetPeerPage();
    assert.equal(model.peerListMessage,'No matching direct peers');
    model.peerSearch='';model.peerProfile='';await model.changePeerProfile();
    assert.equal(model.peerProfile,'udp-quic');assert(!model.peerProfilePinned);

    profiles=[makeProfile('msk-direct',2),makeProfile('udp-quic',0)];
    await model.loadOverview();
    assert.equal(model.peerProfile,'msk-direct','automatic selection follows a now-active profile');
    assert.equal(model.directPairsLabel,'2');
    model.peerProfile='udp-quic';await model.changePeerProfile();
    workerOk=false;await model.loadOverview();
    assert.equal(model.peerProfile,'udp-quic');
    assert.equal(model.peerListMessage,'Direct peer status is unavailable');
    assert.equal(model.peerRows.length,0);
    workerOk=true;await model.loadOverview();
    assert.equal(model.peerProfile,'udp-quic','the manual selection survives temporary loss of the worker');
    assert.equal(model.peerListMessage,'No direct peer records in the selected profile');
    profiles=[makeProfile('msk-direct',0,false)];
    await model.loadOverview();assert.equal(model.peerListMessage,'Direct peer status is unavailable');
    profiles=[];await model.loadOverview();assert.equal(model.peerProfile,'');
    assert.equal(model.peerListMessage,'No eligible direct peer profiles');
    assert(html.includes('x-text="peerProfileLabel(p)"'));
    assert(html.includes('@change="changePeerProfile()"'));
    assert(html.includes('title="Total direct pairs across profiles"'));
  });
  await check('automatic peer profile changes reject a late response from the old profile', async () => {
    const makeProfile=(name,direct_pairs)=>({name,status:'active',runtime_available:true,routing:{peer_direct:true},direct_pairs,alerts:[]});
    let profiles=[makeProfile('first',0),makeProfile('second',0)];
    const pending=[];
    const {model}=component('dashboard.html','dashboard',{apiFetch:url=>{
      if(url==='api/transport/health') return Promise.resolve({ok:true,worker_ok:true,profiles,summary:{dropped_last_60s:0}});
      return new Promise(resolve=>pending.push({url,resolve}));
    }});
    model.statusFresh=true;model.statusAt=Date.now();model.workerOk=true;
    await model.loadOverview();
    const original=model.selectConnections('peers');
    assert(pending[0].url.includes('profile=first'));
    profiles=[makeProfile('first',0),makeProfile('second',1)];
    const refresh=model.loadOverview(true);
    await new Promise(resolve=>setImmediate(resolve));
    assert(pending[1].url.includes('profile=second'));
    pending[1].resolve({ok:true,status:{offset:0,total:1,page_size:50,paused:[],pairs:[{id:'current'}]}});
    await refresh;
    pending[0].resolve({ok:true,status:{offset:0,total:0,page_size:50,paused:[],pairs:[]}});
    await original;
    assert.equal(model.peerProfile,'second');
    assert.equal(model.peerRows[0].id,'current');
    assert.equal(model.peerListMessage,'');
    assert(!model.peerLoading);
  });
  await check('dashboard headings, chart history, and connection controls use one compact layout', () => {
    const fs = require('node:fs'), path = require('node:path');
    const {model,html,context} = component('dashboard.html','dashboard',{window:{qeliLang:()=> 'en-GB',qeliT:s=>s}});
    for (const view of ['inbound','outbound','peers']) {
      model.connectionView=view;
      assert(html.includes("selectConnections('" + view + "')"));
      assert(html.includes(":aria-pressed=\"connectionView === '" + view + "'\""));
    }
    assert.match(html,/<h2 id="dash-connections-title">Connections overview<\/h2>/);
    assert.match(html,/<section class="dash-section dash-connections" aria-labelledby="dash-connections-title">/);
    assert.match(html,/<div class="dash-section-heading dash-connection-heading dash-section-header">\s*<h2 id="dash-connections-title">Connections overview<\/h2>[\s\S]*?<div class="dash-connection-toolbar">/);
    assert.match(html,/<div class="dash-heading-group">\s*<h2[^>]*>Traffic and load<\/h2>\s*<span[^>]*x-show="!metricsErr && points.length<2"[^>]*x-text="chart.caption"/);
    assert.match(html,/<select aria-label="History period"[^>]*:title="chart.caption"/);
    assert(!html.includes('dash-chart-footer'));
    assert(!html.includes('Accounted through the server'));
    assert(!html.includes('>Counters reset when the data-plane worker restarts.</p>'));
    assert(!html.includes('class="sr-only">Connected Clients'));
    const toolbar=html.slice(html.indexOf('dash-connection-toolbar'),html.indexOf('<div x-show="connectionView === \'inbound\'" :aria-busy="loading">'));
    for (const binding of ['search','outboundSearch','peerSearch','filterProfile','peerProfile','peerPath']) {
      assert.equal((html.match(new RegExp('x-model="' + binding + '"','g')) || []).length,1,binding);
      assert(toolbar.includes('x-model="' + binding + '"'));
    }
    assert(!toolbar.includes('>Refresh<'));
    assert(!/@click="(?:load|loadOutbound|loadPeers)\(\)"/.test(toolbar));
    assert(html.includes('this.refreshTimer = qeliPoll'));
    assert(html.includes('this.overviewTimer = qeliPoll'));
    assert(html.includes('@click="loadTcpDetails()"'));
    assert(html.includes('x-show="loading && !loaded"'));
    model.statusFresh=true;
    context.window.qeliT=s=>'translated '+s;
    for (const mode of ['managed','external']) {
      model.firewall=mode; assert.equal(model.firewallLabel,mode);
    }
    assert(html.includes('x-text="firewallLabel" data-i18n-skip'));
    model.statusFresh=false; assert.equal(model.firewallLabel,'—');
    const today=new Date(), yesterday=new Date(today);
    yesterday.setDate(yesterday.getDate()-1);
    assert.equal(model.eventTime({at:today.getTime()/1000}),today.toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit',second:'2-digit'}));
    assert.equal(model.eventTime({at:yesterday.getTime()/1000}),yesterday.toLocaleString('en-GB',{day:'2-digit',month:'2-digit',...(yesterday.getFullYear()===today.getFullYear()?{}:{year:'numeric'}),hour:'2-digit',minute:'2-digit'}));
    assert.equal(model.eventTime({at:NaN}),'—');
    const css=fs.readFileSync(path.join(__dirname,'../qeli/web-assets/dashboard.css'),'utf8');
    const layout=fs.readFileSync(path.join(__dirname,'../qeli/src/web/templates/layout.html'),'utf8');
    assert(layout.includes('data-page="{{page}}"'));
    const ui=fs.readFileSync(path.join(__dirname,'../qeli/web-assets/ui.css'),'utf8');
    assert.match(ui,/html\[data-theme=light\] \.panel-main\s*\{\s*background:var\(--bg-card\)/);
    assert(!css.includes('dash-chart-footer'));
    assert(!css.includes('.dash-refresh'));
    assert.match(css,/\.dash-limit\s*\{[^}]*width:1\.5rem; height:1\.25rem;[^}]*background:color-mix\(in srgb,var\(--qeli-warning\) 18%,var\(--bg-card\)\)/);
    assert.match(css,/\.dash-limit svg\s*\{[^}]*width:1rem; height:1rem/);
    assert.match(html,/<button[^>]*x-show="c.bandwidth_limit_mbps > 0"[^>]*class="dash-limit"[^>]*:title="limitLabel\(c\)"[^>]*:aria-label="limitLabel\(c\)"/);
  });
  await check('tables share compact single-line rows and icon controls without shrinking mobile hit targets; tabs share typography', () => {
    const fs = require('node:fs'), path = require('node:path');
    const root=path.join(__dirname,'../qeli');
    const css=fs.readFileSync(path.join(root,'web-assets/ui.css'),'utf8');
    assert.match(css,/--qeli-row-height:2\.25rem;\s*--qeli-row-icon-size:1\.5rem/);
    assert.match(css,/\.qeli-table\.responsive-table tbody tr\s*\{\s*height:var\(--qeli-row-height\)/);
    assert.match(css,/\.qeli-table \.qeli-row-icon\s*\{\s*width:var\(--qeli-row-icon-size\)/);
    assert.match(css,/\.qeli-table \.qeli-row-icon\s*\{\s*min-width:2\.75rem; min-height:2\.75rem/);
    assert.match(css,/--qeli-tab-size:\.95rem/);
    assert.match(css,/\.qeli-tab\s*\{[^}]*font-size:var\(--qeli-tab-size\)[^}]*padding:\.4rem \.2rem \.2rem/);
    for (const [file,actions] of [['dashboard',['openBw(c)','kick(c)']],['users',['openShare(u)','openEdit(u)','openGroup(g)','delGroup(g)']],['client',['openDiagnostics(p)','openEdit(p.name)']]]) {
      const html=fs.readFileSync(path.join(root,'src/web/templates',file+'.html'),'utf8');
      assert(html.includes('record-icon-actions'));
      for (const action of actions) {
        const tag=[...html.matchAll(/<button\b[^>]*>/g)].map(m=>m[0]).find(tag=>tag.includes('@click="'+action+'"')&&tag.includes('qeli-row-icon'));
        assert(tag,action+' should use the shared icon control');
        assert(tag.includes('aria-label='));
      }
    }
  });
  await check('language preferences survive blocked storage and reject invalid locale strings', () => {
    const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
    const source=fs.readFileSync(path.join(__dirname,'../qeli/src/web/assets/i18n.js'),'utf8');
    for (const getItem of [()=>{throw Error('storage blocked');},()=> 'bad_locale']){
      const context={window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem}};
      vm.runInNewContext(source,context);assert.equal(context.window.qeliLang(),'en');assert.equal(context.window.qeliT('Unknown'),'Unknown');
    }
  });
  await check('log following leaves earlier records in place and preserves manual scroll control', () => {
    const {model,context}=component('logs.html','logsPage');
    const container={scrollTop:100,scrollHeight:1000,clientHeight:250};
    context.document.getElementById=()=>container;
    assert(!model.isFollowingLog());container.scrollTop=740;assert(model.isFollowingLog());
  });
  await check('notification history polls independently of settings and stops when the page closes', async () => {
    const reads=[];
    let tick,delay,stopped=false;
    const {model,context,html}=component('notifications.html','notificationsPage',{
      apiFetch:async url=>{reads.push(url);return {ok:true,supervisor:{},worker:{}};},
    });
    context.qeliPoll=(read,ms)=>{
      tick=read;delay=ms;
      return {setCadence(next){delay=next;},stop(){stopped=true;}};
    };
    model.cfg.server_name='unsaved draft';
    await model.startDeliveryHistory();
    assert.equal(delay,context.qeliStatusRefreshMs());
    model.deliveryCadenceChanged(15000);
    assert.equal(delay,15000);
    assert.equal(await tick(),true);
    assert.deepEqual(reads,['api/notify/deliveries','api/notify/deliveries']);
    assert.equal(model.cfg.server_name,'unsaved draft');
    assert(!html.includes('@click="loadDeliveryHistory()"'));
    model.destroy();
    assert(stopped);
    assert.equal(model.deliveryTimer,null);
  });
  await check('notification delivery failure keeps the last snapshot explicitly outdated', async () => {
    const {model,context,html}=component('notifications.html','notificationsPage',{apiFetch:async()=>({ok:true,supervisor:{telegram:{recent:[]}},worker:null})});
    await model.loadDeliveryHistory();const stamp=model.deliveryUpdatedAt;assert(stamp>0);assert(model.workerHistoryUnavailable);
    context.apiFetch=async()=>({ok:false,error:'fixture offline'});await model.loadDeliveryHistory();
    assert.equal(model.deliveryUpdatedAt,stamp);assert(model.deliverySnapshotLabel().startsWith('Last successful snapshot'));
    assert(html.includes('!deliveryError && !workerHistoryUnavailable && !deliveryRows.length'));
  });
  await check('status refresh cadence is validated, saved and never bypasses a paused poll', async () => {
    const timers=new Map();let id=0;const prefs={qeli_status_refresh_seconds:'15'};
    const {model,context,events}=component('layout.html','app',{
      localStorage:{getItem:k=>prefs[k]||null,setItem:(k,v)=>prefs[k]=v},
      setTimeout(fn,delay){timers.set(++id,{fn,delay});return id;},clearTimeout(key){timers.delete(key);}
    });
    assert.equal(model.statusRefreshSeconds,15);
    model.statusTimer=context.qeliPoll(async()=>true,context.qeliStatusRefreshMs(),true);
    assert.equal([...timers.values()][0].delay,15000);
    model.setStatusRefresh('5');assert.equal(prefs.qeli_status_refresh_seconds,'5');assert.equal([...timers.values()][0].delay,5000);
    assert.deepEqual(events.at(-1),['qeli-status-refresh-change',5000]);
    context.qeliPausePolling();model.setStatusRefresh(30);assert.equal(timers.size,0);
    model.setStatusRefresh(1);assert.equal(model.statusRefreshSeconds,30);
    context.qeliResumePolling();assert.equal([...timers.values()][0].delay,0);
    const [key,immediate]=[...timers.entries()][0];timers.delete(key);await immediate.fn();
    assert.equal([...timers.values()][0].delay,30000);
    model.statusTimer.stop();
  });
  await check('status errors invalidate the header and stale inbound rows cannot be acted on', async () => {
    const {model: shell,context}=component('layout.html','app',{apiFetch:async()=>({ok:true,worker_ok:true,client_count:7})});
    await shell.fetchStatus();assert.equal(shell.activeInboundSessions,7);
    context.apiFetch=async()=>({ok:false,error:'fixture offline'});await shell.fetchStatus();assert.equal(shell.activeInboundSessions,'—');
    let failed=false;
    const {model,events:published}=component('dashboard.html','dashboard',{apiFetch:async url=>url==='api/status'
      ? {ok:true,worker_ok:true,client_count:1,profiles:[]}
      : (failed?{ok:false,error:'fixture list failed'}:{ok:true,clients:[{username:'fixture',profile:'p'}],pagination:{page:1,per_page:50,total:1,pages:1}})});
    await model.load();assert(model.canUseInbound);
    assert(published.some(event=>event[0]==='qeli-dashboard-status'));
    failed=true;await model.load();assert.equal(model.clients.length,1);assert(model.statusFresh);assert(!model.canUseInbound);
    model.openBw(model.clients[0]);assert(!model.bwModal.show);
  });
  await check('toast priority keeps an error until acknowledged and queues independent notices', () => {
    const timers=new Map();let next=0;
    const {model}=component('layout.html','app',{setTimeout(fn,delay){timers.set(++next,{fn,delay});return next;},clearTimeout(id){timers.delete(id);}});
    model.notify('first success');const old=[...timers.values()][0];model.notify('fixture error','error');model.notify('second success');
    assert.equal(model.toast.msg,'fixture error');assert.equal(timers.size,0);assert.equal(model.toastQueue.length,2);
    old.fn();assert.equal(model.toast.msg,'fixture error');
    model.dismissToast();assert.equal(model.toast.msg,'first success');model.dismissToast();assert.equal(model.toast.msg,'second success');
  });
  await check('partial accounting keeps durable traffic and marks live presence unknown', async () => {
    const {model,context}=component('users.html','usersPage',{apiFetch:async()=>({ok:true,active_accounts_available:false,active_accounts_error:'fixture worker offline',usage:[{username:'A',online:null,used_down:123,active_addresses:[]}]})});
    model.users=[{username:'A',enabled:true}];
    await model.loadUsage();assert(model.usageFresh);assert.equal(model.presence('A'),'unknown');assert.equal(model.onlineCount,'—');assert.notEqual(model.usageAmount('A','used_down'),'—');
    model.statusFilter='offline';model.refreshUserView();assert.equal(model.filteredUsers.length,0);
    context.apiFetch=async()=>({ok:true,usage:[{username:'A',online:true,used_down:456,active_addresses:['192.0.2.1']}]});await model.loadUsage();assert.equal(model.presence('A'),'online');
    context.apiFetch=async()=>({ok:false,error:'fixture read failed'});await model.loadUsage();assert.equal(model.presence('A'),'unknown');assert.equal(model.usageAmount('A','used_down'),'—');
  });
  await check('mass changes cannot overlap and the group editor cannot disappear while saving', async () => {
    let calls=0,finish;
    const {model}=component('users.html','usersPage',{apiFetch:async()=>{calls++;return new Promise(resolve=>finish=resolve)}});
    model.selected=['A'];model.users=[{username:'A',revision:'r1'}];model.confirmDialog=async()=>true;model.load=async()=>{};
    const first=model.bulkAction('enable');await Promise.resolve();await model.bulkAction('enable');assert.equal(calls,1);
    finish({ok:true});await first;assert(!model.bulkBusy);
    model.modal='group';model.groupForm={isNew:false,name:'A',revision:'r1',bandwidth_limit_mbps:25,max_sessions:'',allowed_networks:[]};
    model.loadGroups=async()=>{};
    const save=model.saveGroup();model.requestCloseModal();assert.equal(model.modal,'group');
    model.groupForm.bandwidth_limit_mbps=35;finish({ok:true,revision:'r2'});await save;
    assert.equal(model.groupForm.revision,'r2');assert.equal(model.groupForm.bandwidth_limit_mbps,35);
  });
  await check('expired packet-loss windows no longer present recent totals as current', () => {
    const {model}=component('transport.html','transportHealthPage');model.workerOk=true;model.selectedName='A';
    const zero=Object.fromEntries(model.packetLosses.map(p=>[p.key,0])),high={...zero,pool:9};
    model.profiles=[{name:'A',packet_path:{drops:high}}];model.dropHistory={A:[{at:1000,pid:1,drops:zero},{at:6000,pid:1,drops:high}]};
    model.recentDeadline=Date.now()+60000;assert(model.currentDropWindow);
    model.clearRecentSnapshot();assert.equal(model.currentDropWindow,null);assert.equal(model.dropWindowLabel(),'Last snapshot');
  });
  await check('saved notification revision conflict retains only the local changes for review', async () => {
    let allow=false;
    const {model,context}=component('notifications.html','notificationsPage',{
      apiFetch:async()=>({ok:true,revision:'r1',config:{server_name:'old',telegram_chat_id:'10',webhook_url:'https://example.invalid/original'}}),
      qeliConfirm:async()=>allow,
    });
    await model.init();model.cfg.server_name='local edit';
    context.apiFetch=async()=>({ok:false,kind:'config_conflict',error:'fixture conflict'});await model.save();assert(model.loadFailed);
    context.apiFetch=async()=>({ok:true,revision:'r2',config:{server_name:'remote edit',telegram_chat_id:'20'}});
    await model.init();assert.equal(model.revision,'r1');assert.equal(model.cfg.server_name,'local edit');
    allow=true;await model.init();assert.equal(model.revision,'r2');assert.equal(model.cfg.server_name,'local edit');assert.equal(model.cfg.telegram_chat_id,'20');assert(model.dirty);
  });
  await check('partial outbound list allows stopping a current managed tunnel but not connecting an unreadable profile', async () => {
    const profile={name:'A',connected:true,config_available:false,invalid:true,state:'up',diagnostics:{}};
    const {model}=component('client.html','clientPage',{apiFetch:async()=>({ok:true,profiles:[profile],listing_error:'fixture read failure'})});
    await model.refresh();assert(model.listingError);assert.equal(model.connectionDisabled(profile),false);assert(model.deleteDisabled(profile));
    assert(model.connectionDisabled({...profile,connected:false}));
  });
  await check('error-string bindings never leave available client, account or identity actions disabled', async () => {
    const vm=require('node:vm');
    const bindings=(html,match)=>[...html.matchAll(/<button\b[^>]*>/g)]
      .filter(([tag])=>match.test(tag)).map(([tag])=>tag.match(/:disabled="([^"]+)"/)?.[1]);
    const evaluate=(expression,scope)=>vm.runInNewContext(expression,scope);
    // Alpine's boolean attribute binder removes disabled only for false,
    // null or undefined. An empty error string still sets the attribute.
    const profile={name:'fixture',connected:true,config_available:true,revision:'r1'};
    const {model,html}=component('client.html','clientPage',{apiFetch:async url=>url==='api/client/profiles'
      ?{ok:true,profiles:[profile],listing_error:null}
      :{ok:true,raw:'[qeli]\nserver = fixture.invalid:443\n',revision:'r1'}});
    await model.refresh();
    const clientBindings=bindings(html,/@click="openEdit\(p.name\)"/);
    assert.equal(clientBindings.length,1);
    const disabled=clientBindings[0];
    assert.equal(evaluate(disabled,{p:profile,listingError:model.listingError}),false);
    assert.equal(evaluate(disabled,{p:{...profile,connected:false},listingError:''}),false);
    assert.equal(evaluate(disabled,{p:{...profile,config_available:false},listingError:''}),true);
    assert.equal(evaluate(disabled,{p:profile,listingError:'unavailable'}),true);
    await model.openEdit(profile.name);
    assert.equal(model.formOpen,true);assert.equal(model.form.revision,'r1');

    const users=component('users.html','usersPage').html;
    const userBindings=bindings(users,/@click="(?:bulkAction|runUserMenuAction)/)
      .filter(value=>value!==undefined);
    assert(userBindings.includes('!canKick(u)'));
    userBindings.splice(userBindings.indexOf('!canKick(u)'),1);
    assert.equal(userBindings.length,5);
    for(const expression of userBindings){
      assert.equal(evaluate(expression,{saving:false,bulkBusy:false,loadError:''}),false);
      assert.equal(evaluate(expression,{saving:false,bulkBusy:false,loadError:'unavailable'}),true);
      assert.equal(evaluate(expression,{saving:false,bulkBusy:true,loadError:''}),true);
    }
    const config=component('config.html','configPage').html;
    const rotation=bindings(config,/@click="rotateIdentity\(id.name\)"/);
    assert.equal(rotation.length,1);
    assert.equal(evaluate(rotation[0],{action:null,identityLoading:false,identityError:''}),false);
    assert.equal(evaluate(rotation[0],{action:null,identityLoading:false,identityError:'unavailable'}),true);
    assert.equal(evaluate(rotation[0],{action:'save',identityLoading:false,identityError:''}),true);
  });
  await check('outbound dashboard uses the shared profile badge and state-specific compact actions', () => {
    const {model,html}=component('dashboard.html','dashboard');
    const connected={name:'fixture',connected:true,revision:'r1',proto:'tcp',running_wire:{proto:'udp',mode:'fake-tls'}};
    const stopped={name:'fixture',connected:false,revision:'r1',proto:'tcp',mode:'reality-tls',cleanup_error:''};
    assert.equal(model.outboundProtocol(connected),'UDP');
    assert.equal(model.outboundProtocol(stopped),'TCP');
    assert.equal(model.outboundProtocol({...connected,running_wire:null}),'—','never guess the running protocol from saved configuration');
    assert.equal(model.outboundActionDisabled(connected),false);
    assert.equal(model.outboundActionDisabled(stopped),false);
    assert.equal(model.outboundActionDisabled({...stopped,cleanup_error:'pending cleanup'}),true);
    assert.equal(model.outboundActionDisabled({...stopped,config_available:false}),true);
    model.outboundListingError='unavailable';
    assert.equal(model.outboundActionDisabled(stopped),true);
    assert.equal(model.outboundActionDisabled(connected),false);
    model.outboundPending=['fixture'];
    assert.equal(model.outboundActionDisabled(connected),true);
    assert.match(html,/<button[^>]*x-show="p.connected"[^>]*btn-danger[^>]*qeli-row-icon[^>]*@click="changeOutbound\(p\)"[^>]*aria-label="Disconnect"/);
    assert.match(html,/<button[^>]*x-show="!p.connected"[^>]*btn-success[^>]*qeli-row-icon[^>]*@click="changeOutbound\(p\)"[^>]*aria-label="Connect"/);
    assert.match(html,/<a :href="outboundLink\(p.name\)" class="dash-profile-link qeli-profile-link"/);
  });
  await check('shared status semantics distinguish unavailable, unknown and ready across panel pages', () => {
    const {model: transport}=component('transport.html','transportHealthPage');
    const {model: dashboard}=component('dashboard.html','dashboard');
    transport.workerOk=true;dashboard.workerOk=true;dashboard.statusFresh=true;
    for (const [profile,state] of [
      [{status:'active',listeners_ready:true},'ready'],
      [{status:'ready',listeners_ready:false},'unavailable'],
      [{status:'ready',listeners_ready:null},'unknown'],
      [{status:'disabled',enabled:false,listeners_ready:null},'disabled'],
    ]) {
      dashboard.healthFor=()=>profile;
      assert.equal(transport.availability(profile),state);
      assert.equal(dashboard.profileState(profile),state);
      assert.equal(transport.availabilityTone(profile),dashboard.profileTone(profile));
    }
    transport.error='offline';dashboard.statusFresh=false;
    assert.equal(transport.availability({listeners_ready:true}),'unknown');
    assert.equal(dashboard.profileState({listeners_ready:true}),'unknown');
    const {model: client}=component('client.html','clientPage');
    for(const [profile,state] of [
      [{connected:true,state:'up',diagnostics:{}},'up'],
      [{connected:true,state:'up',diagnostics_stale:true,diagnostics:{}},'unknown'],
      [{connected:true,state:'up'},'connecting'],
      [{connected:false,cleanup_error:'fixture'},'error'],
      [{connected:false},'down'],
    ]) {
      assert.equal(client.displayState(profile),state);
      assert.equal(dashboard.outboundState(profile),state);
      assert.equal(client.statusTone(profile),dashboard.outboundTone(profile));
    }
  });
  await check('state-driven native dialogs only change the top-layer state when needed', () => {
    const {context}=component('layout.html','app');
    const calls=[];
    const dlg={isConnected:true,open:false,showModal(){calls.push('open');this.open=true;},close(){calls.push('close');this.open=false;}};
    for(const visible of [false,true,true,false,false,true])context.window.qeliUi.syncDialog(dlg,visible);
    dlg.isConnected=false;context.window.qeliUi.syncDialog(dlg,false);
    assert.deepEqual(calls,['open','close','open']);
  });
  await check('backup restore requires an explicit mode, cancels on dismissal and guards navigation', async () => {
    const flush = () => new Promise(resolve => setImmediate(resolve));
    const fixture = () => {
      const posts = [];
      const {model: shell, context: layout, html} = component('layout.html', 'app', {
        window: {qeliT:s=>s,qeliTf:(s,...v)=>s.replace(/\{\}/g,()=>v.shift())},
        apiFetch: async (url, opts) => { posts.push([url, opts]); return {ok:true}; },
      });
      layout.CustomEvent = class { constructor(type, options) { this.type = type; this.detail = options.detail; } };
      layout.window.dispatchEvent = event => { if (event.type === 'qeli-confirm') shell.onConfirmRequest(event.detail); };
      layout.qeliConfirm = layout.window.qeliConfirm;
      shell.statisticsLoaded=true; // Legacy server, no archive inspection.
      return {shell, html, dashboard:shell, posts};
    };
    for (const [mode, url] of [[false, null], ['alternate', 'api/restore'], [true, 'api/restore?exact=1']]) {
      const {shell, dashboard, posts, html} = fixture();
      let reads = 0;
      const selection = {target: {files: [{name:'backup.tgz', arrayBuffer: async () => {
        reads++;
        return new ArrayBuffer(16);
      }}], value:'backup.tgz'}};
      const restore = dashboard.restore(selection);
      await dashboard.restore(selection);
      assert.equal(shell.confirmModal.show, true);
      assert.equal(shell.confirmModal.cancelLabel, 'Cancel');
      assert.equal(shell.confirmModal.alternateLabel, 'Restore as overlay');
      assert.match(shell.confirmParagraphs.join(' '), /entire users database/);
      assert.match(html, /@click\.self="confirmResolve\(false\)"/);
      assert.match(html, /@cancel\.prevent="confirmResolve\(false\)"/);
      assert.match(html, /modal-close\b[^"]*" @click="confirmResolve\(false\)"/);
      shell.confirmResolve(mode);
      await restore;
      assert.deepEqual(posts.map(([path]) => path), url ? [url] : []);
      assert.equal(reads, url ? 1 : 0);
      if (url) assert.equal(posts[0][1].method, 'POST');
      assert.equal(dashboard.restoreBusy, false);
      assert.equal(selection.target.value, '');
    }

    for (const timing of ['before-confirm', 'during-file-read']) {
      const {shell, dashboard, posts} = fixture();
      let finishRead;
      const data = new Promise(resolve => {finishRead = resolve;});
      const selection = {target: {files: [{name:'backup.tgz', arrayBuffer: () => data}], value:'backup.tgz'}};
      const restore = dashboard.restore(selection);
      if (timing === 'before-confirm') dashboard.destroy();
      shell.confirmResolve('alternate');
      await flush();
      if (timing === 'during-file-read') dashboard.destroy();
      finishRead(new ArrayBuffer(16));
      await restore;
      assert.deepEqual(posts, []);
      assert.equal(selection.target.value, '');
    }
  });
  await check('release banner delegates Docker and Debian updates to the host updater', async () => {
    const versions = [{draft: false, tag_name: 'v0.8.6', assets: [
      {name: 'qeli_0.8.6_arm64.deb', browser_download_url: 'https://example.invalid/arm.deb'},
      {name: 'qeli_0.8.6_amd64.deb', browser_download_url: 'https://example.invalid/x64.deb'},
    ]}];
    for (const [kind, expected] of [
      ['docker', 'sudo ./update-qeli-server.sh'],
      ['deb', 'sudo ./update-qeli-server.sh'],
      ['other', ''],
    ]) {
      const storage = {getItem: () => null, setItem() {}};
      const {model} = component('layout.html', 'app', {
        localStorage: storage, fetch: async () => ({ok: true, json: async () => versions}),
      });
      model.version = '0.8.5';
      model.installKind = kind;
      await model.checkUpdate();
      assert.equal(model.update.show, true);
      assert.equal(model.update.cmd, expected);
    }
  });
  await check('panel notices localize server alerts and retain runtime details', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const vm = require('node:vm');
    const assets = path.join(__dirname, '../qeli/src/web/assets');
    const i18n = fs.readFileSync(path.join(assets, 'i18n.js'),'utf8');
    const translate = lang => {
      const context = {
        window: {}, localStorage: {getItem: () => lang},
        document: {readyState:'loading', addEventListener() {}},
      };
      vm.runInNewContext(i18n, context);
      return context.window.qeliT;
    };
    const en = translate('en');
    const ru = translate('ru');
    const cases = [
      ['Disk 94% full — log / identity writes may start failing.', 'Диск заполнен на 94%. Запись журналов и ключей идентификации может завершаться ошибкой.'],
      ['Host CPU at 99% — sustained load can throttle throughput.', 'Загрузка CPU — 99%. Длительная нагрузка может снизить пропускную способность.'],
      ['Host memory at 95% — risk of OOM-kill.', 'Оперативная память занята на 95%. При её нехватке ОС может завершить процессы.'],
      ['Restart did NOT take effect: fixture unit error', 'Перезапуск не выполнен: fixture unit error'],
      ['Restart outcome is unconfirmed: fixture timeout', 'Результат перезапуска пока не подтверждён: fixture timeout'],
      ['Data-plane worker is not responding — VPN profiles may be down. Check: journalctl -u qeli -e', 'Обработчик трафика не отвечает. Профили VPN могут быть недоступны. Проверьте журнал командой journalctl -u qeli -e'],
      ['Could not verify iptables availability: fixture detail. Check the host\'s firewall tools and retry diagnostics.', 'Не удалось проверить доступность iptables: fixture detail. Проверьте средства настройки брандмауэра и повторите диагностику.'],
      ['Network error: Failed to fetch', 'Сетевая ошибка: Не удалось выполнить сетевой запрос'],
      ["disconnected 'office  east'", 'Профиль «office  east» отключён'],
      ['The server dropped 42 packet(s) in current sessions.', 'Сервер отбросил пакеты в текущих сессиях (42).'],
      ['set the bot token and chat id first', 'Сначала укажите токен бота и ID чата'],
      ['Client log not found', 'Журнал клиента не найден'],
      ['IP 192.0.2.42 unblocked (panel)', 'IP-адрес 192.0.2.42 разблокирован'],
    ];
    for (const [notice, expected] of cases) {
      assert.equal(en(notice), notice);
      assert.equal(ru(notice), expected);
    }
    assert.equal(ru('unrecognized server detail: fixture'), 'unrecognized server detail: fixture');
  });
  await check('journal rules are independent, keep regex text and use the settings revision', async () => {
    const {model, context} = component('notifications.html', 'notificationsPage');
    let body;
    context.apiFetch = async (url, opts) => {
      assert.equal(url, 'api/notify');
      if (opts.method !== 'PUT') return {ok:true, revision:'old', config:{
        telegram_log_filters:[{level:'warn', pattern:'timeout'}], webhook_log_filters:[],
      }};
      body = JSON.parse(opts.body);
      return {ok:true, revision:'new', config:{...body}};
    };
    await model.init();
    assert.equal(model.logRules('telegram')[0].pattern,'timeout');
    model.addLogRule('webhook');
    model.logRules('webhook')[0].pattern = ' (?i:VPN) ';
    for (let i=0;i<80;i++) model.addLogRule('webhook');
    model.removeLogRule('webhook',3);
    assert(model.dirty);
    await model.save();
    assert.equal(body.expected_revision,'old');
    assert.equal(body.webhook_log_filters.length,80);
    assert.equal(body.webhook_log_filters[0].pattern,' (?i:VPN) ');
    assert.equal(body.telegram_log_filters.length,1);
    assert.equal(model.revision,'new');
    assert.equal(model.dirty,false);
  });
  await check('test delivery queues one fresh history read behind an in-flight refresh', async () => {
    const {model, context} = component('notifications.html', 'notificationsPage');
    const before = {ok: true, supervisor: {webhook: {recent: []}}, worker: null};
    const delivered = {at: 100, event: 'test', result: 'delivered'};
    const after = {ok: true, supervisor: {webhook: {recent: [delivered]}}, worker: null};
    let finishRefresh;
    const stale = new Promise(resolve => {finishRefresh = resolve;});
    let reads = 0;
    context.apiFetch = async url => {
      if (url === 'api/notify/test') return {ok: true, result: {ok: true, status: 204}};
      assert.equal(url, 'api/notify/deliveries');
      return [before, stale, after][reads++];
    };
    model.loaded = true;
    model.activeChannel = 'webhook';
    model.cfg.webhook_url = 'https://fixture.invalid/hooks';
    await model.loadDeliveryHistory();
    const refresh = model.loadDeliveryHistory();
    await model.testChan('webhook');
    assert.equal(model.resultOk('webhook'), true);
    assert.equal(reads, 2);
    finishRefresh(before);
    await refresh;
    assert.equal(reads, 3);
    assert.equal(model.deliveryRows[0].event, 'test');
  });
  await check('failed first history load recovers after a test and Russian delivery errors are localized', async () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const vm = require('node:vm');
    const script = fs.readFileSync(path.join(__dirname, '../qeli/src/web/assets/i18n.js'), 'utf8');
    const language = {window: {}, localStorage: {getItem: () => 'ru'},
      document: {readyState: 'loading', addEventListener() {}}};
    vm.runInNewContext(script, language);
    let error = 'notification delivery cancelled';
    let reads = 0;
    const {model} = component('notifications.html', 'notificationsPage', {
      qeliLang: () => 'ru', qeliT: language.window.qeliT,
      apiFetch: async url => {
        if (url === 'api/notify/test') return {ok: true, result: {ok: false, error}};
        return ++reads === 1 ? {ok: false} : {ok: true, supervisor: {}, worker: null};
      },
    });
    model.loaded = true;
    model.activeChannel = 'webhook';
    model.cfg.webhook_url = 'https://fixture.invalid/hooks';
    await model.loadDeliveryHistory();
    assert.equal(model.deliveryHistory, null);
    for (const [serverError, translated] of [
      ['notification delivery cancelled', 'Отправка уведомления отменена'],
      ['notification delivery timed out (including queue wait)', 'Истекло время отправки уведомления с учётом ожидания в очереди'],
      ['cannot resolve host', 'Не удалось разрешить имя хоста'],
    ]) {
      error = serverError;
      await model.testChan('webhook');
      assert.equal(model.testResultDetail('webhook'), translated);
    }
    assert.equal(model.deliveryHistory.ok, true);
    assert.equal(model.deliveryEvent('access_revoked'), 'Доступ к VPN отозван');
    assert.equal(model.eventEnabled('on_access_revoked'), false);
  });
  await check('delivery history lists both channels and keeps the original recipient across settings edits', async () => {
    const {model, context, html} = component('notifications.html', 'notificationsPage');
    assert(html.indexOf('class="qeli-list-surface notify-history"') > html.indexOf('class="notify-save card '));
    const deliveries = {
      ok: true,
      supervisor: {
        telegram: {
          last_success: 100, discarded: 0,
          recent: [{ at: 100, recipient: '-100123', event: 'test', result: 'delivered', http_status: 200 }],
        },
        webhook: {
          last_success: null, discarded: 1,
          recent: [{ at: 130, recipient: 'hooks.example:8443', event: 'server_start', result: 'discarded' }],
        },
      },
      worker: {
        telegram: { last_success: null, discarded: 0,
          recent: [{ at: 110, event: 'worker_unavailable', result: 'network_error' }] },
      },
    };
    context.apiFetch = async (url, options) => {
      assert.equal(url, 'api/notify/deliveries');
      assert.equal(options.cache, 'no-store');
      return deliveries;
    };
    await model.loadDeliveryHistory();
    assert.equal(JSON.stringify(model.deliveryRows.map(row => row.at)), '[130,110,100]');
    assert.equal(model.deliveryEvent(model.deliveryRows[2].event), 'Test notification');
    assert.equal(model.deliveryResult(model.deliveryRows[2]), 'Delivered · HTTP 200');
    assert.equal(model.deliveryDateTime(model.deliveryRows[2].at), '1970-01-01T00:01:40.000Z');
    assert.equal(model.discardedDeliveries(), 1);
    model.cfg.telegram_chat_id = '999';
    model.cfg.webhook_url = 'https://changed.example';
    model.selectChannel('webhook');
    assert.equal(model.deliveryRows.length, 3);
    model.deliveryChannel = 'telegram';
    assert.equal(model.deliveryRows.length, 2);
    assert.equal(model.deliveryRows[0].recipient, undefined);
    assert.equal(model.deliveryRows[1].recipient, '-100123');
    context.apiFetch = async () => ({ ok: false, error: 'fixture unavailable' });
    await model.loadDeliveryHistory();
    assert.equal(model.deliveryError, 'fixture unavailable');
    assert.equal(model.deliveryRows.length, 2);
  });
  await check('import is split by default; full tunnel is an explicit independent choice', async () => {
    const bodies = [];
    const {model} = component('client.html','clientPage', {apiFetch:async (u,o)=>{bodies.push(JSON.parse(o.body));return {ok:true};}});
    model.refresh = async()=>{};
    model.openImport(); await model.doImport(); assert.equal(bodies[0].gateway,false);
    model.openImport(); model.importGateway=true; await model.doImport(); assert.equal(bodies[1].gateway,true);
    model.openImport(); assert.equal(model.importGateway,false);
  });
  await check('missing limit record cannot produce an unlimited expiry edit', async () => {
    let writes=0; const {model}=component('users.html','usersPage',{apiFetch:async()=>{writes++;return {ok:true};}});
    model.openUsage('missing',{},'limit'); await model.saveLimit(); assert.equal(writes,0); assert.notEqual(model.modal,'usage');
  });
  await check('limits use the user record even with unavailable or stale accounting', async () => {
    const bodies=[];const {model}=component('users.html','usersPage',{apiFetch:async(u,o)=>{bodies.push(JSON.parse(o.body));return {ok:true};}});
    model.load=async()=>{}; model.users=[{username:'alice',revision:'a'.repeat(64),data_limit_gb:50,expire_at:1800000000}];model.readErrors.usage='unavailable';
    model.openUsage('alice',{},'limit'); assert.equal(model.usageForm.data_limit_gb,50);
    model.usageForm.data_limit_gb=60; await model.saveLimit(); assert.deepEqual(bodies[0],{data_limit_gb:60});
    model.users[0].revision='b'.repeat(64);
    model.openUsage('alice',{},'limit'); model.usageForm.expire_date='';model.syncFromDate();await model.saveLimit();assert.deepEqual(bodies[1],{expire_at:null});
  });
  await check('days mean 24 hours; calendar input means local end of day; latest input wins', async () => {
    let body;const {model,context}=component('users.html','usersPage',{apiFetch:async(u,o)=>{body=JSON.parse(o.body);return {ok:true};}});
    model.load=async()=>{};context.Date=class extends Date {static now(){return 1793790900000;}};
    const open=()=>model.openUsage('alice',{revision:'a'.repeat(64),data_limit_gb:10,expire_at:1800000000},'limit');
    open();model.usageForm.expire_days=1;model.syncFromDays();await model.saveLimit();assert.deepEqual(body,{expire_at:1793790900+86400});
    open();model.usageForm.expire_days=2;model.syncFromDays();model.usageForm.expire_date='2026-12-01';model.syncFromDate();await model.saveLimit();
    assert.deepEqual(body,{expire_at:Math.floor(new Date('2026-12-01T23:59:59').getTime()/1000)});
    open();model.usageForm.expire_days=-1;model.syncFromDays();const previous=body;await model.saveLimit();assert.equal(body,previous);assert(model.modalError);
  });
  await check('preview and form save share payload; dormant values are not erased', async () => {
    const bodies=[];const {model}=component('client.html','clientPage',{apiFetch:async(u,o)=>{bodies.push([u,JSON.parse(o.body)]);return {ok:true,raw:'[qeli]\nserver=fixture.invalid:443\ngateway=false\n'};}});
    model.refresh=async()=>{};model.openCreate();model.form.server='fixture.invalid:443';
    Object.assign(model.form,{awg:false,jc:7,jmin:0,jmax:333,front:'none',proto:'tcp',quic:true});
    model.onClientTransportChange();assert.equal(model.form.quic,false);
    const before=JSON.stringify(model.form);
    await model.formToIni();await model.save();
    for(const key of ['jc','jmin','jmax','front','awg','quic'])assert.equal(bodies[0][1][key],bodies[1][1][key]);
    assert.equal(bodies[0][1].jmin,0);assert.equal(bodies[0][1].jc,7);assert.equal(JSON.stringify(model.form),before);
  });
  await check('late or failed preview cannot replace edited or reopened forms', async () => {
    let finish;const {model,context}=component('client.html','clientPage',{apiFetch:()=>new Promise(r=>finish=r)});
    model.openCreate();model.form.server='before';const pending=model.toggleRaw();model.form.server='after';
    finish({ok:true,raw:'old'});await pending;assert(!model.form.rawMode);assert.equal(model.form.server,'after');
    const another=model.toggleRaw();model.openCreate();finish({ok:true,raw:'old'});await another;assert(!model.form.rawMode);
    context.apiFetch=async()=>({ok:false,error:'preview rejected'});await model.toggleRaw();assert(!model.form.rawMode);assert(!model.formConverting);
  });
  await check('NDP and address-family round trips preserve draft choices without sending unsupported combinations', () => {
    const {model}=component('config.html','configPage');
    model.cfg={profiles:[{tun:{ip_mode:'dual'},routing:{ipv6:{mode:'route',ndp_proxy:'required',ndp_proxy_interface:'ens3',ndp_proxy_source:'fe80::1'},nat:{enabled:true}},dhcp:{enabled:true}}]};
    const p=model.cfg.profiles[0],original=JSON.stringify(p.routing.ipv6);
    p.routing.ipv6.mode='nat66';model.onIpv6RoutingModeChange(0);assert.equal(p.routing.ipv6.ndp_proxy,'off');
    p.routing.ipv6.mode='route';model.onIpv6RoutingModeChange(0);assert.equal(JSON.stringify(p.routing.ipv6),original);
    p.tun.ip_mode='ipv4';model.onIpModeChange(0);assert.equal(p.routing.ipv6.mode,'off');
    p.tun.ip_mode='dual';model.onIpModeChange(0);assert.equal(JSON.stringify(p.routing.ipv6),original);
    p.tun.ip_mode='ipv6';model.onIpModeChange(0);assert.equal(p.routing.nat.enabled,false);assert.equal(p.dhcp.enabled,false);
    p.tun.ip_mode='dual';model.onIpModeChange(0);assert(p.routing.nat.enabled);assert(p.dhcp.enabled);
    assert(!JSON.stringify(model.cfg).includes('networkDraft'));
  });
  await check('direct peer consent clears only on the edited profile when its prerequisites change', () => {
    const {model}=component('config.html','configPage');
    const profile=()=>({tun:{device_type:'tun'},routing:{client_to_client:true,peer_direct:true}});
    const first=profile(), second=profile();
    model.cfg={profiles:[first,second]};
    model.onPeerRoutingChange(0);
    assert.equal(first.routing.peer_direct,true);
    first.routing.client_to_client=false;
    model.onPeerRoutingChange(0);
    assert.equal(first.routing.peer_direct,false);
    first.routing.client_to_client=true;
    model.onPeerRoutingChange(0);
    assert.equal(first.routing.peer_direct,false);
    first.routing.peer_direct=true;
    first.tun.device_type='tap';
    model.onPeerRoutingChange(0);
    assert.equal(first.routing.peer_direct,false);
    assert.equal(second.routing.peer_direct,true);
  });
  await check('Quick Start accepts a server-approved same-port bind and rejects unavailable preview', async () => {
    let writes=0,previews=0;const {model,context}=component('quickstart.html','quickstartPage',{restartServer:async()=>true,
      apiFetch:async(u,o)=>{
        if(o?.method){writes++;return {ok:true,profile:{name:'plain',bind:{address:'192.0.2.10',port:8447,transport:'tcp'}}};}
        if(u.startsWith('api/config/quickstart/')){previews++;return {ok:true,profile:{name:'plain',bind:{port:8447,transport:'tcp'}}};}
        return {ok:true,revision:'r1',config:{profiles:[{name:'plain',bind:{address:'192.0.2.10',port:8447,transport:'tcp'}},{name:'other',bind:{address:'192.0.2.11',port:8447,transport:'tcp'}}]}};
      }});
    await model.quickStart(model.modes.find(m=>m.id==='plain'));await model.confirmLaunch();assert.equal(previews,1);assert.equal(writes,1);
    context.apiFetch=async(u,o)=>u.startsWith('api/config/quickstart/')?{ok:false,error:'wildcard conflict'}:{ok:true,revision:'r1',config:{profiles:[]}};
    await model.quickStart(model.modes[0]);await model.confirmLaunch();assert.equal(writes,1);assert.equal(model.qs.done,null);
  });
  await check('partial VPN block-list failure retains VPN snapshot while panel journal updates', async () => {
    const {model,context}=component('blocked.html','blockedPage',{apiFetch:async()=>({ok:true,vpn_available:false,vpn_error:'worker unavailable',blocked:{vpn:null,panel:[{ip:'192.0.2.1',unblock_in_secs:18}]}})});
    model.blocked.vpn=[{ip:'192.0.2.2',unblock_in_secs:90}];await model.load();
    assert.equal(model.blocked.vpn[0].ip,'192.0.2.2');assert.equal(model.blocked.panel[0].ip,'192.0.2.1');assert.match(model.error,/unavailable/);
    assert.equal(model.vpnAvailable,false);assert.equal(model.panelAvailable,true);
    model.tick();assert.equal(model.blocked.vpn[0].unblock_in_secs,90);assert.equal(model.blocked.panel[0].unblock_in_secs,17);
    context.apiFetch=async()=>({ok:false,error:'panel unavailable'});
    await model.load();assert(!model.vpnAvailable&&!model.panelAvailable);
    model.tick();assert.equal(model.blocked.panel[0].unblock_in_secs,17);
    context.apiFetch=async()=>({ok:true,blocked:{vpn:[],panel:[]}});
    await model.load();assert(model.vpnAvailable&&model.panelAvailable);
  });
  await check('saving an explicit network mode releases rollback-only drafts', async () => {
    const {model}=component('config.html','configPage',{apiFetch:async()=>({ok:true,revision:'r2'})});
    model.loaded=true;model.revision='r1';model.view='form';
    model.cfg={profiles:[{routing:{ipv6:{mode:'route',ndp_proxy:'auto',ndp_proxy_interface:'ens3'}}}]};
    model._original=JSON.stringify(model.cfg);const p=model.cfg.profiles[0];p.routing.ipv6.mode='nat66';model.onIpv6RoutingModeChange(0);
    assert(model.suspendedNdp(0));await model.save();assert(!model.suspendedNdp(0));
    p.routing.ipv6.mode='route';model.onIpv6RoutingModeChange(0);assert.equal(p.routing.ipv6.ndp_proxy,'off');
  });
  await check('client distinguishes active, outdated, missing and stopped diagnostics without inventing zeroes', () => {
    const {model,context}=component('client.html','clientPage');const now=1793790900000;
    context.Date=class extends Date{static now(){return now;}};
    const profile={name:'fixture',connected:true,state:'up',diagnostics:{state:'running',updated_at_ms:now,stats:{tx_bytes:0},plan:{full_tunnel:false,mtu:1400}}};
    model.diagProfile=profile;assert.equal(model.displayState(profile),'up');assert.equal(model.diagBoolean('plan.full_tunnel'),'Disabled');
    assert.equal(model.diagBytes('stats.tx_bytes'),'0');assert.equal(model.diagBytes('stats.rx_bytes'),'—');assert.equal(model.diagBoolean('plan.kill_switch'),'—');
    profile.diagnostics_stale=true;assert.equal(model.displayState(profile),'unknown');
    profile.connected=false;assert.equal(model.displayState(profile),'down');assert.match(model.snapshotLabel(profile),/Last session/);
    assert.equal(model.displayState({connected:true,state:'up'}),'connecting');
  });
  await check('outbound page omits redundant summary cards but keeps per-profile diagnostics and actions', () => {
    const {model,html}=component('client.html','clientPage');
    const page=html.split('<!-- Structured transport diagnostics;')[0];
    assert(!page.includes('client-summary'));
    assert(!html.includes('Outbound connection summary'));
    assert.equal(model.profileCount,undefined);assert.equal(model.attentionCount,undefined);
    for(const expression of ['statusLabel(p)','trafficLabel(p)','networkLabel(p)','openDiagnostics(p)','openEdit(p.name)'])assert(page.includes(expression));
    assert(page.includes('popover="auto" role="menu"'));
    const calls = [];
    const menu = {};
    model.closeRowMenu = target => { assert.equal(target,menu); calls.push('close'); };
    model.changeConnection = profile => calls.push([profile.connected ? 'disconnect' : 'connect', profile.name]);
    model.del = profile => calls.push(['delete',profile.name]);
    const event = {currentTarget:{closest:selector => selector === '.row-action-menu' ? menu : null}};
    const profile = {name:'fixture',connected:false};
    model.runClientMenuAction(profile,'connection',event);
    profile.connected = true;
    model.runClientMenuAction(profile,'connection',event);
    model.runClientMenuAction(profile,'delete',event);
    assert.deepEqual(calls,['close',['connect','fixture'],'close',['disconnect','fixture'],'close',['delete','fixture']]);
    assert(html.includes('Transport diagnostics'));
    assert(html.includes('diagBytes(\'stats.tx_bytes\')'));
  });
  await check('outbound traffic and network labels follow polled diagnostics and the open dialog', async () => {
    const {model,context}=component('client.html','clientPage');
    context.window.fmt=value=>value+' bytes';
    const snapshot=(tx,rx,mtu,full)=>({name:'fixture',connected:true,state:'up',diagnostics:{state:'running',updated_at_ms:Date.now(),stats:{tx_bytes:tx,rx_bytes:rx},plan:{full_tunnel:full,mtu}}});
    model.diagOpen=true;model.diagProfile=snapshot(0,0,1400,false);
    for(const [tx,rx,mtu,full] of [[12345,67890,1280,false],[24690,135780,1360,true]]) {
      context.apiFetch=async()=>({ok:true,profiles:[snapshot(tx,rx,mtu,full)]});
      await model.refresh(true);
      assert.equal(model.trafficLabel(model.profiles[0]),`Session totals: ↑ ${tx} bytes · ↓ ${rx} bytes`);
      assert.equal(model.networkLabel(model.profiles[0]),`Last reported plan: ${full?'Full tunnel':'Split tunnel'} · MTU ${mtu}`);
      assert.equal(model.diagBytes('stats.tx_bytes'),tx+' bytes');
      assert.equal(model.diagBytes('stats.rx_bytes'),rx+' bytes');
      assert.equal(model.diagValue('plan.mtu'),mtu);
    }
    context.apiFetch=async()=>({ok:true,profiles:[{name:'fixture',connected:false,state:'down'}]});
    await model.refresh(true);
    assert.equal(model.trafficLabel(model.profiles[0]),'Session totals: ↑ — · ↓ —');
    assert.equal(model.networkLabel(model.profiles[0]),'Network plan unavailable');
    assert.equal(model.diagBytes('stats.tx_bytes'),'—');
  });
  await check('panel tables use the shared mobile cards and localized labels', () => {
    const fs=require('node:fs');
    const path=require('node:path');
    const web=path.join(__dirname,'../qeli/src/web');
    const tables={dashboard:4,users:2,statistics:4,blocked:2,quickstart:1,client:1};
    for (const [page,count] of Object.entries(tables)) {
      const source=fs.readFileSync(path.join(web,'templates',page+'.html'),'utf8');
      const rendered=[...source.matchAll(/<table\b[^>]*\bclass="[^"]*\bresponsive-table\b[^"]*"[^>]*>/g)];
      assert.equal(rendered.length,count,page);
      assert(rendered.every(([table])=>table.includes('role="table"')),page);
      if(page!=='statistics')assert(source.includes('record-actions'),page);
    }
    const {html}=component('client.html','clientPage');
    for(const label of ['Profile','Server','Mode','Status','Traffic and network','Actions'])assert(html.includes('data-label="'+label+'"'));
    const css=fs.readFileSync(path.join(__dirname,'../qeli/web-assets/input.css'),'utf8');
    assert(css.includes('.responsive-table,.responsive-table tbody{ display:block; min-width:0; width:100%; }'));
    assert(css.includes('.responsive-table tbody tr{'));
    const i18n=fs.readFileSync(path.join(web,'assets/i18n.js'),'utf8');
    assert.match(i18n,/const ATTRS = \[[^\]]*'data-label'/);
  });
  await check('client diagnostics follow polls and late log responses cannot cross profiles', async () => {
    let finish;const finishes=[];const {model,context}=component('client.html','clientPage',{apiFetch:()=>new Promise(r=>{finish=r;finishes.push(r);})});
    const dialog = {open:false, showModal(){this.open=true;}, close(){this.open=false;}};
    const body = {scrollTop:0};
    model.$refs = {diagnosticDialog:dialog, diagnosticBody:body};
    const old=model.openDiagnostics({name:'old'});
    assert(dialog.open);
    body.scrollTop = 250;
    model.showDiagnosticView('log');
    assert.equal(body.scrollTop,0);
    const latest=model.openDiagnostics({name:'new'});
    assert.equal(model.diagView,'overview');
    finishes[1]({ok:true,raw:'new log'});await latest;finishes[0]({ok:true,raw:'old log'});await old;
    assert.equal(model.logText,'new log');assert.equal(model.diagProfile.name,'new');
    context.apiFetch=async()=>({ok:true,profiles:[{name:'new',connected:true,diagnostics:{state:'retrying',reconnects:3}}]});
    await model.refresh();assert.equal(model.diagValue('reconnects'),3);
    context.apiFetch=()=>new Promise(r=>finish=r);const pending=model.loadClientLog();model.closeDiagnostics();finish({ok:true,raw:'obsolete'});await pending;assert.equal(model.logText,'new log');
    assert(!dialog.open);
    model.diagOpen=true;context.apiFetch=async()=>({ok:true,profiles:[]});await model.refresh();assert(!model.diagOpen);
  });
  await check('copy writes exactly the displayed fragment and handles denied clipboard access', async () => {
    let copied;const {model,context}=component('client.html','clientPage',{navigator:{clipboard:{writeText:async text=>{copied=text;}}}});
    model.diagOpen=true;model.diagProfile={name:'fixture'};model.logText='first\nsecond';
    await model.copyClientLog();assert.equal(copied,'first\nsecond');assert(!model.logCopying);assert.equal(model.logActionError,'');
    assert.equal(model.logActionMessage,'Shown log copied');
    context.navigator.clipboard.writeText=async()=>{throw Error('denied');};
    await model.copyClientLog();assert.match(model.logActionError,/Could not copy/);assert.equal(model.logText,'first\nsecond');
    copied=null;model.logError='unavailable';await model.copyClientLog();assert.equal(copied,null);
  });
  await check('HTTP clipboard fallback restores focus and removes its temporary textarea on success or failure', async () => {
    let input,removed=0,focused=0,selected=0,works=true;
    const {model}=component('client.html','clientPage',{navigator:{},document:{
      readyState:'loading',addEventListener(){},activeElement:{focus(){focused++;}},
      body:{appendChild(value){input=value;value.parentNode=this;},removeChild(value){assert.equal(value,input);removed++;value.parentNode=null;}},createElement(){return {style:{},focus(){},select(){selected++;}};},
      execCommand(command){assert.equal(command,'copy');return works;},
    }});
    model.diagOpen=true;model.diagProfile={name:'fixture'};model.logText='shown fragment';
    await model.copyClientLog();assert.equal(input.value,'shown fragment');assert.equal(selected,1);assert.equal(removed,1);assert.equal(focused,1);
    works=false;await model.copyClientLog();assert.equal(removed,2);assert.equal(focused,2);assert(model.logActionError);
  });
  await check('download saves the complete response, validates headers, and refuses HTTP errors and login pages', async () => {
    const full='line\n'.repeat(20000),saved=[];let response;
    const ok=()=>({ok:true,status:200,headers:{get:key=>key==='Content-Type'?'text/plain; charset=utf-8':'attachment; filename="fixture.log"'},blob:async()=>full});
    const {model,context}=component('client.html','clientPage',{AbortController,fetch:async()=>response});
    model.diagOpen=true;model.diagProfile={name:'fixture'};model.logText='only preview';
    model.saveLogBlob=(blob,name)=>saved.push([blob,name]);response=ok();await model.downloadFullLog();
    assert.deepEqual(saved,[[full,'fixture']]);assert(!model.logDownloading);
    for(const bad of [
      {ok:false,status:404,json:async()=>({error:'Client log not found'})},
      {ok:false,status:401},
      {ok:true,status:200,headers:{get:()=> 'text/html'},blob:async()=>'<html>login</html>'},
    ]){response=bad;await model.downloadFullLog();assert.equal(saved.length,1);assert(model.logActionError);assert(!model.logDownloading);}
    context.fetch=async()=>{throw Error('network unavailable');};await model.downloadFullLog();assert.equal(saved.length,1);assert.match(model.logActionError,/network/);
  });
  await check('closing diagnostics aborts a download and a late response cannot save another profile log', async () => {
    let finish,signal,saved=0;
    const {model,context}=component('client.html','clientPage',{AbortController,fetch:async(u,o)=>{signal=o.signal;return new Promise(r=>finish=r);}});
    model.saveLogBlob=()=>{saved++;};model.diagOpen=true;model.diagProfile={name:'old'};
    const pending=model.downloadFullLog();await model.downloadFullLog();model.closeDiagnostics();assert(signal.aborted);
    model.diagOpen=true;model.diagProfile={name:'new'};
    finish({ok:true});await pending;assert.equal(saved,0);assert(!model.logDownloading);assert.equal(model.logActionError,'');
  });
  await check('download links have a safe filename and object URLs are released after click and on failure', () => {
    let link,released=[],cleanup,fail=false;
    const {model}=component('client.html','clientPage',{URL:{createObjectURL:()=> 'blob:fixture',revokeObjectURL:url=>released.push(url)},
      setTimeout:fn=>{cleanup=fn;},document:{readyState:'loading',addEventListener(){},body:{appendChild(){}},
      createElement:()=>link={click(){if(fail)throw Error('click failed');},remove(){}}}});
    model.saveLogBlob('fixture','name/unsafe');assert.equal(link.download,'qeli-client-name_unsafe.log');assert.equal(released.length,0);
    cleanup();assert.deepEqual(released,['blob:fixture']);
    fail=true;assert.throws(()=>model.saveLogBlob('fixture','name'),/click failed/);assert.deepEqual(released,['blob:fixture','blob:fixture']);
  });
  console.log('Panel contract regressions: '+passed+' passed');
}
main().catch(e=>{console.error(e);process.exitCode=1;});
