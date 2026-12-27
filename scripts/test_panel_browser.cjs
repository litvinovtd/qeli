/* Real Chromium + shipped Alpine CSP. All network requests are intercepted:
 * no service, credentials, production data or external APIs are used.
 * Set QELI_BROWSER_EXECUTABLE and QELI_PLAYWRIGHT_MODULE for an installed browser/runtime. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {chromium} = require(process.env.QELI_PLAYWRIGHT_MODULE || 'playwright-core');
const catalog=[...fs.readFileSync(path.join(__dirname,'../qeli/src/web/api/v1.rs'),'utf8').matchAll(/^\s*(GET|POST|DELETE|PUT) "([^"]+)" => [^,]+, "([^"]+)", "([^"]+)";/gm)].map(([,method,path,en,ru])=>({method,path:'/api/v1'+path,en,ru,required_scope:'admin'}));
const crate = path.join(__dirname, '../qeli');
const web = path.join(crate, 'src/web');
const origin = 'http://qeli-fixture.invalid';
const revision = 'a'.repeat(64);
const now = Math.floor(Date.now()/1000);
const profile = {name:'fixture-udp',enabled:true,bind:{address:'127.0.0.1',port:8449,transport:'udp'}};
const transportProfile = {...profile,endpoint:{transport:'udp',address:'127.0.0.1',port:8449,additional_listeners:[]},
  transport:'udp',listeners_ready:true,runtime_available:true,status:'active',sessions:1,alerts:[],direct_pairs:0,
  tunnel:{device:'vpn0',ip_mode:'ipv4',ipv4_address:'10.0.0.1/24',ipv4_pool:'10.0.0.0/24',mtu:1400,queues:1,tx_queue_len:1000},
  routing:{nat:false,ipv6_mode:'off',ipv6_ndp_proxy:'off',peer_direct:false,peer_direct_cipher:'chacha20-poly1305',advertised_routes:0},
  dns:{enabled:false,upstreams:[],push_servers:[],port:53},wire:{mode:'fake-tls',quic:true,multipath:false,heartbeat:false,fragmentation:false,shaping:false,tls_fragmentation_applicable:false},
  buffers:{tcp_send:0,tcp_recv:0,udp_send:0,udp_recv:0,tun_read:65536},limits:{max_clients:100,handshake_timeout_secs:10,idle_timeout_secs:0}};
const account = {username:'fixture-user',enabled:true,revision,profiles:['fixture-udp'],group:'',created_at:now-86400,max_sessions:1,data_limit_gb:0,expire_at:null};
const outbound = {name:'fixture-out',server:'192.0.2.1:443',proto:'udp',mode:'fake-tls',dev:'vpn1',autostart:true,connected:true,config_available:true,revision,state:'up',running_wire:{proto:'udp',mode:'fake-tls'},tun_ip:'10.0.0.2',diagnostics:{state:'up',ts_ms:Date.now(),stats:{tx_bytes:10,rx_bytes:20},plan:{tunnel_address:'10.0.0.2'}}};
const block = {ip:'192.0.2.99',unblock_in_secs:120,attempts:5};
const settings = {enabled:false,raw_hours:1,minute_days:30,five_minute_days:365,user_five_minute_days:30,user_daily_days:365,session_days:30,max_mib:null,report_utc_offset_minutes:0};
const healthyRestart={ok:true,capability:'authorized',unit:'qeli.service',checked_at:now-5,cached:true,retry_after_secs:2};
let restartFixture=healthyRestart;
const lockout = {enabled:true,max_attempts:5,window_secs:60,lockout_secs:300};
const config = {profiles:[profile],auth:{},web:{enabled:true},logging:{level:'info'},firewall:'managed'};
const pages = new Map([
  ['/', ['dashboard','Dashboard']], ['/transport',['transport','Status']], ['/quickstart',['quickstart','Quick start']],
  ['/users',['users','Users']], ['/statistics',['statistics','Statistics']], ['/config',['config','Configuration']], ['/client',['client','Client connections']],
  ['/logs',['logs','Logs']], ['/blocked',['blocked','Blocked IPs']], ['/notifications',['notifications','Notifications']],
  ['/api-access',['api_access','API']], ['/login',['login','Login']],
]);
function readTemplate(name) {return fs.readFileSync(path.join(web,'templates',name+'.html'),'utf8');}
function render(route) {
  const [name,title]=pages.get(route);
  const nonce=crypto.randomBytes(16).toString('hex');
  const body=(name==='login'?readTemplate(name):readTemplate('layout').replace('{{content}}',()=>readTemplate(name)))
    .replace('{{kick_dialog}}',()=>readTemplate('kick_dialog'))
    .replaceAll('{{page}}',name==='api_access'?'api-access':name).replaceAll('{{title}}',title)
    .replaceAll('{{assetver}}','fixture').replaceAll('{{version}}','0.8.8').replaceAll('{{basehref}}','/').replaceAll('{{baseroot}}','/')
    .replaceAll('{{transportPeerSupported}}','true').replaceAll('{{client_peer_direct_supported}}','true').replaceAll('{{client_gateway_default}}','false')
    .replaceAll('{{peerDirectSupported}}','true')
    .replace(/<script(?=\s|>)/g,'<script nonce="'+nonce+'"');
  return {body,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store',
    'content-security-policy':`default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`}};
}
function response(url,method) {
  const p=url.pathname;
  if(p==='/api/status')return {ok:true,hostname:'fixture',version:'0.8.8',worker_ok:true,profiles:[profile],client_count:1,session_totals_available:true};
  if(p==='/api/system')return {ok:true,t:now,uptime_secs:10000,service_started_at:now-600,proc:{pid:123,rss_bytes:123456},load:[0.1,0.2,0.3],cpu_pct:12,mem_pct:25,disk_pct:35,net:{rx_mbps:1,tx_mbps:2},conns:{tcp:1,udp:1},clients:1,down_mbps:1,up_mbps:2};
  if(p==='/api/metrics'){
    const period=Number(url.searchParams.get('period')||300),step={300:1,900:3,3600:10,21600:60,86400:300}[period]||1;
    if(period===300)return {ok:true,period_secs:period,step_secs:1,points:[{t:now-1,down_mbps:1,up_mbps:2,cpu_pct:12,mem_pct:25,wan_rx_mbps:1,wan_tx_mbps:2},{t:now,down_mbps:2,up_mbps:1,cpu_pct:20,mem_pct:25,wan_rx_mbps:2,wan_tx_mbps:1}]};
    const last=Math.floor(now/step)*step, first=last-Math.floor(period*.375/step)*step;
    const sample=(t,mean,peak)=>({t,down_mbps:mean,up_mbps:mean/2,peak_down_mbps:peak,peak_up_mbps:peak/2,
      wan_rx_mbps:mean,wan_tx_mbps:mean/2,peak_wan_rx_mbps:peak,peak_wan_tx_mbps:peak/2,cpu_pct:20,peak_cpu_pct:70,mem_pct:25,peak_mem_pct:35});
    return {ok:true,period_secs:period,step_secs:step,points:[sample(first,1.5,64),sample(first+step,2,50),sample(last-step,3.2,32)]};
  }
  if(p==='/api/clients')return {ok:true,clients:[{username:account.username,profile:profile.name,kick_reconnect_supported:true,ip:'10.0.0.2',addresses:['10.0.0.2','2001:0db8:1234:5678:9abc:def0:1234:5678'],peer:'[2001:0db8:abcd:ef01:2345:6789:abcd:ef01]:65535',connected_secs:120,bytes_sent:10,bytes_recv:20,bandwidth_limit_mbps:12}],pagination:{page:Number(url.searchParams.get('page')||1),per_page:Number(url.searchParams.get('per_page')||50),total:1,pages:1}};
  if(p==='/api/transport/health')return {ok:true,worker_ok:true,generated_at_ms:Date.now(),profiles:[transportProfile,{...profile,name:'fixture-partial',transport:'udp',listeners_ready:true,runtime_available:true,status:'active',sessions:0,alerts:[],direct_pairs:0}],summary:{sessions:1,dropped_last_60s:0}};
  if(p==='/api/transport/peers')return {ok:true,status:{offset:0,total:0,page_size:50,pairs:[],paused:[]}};
  if(p==='/api/transport/tcp')return {ok:true,diagnostics:{slots:[],outcome:'ok'}};
  if(p==='/api/client/profiles'&&method==='GET')return {ok:true,profiles:[outbound],listing_error:null};
  if(p==='/api/client/profiles/fixture-out'&&method==='GET')return {ok:true,revision,raw:'[qeli]\nserver = 192.0.2.1:443\nproto = udp\nuser = fixture-user\n'};
  if(p==='/api/client/profiles/fixture-out/log')return {ok:true,log:'fixture log',lines:['fixture log']};
  if(p==='/api/config')return {ok:true,revision,config};
  if(p==='/api/config/defaults')return {ok:true,profile};
  if(p==='/api/config/raw')return {ok:true,revision,raw:'[server]\n',path:'/fixture/server.conf'};
  if(p==='/api/config/history')return {ok:true,current_revision:revision,entries:[
    {id:'older.conf',created:now-120,revision:'b'.repeat(64),bytes:900,identical:false,details:{changes:[
      {field:'[web] port',before:'9080',after:'8080',redacted:false},
      {field:'[web] password_hash',before:'Hidden',after:'Hidden',redacted:true},
      {field:'[profile:udp] enabled',before:'false',after:'true',redacted:false},
    ]}},
    {id:'same.conf',created:now-180,revision,bytes:900,identical:true,details:{changes:[]}},
  ]};
  if(p.startsWith('/api/config/quickstart/'))return {ok:true,revision,profile:{name:p.split('/').at(-1),bind:{address:'127.0.0.1',port:Number(url.searchParams.get('port')||8449),transport:'udp'}}};
  if(p==='/api/identity')return {ok:true,profiles:[{name:profile.name,listen:'udp://127.0.0.1:8449',public_key:'b'.repeat(64),active_state:'active',active_public_key:'b'.repeat(64)}]};
  if(p==='/api/users'&&method==='GET')return {ok:true,users:[account],revision,access_schedule_supported:true,access_periods_supported:true};
  if(p==='/api/users/fixture-user'&&method==='GET')return {ok:true,user:account,revision};
  if(p==='/api/users/fixture-user/disable'&&method==='POST')return {ok:true,message:'Fixture disabled'};
  if(p==='/api/users/fixture-user'&&method==='DELETE')return {ok:false,kind:'user_revision_conflict',error:'Fixture revision conflict'};
  if(p==='/api/groups')return {ok:true,groups:{},revisions:{}};
  if(p==='/api/usage')return {ok:true,usage:[{username:account.username,used_down:10,used_up:20,active:true,online:true,revision}],presence_available:true};
  if(p==='/api/usage/summary')return {ok:true,bytes_sent:100,bytes_recv:50};
  if(p==='/api/blocked')return {ok:true,vpn_available:true,blocked:{vpn:[block],panel:[]}};
  if(p==='/api/blocked/settings')return {ok:true,revision,settings:{vpn:lockout,panel:lockout}};
  if(p==='/api/statistics/settings')return {ok:true,settings,revision:0,backup_statistics_supported:true,database_exists:true,storage:{default_max_mib:256,max_mib:256,database_bytes:0,wal_bytes:0},capacity_eviction:{last_eviction:null,deleted_rows:0}};
  if(/^\/api\/statistics\/(users|profiles)(\/export)?$/.test(p)){
    const month=url.searchParams.get('month'),days=Number(url.searchParams.get('days')||30),pin=url.searchParams.get('until');
    const from=url.searchParams.get('from'),to=url.searchParams.get('to');
    const mode=url.searchParams.get('mode')||'users',group=url.searchParams.get('group')||'auto',selected=JSON.parse(url.searchParams.get('selected')||'[]');
    const utcOffset=Number(url.searchParams.get('utc_offset_minutes')??settings.report_utc_offset_minutes),shift=utcOffset*60;
    const day=86400,startMonth=month?Date.parse(month+'-01T00:00:00Z')/1000:0;
    const m=month?new Date(startMonth*1000):null;
    const until=pin?Number(pin):from?Math.min(now,Date.parse(to+'T00:00:00Z')/1000+day-1-shift):month?Math.min(now,Date.UTC(m.getUTCFullYear(),m.getUTCMonth()+1,1)/1000-1-shift):now;
    const since=from?Date.parse(from+'T00:00:00Z')/1000-shift:month?startMonth-shift:days===1?until-day:Math.floor((until+shift)/day)*day-(days-1)*day-shift;
    const limit=Number(url.searchParams.get('limit')||50),page=Number(url.searchParams.get('page')||1);
    const desired=url.searchParams.get('chart_group'),automatic=(until-since)>90*day?'month':days===1&&!month&&!from?'hour':'day';
    const bucket=desired&&desired!=='auto'&&!(desired==='day'&&(until-since)>100*day)?desired:automatic;
    const reportBucket=group==='auto'?automatic:group;
    const local=until+shift;const timeFor=b=>(b==='month'?Date.UTC(new Date(local*1000).getUTCFullYear(),new Date(local*1000).getUTCMonth(),1)/1000:b==='week'?Math.floor((local+259200)/604800)*604800-259200:b==='hour'?Math.floor(local/3600)*3600:Math.floor(local/day)*day)-shift;
    const t=timeFor(bucket),rt=timeFor(reportBucket);
    if(p.includes('/profiles')){
      const filter=url.searchParams.get('profile'),names=['fixture-udp','other'];
      const list=filter?names.filter(n=>n===filter):names;
      const sessions=list.flatMap(name=>Array.from({length:name==='other'?1:124},(_,i)=>({profile:name,username:account.username,started:until-i-60,ended:until-i,t:until-i,down_bytes:10,up_bytes:20,duration_secs:60,completed_sessions:1})));
      const aggregate=rows=>({username:'',profile:'',t:rt,started:0,ended:0,down_bytes:10*rows.length,up_bytes:20*rows.length,duration_secs:60*rows.length,completed_sessions:rows.length});
      const data=mode==='sessions'?sessions:mode==='periods'?(sessions.length?[aggregate(sessions)]:[]):list.map(profile=>({...aggregate(sessions.filter(s=>s.profile===profile)),profile}));
      if(p.endsWith('/export'))return {ok:true,since,until,utc_offset_minutes:utcOffset,rows:data.length,csv:'profile,down_bytes\r\n'+data.map(row=>row.profile+','+row.down_bytes).join('\r\n')};
      return {ok:true,since,until,server_time:now,utc_offset_minutes:utcOffset,configured_utc_offset_minutes:settings.report_utc_offset_minutes,profiles:names,summary:{accounts:101,profiles:list.length,...aggregate(sessions)},chart:{bucket,points:sessions.length?[{...aggregate(sessions),t}]:[]},report:{mode,bucket:reportBucket},page,page_size:limit,pages:Math.max(1,Math.ceil(data.length/limit)),matching_count:data.length,rows:data.slice((page-1)*limit,page*limit)};
    }
    const samples=from&&selected.length?[{t:since,down_bytes:1073741824,up_bytes:268435456},{t:since+2*day,down_bytes:2147483648,up_bytes:536870912},{t:since+4*day,down_bytes:1610612736,up_bytes:134217728}].filter(p=>p.t<=until):null;
    const totals=samples?samples.reduce((a,p)=>({down_bytes:a.down_bytes+p.down_bytes,up_bytes:a.up_bytes+p.up_bytes}),{down_bytes:0,up_bytes:0}):{down_bytes:100,up_bytes:50};
    if(p.endsWith('/export'))return {ok:true,since,until,utc_offset_minutes:utcOffset,rows:1,csv:'\ufefffrom_utc,to_utc,username,total_bytes,to_clients_bytes,from_clients_bytes\r\n'+new Date(since*1000).toISOString()+','+new Date(until*1000).toISOString()+',fixture-user,'+(totals.down_bytes+totals.up_bytes)+','+totals.down_bytes+','+totals.up_bytes+'\r\n'};
    const reportRows=samples&&mode!=='users'&&reportBucket==='day'?samples.map(p=>({username:mode==='periods'?'':account.username,t:p.t,since:p.t,until:Math.min(p.t+day-1,until),down_bytes:p.down_bytes,up_bytes:p.up_bytes,completed_sessions:1,duration_secs:60})):
      [{username:mode==='periods'?'':account.username,t:rt,since:Math.max(since,rt),until,...totals,completed_sessions:samples?.length||1,duration_secs:60*(samples?.length||1)}];
    if(mode==='periods'&&group==='month'&&days===730&&url.searchParams.get('recorded_only')==='true'){
      const d=new Date(local*1000),prev=Date.UTC(d.getUTCFullYear(),d.getUTCMonth()-1,1)/1000-shift;
      reportRows.push({username:'',t:prev,since:prev,until:rt-1,down_bytes:0,up_bytes:0,completed_sessions:1,duration_secs:60});
    }
    const matching=selected.length||mode!=='users'?reportRows.length:80;
    return {ok:true,since,until,server_time:now,utc_offset_minutes:utcOffset,configured_utc_offset_minutes:settings.report_utc_offset_minutes,recording:false,database_exists:true,storage_error:null,
      capacity_eviction:{last_eviction:now-60,deleted_rows:5},summary:{accounts:selected.length||1,recorded_users:1,...totals,completed_sessions:samples?.length||1,duration_secs:60*(samples?.length||1),traffic_first:samples?.[0]?.t??t,traffic_last:samples?.at(-1)?.t??t},
      chart:{bucket,points:samples&&bucket==='day'?samples:[{t,...totals}]},report:{mode,bucket:reportBucket},rows:reportRows,page:Math.min(page,Math.ceil(matching/limit)),page_size:limit,pages:Math.ceil(matching/limit),matching_count:matching};
  }
  if(p.startsWith('/api/statistics/sessions/')){
    const since=Number(url.searchParams.get('since')||now-7*86400),until=Number(url.searchParams.get('until')||now);
    const offset=Number(url.searchParams.get('offset')),limit=Number(url.searchParams.get('limit'));
    const q=url.searchParams;
    let rows=Array.from({length:125},(_,i)=>({session_id:'s'+i,profile:i===120?'other':profile.name,started:until-i*800-(i===120?700:60),ended:until-i*800,down_bytes:i,up_bytes:20}));
    const profiles=[...new Set(rows.map(s=>s.profile))];
    if(q.has('profile'))rows=rows.filter(s=>s.profile===q.get('profile'));
    if(q.has('duration'))rows=rows.filter(s=>q.get('duration')===(s.ended-s.started>=600?'long':'medium'));
    if(q.get('sort')==='traffic')rows.sort((a,b)=>b.down_bytes-a.down_bytes);
    return {ok:true,profiles,matching_count:rows.length,duration_secs:rows.reduce((n,s)=>n+s.ended-s.started,0),since,until,server_time:now,utc_offset_minutes:Number(url.searchParams.get('utc_offset_minutes')??settings.report_utc_offset_minutes),recording:false,has_more:offset+limit<rows.length,sessions:rows.slice(offset,offset+limit),traffic:{bucket:'day',points:[{t:since,down_bytes:50,up_bytes:20,discontinuities:0}]}};
  }
  if(p==='/api/ready')return {ok:true,worker_ok:true,worker_pid:123,enabled_profiles:true};
  if(p==='/api/server/restart-advisory')return restartFixture;
  if(p==='/api/notify')return {ok:true,revision,config:{server_name:'fixture',telegram_enabled:false,telegram_token_set:false,telegram_chat_id:'',webhook_enabled:false,webhook_url:''}};
  if(p==='/api/notify/deliveries')return {ok:true,supervisor:{telegram:{recent:[]}},worker:{telegram:{recent:[]}}};
  if(p==='/api/tokens')return {ok:true,tokens:[{name:'fixture-token',scope:'admin',revision,issued_at:now-60,expires_at:now+3600},{name:'fixture-malformed-time',scope:'admin',revision,issued_at:9007199254740991,expires_at:null}]};
  if(p==='/api/tokens/methods')return {ok:true,version:1,methods:catalog};
  if(p==='/api/logs')return {ok:true,lines:['INFO fixture log'],text:'INFO fixture log',total:1};
  if(p==='/api/logs/operations')return {ok:true,entries:[],write_failures:0};
  if(p.endsWith('/peer-policy'))return {ok:true,saved_disabled:false,effective_disabled:false};
  return {ok:false,error:'Fixture endpoint not implemented: '+p};
}
const action=(page,expression)=>page.locator('button[\\@click="'+expression+'"]').first();
async function click(page,expression){const button=action(page,expression);await button.waitFor({state:'visible'});assert(await button.isEnabled(),expression+' must be enabled');await button.click();}
async function checkDisabledBindings(page){
  const issues=await page.evaluate(()=>{
    if(!window.Alpine)return [];
    return [...document.querySelectorAll('*')].filter(el=>el.hasAttribute(':disabled')||el.hasAttribute('x-bind:disabled')).flatMap(el=>{
      const expression=el.getAttribute(':disabled')||el.getAttribute('x-bind:disabled');
      const value=Alpine.evaluate(el,expression);
      // HTML boolean attributes use presence, not JS truthiness. Alpine
      // removes disabled for false/null/undefined; '' and 0 set it instead.
      if(value===''||value===0||Number.isNaN(value))return [expression+' => '+String(value)];
      if(el.hasAttribute('disabled')!==!!value)return [expression+' disagrees with rendered disabled attribute'];
      return [];
    });
  });
  assert.deepEqual(issues,[],'boolean bindings must agree with the live DOM');
}
async function dialog(page,label){
  const modal=page.locator('dialog[aria-labelledby="'+label+'"]');
  await modal.waitFor({state:'visible'});assert(await modal.evaluate(el=>el.open&&el.matches(':modal')),label+' must be modal');
  await checkDisabledBindings(page);
  return modal;
}
async function checkReportPagination(page,table){
  const size=page.locator('.qeli-page-size:visible');
  const nav=page.locator('.qeli-page-nav:visible');
  await size.waitFor();
  await nav.waitFor();
  assert.equal(await size.count(),1);
  assert.equal(await page.locator('.qeli-pagination select').count(),0);
  const field=await size.boundingBox(),rows=await table.boundingBox(),buttons=await nav.boundingBox();
  assert.ok(field.y+field.height<=rows.y+1,'row count must be above the table');
  assert.ok(buttons.y>=rows.y+rows.height-1,'navigation must be below the table');
  assert.ok(Math.abs(buttons.x+buttons.width-rows.x-rows.width)<2,'navigation must align to the right');
}
async function checkSearchClear(input, value='fixture'){
  await input.waitFor({state:'visible'});
  const clear=input.locator('..').locator('button.qeli-search-clear');
  assert.equal(await clear.count(),1);
  assert.equal(await clear.isVisible(),false);
  await input.fill(value);
  await clear.waitFor({state:'visible'});
  const field=await input.boundingBox(),button=await clear.boundingBox();
  assert.ok(button.x>field.x+field.width/2 && button.x+button.width<=field.x+field.width+1);
  assert.ok(Math.abs(field.y+field.height/2-button.y-button.height/2)<1);
  assert.equal(await clear.getAttribute('aria-label'),'Clear search');
  await clear.click();
  assert.equal(await input.inputValue(),'');
  assert(await input.evaluate(el=>document.activeElement===el));
  assert.equal(await clear.isVisible(),false);
}
async function checkCompactControls(container,count){
  const controls=container.locator(':is(input, select, button):visible');
  await controls.first().waitFor({state:'visible'});
  const heights=await controls.evaluateAll(nodes=>nodes.map(node=>node.getBoundingClientRect().height));
  assert.deepEqual(heights,Array(count).fill(32),'Inline fields and actions must use the compact panel height');
}
async function checkCloseGlyph(control){
  const icon=control.locator('.qeli-icon-close');
  assert.equal(await icon.count(),1,'one icon per control');
  const info=await icon.evaluate(el=>{
    const r=el.getBoundingClientRect(),p=el.parentElement.getBoundingClientRect();
    return {width:r.width,height:r.height,root:parseFloat(getComputedStyle(document.documentElement).fontSize),
      mask:getComputedStyle(el).maskImage,dx:r.x+r.width/2-p.x-p.width/2,dy:r.y+r.height/2-p.y-p.height/2};
  });
  assert.equal(info.width,info.root);
  assert.equal(info.height,info.root);
  assert.notEqual(info.mask,'none');
  assert.ok(Math.abs(info.dx)<1.1&&Math.abs(info.dy)<1.1,'glyph centered in control');
}
async function closeDialog(page,modal){
  const button=modal.locator('button.modal-close');
  if(await button.count()){
    await checkCloseGlyph(button);
    await button.click();
  }else await page.keyboard.press('Escape');
  await modal.waitFor({state:'hidden'});
}
async function cancelConfirmation(page){const confirm=page.locator('#qeli-confirm-dialog');await confirm.waitFor({state:'visible'});await confirm.locator('#qeli-confirm-cancel').click();await confirm.waitFor({state:'hidden'});}
async function acceptFixtureConfirmation(page,pathname,method){
  const confirm=page.locator('#qeli-confirm-dialog');await confirm.waitFor({state:'visible'});
  const response=page.waitForResponse(r=>new URL(r.url()).pathname===pathname&&r.request().method()===method);
  await click(page,'confirmResolve(true)');await response;await confirm.waitFor({state:'hidden'});
  await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="usersPage"]')).saving===null);
}
async function checkCadence(page,factory,timer){
  await page.waitForFunction(({factory,timer})=>!!Alpine.$data(document.querySelector('[x-data="'+factory+'"]'))[timer],{factory,timer});
  await page.evaluate(({factory,timer})=>{
    const poll=Alpine.$data(document.querySelector('[x-data="'+factory+'"]'))[timer];
    const set=poll.setCadence;window.fixtureCadence=null;
    poll.setCadence=value=>{window.fixtureCadence=value;set(value);};
  },{factory,timer});
  await page.locator('select[aria-label="Status refresh"]').selectOption('15');
  assert.equal(await page.evaluate(()=>qeliStatusRefreshMs()),15000);
  assert.equal(await page.evaluate(()=>window.fixtureCadence),15000,factory+' must follow the header');
}
async function checkTrafficHeaderAlignment(page){
  const table=page.locator('.responsive-sessions');
  await table.locator('tbody tr').first().waitFor({state:'visible'});
  await page.evaluate(()=>document.fonts.ready);
  await page.evaluate(()=>setQeliLang('ru'));
  for(const width of [900,960,1024,1100,1280]){
    await page.setViewportSize({width,height:900});
    const gaps=await table.evaluate(el=>{
        const boxes=[...el.querySelectorAll('thead th')].map(th=>{
          const range=document.createRange();range.selectNodeContents(th.querySelector('button')||th);
          const box=range.getBoundingClientRect();return [Math.round(box.left),Math.round(box.right)];
        });
        return boxes.slice(1).map(([left],i)=>left-boxes[i][1]);
      });
    assert(gaps.length===8 && gaps.every(gap=>gap>0),'overlapping session headers at '+width+': '+gaps);
  }
  for(const width of [1366,1600,1920,2560]){
    await page.setViewportSize({width,height:1000});
    for(const language of ['en','ru']){
      await page.evaluate(lang=>setQeliLang(lang),language);
      const labels=table.locator('.dash-traffic-label');
      await page.waitForFunction(lang=>document.querySelector('.dash-traffic-label')?.textContent.includes(lang==='ru'?'ОТПР.':'Sent')||document.querySelector('.dash-traffic-label')?.textContent.includes(lang==='ru'?'Отпр.':'Sent'),language);
      const geometry=await table.evaluate(el=>{
        const button=el.querySelector('.dash-traffic-sort');
        const labels=[...button.querySelectorAll('.dash-traffic-label')];
        const row=[...el.querySelector('tbody tr').cells];
        const cells=row.slice(6,8);
        const [ip,peer,uptime]=[row[2],row[3],row[5]];
        const addressFits=node=>{
          const range=document.createRange();range.selectNodeContents(node);
          const bounds=node.getBoundingClientRect();
          return [...range.getClientRects()].every(rect=>rect.left>=bounds.left-1&&rect.right<=bounds.right+1);
        };
        const textRight=node=>{const range=document.createRange();range.selectNodeContents(node);return range.getBoundingClientRect().right;};
        return {display:getComputedStyle(button).display,buttonWidth:button.getBoundingClientRect().width,headerWidth:button.closest('th').getBoundingClientRect().width,
          offsets:labels.map((label,i)=>textRight(label)-textRight(cells[i])),
          tableWidth:el.getBoundingClientRect().width,ipWidth:ip.getBoundingClientRect().width,peerWidth:peer.getBoundingClientRect().width,uptimeWidth:uptime.getBoundingClientRect().width,
          ipFits:addressFits(ip),peerFits:addressFits(peer),ipText:ip.textContent,peerText:peer.textContent,ipTitle:ip.title,peerTitle:peer.title};
      });
      assert.equal(geometry.display,'grid');
      assert.ok(Math.abs(geometry.buttonWidth-geometry.headerWidth)<=2,`${width}/${language}: full-width traffic sort button`);
      assert.ok(geometry.offsets.every(offset=>Math.abs(offset)<=2),`${width}/${language}: labels align with traffic values, offsets ${geometry.offsets.join(', ')}`);
      const reclaimed=geometry.tableWidth*.10-geometry.uptimeWidth;
      assert.ok(reclaimed>0&&geometry.uptimeWidth<=106,`${width}/${language}: uptime width ${geometry.uptimeWidth}px`);
      assert.ok(Math.abs(geometry.ipWidth-(geometry.tableWidth*.10+reclaimed/2))<4,`${width}/${language}: IP column gets half the reclaimed width`);
      assert.ok(Math.abs(geometry.peerWidth-(geometry.tableWidth*.15+reclaimed/2))<4,`${width}/${language}: peer column gets half the reclaimed width`);
      assert.ok(geometry.ipFits&&geometry.peerFits,`${width}/${language}: long IPv6 values must wrap inside their cells`);
      assert.match(geometry.ipText,/2001:0db8:1234:5678:9abc:def0:1234:5678/);
      assert.match(geometry.peerText,/\[2001:0db8:abcd:ef01:2345:6789:abcd:ef01\]:65535/);
      assert.equal(geometry.ipTitle,geometry.ipText);assert.equal(geometry.peerTitle,geometry.peerText);
      assert.equal(await labels.count(),2);
    }
  }
  await page.evaluate(()=>setQeliLang('en'));
  await page.setViewportSize({width:1600,height:1000});
  const sort=table.locator('.dash-traffic-sort');
  await sort.click();
  await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="dashboard"]')).sortMode==='traffic_desc');
  await table.locator('.dash-sort').filter({hasText:'Time online'}).click();
  await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="dashboard"]')).sortMode==='uptime_desc');
}
async function checkGrid(page,plot,name){
  const {PNG}=require(path.join(process.env.QELI_PLAYWRIGHT_MODULE,'lib/utilsBundle.js'));
  await plot.waitFor();
  await page.evaluate(()=>{const app=Alpine.$data(document.body);app.toastQueue=[];app.dismissToast();});
  const data=plot.locator('.dash-plot-line,.dash-plot-dot,.user-stats-bar');
  if(name==='dashboard')assert.equal(await data.first().evaluate(el=>getComputedStyle(el).strokeWidth),'1.8px');
  const guides=plot.locator('.qeli-grid-vertical');
  assert.ok(await guides.count()>0);
  const height=136;
  for(const width of [1600,390]){
    await page.setViewportSize({width,height:900});
    for(const theme of ['light','dark']){
      await page.evaluate(t=>qeliTheme.setPreference(t),theme);
      await plot.evaluate((el,t)=>el.style.backgroundColor=t==='light'?'white':'#0b1020',theme);
      await data.evaluateAll(nodes=>nodes.forEach(el=>el.style.visibility='hidden'));
      const {y}=await plot.boundingBox(),top=Math.round(y)-Math.floor(y);
      const image=PNG.sync.read(await plot.screenshot({path:'test-grid-'+name+'-'+width+'-'+theme+'.png'}));
      const rgb=(x,y)=>image.data.slice(4*(x+y*image.width),4*(x+y*image.width)+3).toString('hex');
      const base=rgb(8,12),rows=Array.from({length:height},(_,y)=>rgb(8,y+top));
      const h=rows.flatMap((v,i)=>v!==base?[i]:[]);
      const v=Array.from({length:image.width-1},(_,x)=>x).filter(x=>rgb(x,12)!==base);
      console.log(name,width,theme,h,rows[0],v,rgb(v[0],12));
      assert.equal(h.length,5);assert.equal(h.at(-1)-h[0],height-1);
      assert.equal(new Set(h.map(i=>rows[i])).size,1,'All five guides must have the same color');
      assert.ok(v.length>0&&v.every((n,i)=>i===0||n-v[i-1]>1),'vertical strokes are single-pixel');
      await plot.evaluate(el=>el.style.removeProperty('background-color'));
      await data.evaluateAll(nodes=>nodes.forEach(el=>el.style.removeProperty('visibility')));
    }
  }
  await page.setViewportSize({width:1600,height:1000});
  await page.evaluate(()=>qeliTheme.setPreference('dark'));
}
async function interact(page,name) {
  async function checkValueLink(selector){
    const link=page.locator(selector).first();
    await link.waitFor({state:'visible'});
    for(const theme of ['dark','light']){
      await page.evaluate(theme=>qeliTheme.setPreference(theme),theme);
      await link.hover();
      const style=await link.evaluate(el=>{
        const text=el.querySelector('strong')||el,computed=getComputedStyle(text);
        const probe=document.createElement('span');probe.style.color='var(--blue-2)';el.appendChild(probe);
        const expected=getComputedStyle(probe).color;probe.remove();
        return [computed.color===expected,computed.fontWeight,computed.fontSize===getComputedStyle(el.closest('td')).fontSize,computed.textDecorationLine,el.querySelector(".badge")?getComputedStyle(el.querySelector(".badge")).textDecorationLine:"none"];
      });
      assert.deepEqual(style,[true,'500',true,'underline','none'],selector+' '+theme);
    }
    await page.mouse.move(0,0);
  }
  if(name==='dashboard'){
    await page.waitForFunction(()=>document.querySelector('[x-text="accountedSentLabel"]').textContent.includes('100'));
    assert.match(await page.locator('[x-text="accountedRecvLabel"]').innerText(),/50/);
    await checkValueLink('table[aria-label="Profiles"] .qeli-profile-link');
    await page.locator('select[aria-label="History period"]').selectOption('86400');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="dashboard"]'));return m.historyValid&&m.historyStep===300;});
    const plot=page.locator('.dash-plot-frame');
    if(process.env.QELI_GRID_TEST)await checkGrid(page,plot,'dashboard');
    const tooltip=plot.locator('.dash-plot-tooltip');
    const average=await page.evaluate(()=>{const c=Alpine.$data(document.querySelector('[x-data="dashboard"]')).chart;return {x:c.inspectable[0].x,max:c.max,period:c.end-c.start};});
    assert.equal(average.period,86400);assert.ok(average.max<10);
    const box=await plot.boundingBox();
    await plot.hover({position:{x:average.x*box.width,y:box.height/2}});
    await tooltip.waitFor({state:'visible'});
    assert.match(await tooltip.innerText(),/1\.5 Mbps/);
    assert.match(await tooltip.innerText(),/Peak 64 Mbps/);
    assert.equal(await plot.locator('.dash-plot-crosshair:visible').count(),1);
    assert.equal(await plot.locator('.dash-plot-marker:visible').count(),2);
    if(process.env.QELI_CHART_SCREENSHOT){
      await page.locator('.dash-chart').screenshot({path:process.env.QELI_CHART_SCREENSHOT});
      await page.evaluate(()=>qeliTheme.setPreference('light'));
      await page.locator('.dash-chart').screenshot({path:process.env.QELI_CHART_SCREENSHOT.replace(/\.png$/,'.light.png')});
      await page.evaluate(()=>qeliTheme.setPreference('dark'));
    }
    await plot.hover({position:{x:box.width*.1,y:box.height/2}});
    await tooltip.waitFor({state:'hidden'});
    await page.locator('select[aria-label="Graph values"]').selectOption('peak');
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="dashboard"]')).chart.max>=64);
    await plot.hover({position:{x:average.x*box.width,y:box.height/2}});
    await tooltip.waitFor({state:'visible'});assert.match(await tooltip.innerText(),/64 Mbps/);
    assert.match(await tooltip.innerText(),/Average 1\.5 Mbps/);
    await plot.focus();await plot.press('End');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="dashboard"]'));return m.chartHover?.t===m.chart.inspectable.at(-1)?.t;});
    await plot.press('Escape');await tooltip.waitFor({state:'hidden'});
    await click(page,"selectChart('wan')");
    await plot.hover({position:{x:average.x*box.width,y:box.height/2}});
    await tooltip.waitFor({state:'visible'});assert.match(await tooltip.innerText(),/Recv/);
    await page.setViewportSize({width:390,height:860});
    const mobileBox=await plot.boundingBox();
    await plot.hover({position:{x:average.x*mobileBox.width,y:mobileBox.height/2}});
    await tooltip.waitFor({state:'visible'});
    const mobileTooltip=await tooltip.boundingBox();
    assert.ok(mobileTooltip.x>=mobileBox.x-1&&mobileTooltip.x+mobileTooltip.width<=mobileBox.x+mobileBox.width+1,'tooltip stays within the plot on a narrow screen');
    await page.setViewportSize({width:1600,height:1000});
    await click(page,"selectChart('vpn')");
    await page.locator('select[aria-label="History period"]').selectOption('300');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="dashboard"]'));return m.historyValid&&m.historyStep===1;});
    await click(page,"selectConnections('outbound')");
    await checkSearchClear(page.locator('input[x-model="outboundSearch"]'));
    await checkValueLink('table[aria-label="Outgoing"] .qeli-profile-link');
    assert(await action(page,'changeOutbound(p)').isEnabled());
    await click(page,"selectConnections('inbound')");
    await checkTrafficHeaderAlignment(page);
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="dashboard"]'));return m.loaded&&m.inboundFresh&&m.sessionCountLabel==='1'&&m.matchingCount===1;});
    assert.equal(await page.locator('.dash-pagination').first().isVisible(),false,'single unfiltered session needs no duplicate footer');
    const userLink='.responsive-sessions a.qeli-cell-link';
    await checkValueLink(userLink);
    const href=await page.locator(userLink).evaluate(a=>a.href);
    const report=await page.context().newPage();
    try{
      await report.goto(href);
      await report.locator('#qeli-user-history-page').waitFor({state:'visible',timeout:5000});
      assert.equal(await report.locator('#qeli-user-history-title').innerText(),account.username);
      await report.locator('.history-table:visible tbody tr').first().waitFor({timeout:5000});
      assert.equal(await report.evaluate(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).historyTab),'traffic');
    }finally{await report.close();}
    await page.evaluate(()=>{
      const m=Alpine.$data(document.querySelector('[x-data="dashboard"]'));
      m.profiles[0].bind.transport='tcp';m.clients[0].session_id='fixture-tcp';
    });
    await click(page,'openTcpDetails(c)');
    await closeDialog(page,await dialog(page,'tcp-details-title'));
    assert.equal(await page.locator(userLink).evaluate(a=>a.href),href);
    await page.evaluate(()=>{
      const m=Alpine.$data(document.querySelector('[x-data="dashboard"]'));
      m.profiles[0].bind.transport='udp';delete m.clients[0].session_id;
    });
    const search=page.locator('input[type="search"][x-model="search"]');
    await checkSearchClear(search);
    await page.evaluate(()=>setQeliLang('ru'));
    await search.fill('fixture');
    const reset=page.getByRole('button',{name:'Очистить поиск',exact:true});
    await reset.waitFor({state:'visible'});
    await reset.press('Enter');
    assert.equal(await search.inputValue(),'');
    await page.evaluate(()=>setQeliLang('en'));
    await click(page,'openBw(c)');await closeDialog(page,await dialog(page,'qeli-bandwidth-title'));
    await page.evaluate(()=>setQeliLang('ru'));
    await click(page,'kick(c)');
    const kick=await dialog(page,'qeli-kick-title');
    const confirm=kick.locator('button[\\@click="confirmKick()"]');
    await kick.locator('input[value=allow]').waitFor({state:'visible'});
    assert(await kick.locator('input[value=allow]').isChecked());
    assert.equal(await confirm.innerText(),'Разорвать сессию');
    await kick.locator('input[value=stop]').check();
    assert.equal(await confirm.innerText(),'Отключить без автопереподключения');
    await page.setViewportSize({width:390,height:844});
    assert(await kick.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    await page.keyboard.press('Escape');
    await kick.waitFor({state:'hidden'});
    await page.setViewportSize({width:1600,height:1000});
    await click(page,'kick(c)');
    await kick.locator('input[value=allow]').waitFor({state:'visible'});
    assert(await kick.locator('input[value=allow]').isChecked());
    await closeDialog(page,kick);
    await page.evaluate(()=>setQeliLang('en'));
    await click(page,"selectConnections('peers')");
    await checkSearchClear(page.locator('input[x-model="peerSearch"]'));
    await click(page,"selectConnections('inbound')");
    await click(page,'openSettings()');
    const modal=await dialog(page,'qeli-settings-title');
    const limitInput=modal.getByRole('spinbutton',{name:'Maximum database size (MiB)'});
    await limitInput.waitFor({state:'visible'});
    assert.equal(await limitInput.getAttribute('placeholder'),'256');
    await limitInput.fill('15');
    assert.equal(await action(page,'saveStatistics()').isEnabled(),false);
    await click(page,"setSettingsTab('backup')");
    assert(await action(page,'chooseRestore()').isDisabled());
    await click(page,"setSettingsTab('statistics')");
    await limitInput.fill('512');
    assert.equal(await action(page,'saveStatistics()').isEnabled(),true);
    await limitInput.fill('');
    await click(page,"setSettingsTab('recovery')");
    const snapshot=modal.locator('.settings-recovery .qeli-dialog-list-row').first();
    await snapshot.waitFor({state:'visible'});
    await click(page,'restoreHistory(entry)');
    await cancelConfirmation(page);
    assert(await snapshot.isVisible(),'cancel leaves recovery open');
    assert(await snapshot.locator('button').first().isEnabled());
    await click(page,"setSettingsTab('diagnostics')");
    await modal.locator('.settings-diagnostic-rows').waitFor({state:'visible'});
    await page.waitForFunction(()=>{const m=Alpine.$data(document.body);return m.diagnosticReport&&!m.diagnosticLoading;});
    const workerCheck=modal.locator('[data-check="worker"]'),restartCheck=modal.locator('[data-check="restart"]'),storageCheck=modal.locator('[data-check="storage"]');
    assert.equal(await modal.locator('.settings-diagnostic-row').count(),3);
    assert.match(await workerCheck.innerText(),/Ready/);
    assert.match(await restartCheck.innerText(),/Restart permitted/);
    await restartCheck.locator('.settings-diagnostic-meta').first().waitFor({state:'visible'});
    assert.match(await restartCheck.innerText(),/Restart permission checked:/);
    assert.match(await restartCheck.innerText(),/Cached result/);
    assert.match(await action(page,'loadPanelDiagnostics(true)').innerText(),/Check again in [12]s/);
    assert.equal(await action(page,'loadPanelDiagnostics(true)').isEnabled(),false);
    assert.match(await storageCheck.innerText(),/Recording disabled/);
    assert.equal(await storageCheck.locator('.settings-diagnostic-value.qeli-tone-unknown').count(),1);
    assert.match(await modal.locator('.settings-diagnostic-summary').innerText(),/Updated:/);
    if(process.env.QELI_DIAGNOSTIC_SCREENSHOT){
      await page.evaluate(()=>{qeliTheme.setPreference('light');setQeliLang('ru');});
      await restartCheck.getByText('Разрешён',{exact:true}).waitFor();
      await modal.screenshot({path:process.env.QELI_DIAGNOSTIC_SCREENSHOT.replace(/\.png$/,'.ready.png')});
      await page.evaluate(()=>setQeliLang('en'));
    }
    await page.waitForFunction(()=>!document.querySelector('[aria-labelledby="qeli-settings-title"] [\\@click="loadPanelDiagnostics(true)"]').disabled);
    assert(await action(page,'loadPanelDiagnostics(true)').isEnabled());
    restartFixture={ok:true,capability:'unknown',reason:'polkit_unavailable',exit_code:127,unit:'qeli.service'};
    await click(page,'loadPanelDiagnostics(true)');
    await action(page,'loadPanelDiagnostics(true)').waitFor({state:'visible'});
    await page.waitForFunction(()=>!document.querySelector('[aria-labelledby="qeli-settings-title"] [\\@click="loadPanelDiagnostics(true)"]').disabled);
    await restartCheck.getByText('Polkit unavailable',{exact:true}).waitFor();
    assert.match(await restartCheck.innerText(),/pkcheck exit code: 127/);
    const copy=restartCheck.locator('.btn-copy');
    assert.equal(await copy.count(),1);
    assert.equal(await restartCheck.locator('code').innerText(),'systemctl status polkit --no-pager');
    await page.evaluate(()=>{window.qeliCopyText=async value=>{window.fixtureDiagnosticCopy=value;return true;};});
    await copy.click();assert.equal(await page.evaluate(()=>window.fixtureDiagnosticCopy),'systemctl status polkit --no-pager');
    const diagnosticToast=page.locator('#qeli-toast');
    await diagnosticToast.locator('.panel-toast-close').click();await diagnosticToast.waitFor({state:'hidden'});
    if(process.env.QELI_DIAGNOSTIC_SCREENSHOT){
      await page.evaluate(()=>{qeliTheme.setPreference('light');setQeliLang('ru');});
      await restartCheck.getByText('Polkit недоступен',{exact:true}).waitFor();
      await modal.screenshot({path:process.env.QELI_DIAGNOSTIC_SCREENSHOT.replace(/\.png$/,'.light.png')});
      await page.evaluate(()=>qeliTheme.setPreference('dark'));
      await modal.screenshot({path:process.env.QELI_DIAGNOSTIC_SCREENSHOT});
      await page.evaluate(()=>setQeliLang('en'));
    }
    restartFixture={ok:true,capability:'denied',unit:'qeli.service',user:'qeli',install_cmd:'sudo qeli install-polkit --unit qeli.service --user qeli'};
    await click(page,'loadPanelDiagnostics(true)');await restartCheck.getByText('Permission denied',{exact:true}).waitFor();
    assert.match(await restartCheck.innerText(),/Administrator command/);
    assert.match(await restartCheck.locator('code').innerText(),/^sudo qeli install-polkit /);
    await page.setViewportSize({width:390,height:860});
    assert.ok(await restartCheck.evaluate(el=>el.scrollWidth<=el.clientWidth+1),'long diagnostic command wraps on narrow screens');
    const commandBox=await restartCheck.locator('code').boundingBox(), copyBox=await restartCheck.locator('.btn-copy').boundingBox();
    assert.ok(copyBox.x>=commandBox.x+commandBox.width-1,'copy control follows the command');
    await page.setViewportSize({width:1600,height:1000});
    restartFixture=healthyRestart;
    await click(page,'loadPanelDiagnostics(true)');await restartCheck.getByText('Restart permitted',{exact:true}).waitFor();
    assert.equal(await restartCheck.locator('code').count(),0);
    await click(page,"setSettingsTab('backup')");
    const include=page.locator('input[x-model="includeBackupStatistics"]');
    await include.waitFor({state:'visible'});assert(!await include.isChecked());
    await include.check();assert(await include.isChecked());
    await click(page,'chooseRestore()');
    await page.locator('input[x-ref="restoreFile"]').setInputFiles({
      name:'fixture.tar.gz',mimeType:'application/gzip',buffer:Buffer.from('fixture')
    });
    const restoreOption=page.locator('#qeli-confirm-dialog input[type=checkbox]');
    await restoreOption.waitFor({state:'visible'});
    assert(!await restoreOption.isChecked());
    await restoreOption.check();assert(await restoreOption.isChecked());
    await cancelConfirmation(page);
    await click(page,'openSettings()');
    await include.waitFor({state:'visible'});assert(!await include.isChecked());
    await click(page,"setSettingsTab('statistics')");
    const reportZone=modal.locator('#statistics-time-zone-label');
    await reportZone.waitFor({state:'visible'});
    assert.equal(await reportZone.innerText(),'Report time zone');
    const zoneSelect=modal.locator('select[aria-labelledby="statistics-time-zone-label"]');
    await zoneSelect.selectOption('180');assert.equal(await zoneSelect.locator('option:checked').innerText(),'UTC+03:00');await zoneSelect.selectOption('0');
    if(process.env.QELI_CLOSE_GLYPH_SCREENSHOT){
      const close=modal.locator('button.modal-close');
      await close.hover();
      await close.screenshot({path:process.env.QELI_CLOSE_GLYPH_SCREENSHOT});
      await page.evaluate(()=>qeliTheme.setPreference('light'));
      await checkCloseGlyph(close);
      await close.screenshot({path:process.env.QELI_CLOSE_GLYPH_SCREENSHOT.replace(/\.png$/,'.light.png')});
      await page.evaluate(()=>qeliTheme.setPreference('dark'));
    }
    await closeDialog(page,modal);
    await page.evaluate(()=>Alpine.$data(document.body).notify('Fixture close glyph','error',10000));
    const toast=page.locator('#qeli-toast[data-kind="error"]');
    await toast.waitFor({state:'visible'});
    await toast.locator(':scope > .qeli-icon-close').waitFor({state:'visible'});
    await toast.locator(':scope > svg').waitFor({state:'hidden'});
    assert.equal(await toast.locator(':scope > .qeli-icon-close:visible').count(),1);
    assert.equal(await toast.locator(':scope > svg:visible').count(),0);
    const dismiss=toast.locator('.panel-toast-close');
    await checkCloseGlyph(dismiss);await dismiss.click();
    await toast.waitFor({state:'hidden'});
    const uptime=page.locator('[x-text="serviceUptimeLabel"]');
    assert.match(await uptime.innerText(),/^(10m|10 мин)$/);
    assert.equal(await uptime.evaluate(el=>getComputedStyle(el).whiteSpace),'nowrap');
  }else if(name==='transport'){
    await checkCadence(page,'transportHealthPage','timer');
    await checkSearchClear(page.locator('input[x-ref="profileSearch"]'));
    await checkValueLink('.transport-table .qeli-profile-link');
    await page.getByText('fixture-udp',{exact:true}).first().click();
    const modal=await dialog(page,'transport-details-title');await click(page,"showDetailView('configuration')");
    assert.match(await modal.innerText(),/1400/);
    await click(page,'selectPeers()');
    await checkCompactControls(modal.locator('.transport-pair-form'),4);
    await checkSearchClear(modal.locator('input[x-model="peerSearch"]'));
    await closeDialog(page,modal);
    await page.getByText('fixture-partial',{exact:true}).first().click();
    const partial=await dialog(page,'transport-details-title');await click(page,"showDetailView('configuration')");
    await partial.getByText('Configuration unavailable',{exact:true}).waitFor({state:'visible'});
    await closeDialog(page,partial);
  }else if(name==='quickstart'){
    await click(page,'quickStart(m)');
    const modal=await dialog(page,'qeli-quickstart-launch-title');
    await page.waitForFunction(()=>!document.querySelector('[\\@click="confirmLaunch()"]').disabled);
    await page.locator('#quickstart-port').fill('24000');
    await page.waitForFunction(()=>{const model=Alpine.$data(document.querySelector('[x-data="quickstartPage"]'));return model.canConfirmLaunch&&model.launch.preview.port===24000});
    await closeDialog(page,modal);
    await page.evaluate(()=>{Alpine.$data(document.querySelector('[x-data="quickstartPage"]')).qs.done={name:'fixture',sid:'fixture',obfsKey:'fixture',ok:true};});
    const result=await dialog(page,'qeli-quickstart-result-title');
    await checkCompactControls(result.locator('.flex:has(> .qeli-field-copy)'),4);
    await closeDialog(page,result);
  }else if(name==='users'){
    await checkCadence(page,'usersPage','refreshTimer');
    await checkValueLink('.responsive-users a.qeli-cell-link');
    assert.equal(await page.locator('.responsive-users a.qeli-cell-link').first().getAttribute('href'),
      'statistics#history?user=fixture-user&tab=traffic&days=7');
    await checkSearchClear(page.locator('input[type=search]'));
    await click(page,'openEdit(u)');
    const editor=await dialog(page,'qeli-user-editor-title');
    const firstFieldGap=async selector=>{
      const field=editor.locator(selector);
      await field.waitFor({state:'visible'});
      return field.evaluate(el=>el.getBoundingClientRect().top-el.closest('.qeli-dialog-body').getBoundingClientRect().top);
    };
    const generalGap=await firstFieldGap('#user-editor-general label[for="user-form-password"]');
    await click(page,"setUserEditorView('networks')");
    const hint=editor.locator('#user-editor-networks .field-desc').last();
    assert.equal(await hint.evaluate(el=>getComputedStyle(el).fontWeight),'400');
    await click(page,"setUserEditorView('restrictions')");
    const restrictionsGap=await firstFieldGap('label[for="user-schedule-mode"]');
    assert.ok(Math.abs(restrictionsGap-generalGap)<1,'first fields share the same top spacing: '+generalGap+' vs '+restrictionsGap);
    await editor.locator('#user-block-until').fill('2027-01-02T10:00');
    await editor.locator('#user-allowed-until').fill('2027-01-10T18:00');
    await click(page,'form.schedule.pause = true');
    await editor.locator('#user-pause-from').fill('2027-01-04T10:00');
    await editor.locator('#user-pause-until').fill('2027-01-04T12:00');
    await editor.locator('#user-schedule-mode').selectOption('deny');
    await click(page,"setScheduleDays(rule,'weekend')");
    await editor.locator('#user-editor-restrictions input[type=checkbox]').first().uncheck();
    await editor.locator('input[type=time]').first().fill('22:00');
    await editor.locator('input[type=time]').last().fill('06:00');
    await page.evaluate(()=>setQeliLang('ru'));
    await editor.getByText('Период заканчивается на следующий день.',{exact:true}).waitFor();
    const week=editor.locator('.schedule-line');
    assert.equal(await week.count(),7);
    assert.equal(await week.first().getAttribute('aria-label'),'Понедельник: 06:00–24:00');
    assert.equal(await editor.locator('.schedule-day[aria-pressed=true]').count(),2);
    const toggle=editor.locator('.schedule-rule-toggle').first();
    await toggle.click();
    await editor.locator('.schedule-rule-edit').waitFor({state:'hidden'});
    await toggle.click();
    await click(page,'copyScheduleRule(rule)');
    assert.equal(await editor.locator('.schedule-rule').count(),2);
    assert.equal(await editor.locator('.schedule-rule-edit:visible input[type=time]').first().inputValue(),'22:00');
    await editor.locator('.schedule-remove').last().click();
    assert.equal(await editor.locator('.schedule-rule').count(),1);
    assert.ok(await week.first().locator('.schedule-track > span').evaluate(el=>Math.abs(el.offsetWidth/el.parentElement.offsetWidth-.75)<.01));
    await page.setViewportSize({width:390,height:844});
    assert.ok(await editor.evaluate(el=>el.scrollWidth<=el.clientWidth+1),'restriction editor fits on a phone');
    await page.setViewportSize({width:320,height:844});
    const tabs=editor.locator('.settings-nav button:visible');
    assert.equal(await tabs.count(),4);
    assert(await tabs.evaluateAll(items=>items.every(tab=>{
      const {left,right}=tab.getBoundingClientRect(),nav=tab.closest('.settings-nav').getBoundingClientRect();
      return tab.scrollWidth<=tab.clientWidth+1&&left>=nav.left&&right<=nav.right;
    })),'all four user editor tabs fit on a narrow phone');
    await page.setViewportSize({width:1440,height:940});
    await page.evaluate(()=>setQeliLang('en'));
    await click(page,"setUserEditorView('general')");
    await click(page,"setUserEditorView('restrictions')");
    assert.equal(await editor.locator('input[type=time]').first().inputValue(),'22:00');
    assert.equal(await editor.locator('#user-allowed-until').inputValue(),'2027-01-10T18:00');
    assert.equal(await editor.locator('#user-pause-until').inputValue(),'2027-01-04T12:00');
    await click(page,'removeSchedulePause()');
    await editor.locator('#user-pause-from').waitFor({state:'hidden'});
    await page.evaluate(()=>Alpine.$data(document.querySelector('[x-data="usersPage"]')).closeModal());
    await editor.waitFor({state:'hidden'});
    await click(page,'openShare(u)');
    const share=await dialog(page,'qeli-share-title');
    await page.evaluate(()=>{Alpine.$data(document.querySelector('[x-data="usersPage"]')).share.uri='qeli://fixture';});
    await checkCompactControls(share.locator('.flex:has(> #share-uri)'),2);
    await closeDialog(page,share);
    await page.locator('.row-menu-trigger').first().click();
    const menu=page.locator('[popover]:popover-open');await menu.waitFor({state:'visible'});
    await page.evaluate(()=>setQeliLang('ru'));
    const kickAction="runUserMenuAction(u, 'kick', $event)";
    assert.equal(await action(page,kickAction).innerText(),'Завершить сессии');
    assert.equal(await action(page,"runUserMenuAction(u, 'toggle', $event)").innerText(),'Отключить учётную запись');
    await click(page,kickAction);
    const kick=await dialog(page,'qeli-kick-title');
    await kick.locator('input[value=allow]').waitFor({state:'visible'});
    assert(await kick.locator('input[value=allow]').isChecked());
    assert.match(await kick.innerText(),/fixture-udp/);
    await kick.locator('input[value=stop]').check();
    assert.equal(await kick.locator('button[\\@click="confirmKick()"]').innerText(),'Отключить без автопереподключения');
    await closeDialog(page,kick);
    await page.evaluate(()=>setQeliLang('en'));
    await page.locator('.row-menu-trigger').first().click();
    for(const expression of ["runUserMenuAction(u, 'toggle', $event)","runUserMenuAction(u, 'delete', $event)"])assert(await action(page,expression).isEnabled());
    await click(page,"runUserMenuAction(u, 'toggle', $event)");await cancelConfirmation(page);
    await page.locator('.row-menu-trigger').first().click();
    await click(page,"runUserMenuAction(u, 'delete', $event)");await cancelConfirmation(page);
    // Both real buttons must dispatch exactly once and unlock after success
    // and after an API conflict. Only the mock route receives these operations.
    await page.locator('.row-menu-trigger').first().click();
    await click(page,"runUserMenuAction(u, 'toggle', $event)");
    await acceptFixtureConfirmation(page,'/api/users/fixture-user/disable','POST');
    await page.locator('.row-menu-trigger').first().click();
    await click(page,"runUserMenuAction(u, 'delete', $event)");
    await acceptFixtureConfirmation(page,'/api/users/fixture-user','DELETE');
    await page.locator('.row-menu-trigger').first().click();
    assert.equal(await action(page,"runUserMenuAction(u, 'statistics', $event)").count(),0);
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('.qeli-page-segments').count(),0);
    await page.locator('.row-menu-trigger').first().click();
    await click(page,"runUserMenuAction(u, 'limit', $event)");await closeDialog(page,await dialog(page,'qeli-usage-editor-title'));
    await click(page,'openGroup()');
    const group=await dialog(page,'qeli-group-editor-title');
    await click(page,"groupForm.allowed_networks.push('')");
    const remove=group.locator('button.btn-remove-field').first();
    await remove.waitFor({state:'visible'});
    await checkCloseGlyph(remove);await remove.click();
    await remove.waitFor({state:'hidden'});
    await closeDialog(page,group);
    await click(page,'openCreate()');await closeDialog(page,await dialog(page,'qeli-user-editor-title'));
  }else if(name==='statistics'){
    await checkCadence(page,'statisticsPage','refreshTimer');
    const beforeSearch=await page.evaluate(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsSequence);
    const reportSearch=page.locator('input[x-model="statsSearch"]');
    assert(await reportSearch.evaluate(el=>{
      el.value='новый';el.dispatchEvent(new Event('input',{bubbles:true}));
      return Promise.resolve().then(()=>document.querySelector('.qeli-report-download').disabled);
    }),'an unapplied search must immediately block export');
    await reportSearch.fill('😀'.repeat(257));
    assert(await page.locator('#stats-search-error').isVisible());
    assert(await page.locator('.qeli-report-download:visible').isDisabled());
    await reportSearch.fill('');
    await checkSearchClear(reportSearch);
    await page.waitForFunction(before=>{
      const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));
      return m.statsSequence>before && !m.statsLoading && !m.statsSearch && new URLSearchParams(m.statsAppliedQuery).get('search')==='';
    },beforeSearch);
    const overview=page.locator('.user-stats-dashboard');
    await overview.locator('.user-stats-table button.qeli-cell-link').waitFor({state:'visible'});
    await checkValueLink('.user-stats-table button.qeli-cell-link');
    if(process.env.QELI_GRID_TEST)await checkGrid(page,overview.locator('.qeli-chart-plot'),'users');
    const graph=overview.locator('.user-stats-chart-section');
    await page.evaluate(()=>{
      const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]')),start=Date.UTC(2026,11,23,14)/1000;
      m.statsLoadedOffset=0;m.statsData={...m.statsData,since:start-120,until:start+24*3600-120,chart:{bucket:'hour',points:[0,5,6,23].map(i=>({t:start+i*3600,down_bytes:100,up_bytes:50}))}};
    });
    await graph.locator('.user-stats-bar').nth(3).waitFor();
    for(const width of [1600,390]){
      await page.setViewportSize({width,height:960});
      const ticks=await graph.locator('.user-stats-times span:visible').allTextContents();
      assert.deepEqual(ticks,width===1600?['14:00','20:00','02:00','08:00','14:00']:['14:00','02:00','14:00']);
      const positions=await graph.evaluate(el=>{
        const lines=el.querySelectorAll('.qeli-grid-vertical'),bars=el.querySelectorAll('.user-stats-bar');
        return [lines[1].getBoundingClientRect().x,bars[1].getBoundingClientRect().right,bars[2].getBoundingClientRect().left];
      });
      assert.ok(positions[1]<=positions[0]+1&&positions[2]>=positions[0]-1);
    }
    await page.setViewportSize({width:1600,height:960});
    await graph.locator('.user-stats-bar').last().hover();
    assert.match(await graph.locator('.user-stats-tooltip').innerText(),/13:00–13:58/);
    await page.mouse.move(0,0);
    await page.evaluate(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));const end=Date.UTC(2026,11,24,12)/1000;const start=Date.UTC(2026,11,23)/1000;m.statsData={...m.statsData,since:start-28*86400,until:end,server_time:end,chart:{bucket:'day',points:[{t:start,down_bytes:13000000000,up_bytes:3500000000},{t:start+86400,down_bytes:5400000000,up_bytes:1400000000}]}};});
    await graph.locator('.user-stats-bar').nth(1).waitFor();
    assert.equal(await graph.locator('.user-stats-current,.user-stats-partial').count(),0);
    await page.evaluate(()=>document.fonts.ready);
    for (const width of [1600,390,320]) {
      await page.setViewportSize({width,height:1000});
      const positions=await graph.evaluate(el=>{
        const d=sel=>[...el.querySelectorAll(sel)].map(e=>{const r=e.getBoundingClientRect();return [r.x+r.width/2,r.width]});
        return {bars:d('.user-stats-bar'),labels:d('.user-stats-times span'),plot:d('.qeli-chart-plot')[0]};
      });
      assert.equal(positions.labels.length,2);assert.equal(positions.bars.length,2);
      assert.ok(Math.abs(positions.bars[0][0]+positions.bars[1][0]-2*positions.plot[0])<1);
      assert.ok(Math.abs(positions.bars[0][0]-positions.labels[0][0])<1);
      assert.ok(Math.abs(positions.bars[1][0]-positions.labels[1][0])<1);
      assert.ok(Math.abs(positions.bars[0][0]-positions.bars[1][0])-96<1);
      console.log('short chart',width,positions);
    }
    await page.setViewportSize({width:1600,height:1000});
    await graph.locator('.user-stats-bar').last().hover();
    await graph.locator('.user-stats-tooltip').waitFor();
    assert.doesNotMatch(await graph.locator('.user-stats-tooltip').innerText(),/Incomplete day/);
    await page.mouse.move(0,0);
    await page.evaluate(()=>{const app=Alpine.$data(document.body);app.toastQueue=[];app.dismissToast();qeliTheme.setPreference('light');setQeliLang('ru');});
    assert.doesNotMatch(await graph.innerText(),/неполный день/);
    await overview.locator('.user-stats-status .qeli-state').waitFor();
    assert.equal(await overview.locator('.user-stats-status').count(),1);
    assert.equal(await overview.locator('.user-stats-status .qeli-state').count(),1);
    assert.equal(await overview.locator('.user-stats-status').evaluate(el=>el.getBoundingClientRect().right===el.parentElement.getBoundingClientRect().right),true);
    await page.evaluate(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));m.statsData.recording=true;m.statsData.database_exists=true;});
    await overview.locator('.user-stats-status .qeli-state').waitFor({state:'hidden'});
    assert.ok(await overview.locator('#user-stats-time-zone').isVisible());
    await page.evaluate(()=>{Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData.recording=false;});
    await overview.locator('.user-stats-status .qeli-state').waitFor();
    await page.evaluate(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));const last=m.statsData.chart.points.at(-1);m.statsData.chart.points=Array.from({length:7},(_,i)=>({...last,t:last.t-(6-i)*86400}));});
    await page.setViewportSize({width:320,height:900});
    await page.waitForFunction(()=>document.querySelectorAll('.user-stats-times span').length===7);
    await page.evaluate(()=>qeliTheme.setPreference('dark'));
    const labels=await graph.locator('.user-stats-times span').evaluateAll(nodes=>nodes.map(el=>el.getBoundingClientRect().toJSON()));
    assert.ok(labels.every((r,i)=>i===0||r.x>=labels[i-1].right),'daily tick labels overlap on narrow screens');
    await page.setViewportSize({width:1600,height:1000});
    await page.evaluate(()=>setQeliLang('en'));
    await page.evaluate(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).refreshUserStatistics());
    assert.equal(await action(page,'refreshUserStatistics()').count(),0,'statistics uses the header instead of a separate refresh button');
    const statsPoll=page.waitForRequest(r=>new URL(r.url()).pathname==='/api/statistics/users',{timeout:12000});
    await page.locator('select[aria-label="Status refresh"]').selectOption('5');
    assert.equal(await page.evaluate(()=>window.fixtureCadence),5000);
    assert.equal(new URL((await statsPoll).url()).searchParams.has('until'),false,'live report follows header polling');
    await page.locator('select[aria-label="Status refresh"]').selectOption('15');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsAutoLoading&&!m.statsLoading;});
    settings.report_utc_offset_minutes=345;
    await page.evaluate(()=>window.dispatchEvent(new CustomEvent('qeli-statistics-change',{detail:{offset:345}})));
    await overview.locator('#user-stats-time-zone').waitFor();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.utc_offset_minutes===345);
    await overview.getByText('Show UTC archive',{exact:true}).click();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.utc_offset_minutes===0);
    await overview.getByText('Return to configured time zone',{exact:true}).click();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.utc_offset_minutes===345);
    settings.report_utc_offset_minutes=0;
    await page.evaluate(()=>window.dispatchEvent(new CustomEvent('qeli-statistics-change',{detail:{offset:0}})));
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.utc_offset_minutes===0);
    await overview.locator('[aria-label="History period"]').selectOption('730');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsData?.chart.bucket==='month';});
    assert.equal(await overview.locator('.user-stats-bar').count(),1);
    await overview.locator('[aria-label="History period"]').selectOption('month');
    const calendar=overview.locator('[aria-label="Calendar month"]');
    await calendar.waitFor({state:'visible'});
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&!m.monthsLoading&&m.monthValues.length===2;});
    assert.equal(await calendar.locator('option:not([value=""])').count(),2);
    const previousMonth=await calendar.locator('option:not([value=""])').nth(1).getAttribute('value');
    await calendar.selectOption(previousMonth);
    await page.waitForFunction(month=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsData&&new Date(m.statsData.since*1000).toISOString().slice(0,7)===month;},previousMonth);
    const range=await page.evaluate(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return [m.statsData.since,m.statsData.until];});
    const pager=overview.locator('.qeli-page-nav:visible');
    await checkReportPagination(page,overview.locator('.user-stats-table:visible'));
    assert.equal(await pager.locator('.qeli-page-prev').isDisabled(),true);
    assert.match(await pager.locator('.qeli-page-number').innerText(),/^1 \/ \d+$/);
    assert.equal(await pager.locator('.qeli-page-next').getAttribute('aria-label'),'Next');
    assert.notEqual(await pager.locator('.qeli-page-next').evaluate(el=>getComputedStyle(el,'::before').transform),'none');
    await pager.locator('.qeli-page-next').click();
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsPage===2;});
    assert.match(await pager.locator('.qeli-page-number').innerText(),/^2 \/ \d+$/);
    await overview.locator('.user-stats-table button.qeli-cell-link').click();
    const history=page.locator('#qeli-user-history-page');
    await history.waitFor();
    await page.waitForFunction(()=>!Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).historyLoading);
    assert.equal(await history.locator('#user-history-time-zone').innerText(),'Report time zone: UTC');
    await page.setViewportSize({width:390,height:844});
    assert.ok(await history.evaluate(el=>el.scrollWidth<=el.clientWidth+1),'mobile filters fit');
    await page.setViewportSize({width:1440,height:940});
    assert.equal(await page.locator('dialog[open]').count(),0);
    assert.deepEqual(await page.evaluate(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return [m.historyData.since,m.historyData.until];}),range);
    await page.evaluate(()=>setQeliLang('ru'));
    const interval=page.locator('.history-table:visible');
    await interval.locator('th').first().waitFor();
    const historyNotes=/Только зафиксированный трафик|Только записанные завершённые сессии|Запись сессий наблюдается с:|Последний перерыв записи:/;
    assert.doesNotMatch(await page.locator('.panel-main').innerText(),historyNotes);
    assert.equal(await interval.locator('th').first().innerText().then(s=>s.toLowerCase()),'интервал');
    assert.equal(await interval.locator('td').first().getAttribute('data-label'),'Интервал');
    await page.locator('.user-stats-bar:visible').first().waitFor();
    await click(page,"setHistoryTab('sessions')");
    await checkReportPagination(page,page.locator('.history-table:visible'));
    const sessionHead=page.locator('.user-history-page .user-stats-table-heading:has(#history-profile)');
    const controls=sessionHead.locator('select:visible');
    assert.equal(await controls.count(),4);
    const centers=await controls.evaluateAll(nodes=>nodes.map(el=>{const box=el.getBoundingClientRect();return box.top+box.height/2;}));
    assert.ok(Math.max(...centers)-Math.min(...centers)<1,'session filters and page size share a row');
    await page.setViewportSize({width:390,height:844});
    assert.ok(await sessionHead.evaluate(el=>el.scrollWidth<=el.clientWidth+1),'session filters fit on mobile');
    await page.setViewportSize({width:1440,height:940});
    const historySize=page.locator('.qeli-page-size:visible');
    await historySize.selectOption('25');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.historyLoading&&m.historySessions.length===25;});
    await historySize.selectOption('50');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.historyLoading&&m.historySessions.length===50;});
    await page.locator('.history-table:visible tbody tr').first().waitFor();
    assert.doesNotMatch(await page.locator('.panel-main').innerText(),historyNotes);
    await page.evaluate(()=>setQeliLang('en'));
    assert(await page.locator('#history-profile option[value="other"]').count());
    await page.locator('#history-duration').selectOption('long');
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).historyTotal===1);
    assert.equal(await page.locator('.history-table:visible tbody tr').count(),1);
    await page.locator('#history-profile').selectOption('other');
    assert.equal(await page.locator('.history-table:visible tbody td').first().innerText(),'other');
    await click(page,'resetHistoryFilters()');
    await page.locator('#history-sort').selectOption('traffic');
    await page.locator('.qeli-page-nav:visible .qeli-page-next').click();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).historyOffset===50);
    await page.locator('#history-period').selectOption('custom');
    await page.locator('#history-from').fill(previousMonth+'-01');
    await page.locator('#history-to').fill(previousMonth+'-07');
    await click(page,'applyHistoryDates()');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return m.historyData?.until-m.historyData?.since===604799;});
    await page.locator('#history-period').selectOption('report');
    await page.waitForFunction(range=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).historyData?.since===range[0],range);
    await page.locator('#history-period').selectOption('7');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return m.historyData&&!m.historyLoading;});
    await page.evaluate(()=>{
      const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));
      const read=m.readHistoryPage;
      m.readHistoryPage=async function(...args){
        this.readHistoryPage=read;
        await new Promise(resolve=>window.releaseHistory=resolve);
        return read.apply(this,args);
      };
      m.refreshLive();
    });
    await page.waitForFunction(()=>window.releaseHistory && Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).historyAutoLoading);
    assert.equal(await page.locator('.history-table:visible tbody tr').count(),50);
    assert.equal(await sessionHead.locator('#history-profile').isEnabled(),true);
    assert.equal(await history.locator('.qeli-empty:visible').count(),0);
    await page.evaluate(()=>window.releaseHistory());
    await page.waitForFunction(()=>!Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).historyAutoLoading);
    await page.goBack();
    await history.waitFor({state:'hidden'});
    await page.goForward();
    await history.waitFor();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).historyData);
    await click(page,'backToStatistics()');
    await history.waitFor({state:'hidden'});
    await overview.locator('[aria-label="History period"]').selectOption('custom');
    await overview.locator('#stats-from').fill(previousMonth+'-01');
    await overview.locator('#stats-to').fill(previousMonth+'-07');
    await click(page,'applyStatsDates()');
    await page.waitForFunction(from=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsData&&new Date(m.statsData.since*1000).toISOString().slice(0,10)===from;},previousMonth+'-01');
    await overview.locator('[aria-label="Users in report"]').selectOption(account.username);
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsSummary.accounts===1;});
    await overview.getByText('Statistics for fixture-user',{exact:true}).waitFor({state:'visible'});
    const removeChip=overview.locator('.user-stats-chip button');
    await removeChip.hover();
    assert.equal(await removeChip.evaluate(el=>getComputedStyle(el).borderTopWidth),'0px');
    await page.keyboard.press('Tab');await removeChip.focus();
    assert.ok(await removeChip.evaluate(el=>getComputedStyle(el).outlineStyle!=='none'));
    await removeChip.click();
    await removeChip.waitFor({state:'hidden'});
    await overview.locator('[aria-label="Users in report"]').selectOption(account.username);
    await overview.getByText('Statistics for fixture-user',{exact:true}).waitFor();
    await click(page,"setStatsMode('user_periods')");
    await overview.locator('[aria-label="Report grouping"]').selectOption('day');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsData?.report.mode==='user_periods'&&m.statsData.report.bucket==='day';});
    assert.equal(await overview.locator('.user-stats-table tbody tr').count(),3);
    assert.equal((await overview.innerText()).match(/UTC/g)?.length,1,'UTC is stated once in the report heading');
    const reportPeriods=overview.locator('.user-stats-table tbody td[data-label="Period"]');
    assert.equal(await reportPeriods.count(),3);
    for(const cell of await reportPeriods.all()){
      assert.doesNotMatch(await cell.innerText(),/UTC/);assert.doesNotMatch(await cell.getAttribute('title'),/UTC/);
    }
    await page.evaluate(()=>setQeliLang('ru'));
    await overview.locator('#user-stats-time-zone').waitFor({state:'visible'});
    await page.evaluate(()=>setQeliLang('en'));
    await overview.locator('#user-stats-time-zone').waitFor({state:'visible'});
    if(process.env.QELI_STATS_SCREENSHOT){
      await page.evaluate(()=>{const app=Alpine.$data(document.body);app.toastQueue=[];app.dismissToast();qeliTheme.setPreference('light');setQeliLang('ru');});
      await overview.getByText('Статистика fixture-user',{exact:true}).waitFor({state:'visible'});
      await overview.screenshot({path:process.env.QELI_STATS_SCREENSHOT});
      await page.evaluate(()=>{qeliTheme.setPreference('dark');setQeliLang('en');});
    }
    await overview.locator('[aria-label="Report grouping"]').selectOption('month');
    await overview.locator('[aria-label="Chart grouping"]').selectOption('day');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsData?.report.bucket==='month'&&m.statsData.chart.bucket==='day';});
    assert.doesNotMatch(await reportPeriods.first().innerText(),/UTC/);
    const download=page.waitForEvent('download');
    assert.equal(await page.locator('.qeli-report-download:visible').innerText(),'Download CSV');
    await click(page,'exportUserStatistics()');
    const file=await download;
    assert.match(file.suggestedFilename(),/^qeli-statistics-user_periods-.*\.csv$/);
    const csv=fs.readFileSync(await file.path(),'utf8');
    assert.match(csv,/fixture-user,\d+,\d+,\d+/);
    await click(page,"setStatsMode('periods')");
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsData?.report.mode==='periods';});
    assert.equal(await overview.locator('.user-stats-table button.qeli-cell-link').first().isVisible(),false);
    await click(page,'clearStatsUsers()');await click(page,"setStatsMode('users')");
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsLoadedMode==='users';});
    await click(page,"selectReport('profiles')");
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.summary.completed_sessions===125);
    await page.locator('.profile-stats-table:visible').waitFor();
    await checkValueLink('.profile-stats-table button.qeli-cell-link');
    assert.equal(await page.locator('.profile-stats-table:visible tbody tr').count(),2);
    await page.setViewportSize({width:1024,height:900});
    assert(await page.locator('.profile-stats-table:visible').evaluate(t=>t.parentElement.scrollWidth<=t.parentElement.clientWidth+1));
    await page.setViewportSize({width:390,height:844});
    const mobileSort=page.locator('select[x-model="profileSort"]');
    assert(await mobileSort.isVisible());
    await mobileSort.selectOption('down_asc');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="statisticsPage"]'));return !m.statsLoading&&m.statsLoadedSort==='down_asc';});
    await page.setViewportSize({width:1440,height:900});
    assert.equal(await page.locator('.profile-stats-table th[aria-sort="ascending"]').count(),1);
    const profileDownload=page.waitForEvent('download');
    await page.locator('.qeli-report-download:visible').click();
    assert.match((await profileDownload).suggestedFilename(),/^qeli-statistics-profiles-.*\.csv$/);
    await page.locator('#qeli-toast').waitFor({state:'hidden',timeout:8000});
    await click(page,"setProfileMode('sessions')");
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.report.mode==='sessions');
    await checkReportPagination(page,page.locator('.profile-stats-table:visible'));
    await page.locator('.qeli-page-nav:visible .qeli-page-next').click();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.page===2);
    assert.equal(await page.locator('.qeli-page-number:visible').innerText(),'2 / 3');
    await page.locator('.qeli-page-nav:visible .qeli-page-prev').click();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.page===1);
    await click(page,"setProfileMode('profiles')");
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.report.mode==='profiles');
    await page.locator('#stats-profile').selectOption('other');
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.summary.completed_sessions===1);
    assert.equal(await page.locator('.profile-stats-table:visible tbody tr').count(),1);
    await page.locator('.profile-stats-table:visible tbody button').click();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.report.mode==='sessions');
    assert.equal(await page.locator('.profile-stats-table:visible tbody tr').count(),1);
    await click(page,"setProfileMode('periods')");
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.report.mode==='periods');
    await page.locator('#stats-profile').selectOption('');
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.summary.completed_sessions===125);
    await page.locator('#stats-period').selectOption('7');
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="statisticsPage"]')).statsData?.summary.completed_sessions===125);
    await page.setViewportSize({width:390,height:844});
    await page.evaluate(()=>setQeliLang('ru'));
    await page.getByText('Статистика профилей',{exact:true}).waitFor();
    assert.ok(await page.locator('.user-stats-dashboard').evaluate(el=>el.scrollWidth<=el.clientWidth+1),'mobile profiles fit');
    await page.setViewportSize({width:1440,height:940});
    await page.evaluate(()=>setQeliLang('en'));
    await click(page,"selectReport('users')");
    await page.locator('.user-stats-table:visible').waitFor();
  }else if(name==='client'){
    await checkCadence(page,'clientPage','timer');
    await click(page,'openEdit(p.name)');
    const clientEditor=await dialog(page,'qeli-client-editor-title');
    for(const field of ['proto','mode','user','pass','ipv6']){
      const control=clientEditor.locator('#client-form-'+field);
      assert(await control.evaluate(el=>el.labels?.length===1),'missing or ambiguous label: '+field);
    }
    await closeDialog(page,clientEditor);
    await click(page,'openDiagnostics(p)');const diagnostics=await dialog(page,'client-diag-title');
    await click(page,"showDiagnosticView('network')");await click(page,"showDiagnosticView('log')");
    await checkDisabledBindings(page);await closeDialog(page,diagnostics);
    await click(page,'openImport()');
    const importDialog=await dialog(page,'qeli-client-import-title');
    await page.evaluate(()=>setQeliLang('ru'));
    const gateway=importDialog.locator('input[x-model="importGateway"]');
    const offset=await gateway.evaluate(input=>{
      const box=input.getBoundingClientRect();
      const text=input.nextElementSibling.getBoundingClientRect();
      return Math.abs(box.top+box.height/2-text.top-text.height/2);
    });
    assert.ok(offset<1,'Full tunnel checkbox must align with its label');
    await page.evaluate(()=>setQeliLang('en'));
    await closeDialog(page,importDialog);
    await click(page,'openCreate()');await closeDialog(page,await dialog(page,'qeli-client-editor-title'));
    await page.locator('.row-menu-trigger').first().click();
    const menu=page.locator('[popover]:popover-open');await menu.waitFor({state:'visible'});
    assert(await action(page,"runClientMenuAction(p, 'connection', $event)").isEnabled());
    assert(await action(page,"runClientMenuAction(p, 'delete', $event)").isEnabled());
    await page.keyboard.press('Escape');
  }else if(name==='config'){
    await click(page,"switchView('raw')");
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="configPage"]')).loaded);
    await click(page,"switchView('form')");
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="configPage"]')).loaded);
    await action(page,'rotateIdentity(id.name)').waitFor({state:'visible'});
    await click(page,'rotateIdentity(id.name)');await cancelConfirmation(page);
    assert.equal(await page.locator('[\\@click="openHistory()"]').count(),0);
    await click(page,'openSettings()');
    const history=await dialog(page,'qeli-settings-title');
    await click(page,"setSettingsTab('recovery')");
    await page.evaluate(()=>setQeliLang('ru'));
    await history.getByRole('button',{name:'Восстановление',exact:true}).waitFor();
    const rows=history.locator('.qeli-dialog-list-row');
    const changes=rows.first().locator('.qeli-change-line:visible');
    await changes.first().waitFor();
    assert.equal(await changes.count(),2);
    assert.match(await changes.first().innerText(),/9080\s*→\s*8080/);
    assert.match(await changes.last().innerText(),/Скрыто/);
    await click(page,'toggleHistoryPreview(entry)');
    await changes.nth(2).waitFor();
    assert.match(await changes.last().innerText(),/Выключено.*Включено/s);
    assert(await rows.last().locator('button').first().isDisabled());
    await page.setViewportSize({width:390,height:844});
    assert(await history.evaluate(el=>el.scrollWidth<=el.clientWidth+1),'history fits on a phone');
    assert(await history.locator('.settings-nav').evaluate(el=>el.scrollWidth<=el.clientWidth+1),'all settings tabs fit');
    await page.evaluate(()=>{Alpine.$data(document.querySelector('[x-data="configPage"]')).dirty=true;});
    assert(await rows.first().locator('button').first().isDisabled());
    await page.evaluate(()=>{Alpine.$data(document.querySelector('[x-data="configPage"]')).dirty=false;});
    assert(await rows.first().locator('button').first().isEnabled());
    await page.setViewportSize({width:1600,height:1000});
    await page.evaluate(()=>setQeliLang('en'));
    await closeDialog(page,history);
    await checkCompactControls(page.locator('.config-inline-fields:has(> #config-adminpw)'),2);
    await click(page,'selectProfileTab(i)');
    const probability=page.locator('#config-profile-obfuscation-recordizer-record-full-probability');
    const saveConfig=action(page,"view==='raw' ? saveRaw() : save()");
    const adaptive=page.getByRole('switch',{name:'Adaptive probability'});
    assert(await adaptive.isChecked());
    assert(!await probability.isEditable());
    assert.equal(await probability.inputValue(),'0.72');
    assert(await saveConfig.isDisabled());
    await adaptive.press('Space');
    assert(!await adaptive.isChecked());
    assert(await probability.isEditable());
    await probability.fill('0.4');
    assert(await saveConfig.isEnabled());
    assert.deepEqual(await probability.evaluate(el=>{
      const m=Alpine.$data(el),record=m.cfg.profiles[m.activeTab].obfuscation.recordizer.record;
      return [m.dirty,record.full_probability,record.full_probability_auto,m.hasUnsavedChanges()];
    }),[true,0.4,false,true]);
    await adaptive.click();
    assert(await adaptive.isChecked());
    assert(!await probability.isEditable());
    assert.equal(await probability.inputValue(),'0.72');
    await adaptive.click();
    assert.equal(await probability.inputValue(),'0.4');
    await probability.fill('0.72');
    assert(!await adaptive.isChecked());
    assert.equal(await probability.evaluate(el=>{
      const m=Alpine.$data(el);
      return m.cfg.profiles[m.activeTab].obfuscation.recordizer.record.full_probability_auto;
    }),false,'explicit 0.72 is a fixed probability');
    await adaptive.click();
    await page.evaluate(()=>setQeliLang('ru'));
    const autoRu=page.getByRole('switch',{name:'Адаптивная вероятность'});
    await autoRu.waitFor();
    assert.equal(await probability.evaluate(el=>el.labels[0].textContent),'Базовое значение');
    assert(await probability.evaluate(el=>el.readOnly && getComputedStyle(el).opacity==='1'));
    await autoRu.click();
    assert.equal(await probability.evaluate(el=>el.labels[0].textContent),'Значение');
    assert(await probability.isEditable());
    await autoRu.click();
    const fragment=page.getByRole('switch',{name:'Фрагментация внутреннего пакета'});
    const sizeFields=page.locator('#recordizer-payload-help').locator('..').locator('input');
    assert.equal(await sizeFields.count(),3);
    for(const width of [1600,1024,390,320]){
      await page.setViewportSize({width,height:900});
      const rects=await sizeFields.evaluateAll(nodes=>nodes.map(el=>el.getBoundingClientRect().toJSON()));
      const control=await autoRu.boundingBox(),next=await fragment.boundingBox();
      assert(control.y>=Math.max(...rects.map(rect=>rect.bottom)) && next.y>control.y);
      assert(Math.abs(control.x-next.x)<1,'Recordizer switches share the left edge');
      if(width>=1024){
        assert(rects.every(r=>Math.abs(r.top-rects[0].top)<1&&Math.abs(r.width-rects[0].width)<1));
        assert((await probability.boundingBox()).x>control.x+control.width);
      }
      assert(await page.locator('[aria-labelledby="recordizer-title"]').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    }
    await page.setViewportSize({width:1600,height:1000});
    await page.evaluate(()=>setQeliLang('en'));
    await page.locator('#config-profile-obfuscation-mode').selectOption('obfs');
    await checkCompactControls(page.locator('.config-inline-fields:has(> #config-profile-obfuscation-obfs-key)'),2);
  }else if(name==='logs'){
    const logRefresh=page.getByRole('switch',{name:'Auto-refresh'});
    await logRefresh.click();
    assert(await page.evaluate(()=>!!Alpine.$data(document.querySelector('[x-data="logsPage"]')).autoRefreshTimer));
    await logRefresh.click();
    await click(page,'showOperations()');
    await checkSearchClear(page.locator('input[x-model="operationFilter"]'));
    await click(page,'showLogs()');
    await checkSearchClear(page.locator('input[x-model="search"]'));
    const levels=page.locator('.log-level-filter');
    await levels.locator('visible=true').first().waitFor({state:'visible'});
    for(const theme of ['light','dark']){
      await page.evaluate(value=>qeliTheme.setPreference(value),theme);
      const filters=await levels.evaluateAll(nodes=>{
        const ctx=document.createElement('canvas').getContext('2d');
        const luminance=color=>{
          ctx.fillStyle=color;
          ctx.fillRect(0,0,1,1);
          const rgb=Array.from(ctx.getImageData(0,0,1,1).data.slice(0,3),v=>v/255)
            .map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4);
          return .2126*rgb[0]+.7152*rgb[1]+.0722*rgb[2];
        };
        return nodes.map(node=>{
          const style=getComputedStyle(node);
          const a=luminance(style.color),b=luminance(style.backgroundColor);
          return {label:node.textContent.trim(),opacity:style.opacity,disabled:node.disabled,contrast:(Math.max(a,b)+.05)/(Math.min(a,b)+.05)};
        });
      });
      assert.equal(filters.length,6);
      assert.ok(filters.some(filter=>filter.disabled),'zero counts must remain disabled');
      for(const filter of filters){
        assert.equal(filter.opacity,'1',theme+' '+filter.label);
        assert.ok(filter.contrast>=4.5,theme+' '+filter.label+' contrast '+filter.contrast);
      }
    }
    const auto=page.getByRole('switch',{name:'Auto-refresh'});
    const manual=action(page,'load()');
    await manual.waitFor({state:'visible'});
    await auto.click();await manual.waitFor({state:'hidden'});
    await auto.click();await manual.waitFor({state:'visible'});
  }else if(name==='blocked'){
    await checkCadence(page,'blockedPage','refreshTimer');
    assert.equal(await action(page,'load()').isVisible(),false,'Healthy block lists already refresh automatically');
    await click(page,"clearAll('vpn')");await cancelConfirmation(page);
    await click(page,"view = 'policy'");await click(page,"view = 'blocks'");
  }else if(name==='api_access'){
    const baselines=await page.locator('.api-base-text > :is(span,code)').evaluateAll(nodes=>nodes.map(node=>{
      const marker=document.createElement('span');
      marker.style.cssText='display:inline-block;width:0;height:0;vertical-align:baseline';
      node.prepend(marker);
      const y=marker.getBoundingClientRect().top;
      marker.remove();
      return y;
    }));
    assert.equal(baselines.length,2);
    assert.ok(Math.abs(baselines[0]-baselines[1])<1,'Base URL label and address must share a text baseline');
    const checkBaseUrl=async()=>{
      const {gap,overflow}=await page.locator('.api-base').evaluate(base=>{
        const text=base.querySelector('.api-base-text').getBoundingClientRect();
        const copy=base.querySelector('button').getBoundingClientRect();
        return {gap:Math.abs(text.top+text.height/2-copy.top-copy.height/2),overflow:base.scrollWidth-base.clientWidth};
      });
      assert.ok(gap<1,'Copy button must be centered on the Base URL text group: '+gap);
      assert.ok(overflow<=1,'Base URL and copy button must fit the toolbar');
    };
    await checkBaseUrl();
    const viewport=page.viewportSize();
    await page.setViewportSize({width:320,height:800});
    await checkBaseUrl();
    await page.setViewportSize(viewport);
    assert.match(await page.locator('time').last().innerText(),/Unknown time/);
    await click(page,'openCreate()');
    await page.locator('.api-token-form input[type="date"]').waitFor({state:'visible'});
    await checkCompactControls(page.locator('.api-token-form'),6);
    await click(page,'cancelCreate()');
    await click(page,'showMethods()');
    await page.waitForFunction(count=>document.querySelectorAll('.api-method-button').length===count,catalog.length);
    const apiAudit=await page.evaluate(()=>{
      const m=Alpine.$data(document.querySelector('[x-data="apiAccessPage"]'));
      const results=[];
      for(const row of m.methods){
        m.selectedKey=m.methodKey(row);
        const cmd=m.curlExample(row);
        if(!cmd.includes('curl ')||!cmd.includes('QELI_API_TOKEN')||!m.activeMethodScope||!m.methodDescription(row)||m.endpointPath()!==row.path)results.push(m.methodKey(row));
      }
      return results;
    });
    assert.deepEqual(apiAudit,[]);
    const apiList=page.locator('.api-method-button');
    const filter=page.locator('[aria-label="Filter by HTTP method"]');
    for(const verb of ['GET','POST','PUT','DELETE']){
      await filter.selectOption(verb);
      assert.equal(await apiList.count(),catalog.filter(m=>m.method===verb).length);
    }
    await filter.selectOption('');
    await page.locator('input[aria-label="Search API methods"]').fill('transport/tcp');
    assert.equal(await apiList.count(),1);
    await page.locator('.api-search .qeli-search-clear').click();
    assert.equal(await apiList.count(),catalog.length);
    await checkSearchClear(page.locator('input[aria-label="Search API methods"]'));
    await page.setViewportSize({width:390,height:844});
    await apiList.first().click();
    await page.locator('.api-detail').waitFor();
    await click(page,'backToMethods()');
    await page.setViewportSize({width:1600,height:1000});
    console.log('CATALOG PASS',catalog.length);
    await click(page,'showTokens()');
    await click(page,'openCreate()');
    assert.equal(await page.evaluate(()=>Alpine.$data(document.querySelector('[x-data="apiAccessPage"]')).busy),false);
  }else if(name==='notifications'){
    await checkCadence(page,'notificationsPage','deliveryTimer');
    await page.locator('.notify-history .qeli-caption').waitFor({state:'visible'});
    assert.equal(await page.locator('.notify-history-head button').count(),0);
    await click(page,"selectChannel('webhook')"); await click(page,"selectChannel('telegram')");
    assert(await action(page,'toggleChannel()').isEnabled());
    await click(page,'toggleChannel()');await click(page,'toggleChannel()');
  }
}
async function main(){
  const browser=await chromium.launch({executablePath:process.env.QELI_BROWSER_EXECUTABLE||undefined,headless:true,
    args:['--disable-background-networking','--disable-sync','--no-first-run']});
  const context=await browser.newContext({viewport:{width:1600,height:1000}});
  const errors=[],unhandled=new Set(),requests=[],writes=[];
  await context.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url());
    if(url.origin!==origin)return route.abort();
    if(pages.has(url.pathname))return route.fulfill(render(url.pathname));
    if(url.pathname.startsWith('/assets/')){
      const name=url.pathname.slice(8);
      if(!/^[a-z0-9._-]+$/i.test(name))return route.abort();
      const mime=name.endsWith('.css')?'text/css':name.endsWith('.js')?'application/javascript':name.endsWith('.woff2')?'font/woff2':'text/plain';
      const file=name==='fonts.css'?path.join(crate,'web-assets',name):path.join(web,'assets',name.endsWith('.woff2')?'fonts':'',name);
      return route.fulfill({status:fs.existsSync(file)?200:404,contentType:mime,body:fs.existsSync(file)?fs.readFileSync(file):''});
    }
    if(url.pathname.startsWith('/api/')){
      if(url.pathname==='/api/restore' && url.search==='?inspect=1' && req.method()==='POST')
        return route.fulfill({status:200,json:{ok:true,has_statistics:true}});
      requests.push(url.pathname);if(!['GET','HEAD'].includes(req.method()))writes.push([url.pathname,req.method()]);
      const value=response(url,req.method());if(value.error?.startsWith('Fixture endpoint not implemented'))unhandled.add(url.pathname);
      return route.fulfill({status:200,json:value});
    }
    return route.fulfill({status:404,body:''});
  });
  try{
    for(const [route,[name]] of pages){
      if(process.env.QELI_GRID_TEST && !['dashboard','transport','users','statistics'].includes(name))continue;
      if(process.env.QELI_CHART_ONLY && !['users','statistics'].includes(name))continue;
      const page=await context.newPage();
      page.setDefaultTimeout(2500);
      page.on('pageerror',e=>errors.push({page:name,error:e.message}));
      page.on('console',m=>{if(/Alpine Expression Error|Content Security Policy|CSP.*[Ee]rror/.test(m.text()))errors.push({page:name,error:m.text().slice(0,350)});});
      const before=writes.length;
      await page.goto(origin+route,{waitUntil:'domcontentloaded'});
      if(name!=='login'){
        await page.waitForFunction(()=>window.Alpine?.version&&!!document.querySelector('[x-data]')?._x_dataStack);
        assert(await page.locator('select.qeli-page-size').evaluateAll(nodes=>nodes.every(el=>
          el.matches('.inp.dui-select.inp-fit')&&el.options.length>=3)));
        await page.waitForTimeout(250);
        await page.evaluate(()=>setQeliLang('ru'));
        await page.waitForTimeout(100);
        for(const width of [1440,390,320]){
          await page.setViewportSize({width,height:900});
          const metrics=await page.evaluate(()=>{
            const main=document.querySelector('.panel-main');
            const visible=el=>!!el.getClientRects().length;
            const button=[...main.querySelectorAll('button')].filter(el=>visible(el)&&!el.innerText.trim()&&!el.getAttribute('aria-label')&&
              !el.getAttribute('aria-labelledby')?.split(/\s+/).some(id=>document.getElementById(id)?.textContent.trim())&&
              !el.getAttribute('title')&&!el.querySelector('svg title'));
            const english=[...main.querySelectorAll('th,button,option,label,h2,h3,summary')].filter(el=>visible(el)&&!el.closest('[data-i18n-skip]')&&/^[A-Za-z][A-Za-z ]{3,}$/.test(el.innerText.trim())).map(el=>el.innerText.trim());
            return {overflow:main.scrollWidth-main.clientWidth,unlabelled:button.map(el=>el.getAttribute('@click')||el.className).slice(0,5),english:[...new Set(english)].slice(0,12)};
          });
          if(metrics.overflow>1||metrics.unlabelled.length||metrics.english.length)console.log('UI',name,width,JSON.stringify(metrics));
        }
        await page.setViewportSize({width:1600,height:1000});await page.evaluate(()=>setQeliLang('en'));
      }
      if(name==='users'){
        const menu=page.locator('#panel-sidebar nav .nav-link');
        const expected=['/','transport','statistics','users','client','quickstart','config','blocked','logs','notifications','api-access'];
        for(const width of [1440,390]){
          await page.setViewportSize({width,height:900});
          if(width===390)await page.locator('.panel-nav-toggle').click();
          await menu.first().waitFor();
          assert.deepEqual(await menu.evaluateAll(links=>links.map(a=>a.getAttribute('href'))),expected);
          assert.equal(await page.locator('#panel-sidebar nav [aria-current="page"]').getAttribute('href'),'users');
          if(width===390){
            await page.waitForFunction(()=>document.activeElement?.matches('#panel-sidebar [aria-current="page"]'));
            await page.keyboard.press('Tab');
            assert(await page.evaluate(()=>document.activeElement.closest('#panel-sidebar')!==null));
            await page.keyboard.press('Escape');
            await page.waitForFunction(()=>document.activeElement?.matches('.panel-nav-toggle'));
          }
        }
        await page.setViewportSize({width:1440,height:900});
      }
      if(name!=='login')await page.waitForFunction(()=>window.Alpine?.version&&!!document.querySelector('[x-data]')?._x_dataStack);
      // Allow mocked reads and Alpine effects to settle before examining the DOM.
      await page.waitForTimeout(300);
      assert.equal(writes.length,before,name+' initial render must not write');
      console.log('PAGE',name,'dialogs',await page.locator('dialog').count(),'buttons',await page.locator('button').count());
      try{await checkDisabledBindings(page);await interact(page,name);await checkDisabledBindings(page);console.log('INTERACT',name,'PASS');}
      catch(error){console.log(error.stack);errors.push({page:name,error:'Interaction: '+error.message});}
      if(['users','statistics','config','blocked'].includes(name)&&!errors.some(e=>e.page===name)){
        await page.setViewportSize({width:390,height:844});
        await page.evaluate(()=>setQeliLang('ru'));
        const title=page.locator('.panel-page-title');
        assert(await title.evaluate(el=>getComputedStyle(el).whiteSpace==='nowrap'&&el.clientHeight<32),'mobile title stays on one line');
        assert.equal(await page.locator('.panel-topbar .server-host-badge').isVisible(),false);
        if(name==='statistics'){
          const stats=page.locator('.user-stats-dashboard');
          await stats.locator('.user-stats-table button.qeli-cell-link').waitFor({state:'visible'});
          await stats.getByText('Общая статистика',{exact:true}).waitFor({state:'visible'});
          assert(await stats.evaluate(el=>el.scrollWidth<=el.clientWidth+1),'mobile statistics stay within the page');
          assert(await stats.locator('[role=status]').getByText('Старые записи удалены из-за лимита хранилища.',{exact:true}).isVisible());
        }
        await page.evaluate(()=>setQeliLang('en'));
      }
      await page.close();
    }
    console.log('unhandled fixture routes:',[...unhandled].join(', ')||'none');
    console.log('fixture writes:',JSON.stringify(writes));
    for(const error of errors)console.log('ERROR',error.page,error.error);
    assert.deepEqual(writes,[['/api/users/fixture-user/disable','POST'],['/api/users/fixture-user','DELETE']],'no duplicate or unexpected fixture writes');
    assert.equal(errors.length,0,'Alpine/CSP expressions must render without exceptions');
    console.log((process.env.QELI_GRID_TEST?4:process.env.QELI_CHART_ONLY?2:pages.size)+' actual Chromium/Alpine pages passed');
  }finally{await context.close();await browser.close();}
}
main().catch(e=>{console.error(e);process.exitCode=1;});
