/* Real Chromium + shipped Alpine CSP. All network requests are intercepted:
 * no service, credentials, production data or external APIs are used.
 * Set QELI_BROWSER_EXECUTABLE and QELI_PLAYWRIGHT_MODULE for an installed browser/runtime. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {chromium} = require(process.env.QELI_PLAYWRIGHT_MODULE || 'playwright-core');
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
const config = {profiles:[profile],auth:{},web:{},logging:{level:'info'},firewall:'managed'};
const pages = new Map([
  ['/', ['dashboard','Dashboard']], ['/transport',['transport','Status']], ['/quickstart',['quickstart','Quick start']],
  ['/users',['users','Users']], ['/config',['config','Configuration']], ['/client',['client','Client connections']],
  ['/logs',['logs','Logs']], ['/blocked',['blocked','Blocked IPs']], ['/notifications',['notifications','Notifications']],
  ['/api-access',['api_access','API']], ['/login',['login','Login']],
]);
function readTemplate(name) {return fs.readFileSync(path.join(web,'templates',name+'.html'),'utf8');}
function render(route) {
  const [name,title]=pages.get(route);
  const nonce=crypto.randomBytes(16).toString('hex');
  const body=(name==='login'?readTemplate(name):readTemplate('layout').replace('{{content}}',()=>readTemplate(name)))
    .replaceAll('{{page}}',name==='api_access'?'api-access':name).replaceAll('{{title}}',title)
    .replaceAll('{{assetver}}','fixture').replaceAll('{{version}}','0.8.8').replaceAll('{{basehref}}','/').replaceAll('{{baseroot}}','/')
    .replaceAll('{{transportPeerSupported}}','true').replaceAll('{{client_peer_direct_supported}}','true').replaceAll('{{client_gateway_default}}','false')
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
  if(p==='/api/clients')return {ok:true,clients:[{username:account.username,profile:profile.name,ip:'10.0.0.2',addresses:['10.0.0.2','2001:0db8:1234:5678:9abc:def0:1234:5678'],peer:'[2001:0db8:abcd:ef01:2345:6789:abcd:ef01]:65535',connected_secs:120,bytes_sent:10,bytes_recv:20,bandwidth_limit_mbps:12}],pagination:{page:Number(url.searchParams.get('page')||1),per_page:Number(url.searchParams.get('per_page')||50),total:1,pages:1}};
  if(p==='/api/transport/health')return {ok:true,worker_ok:true,generated_at_ms:Date.now(),profiles:[transportProfile,{...profile,name:'fixture-partial',transport:'udp',listeners_ready:true,runtime_available:true,status:'active',sessions:0,alerts:[],direct_pairs:0}],summary:{sessions:1,dropped_last_60s:0}};
  if(p==='/api/transport/peers')return {ok:true,status:{offset:0,total:0,page_size:50,pairs:[]}};
  if(p==='/api/client/profiles'&&method==='GET')return {ok:true,profiles:[outbound],listing_error:null};
  if(p==='/api/client/profiles/fixture-out'&&method==='GET')return {ok:true,revision,raw:'[qeli]\nserver = 192.0.2.1:443\nproto = udp\nuser = fixture-user\n'};
  if(p==='/api/client/profiles/fixture-out/log')return {ok:true,log:'fixture log',lines:['fixture log']};
  if(p==='/api/config')return {ok:true,revision,config};
  if(p==='/api/config/defaults')return {ok:true,profile};
  if(p==='/api/config/raw')return {ok:true,revision,raw:'[server]\n',path:'/fixture/server.conf'};
  if(p==='/api/config/history')return {ok:true,entries:[]};
  if(p.startsWith('/api/config/quickstart/'))return {ok:true,revision,profile:{name:p.split('/').at(-1),bind:{address:'127.0.0.1',port:Number(url.searchParams.get('port')||8449),transport:'udp'}}};
  if(p==='/api/identity')return {ok:true,profiles:[{name:profile.name,listen:'udp://127.0.0.1:8449',public_key:'b'.repeat(64),active_state:'active',active_public_key:'b'.repeat(64)}]};
  if(p==='/api/users'&&method==='GET')return {ok:true,users:[account],revision};
  if(p==='/api/users/fixture-user'&&method==='GET')return {ok:true,user:account,revision};
  if(p==='/api/users/fixture-user/disable'&&method==='POST')return {ok:true,message:'Fixture disabled'};
  if(p==='/api/users/fixture-user'&&method==='DELETE')return {ok:false,kind:'user_revision_conflict',error:'Fixture revision conflict'};
  if(p==='/api/groups')return {ok:true,groups:{},revisions:{}};
  if(p==='/api/usage')return {ok:true,usage:[{username:account.username,used_down:10,used_up:20,active:true,revision}],presence_available:true};
  if(p==='/api/usage/summary')return {ok:true,total_down:100,total_up:50};
  if(p==='/api/blocked')return {ok:true,vpn_available:true,blocked:{vpn:[block],panel:[]}};
  if(p==='/api/blocked/settings')return {ok:true,revision,settings:{vpn:lockout,panel:lockout}};
  if(p==='/api/statistics/settings')return {ok:true,settings,revision:0,storage:{default_max_mib:256,max_mib:256,database_bytes:0,wal_bytes:0},capacity_eviction:{last_eviction:null,deleted_rows:0}};
  if(p==='/api/statistics/users'||p==='/api/statistics/users/export'){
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
    const samples=from&&selected.length?[{t:since,down_bytes:1073741824,up_bytes:268435456},{t:since+2*day,down_bytes:2147483648,up_bytes:536870912},{t:since+4*day,down_bytes:1610612736,up_bytes:134217728}].filter(p=>p.t<=until):null;
    const totals=samples?samples.reduce((a,p)=>({down_bytes:a.down_bytes+p.down_bytes,up_bytes:a.up_bytes+p.up_bytes}),{down_bytes:0,up_bytes:0}):{down_bytes:100,up_bytes:50};
    if(p.endsWith('/export'))return {ok:true,since,until,utc_offset_minutes:utcOffset,rows:1,csv:'\ufefffrom_utc,to_utc,username,total_bytes,to_clients_bytes,from_clients_bytes\r\n'+new Date(since*1000).toISOString()+','+new Date(until*1000).toISOString()+',fixture-user,'+(totals.down_bytes+totals.up_bytes)+','+totals.down_bytes+','+totals.up_bytes+'\r\n'};
    const reportRows=samples&&mode!=='users'&&reportBucket==='day'?samples.map(p=>({username:mode==='periods'?'':account.username,t:p.t,since:p.t,until:Math.min(p.t+day-1,until),down_bytes:p.down_bytes,up_bytes:p.up_bytes,completed_sessions:1,duration_secs:60})):
      [{username:mode==='periods'?'':account.username,t:rt,since:Math.max(since,rt),until,...totals,completed_sessions:samples?.length||1,duration_secs:60*(samples?.length||1)}];
    const matching=selected.length||mode!=='users'?reportRows.length:80;
    return {ok:true,since,until,server_time:now,utc_offset_minutes:utcOffset,configured_utc_offset_minutes:settings.report_utc_offset_minutes,recording:false,database_exists:true,storage_error:null,
      capacity_eviction:{last_eviction:now-60,deleted_rows:5},summary:{accounts:selected.length||80,recorded_users:1,...totals,completed_sessions:samples?.length||1,duration_secs:60*(samples?.length||1),traffic_first:samples?.[0]?.t??t,traffic_last:samples?.at(-1)?.t??t},
      chart:{bucket,points:samples&&bucket==='day'?samples:[{t,...totals}]},report:{mode,bucket:reportBucket},rows:reportRows,page:Math.min(page,Math.ceil(matching/limit)),page_size:limit,pages:Math.ceil(matching/limit),matching_count:matching};
  }
  if(p.startsWith('/api/statistics/sessions/'))return {ok:true,since:Number(url.searchParams.get('since')||now-7*86400),until:Number(url.searchParams.get('until')||now),utc_offset_minutes:Number(url.searchParams.get('utc_offset_minutes')??settings.report_utc_offset_minutes),recording:false,has_more:false,sessions:[{session_id:'fixture',profile:profile.name,started:now-60,ended:now,down_bytes:10,up_bytes:20}],traffic:{points:[]}};
  if(p==='/api/ready')return {ok:true,worker_ok:true,worker_pid:123,enabled_profiles:true};
  if(p==='/api/server/restart-advisory')return restartFixture;
  if(p==='/api/notify')return {ok:true,revision,config:{server_name:'fixture',telegram_enabled:false,telegram_token_set:false,telegram_chat_id:'',webhook_enabled:false,webhook_url:''}};
  if(p==='/api/notify/deliveries')return {ok:true,entries:[]};
  if(p==='/api/tokens')return {ok:true,tokens:[{name:'fixture-token',scope:'admin',revision,issued_at:now-60,expires_at:now+3600},{name:'fixture-malformed-time',scope:'admin',revision,issued_at:9007199254740991,expires_at:null}]};
  if(p==='/api/tokens/methods')return {ok:true,methods:[{method:'GET',path:'/api/v1/status',en:'Status',ru:'Состояние',role:'monitor'}]};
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
async function interact(page,name) {
  if(name==='dashboard'){
    await page.locator('select[aria-label="History period"]').selectOption('86400');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="dashboard"]'));return m.historyValid&&m.historyStep===300;});
    const plot=page.locator('.dash-plot-frame');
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
    assert(await action(page,'changeOutbound(p)').isEnabled());
    await click(page,"selectConnections('inbound')");
    await checkTrafficHeaderAlignment(page);
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="dashboard"]'));return m.loaded&&m.inboundFresh&&m.sessionCountLabel==='1'&&m.matchingCount===1;});
    assert.equal(await page.locator('.dash-pagination').first().isVisible(),false,'single unfiltered session needs no duplicate footer');
    const search=page.locator('input[type="search"][x-model="search"]');
    await search.waitFor({state:'visible'});
    await search.fill('fixture');
    const clearPosition=await search.evaluate(el=>{
      const style=getComputedStyle(el),r=el.getBoundingClientRect();
      return {x:r.width-parseFloat(style.paddingRight)-parseFloat(style.borderRightWidth)-8,y:r.height/2};
    });
    await search.click({position:clearPosition});
    await page.waitForFunction(()=>document.querySelector('input[type="search"][x-model="search"]').value==='');
    await click(page,'openBw(c)');await closeDialog(page,await dialog(page,'qeli-bandwidth-title'));
    await click(page,"selectConnections('peers')");await click(page,"selectConnections('inbound')");
    await click(page,'openSettings()');
    const modal=await dialog(page,'qeli-settings-title');
    const limitInput=modal.getByRole('spinbutton',{name:'Maximum database size (MiB)'});
    await limitInput.waitFor({state:'visible'});
    assert.equal(await limitInput.getAttribute('placeholder'),'256');
    await limitInput.fill('15');
    assert.equal(await action(page,'saveStatistics()').isEnabled(),false);
    await limitInput.fill('512');
    assert.equal(await action(page,'saveStatistics()').isEnabled(),true);
    await limitInput.fill('');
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
    await click(page,"setSettingsTab('backup')");await click(page,"setSettingsTab('statistics')");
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
    await page.getByText('fixture-udp',{exact:true}).first().click();
    const modal=await dialog(page,'transport-details-title');await click(page,"showDetailView('configuration')");
    assert.match(await modal.innerText(),/1400/);
    await click(page,'selectPeers()');await closeDialog(page,modal);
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
  }else if(name==='users'){
    await checkCadence(page,'usersPage','refreshTimer');
    await click(page,'openEdit(u)');await closeDialog(page,await dialog(page,'qeli-user-editor-title'));
    await click(page,'openShare(u)');await closeDialog(page,await dialog(page,'qeli-share-title'));
    await page.locator('.row-menu-trigger').first().click();
    const menu=page.locator('[popover]:popover-open');await menu.waitFor({state:'visible'});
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
    await click(page,"selectUsersView('statistics')");
    const overview=page.locator('.user-stats-dashboard');
    await overview.locator('.user-stats-table button.qeli-cell-link').waitFor({state:'visible'});
    assert.equal(await action(page,'refreshUserStatistics()').count(),0,'statistics uses the header instead of a separate refresh button');
    const statsPoll=page.waitForRequest(r=>new URL(r.url()).pathname==='/api/statistics/users',{timeout:12000});
    await page.locator('select[aria-label="Status refresh"]').selectOption('5');
    assert.equal(await page.evaluate(()=>window.fixtureCadence),5000);
    assert.equal(new URL((await statsPoll).url()).searchParams.has('until'),false,'live report follows header polling');
    await page.locator('select[aria-label="Status refresh"]').selectOption('15');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsAutoLoading&&!m.statsLoading;});
    settings.report_utc_offset_minutes=345;
    await page.evaluate(()=>window.dispatchEvent(new CustomEvent('qeli-statistics-change',{detail:{offset:345}})));
    await overview.getByText('Report time zone: UTC+05:45',{exact:true}).waitFor();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="usersPage"]')).statsData?.utc_offset_minutes===345);
    await overview.getByText('Show UTC archive',{exact:true}).click();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="usersPage"]')).statsData?.utc_offset_minutes===0);
    await overview.getByText('Return to configured time zone',{exact:true}).click();
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="usersPage"]')).statsData?.utc_offset_minutes===345);
    settings.report_utc_offset_minutes=0;
    await page.evaluate(()=>window.dispatchEvent(new CustomEvent('qeli-statistics-change',{detail:{offset:0}})));
    await page.waitForFunction(()=>Alpine.$data(document.querySelector('[x-data="usersPage"]')).statsData?.utc_offset_minutes===0);
    await overview.locator('[aria-label="History period"]').selectOption('730');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsData?.chart.bucket==='month';});
    assert.equal(await overview.locator('.user-stats-bar').count(),1);
    await overview.locator('[aria-label="History period"]').selectOption('month');
    const calendar=overview.locator('[aria-label="Calendar month"]');
    await calendar.waitFor({state:'visible'});
    const previousMonth=await calendar.locator('option').nth(1).getAttribute('value');
    await calendar.selectOption(previousMonth);
    await page.waitForFunction(month=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsData&&new Date(m.statsData.since*1000).toISOString().slice(0,7)===month;},previousMonth);
    const range=await page.evaluate(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return [m.statsData.since,m.statsData.until];});
    await click(page,'setStatsPage(1)');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsPage===2;});
    await overview.locator('.user-stats-table button.qeli-cell-link').click();
    const history=await dialog(page,'qeli-user-history-title');
    await page.waitForFunction(()=>!Alpine.$data(document.querySelector('[x-data="usersPage"]')).historyLoading);
    assert.equal(await history.locator('#user-history-time-zone').innerText(),'Report time zone: UTC');
    assert.equal(await page.evaluate(()=>Alpine.$data(document.querySelector('[x-data="usersPage"]')).historySessions.length),1);
    assert.equal(await history.locator('select').first().isVisible(),false);
    assert.deepEqual(await page.evaluate(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return [m.historyData.since,m.historyData.until];}),range);
    await closeDialog(page,history);
    await overview.locator('[aria-label="History period"]').selectOption('custom');
    await overview.locator('#stats-from').fill(previousMonth+'-01');
    await overview.locator('#stats-to').fill(previousMonth+'-07');
    await click(page,'applyStatsDates()');
    await page.waitForFunction(from=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsData&&new Date(m.statsData.since*1000).toISOString().slice(0,10)===from;},previousMonth+'-01');
    await overview.locator('[aria-label="Users in report"]').selectOption(account.username);
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsSummary.accounts===1;});
    await overview.getByText('Statistics for fixture-user',{exact:true}).waitFor({state:'visible'});
    await click(page,"setStatsMode('user_periods')");
    await overview.locator('[aria-label="Report grouping"]').selectOption('day');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsData?.report.mode==='user_periods'&&m.statsData.report.bucket==='day';});
    assert.equal(await overview.locator('.user-stats-table tbody tr').count(),3);
    assert.equal((await overview.innerText()).match(/UTC/g)?.length,1,'UTC is stated once in the report heading');
    const reportPeriods=overview.locator('.user-stats-table tbody td[data-label="Period"]');
    assert.equal(await reportPeriods.count(),3);
    for(const cell of await reportPeriods.all()){
      assert.doesNotMatch(await cell.innerText(),/UTC/);assert.doesNotMatch(await cell.getAttribute('title'),/UTC/);
    }
    await page.evaluate(()=>setQeliLang('ru'));
    await overview.getByText('Часовой пояс отчётов: UTC',{exact:true}).waitFor({state:'visible'});
    await page.evaluate(()=>setQeliLang('en'));
    await overview.getByText('Report time zone: UTC',{exact:true}).waitFor({state:'visible'});
    if(process.env.QELI_STATS_SCREENSHOT){
      await page.evaluate(()=>{const app=Alpine.$data(document.body);app.toastQueue=[];app.dismissToast();qeliTheme.setPreference('light');setQeliLang('ru');});
      await overview.getByText('Статистика fixture-user',{exact:true}).waitFor({state:'visible'});
      await overview.screenshot({path:process.env.QELI_STATS_SCREENSHOT});
      await page.evaluate(()=>{qeliTheme.setPreference('dark');setQeliLang('en');});
    }
    await overview.locator('[aria-label="Report grouping"]').selectOption('month');
    await overview.locator('[aria-label="Chart grouping"]').selectOption('day');
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsData?.report.bucket==='month'&&m.statsData.chart.bucket==='day';});
    assert.doesNotMatch(await reportPeriods.first().innerText(),/UTC/);
    const download=page.waitForEvent('download');
    await click(page,'exportUserStatistics()');
    const file=await download;
    assert.match(file.suggestedFilename(),/^qeli-statistics-user_periods-.*\.csv$/);
    const csv=fs.readFileSync(await file.path(),'utf8');
    assert.match(csv,/fixture-user,\d+,\d+,\d+/);
    await click(page,"setStatsMode('periods')");
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsData?.report.mode==='periods';});
    assert.equal(await overview.locator('.user-stats-table button.qeli-cell-link').first().isVisible(),false);
    await click(page,'clearStatsUsers()');await click(page,"setStatsMode('users')");
    await page.waitForFunction(()=>{const m=Alpine.$data(document.querySelector('[x-data="usersPage"]'));return !m.statsLoading&&m.statsLoadedMode==='users';});
    await click(page,"selectUsersView('accounts')");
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
  }else if(name==='client'){
    await checkCadence(page,'clientPage','timer');
    await click(page,'openEdit(p.name)');await closeDialog(page,await dialog(page,'qeli-client-editor-title'));
    await click(page,'openDiagnostics(p)');const diagnostics=await dialog(page,'client-diag-title');
    await click(page,"showDiagnosticView('network')");await click(page,"showDiagnosticView('log')");
    await checkDisabledBindings(page);await closeDialog(page,diagnostics);
    await click(page,'openImport()');await closeDialog(page,await dialog(page,'qeli-client-import-title'));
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
    await click(page,'openHistory()');await closeDialog(page,await dialog(page,'config-history-title'));
  }else if(name==='logs'){
    await click(page,'showOperations()');await click(page,'showLogs()');
    const auto=page.getByRole('switch',{name:'Auto-refresh'});
    await auto.click();await auto.click();
  }else if(name==='blocked'){
    await checkCadence(page,'blockedPage','refreshTimer');
    await click(page,"clearAll('vpn')");await cancelConfirmation(page);
    await click(page,"view = 'policy'");await click(page,"view = 'blocks'");
  }else if(name==='api_access'){
    assert.match(await page.locator('time').last().innerText(),/Unknown time/);
    await click(page,'showMethods()');await click(page,'showTokens()');
    await click(page,'openCreate()');
    assert.equal(await page.evaluate(()=>Alpine.$data(document.querySelector('[x-data="apiAccessPage"]')).busy),false);
  }else if(name==='notifications'){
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
      requests.push(url.pathname);if(!['GET','HEAD'].includes(req.method()))writes.push([url.pathname,req.method()]);
      const value=response(url,req.method());if(value.error?.startsWith('Fixture endpoint not implemented'))unhandled.add(url.pathname);
      return route.fulfill({status:200,json:value});
    }
    return route.fulfill({status:404,body:''});
  });
  try{
    for(const [route,[name]] of pages){
      const page=await context.newPage();
      page.setDefaultTimeout(2500);
      page.on('pageerror',e=>errors.push({page:name,error:e.message}));
      page.on('console',m=>{if(/Alpine Expression Error|Content Security Policy|CSP.*[Ee]rror/.test(m.text()))errors.push({page:name,error:m.text().slice(0,350)});});
      const before=writes.length;
      await page.goto(origin+route,{waitUntil:'domcontentloaded'});
      if(name!=='login')await page.waitForFunction(()=>window.Alpine?.version&&!!document.querySelector('[x-data]')?._x_dataStack);
      // Allow mocked reads and Alpine effects to settle before examining the DOM.
      await page.waitForTimeout(300);
      assert.equal(writes.length,before,name+' initial render must not write');
      console.log('PAGE',name,'dialogs',await page.locator('dialog').count(),'buttons',await page.locator('button').count());
      try{await checkDisabledBindings(page);await interact(page,name);await checkDisabledBindings(page);console.log('INTERACT',name,'PASS');}
      catch(error){errors.push({page:name,error:'Interaction: '+error.message});}
      if(['users','config','blocked'].includes(name)){
        await page.setViewportSize({width:390,height:844});
        await page.evaluate(()=>setQeliLang('ru'));
        const title=page.locator('.panel-page-title');
        assert(await title.evaluate(el=>getComputedStyle(el).whiteSpace==='nowrap'&&el.clientHeight<32),'mobile title stays on one line');
        assert.equal(await page.locator('.panel-topbar .server-host-badge').isVisible(),false);
        if(name==='users'){
          await click(page,"selectUsersView('statistics')");
          const stats=page.locator('.user-stats-dashboard');
          await stats.locator('.user-stats-table button.qeli-cell-link').waitFor({state:'visible'});
          await stats.getByText('Общая статистика',{exact:true}).waitFor({state:'visible'});
          assert(await stats.evaluate(el=>el.scrollWidth<=el.clientWidth+1),'mobile statistics stay within the page');
          assert(await stats.getByText('Старые записи истории удалены из-за достижения лимита хранилища.',{exact:true}).isVisible());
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
    console.log(pages.size+' actual Chromium/Alpine pages passed');
  }finally{await context.close();await browser.close();}
}
main().catch(e=>{console.error(e);process.exitCode=1;});
