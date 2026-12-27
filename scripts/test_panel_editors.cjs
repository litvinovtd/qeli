/* Regression tests execute the actual embedded components; no DOM or VPN server is required. */
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const templates = path.join(__dirname, '..', 'qeli', 'src', 'web', 'templates');
// Run the same regression cases against the vendored Alpine reactivity engine,
// without starting its DOM walker. The browser suite tests actual DOM bindings.
let alpineRuntime = null;
if (process.env.QELI_TEST_ALPINE === '1') {
  const Element=class {};
  const sandbox={window:{Element},Element,document:{createElement:()=>new Element()},
    HTMLIFrameElement:class extends Element{},HTMLScriptElement:class extends Element{},ShadowRoot:class{},
    MutationObserver:class {},queueMicrotask(){},console};
  vm.runInNewContext(fs.readFileSync(path.join(templates,'../assets/alpine.js'),'utf8'),sandbox);
  alpineRuntime=sandbox.window.Alpine;
}
let passed = 0;
const userRevision = 'a'.repeat(64);
function component(file, factory, overrides = {}) {
  let html = fs.readFileSync(path.join(templates, file), 'utf8');
  html = html.replace('{{kick_dialog}}', () => fs.readFileSync(path.join(templates,'kick_dialog.html'),'utf8'));
  if (file === 'client.html') {
    const schema = fs.readFileSync(path.join(templates, '../../config/editor/schema.rs'), 'utf8');
    const gatewayDefault = schema.match(/field!\("gateway",\s*"bool",\s*"(true|false)"/)[1];
    html = html.replace('{{client_gateway_default}}', gatewayDefault)
      .replace('{{client_peer_direct_supported}}', String(overrides.peerDirectSupported ?? true));
  }
  const events = [];
  const context = {
    clearInterval() {}, clearTimeout() {}, setTimeout() { return 0; },
    console, URL, URLSearchParams, AbortSignal, AbortController, document: { readyState: 'loading', hidden: false, addEventListener() {}, removeEventListener() {}, getElementById() { return null; } }, window: {},
    qeliT: s => s, qeliTf: (s,...args) => s.replace(/\{\}/g,()=>args.shift()), qeliConfirm: async () => true,
    apiFetch: async () => ({ ok: true }), fetch: async () => ({ json: async () => ({ ok: false }) }),
    ...overrides,
  };
  vm.createContext(context);
  if (file !== 'layout.html') {
    const layout = fs.readFileSync(path.join(templates, 'layout.html'), 'utf8');
    const helpers = [...layout.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].find(m => m[1].includes('function qeliPoll'))[1];
    new vm.Script(helpers).runInContext(context);
    context.apiFetch = overrides.apiFetch || (async () => ({ok:true}));
  }
  for (const match of html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)) new vm.Script(match[1]).runInContext(context);
  if (file === 'layout.html') {
    context.realApiFetch = context.apiFetch;
    context.apiFetch = overrides.apiFetch || (async () => ({ok:true}));
  }
  if (file === 'quickstart.html') context.window.location ||= {hostname:'fixture'};
  const rawModel = context[factory]();
  const model = alpineRuntime ? alpineRuntime.reactive(rawModel) : rawModel;
  model.$nextTick = fn => fn();
  model.$dispatch = (...args) => events.push(args);
  return { model, context, events, html };
}
function clientPageReply(url, clients, total = clients.length) {
  const params = new URLSearchParams(url.split('?')[1]);
  const page = Number(params.get('page')), perPage = Number(params.get('per_page'));
  return {ok:true, clients, pagination:{page, per_page:perPage, total, pages:Math.ceil(total / perPage)}};
}
async function check(name, fn) { await fn(); passed++; console.log('PASS ' + name); }
function userMutationFixture() {
  let finish;
  const writes = [];
  const apiFetch = (url, opts) => {
    if (url === 'api/users/A/peer-policy' && (opts?.method ?? 'GET') === 'GET') {
      return Promise.resolve({ok:true,saved_disabled:false,effective_disabled:false});
    }
    assert(['POST','PUT'].includes(opts?.method), 'unexpected request: ' + url);
    writes.push({url,method:opts.method});
    return new Promise(resolve=>{finish=resolve;});
  };
  return {apiFetch,writes,finish:response=>finish(response)};
}
async function main() {
  // Evaluate the condition actually attached to a terms/values row, not just
  // the helper it is supposed to call. Both halves must disappear together.
  function rowVisible(html, model, label) {
    const row = [...html.matchAll(/<dt x-show="([^"]+)">([^<]+)<\/dt>\s*<dd x-show="([^"]+)"/g)]
      .find(([, , text]) => text === label);
    assert.ok(row, label);
    assert.equal(row[1], row[3], label);
    return Boolean(vm.runInNewContext('with (model) { (' + row[1] + ') }', {model}));
  }

  await check('server profile form filters transport and IP settings without stripping dormant values on save', async () => {
    const {model, html} = component('config.html', 'configPage');
    const profile = {
      name:'vpn', bind:{transport:'udp'}, tun:{ip_mode:'ipv6'}, dns:{
        enabled:false, listen:'10.9.0.1', listen_ipv6:'fd42::1', push_servers:['2001:4860:4860::8888'],
      },
      performance:{tcp:{nodelay:false, send_buffer_size:65536}},
      obfuscation:{mode:'fake-tls', fragmentation:{enabled:true}, tls:{
        server_name:'fixture.example', sni_pool:['another.example'], reality_proxy:{enabled:false, short_ids:[]},
      }},
    };
    model.cfg.profiles = [profile];
    model.activeTab = 0;
    assert.match(html, /aria-labelledby="config-tcp-settings-title" x-show="profileUsesTransport\('tcp'\)"/);
    assert.match(html, /x-show="cfg\.profiles\[activeTab\]\.tun\.ip_mode !== 'ipv6'">\s*<label for="config-profile-dns-listen"/);
    assert.match(html, /\+ Add pushed DNS server[\s\S]+x-show="cfg\.profiles\[activeTab\]\.dns\.enabled"/);
    assert.equal(model.profileUsesTransport('tcp'), false);
    assert.equal(model.showsFakeTlsName, true);
    assert.equal(model.showsTlsFragmentation, false);

    profile.bind.transport = 'tcp';
    assert.equal(model.showsRealitySettings, true);
    assert.equal(model.showsTlsFragmentation, true);
    profile.obfuscation.tls.reality_proxy = {enabled:true, real_tls:true, short_ids:['0011223344556677']};
    assert.equal(model.showsRealityHttp2, true);
    assert.equal(model.showsFakeTlsName, false);
    assert.equal(model.showsTlsFragmentation, false);
    profile.obfuscation.mode = 'reality-tls';
    profile.obfuscation.tls.reality_proxy.real_tls = false;
    assert.equal(model.showsRealityHttp2, false);
    assert.equal(model.showsTlsFragmentation, true, 'legacy REALITY still uses fake-TLS');
    profile.obfuscation.mode = 'obfs';
    assert.equal(model.showsRealitySettings, false);
    assert.equal(model.showsFakeTlsName, false);
    assert.equal(model.showsTlsFragmentation, false);

    profile.bind.transport = 'udp';
    model.loaded = true;
    model.revision = 'r1';
    model._original = JSON.stringify(model.cfg);
    model.cfg.logging.level = 'debug';
    let write;
    model.sendConfigWrite = async (url, method, body) => {
      assert.equal(url, 'api/config');
      assert.equal(method, 'PUT');
      write = body;
      return {ok:true, revision:'r2'};
    };
    assert.equal(await model.writeConfig('form'), true);
    assert.deepEqual(JSON.parse(JSON.stringify(write.config.profiles[0])), profile);
  });

  await check('transport status follows running fields, hides off DNS listeners, and keeps common diagnostics', () => {
    const {model, html} = component('transport.html', 'transportHealthPage');
    const profile = {
      name:'vpn', settings_source:'running', endpoint:{transport:'udp'},
      saved_settings:{endpoint:{transport:'tcp'}, dns:{enabled:true}}, pending_restart:true,
      dns:{enabled:false, listen:'10.9.0.1', listen_ipv6:'fd42::1', push_servers:['1.1.1.1']},
      wire:{mode:'fake-tls', tls_fragmentation_applicable:false}, tunnel:{ip_mode:'dual'},
      packet_path:{drops:{kernel:0}, tun:{reader_queue_peak:1}, buffers:[{receive_normalized_bytes:32768}]},
    };
    model.profiles = [profile];
    model.selectedName = profile.name;
    model.workerOk = true;
    for (const [label, visible] of [
      ['QUIC', true], ['Multipath', false], ['TCP send / receive', false], ['UDP send / receive', true],
      ['DNS listen', false], ['DNS listen IPv6', false], ['DNS upstreams', false],
    ]) assert.equal(rowVisible(html, model, label), visible, label);
    assert.equal(model.pushedDnsLabel, '1.1.1.1');
    assert.equal(model.hasReceiveBuffers, true);
    assert.equal(model.hasTunPipeline, true);
    assert.match(html, /x-if="liveTransportDetails && isUdpProfile && selectedProfile.udp_receive_queue"/);
    assert.match(html, /displayAlerts\(selectedProfile\)/);
    assert.match(html, />Packets dropped by server<\/dt>/);

    profile.endpoint.transport = 'tcp';
    assert.equal(rowVisible(html, model, 'TLS record fragmentation'), false, 'the fake-tls name can still use genuine TLS');
    profile.wire = {mode:'reality-tls', tls_fragmentation_applicable:true};
    assert.equal(rowVisible(html, model, 'TLS record fragmentation'), true, 'legacy REALITY uses fake-TLS');
    delete profile.wire.tls_fragmentation_applicable;
    assert.equal(rowVisible(html, model, 'TLS record fragmentation'), false, 'an older worker cannot confirm applicability');
    profile.dns.enabled = true;
    profile.dns.push_servers = [];
    assert.equal(model.pushedDnsLabel, 'Use the profile DNS proxy');
    profile.tunnel.ip_mode = 'ipv6';
    for (const [label, visible] of [
      ['QUIC', false], ['Multipath', true], ['TCP send / receive', true], ['UDP send / receive', false],
      ['DNS listen', false], ['DNS listen IPv6', true], ['DNS upstreams', true],
    ]) assert.equal(rowVisible(html, model, label), visible, label);
    assert.equal(model.liveUdpPacketPath.drops, undefined);
    assert.equal(model.hasTunPipeline, true);
    profile.tunnel.ip_mode = 'ipv4';
    assert.equal(rowVisible(html, model, 'DNS listen'), true);
    assert.equal(rowVisible(html, model, 'DNS listen IPv6'), false);

    profile.settings_source = 'saved';
    profile.endpoint.transport = 'udp';
    assert.equal(model.liveUdpPacketPath.drops, undefined, 'saved settings must not enable live counters');
    assert.equal(model.hasTunPipeline, false);
  });

  await check('outbound diagnostics never infer the transport of a running or historical snapshot from disk', () => {
    const {model, html} = component('client.html', 'clientPage');
    const profile = {connected:true, proto:'tcp', mode:'reality-tls',
      running_wire:{proto:'udp', mode:'fake-tls'}, diagnostics:{stats:{udp_kernel_drops:0}}};
    model.diagProfile = profile;
    assert.equal(model.clientWire(profile).mode, 'fake-tls');
    assert.equal(model.diagnosticProtocolLabel, 'UDP');
    for (const label of ['UDP kernel drops', 'UDP internal drops', 'UDP receive buffer'])
      assert.equal(rowVisible(html, model, label), true, label);
    assert.equal(rowVisible(html, model, 'Multipath'), false);
    profile.proto = 'udp';
    profile.running_wire = {proto:'tcp', mode:'fake-tls'};
    assert.equal(rowVisible(html, model, 'UDP kernel drops'), false);
    assert.equal(rowVisible(html, model, 'Multipath'), true);
    delete profile.running_wire;
    assert.equal(model.diagnosticProtocolLabel, '');
    assert.equal(rowVisible(html, model, 'UDP kernel drops'), false);
    profile.connected = false;
    assert.equal(model.clientWire(profile).proto, 'udp');
    assert.equal(model.diagnosticProtocolLabel, '');
    assert.equal(rowVisible(html, model, 'UDP kernel drops'), false);
    assert.equal(rowVisible(html, model, 'Multipath'), false);
    profile.proto = 'tcp';
    profile.diagnostics.wire_proto = 'udp';
    assert.equal(model.diagnosticProtocolLabel, 'UDP');
    assert.equal(rowVisible(html, model, 'UDP kernel drops'), true);
    assert.equal(rowVisible(html, model, 'Multipath'), false);
    assert.match(html, /Last session snapshot/);
    assert.match(html, /x-show="profileIssue\(diagProfile\)"/);
  });

  await check('outbound UDP forms cannot select TCP-only modes and preserve their other draft fields', () => {
    const {model, html} = component('client.html', 'clientPage');
    assert.match(html, /<option :disabled="form.proto === 'udp'">reality-tls<\/option>/);
    assert.match(html, /<option :disabled="form.proto === 'udp'">plain<\/option>/);
    for (const [mode, expected] of [['plain', 'fake-tls'], ['reality-tls', 'fake-tls'], ['obfs', 'obfs']]) {
      Object.assign(model.form, {proto:'udp', mode, sni:'fixture.example', rsid:'0011223344556677', front:'none'});
      model.onClientTransportChange();
      assert.equal(model.form.mode, expected);
      assert.equal(model.form.sni, 'fixture.example');
      assert.equal(model.form.rsid, '0011223344556677');
      assert.equal(model.form.front, 'none');
    }
  });

  await check('inline remove buttons share the DNS field size and an accessible name', () => {
    for (const [file, count] of [['config.html', 14], ['users.html', 4]]) {
      const html = fs.readFileSync(path.join(templates, file), 'utf8');
      const buttons = [...html.matchAll(/<button\b([^>]*\bbtn-remove-field\b[^>]*)>\s*<span class="qeli-icon qeli-icon-close" aria-hidden="true"><\/span>\s*<\/button>/g)];
      assert.equal(buttons.length, count, file);
      for (const [, attrs] of buttons) {
        assert.match(attrs, /class="[^"\n]*\bbtn-remove-field\b[^"\n]*"/, file);
        assert.match(attrs, /type="button"/, file);
        assert.match(attrs, /aria-label="Remove item"/, file);
      }
    }
    const users = fs.readFileSync(path.join(templates, 'users.html'), 'utf8');
    assert.match(users, /<button type="button" class="schedule-remove"[^>]*:aria-label="qeliTf\('Remove period \{\}',index\+1\)"/);
    const css = fs.readFileSync(path.join(templates, '../assets/app.css'), 'utf8');
    const rule = css.match(/\.btn\.btn-remove-field\{([^}]+)\}/)?.[1];
    assert.ok(rule, 'the served stylesheet must contain the shared button rule');
    assert.match(rule, /(?:^|;)align-self:center(?:;|$)/);
    const fieldRule = css.match(/:root \.dui-btn\.btn-remove-field\{([^}]+)\}/)?.[1];
    assert.ok(fieldRule);
    for (const prop of ['width','min-width','height','min-height'])
      assert.match(fieldRule, new RegExp('(?:^|;)'+prop+':var\\(--qeli-field-height\\)(?:;|$)'));
  });
  await check('editing an account preserves legacy addresses and shows them in the list', async () => {
    let update;
    const {model,html} = component('users.html','usersPage', {
      apiFetch: async (url, opts) => {
        if (url === 'api/users/alice' && opts?.method === 'PUT') update = JSON.parse(opts.body);
        return {ok:true};
      },
    });
    const user = {username:'alice', revision:userRevision, static_ip:'10.8.0.5', static_ipv6:'fd71:e1:1234:1::2'};
    assert.doesNotMatch(html, /user-form-ipv[46]|hasLegacyAddresses/);
    assert.deepEqual(Array.from(model.addressRows(user), row => row.address), [user.static_ip, user.static_ipv6]);
    model.load = async () => {};
    model.openEdit(user);
    model.form.group = 'office';
    await model.save();
    assert.equal(update.group, 'office');
    assert.equal(Object.hasOwn(update, 'static_ip'), false);
    assert.equal(Object.hasOwn(update, 'static_ipv6'), false);
  });
  await check('user editor uses the shared segmented tabs and keeps drafts when switching', () => {
    const {model,html} = component('users.html','usersPage');
    assert.match(html, /class="settings-nav shrink-0">\s*<div class="segmented\b[^"]*" role="group"/);
    for (const [view, label] of [['general','General'],['reservations','IP reservations'],['networks','Networks and routes'],['restrictions','Restrictions']]) {
      assert.match(html, new RegExp('aria-controls="user-editor-' + view + '"[\\s\\S]*?@click="setUserEditorView\\(\\x27' + view + '\\x27\\)">' + label));
    }
    model.openCreate();
    assert.equal(model.userEditorView,'general');
    model.setUserEditorView('networks');
    model.form.allowed_networks.push('192.168.10.0/24');
    model.setUserEditorView('reservations');
    assert.equal(model.userEditorView,'networks','account must exist before editing reservations');
    model.setUserEditorView('general');
    assert.equal(model.form.allowed_networks[0],'192.168.10.0/24');
    model.openEdit({username:'alice', revision:userRevision, client_subnets:['fd42:10::/64']});
    const form = model.form;
    const draft = model.reservationForm;
    model.$refs = {userEditorBody:{scrollTop:900}};
    model.setUserEditorView('reservations');
    assert.equal(model.userEditorView,'reservations');
    assert.equal(model.$refs.userEditorBody.scrollTop,0);
    model.setUserEditorView('networks');
    assert.equal(model.form,form);
    assert.equal(model.reservationForm,draft);
    assert.equal(model.form.client_subnets[0],'fd42:10::/64');
    model.closeModal();
    assert.equal(model.userEditorView,'general');
  });
  await check('editing unrelated fields or weekly rules keeps exact API timestamps', async () => {
    const writes=[];
    const {model}=component('users.html','usersPage',{apiFetch:async(url,opts)=>{
      if(opts?.method==='PUT')writes.push(JSON.parse(opts.body));
      return {ok:true,revision:userRevision};
    }});
    model.load=async()=>{};
    model.scheduleSupported=true;
    for(const [blocked_until,utc_offset_minutes] of [[1800000000,180],[1800000001,180],[1800000059,180],[1800046859,180],[1799982877,-300]]){
      const user={username:'alice',revision:userRevision,
        access_schedule:{mode:'deny',utc_offset_minutes,windows:[],blocked_until,disconnect_active:false}};
      model.openEdit(user);
      model.form.bandwidth_limit=111;
      await model.save();
      assert.equal(Object.hasOwn(writes.at(-1),'access_schedule'),false);
      model.openEdit(user);
      model.form.schedule.mode='deny';model.changeScheduleMode();
      model.setScheduleDays(model.form.schedule.rules[0],'weekend');
      await model.save();
      assert.equal(writes.at(-1).access_schedule.blocked_until,blocked_until);
      model.openEdit(user);
      model.form.schedule.until='';
      await model.save();
      assert.equal(writes.at(-1).access_schedule,null);
    }
    assert.equal(writes.length,15);
  });

  await check('weekly preview merges overnight periods and inverts blocked time without changing the saved rules', async () => {
    const {model}=component('users.html','usersPage');
    model.scheduleSupported=true;
    model.openCreate();
    const draft=model.form.schedule;
    draft.mode='allow';model.changeScheduleMode();
    const night=draft.rules[0];
    Object.assign(night,{days:[7],allDay:false,start:'22:00',end:'06:00'});
    const before=JSON.stringify(draft);
    model.toggleScheduleEditor(night);
    assert.equal(JSON.stringify(draft),before);
    model.copyScheduleRule(night);
    const morning=draft.rules[1];
    assert.notEqual(morning.id,night.id);
    assert.notEqual(morning.days,night.days);
    model.toggleScheduleDay(morning,7);
    model.toggleScheduleDay(morning,1);
    Object.assign(morning,{start:'05:00',end:'09:00'});
    const ranges=day=>Array.from(model.weeklyAvailability[day-1].allowed,part=>[part.start,part.end]);
    assert.deepEqual(ranges(1),[[0,540]]);
    assert.deepEqual(ranges(7),[[1320,1440]]);
    assert.deepEqual(ranges(2),[]);
    draft.mode='deny';
    assert.deepEqual(ranges(1),[[540,1440]]);
    assert.deepEqual(ranges(7),[[0,1320]]);
    assert.deepEqual(ranges(2),[[0,1440]]);
    morning.end='00:00';
    assert.deepEqual(ranges(1),[]);
    assert.equal(model.prepareSchedule().windows[1].end_minute,1440);
    morning.end=morning.start;
    model.toggleScheduleEditor(morning);
    assert.equal(model.weeklyAvailability.length,0);
    assert.equal(model.prepareSchedule(),undefined);
    assert.equal(model.scheduleEditorId,morning.id);
    model.removeScheduleRule(1);
    draft.until='2027-01-02T10:00';draft.end='2027-01-10T18:00';
    draft.pause=true;
    model.clearScheduleDates();
    assert.equal(draft.until+draft.end,'');
    assert.equal(draft.pause,true);
    assert.equal(draft.rules.length,1);
  });

  await check('access windows survive tab switches and serialize in the selected offset', async () => {
    const writes=[];
    const {model}=component('users.html','usersPage',{apiFetch:async(url,opts)=>{
      if(opts?.method==='PUT'||opts?.method==='POST')writes.push(JSON.parse(opts.body));
      return {ok:true,revision:userRevision};
    }});
    model.load=async()=>{};
    model.scheduleSupported=true;
    model.openCreate();
    model.form.username='alice';model.form.plainPassword='fixture-only';
    model.setUserEditorView('restrictions');
    const draft=model.form.schedule;
    draft.mode='deny';model.changeScheduleMode();
    await model.create();
    assert.equal(writes.length,0,'empty weekday set must not be sent');
    const rule=draft.rules[0];
    model.setScheduleDays(rule,'weekend');
    rule.allDay=false;rule.start='22:00';rule.end='06:00';
    draft.offset=345;draft.until='2027-01-02T10:00';draft.disconnect=true;
    model.setUserEditorView('general');await model.create();
    const schedule=writes[0].access_schedule;
    assert.deepEqual(schedule.windows,[{days:[6,7],start_minute:1320,end_minute:360}]);
    assert.equal(schedule.blocked_until,Date.UTC(2027,0,2,4,15)/1000);
    assert.equal(schedule.disconnect_active,true);
    model.openEdit({username:'alice',revision:userRevision,access_schedule:schedule});
    assert.equal(model.form.schedule.until,'2027-01-02T10:00');
    assert.equal(model.form.schedule.rules[0].end,'06:00');
    model.form.schedule.mode='off';model.form.schedule.until='';await model.save();
    assert.equal(writes[1].access_schedule,null);
    model.scheduleSupported=false;model.openEdit({username:'alice',revision:userRevision});
    model.form.schedule.mode='allow';model.changeScheduleMode();await model.save();
    assert.equal(writes.length,2,'old servers must not silently accept unsupported schedules');
  });
  await check('date bounds and a one-time block round-trip and reject invalid ranges',()=>{
    const {model}=component('users.html','usersPage');
    model.scheduleSupported=true;model.accessPeriodsSupported=true;
    model.openEdit({username:'alice',revision:userRevision});
    const draft=model.form.schedule;
    Object.assign(draft,{offset:180,until:'2027-01-01T10:00',end:'2027-01-31T22:00',
      pause:true,pauseFrom:'2027-01-05T12:00',pauseUntil:'2027-01-06T09:00'});
    const policy=model.prepareSchedule();
    assert.equal(policy.blocked_until,Date.UTC(2027,0,1,7)/1000);
    assert.equal(policy.allowed_until,Date.UTC(2027,0,31,19)/1000);
    assert.equal(policy.pause_from,Date.UTC(2027,0,5,9)/1000);
    assert.equal(policy.pause_until,Date.UTC(2027,0,6,6)/1000);
    assert.equal(policy.windows.length,0);
    const read=model.scheduleDraft(policy);
    for(const key of ['until','end','pauseFrom','pauseUntil'])assert.equal(read[key],draft[key]);
    draft.end=draft.until;assert.equal(model.prepareSchedule(),undefined);
    draft.end='';draft.pauseUntil='';assert.equal(model.prepareSchedule(),undefined);
    draft.pauseUntil=draft.pauseFrom;assert.equal(model.prepareSchedule(),undefined);
    model.removeSchedulePause();assert.equal(model.prepareSchedule().pause_from,undefined);
    draft.until='';draft.end='2027-01-31T22:00';assert.equal(model.prepareSchedule().allowed_until,policy.allowed_until);
    model.accessPeriodsSupported=false;assert.equal(model.prepareSchedule(),undefined);
    draft.end='';assert.equal(model.prepareSchedule(),null);
  });
  await check('user IP reservations share profile data and save separately with both revisions', async () => {
    const snapshot = {ok:true, revision:'config-a', config:{profiles:[
      {name:'reality',enabled:true,tun:{ip_mode:'dual'},pool:{cidr:'10.9.0.0/24',static_reservations:{alice:'10.9.0.5'},ipv6:{cidr:'fd42:1::/64'}}},
      {name:'quic',enabled:true,tun:{ip_mode:'ipv4'},pool:{cidr:'10.9.7.0/24',static_reservations:{alice:'10.9.7.5'}}},
      {name:'other',enabled:true,tun:{ip_mode:'ipv4'},pool:{cidr:'10.9.9.0/24'}},
    ]}};
    const writes = [];
    const {model,html,events} = component('users.html','usersPage',{apiFetch:async (url, opts) => {
      if (url === 'api/config') return snapshot;
      if (url.endsWith('peer-policy')) return {ok:false};
      assert.equal(url,'api/users/alice/ip-reservations');
      assert.equal(opts.method,'PUT');
      writes.push(JSON.parse(opts.body));
      return {ok:true, revision:writes.length === 1 ? 'config-b' : 'config-c',
        applied:true, changed:true, requires_restart:false};
    }});
    assert.match(html,/IP reservations by profile/);
    assert.match(html,/Networks and routes/);
    await model.loadProfiles();
    model.openEdit({username:'alice', revision:userRevision, profiles:['reality'], allowed_networks:['192.168.10.0/24']});
    const [dual, denied] = model.reservationForm.rows;
    assert.equal(model.reservationForm.rows.length,2);
    assert.equal(denied.editable,false);
    dual.ipv4 = '';
    dual.ipv6 = ' fd42:1::10 ';
    denied.ipv4 = '10.9.7.8';
    await model.save();
    assert.equal(writes.length,0,'account save must not silently save or discard reservations');
    await model.saveReservations();
    assert.deepEqual(writes[0],{
      expected_revision:'config-a', expected_user_revision:userRevision,
      edits:[
        {profile:'reality',family:'ipv4',address:null},
        {profile:'reality',family:'ipv6',address:'fd42:1::10'},
      ],
    });
    assert.equal(model.reservationForm.revision,'config-b');
    assert.equal(model.modalSaving,false);
    assert.equal(events.at(-1)[0], 'notify');
    assert.equal(events.at(-1)[1].type, 'success');
    assert.match(events.at(-1)[1].msg,/saved.*next connection/i);
    assert.equal(model.reservationEdits().length,0);
    assert.equal(model.form.allowed_networks[0],'192.168.10.0/24');
    dual.ipv6 = 'fd42:1::11';
    await model.saveReservations();
    assert.deepEqual(writes[1],{expected_revision:'config-b',expected_user_revision:userRevision,
      edits:[{profile:'reality',family:'ipv6',address:'fd42:1::11'}]});
    assert.equal(model.reservationForm.revision,'config-c');
  });
  await check('staged address saves keep the revision and explain their pending restart', async () => {
    for (const applied of [false,true]) {
      const {model,events} = component('users.html','usersPage',{
        apiFetch:async (_, options) => options?.method === 'PUT'
          ? {ok:true,revision:'new',applied,requires_restart:true,changed:true}
          : {ok:false},
      });
      model.reservationConfig = {revision:'old',profiles:[{name:'office',pool:{cidr:'10.0.0.0/24'}}]};
      model.openEdit({username:'alice',revision:userRevision});
      model.reservationForm.rows[0].ipv4 = '10.0.0.3';
      await model.saveReservations();
      assert.equal(model.reservationForm.revision,'new');
      assert.equal(model.reservationEdits().length,0);
      assert.match(model.reservationForm.message,/restart/i);
      assert.equal(events.at(-1)[1].type,'warn');
    }
  });
  await check('an unconfirmed address save keeps its draft and requires a fresh revision', async () => {
    let writes = 0;
    const deadline = new AbortController();
    const {model,events} = component('users.html','usersPage',{
      AbortSignal:{timeout:() => deadline.signal},
      apiFetch:async (url, opts) => {
        if (opts?.method !== 'PUT') return {ok:false};
        assert.equal(opts.signal, deadline.signal);
        writes++;
        deadline.abort();
        return {ok:false,error:'Network error'};
      },
    });
    model.reservationConfig = {revision:'old',profiles:[{name:'office',pool:{cidr:'10.0.0.0/24'}}]};
    model.openEdit({username:'alice',revision:userRevision});
    model.reservationForm.rows[0].ipv4 = '10.0.0.3';
    await model.saveReservations();
    assert.equal(model.modalSaving,false);
    assert.equal(model.reservationForm.rows[0].ipv4,'10.0.0.3');
    assert.match(model.reservationForm.error,/not confirmed.*reload/i);
    assert.equal(events.at(-1)[1].type,'error');
    await model.saveReservations();
    assert.equal(writes,1);
  });
  await check('reservation reload refreshes both revisions and permissions without rebasing account drafts', async () => {
    const profiles = ['old','new'].map(name => ({name,pool:{cidr:'10.9.0.0/24'}}));
    const writes = [];
    let account = {username:'alice', revision:'user-new', profiles:['new']};
    const {model} = component('users.html','usersPage',{apiFetch:async (url, opts) => {
      if (url === 'api/config') return {ok:true,revision:'config-new',config:{profiles}};
      if (url === 'api/users') return {ok:true,users:account ? [account] : []};
      if (url.endsWith('peer-policy')) return {ok:false};
      const body = JSON.parse(opts.body);
      writes.push(body);
      if (body.expected_user_revision !== account.revision) return {ok:false,error:'stale account'};
      return {ok:true,revision:'config-saved',requires_restart:true};
    }});
    model.reservationConfig = {revision:'config-old',profiles};
    model.openEdit({username:'alice',revision:'user-old',profiles:['old'],allowed_networks:['192.168.0.0/24']});
    model.form.allowed_networks[0] = '192.168.2.0/24';
    const generalDraft = model.form;
    model.reservationForm.rows[0].ipv4 = '10.9.0.9';
    await model.saveReservations();
    assert.equal(model.reservationForm.error,'stale account');
    await model.reloadReservations();
    assert.equal(model.reservationForm.revision,'config-new');
    assert.equal(model.reservationForm.userRevision,'user-new');
    assert.deepEqual(Array.from(model.reservationForm.rows, row => row.profile), ['new']);
    assert.equal(model.form,generalDraft);
    assert.equal(model.form.revision,'user-old');
    assert.equal(model.form.allowed_networks[0],'192.168.2.0/24');
    assert.deepEqual(Array.from(model.form.profiles),['old']);
    model.reservationForm.rows[0].ipv4 = '10.9.0.10';
    await model.saveReservations();
    assert.equal(writes.length,2);
    assert.deepEqual(writes.at(-1),{expected_revision:'config-new',expected_user_revision:'user-new',
      edits:[{profile:'new',family:'ipv4',address:'10.9.0.10'}]});
    account = null;
    await model.reloadReservations();
    assert.equal(model.reservationForm.userRevision,'');
    assert.match(model.reservationForm.error,/changed or was removed/);
  });
  await check('profile form groups IPv4 and IPv6 by login without overwriting another owner', () => {
    const {model} = component('config.html','configPage');
    model.cfg = {profiles:[{name:'reality',tun:{ip_mode:'dual'},pool:{
      static_reservations:{alice:'10.9.0.10'},
      ipv6:{static_reservations:{alice:'fd42:1::10',bob:'fd42:1::11'}},
    }}]};
    assert.deepEqual(Array.from(model.reservationUsers(0)), ['alice','bob']);
    assert.equal(model.renameProfileReservation(0,'alice','bob'),false);
    assert.equal(model.renameProfileReservation(0,'alice','router'),true);
    assert.equal(model.reservationValue(0,'ipv4','router'),'10.9.0.10');
    assert.equal(model.reservationValue(0,'ipv6','router'),'fd42:1::10');
    model.setProfileReservation(0,'ipv4','router','');
    assert.equal(model.reservationValue(0,'ipv4','router'),'');
    assert.equal(model.reservationValue(0,'ipv6','router'),'fd42:1::10');
    model.removeProfileReservation(0,'router');
    assert.deepEqual(Array.from(model.reservationUsers(0)), ['bob']);
    model.openReservationDraft(0);
    Object.assign(model.reservationDraft,{user:'edge',ipv4:'10.9.0.41',ipv6:'fd42:1::41'});
    model.commitReservationDraft(0);
    assert.equal(model.reservationValue(0,'ipv4','edge'),'10.9.0.41');
    assert.equal(model.reservationValue(0,'ipv6','edge'),'fd42:1::41');
  });
  await check('reservation draft follows the profile through rename and is cleared by confirmed deletion', async () => {
    let description, accept = false;
    const {model} = component('config.html','configPage',{qeliConfirm:async (_title,message) => {
      description = message();
      return accept;
    }});
    model.cfg = {profiles:[{name:'a',tun:{ip_mode:'dual'},pool:{}},{name:'b',tun:{ip_mode:'ipv4'},pool:{}}]};
    model.openReservationDraft(0);
    Object.assign(model.reservationDraft,{user:'alice',ipv4:'10.9.0.5',ipv6:'fd42:1::5'});
    model.cfg.profiles[0].name = 'new-a';
    assert.equal(model.isReservationDraftFor(0),true);
    assert.equal(model.isReservationDraftFor(1),false);
    model.commitReservationDraft(1);
    assert.equal(model.hasReservationDraft(),true);
    assert.equal(await model.removeProfile(0),false);
    assert.match(description,/Discard unsaved reservation changes/);
    assert.equal(model.isReservationDraftFor(0),true);
    model.commitReservationDraft(0);
    assert.equal(model.reservationValue(0,'ipv4','alice'),'10.9.0.5');
    assert.equal(model.reservationValue(0,'ipv6','alice'),'fd42:1::5');
    assert.equal(model.hasReservationDraft(),false);
    model.openReservationDraft(0);
    model.reservationDraft.user = 'bob';
    accept = true;
    assert.equal(await model.removeProfile(0),true);
    assert.equal(model.hasReservationDraft(),false);
    assert.equal(model.isReservationDraftFor(0),false);
  });
  await check('transport status distinguishes loading, stale and unavailable snapshots', async () => {
    let response = {ok:true, worker_ok:true, generated_at_ms:1796745600000, profiles:[
      {name:'idle',status:'ready',listeners_ready:true,alerts:[],direct_pairs:0},
      {name:'paused',status:'disabled',alerts:[{severity:'warning',message:'old'}]},
      {name:'busy',status:'active',listeners_ready:true,direct_pairs:2,alerts:[{severity:'warning',message:'drop'}],
        endpoint:{address:'2001:db8::11',port:443,transport:'udp'}},
    ], summary:{sessions:2,dropped:42}};
    const {model} = component('transport.html','transportHealthPage',{apiFetch:async()=>response});
    assert(!model.loaded);
    assert.equal(model.snapshotTime(),'');
    assert.equal(model.metric(0),'—');
    await model.refresh();
    assert(model.loaded && model.workerOk);
    assert.equal(model.snapshotTime(),new Date(response.generated_at_ms).toISOString());
    const lastUpdate = model.snapshotTime();
    assert.equal(model.statusLabel('ready'),'No active sessions');
    assert.equal(model.visibleProfiles[0].name,'busy');
    assert.equal(model.metric(model.profiles.find(p=>p.name==='busy').direct_pairs),'2');
    assert.equal(model.metric(model.profiles.find(p=>p.name==='idle').direct_pairs),'0');
    assert.equal(model.metric(model.profiles.find(p=>p.name==='paused').direct_pairs),'—');
    assert.equal(model.endpoint(model.visibleProfiles[0]),'[2001:db8::11]:443');
    model.statusFilter='attention';
    assert.equal(model.visibleProfiles.length,1);
    response={ok:true,profiles:{}};
    await model.refresh();
    assert(model.error);
    assert.equal(model.loadErrorLabel(),'Showing the last successful snapshot');
    assert.equal(model.snapshotTime(),lastUpdate);
    assert.equal(model.visibleProfiles[0].name,'busy');
    response={ok:true,worker_ok:true,session_totals_available:false,profiles:[
      {name:'vpn',status:'ready',listeners_ready:true,alerts:[],sessions:0,direct_pairs:2}
    ],summary:{sessions:0,dropped:0}};
    await model.refresh();
    assert(model.workerOk && !model.sessionTotalsAvailable);
    assert.equal(model.sessionMetric(model.profiles[0].sessions),'—');
    assert.equal(model.metric(model.profiles[0].direct_pairs),'2');
    assert.equal(model.statusLabel(model.profileState(model.profiles[0])),'Session totals unavailable');
    model.statusFilter='ready';
    assert.equal(model.visibleProfiles.length,0);
    model.statusFilter='session_totals_unavailable';
    assert.equal(model.visibleProfiles.length,1);
    response={ok:true,worker_ok:false,profiles:[],summary:{sessions:0,dropped:0}};
    await model.refresh();
    assert(model.loaded && !model.workerOk && !model.error);
    assert.equal(model.metric(0),'—');
    assert.equal(model.queueWait({delivered_packets:0,wait_p95_upper_us:0}),'—');
    assert.equal(model.queueWait({delivered_packets:2,wait_p95_upper_us:2500}),'≤ 2.5 ms');
  });
  await check('transport attention expires with recent drops and keeps critical errors', async () => {
    const recentAlert = {severity:'warning', code:'recent_session_drops', message:'3 drops in the last 60 s'};
    const critical = {severity:'critical', message:'Worker unavailable'};
    const bufferNote = {severity:'info', message:'Using the OS default receive buffer'};
    const profile = {name:'udp-quic', status:'active', dropped:81, dropped_last_60s:3, alerts:[recentAlert, bufferNote]};
    const broken = {name:'broken', status:'unavailable', alerts:[recentAlert, critical]};
    let response = {ok:true, worker_ok:true, profiles:[profile, broken], summary:{dropped:81, dropped_last_60s:3}};
    const {model, html} = component('transport.html','transportHealthPage',{apiFetch:async()=>response});
    const lossCard = () => model.summaryCards.find(card => card.label === 'Packets dropped by server in the last 60 s');
    const attention = () => model.summaryCards.find(card => card.label === 'Profiles needing attention').value;
    await model.refresh();
    model.statusFilter = 'attention';
    assert.deepEqual(Array.from(model.visibleProfiles, p => p.name), ['broken', 'udp-quic']);
    assert.equal(attention(), '2');
    assert.equal(lossCard().value, '3');
    assert.equal(lossCard().highlight, true);
    assert.equal(model.priorityAlert(broken), critical);
    assert.equal(model.attentionAlerts(profile).length, 1);
    assert.match(html, /sessionMetric\(selectedProfile\.dropped\)/);
    model.selectedName = profile.name;

    response = {...response, profiles:[
      {...profile, dropped_last_60s:0, alerts:[bufferNote]}, {...broken, alerts:[critical]},
    ], summary:{dropped:81, dropped_last_60s:0}};
    await model.refresh();
    assert.deepEqual(Array.from(model.visibleProfiles, p => p.name), ['broken']);
    assert.equal(attention(), '1');
    assert.equal(lossCard().value, '0');
    assert.equal(lossCard().highlight, false);
    assert.equal(model.sessionMetric(model.selectedProfile.dropped), '81');
    assert.deepEqual(Array.from(model.displayAlerts(model.selectedProfile)), [bufferNote]);

    response = {...response, session_totals_available:false, profiles:[profile, broken],
      summary:{dropped_last_60s:3}};
    await model.refresh();
    assert.equal(lossCard().value, '3');
    response = {ok:false, error:'unavailable'};
    await model.refresh();
    assert.equal(lossCard().value, '—');
    assert.deepEqual(Array.from(model.visibleProfiles, p => p.name), ['broken']);
    assert.equal(model.priorityAlert(broken), critical);
    assert.deepEqual(Array.from(model.displayAlerts(profile)), [bufferNote]);

    response = {ok:true, worker_ok:true, profiles:[{...profile, alerts:[]}], summary:{dropped:81}};
    await model.refresh();
    assert.equal(lossCard().value, '—');
    assert.equal(model.visibleProfiles.length, 0);
  });
  await check('transport clears sampled drops on expiry or polling pause without hiding an unready profile', async () => {
    let now = 100000, id = 0;
    const timers = new Map(), listeners = new Map();
    const recent = {severity:'warning',code:'recent_session_drops',message:'old drops'};
    const critical = {severity:'critical',message:"This profile's listeners are not ready. Check the server log."};
    const response = {ok:true,worker_ok:true, profiles:[
      {name:'up',status:'active',listeners_ready:true,alerts:[recent]},
      {name:'down',status:'unavailable',listeners_ready:false,alerts:[critical]},
    ],summary:{dropped_last_60s:81}};
    const {model,context,html} = component('transport.html','transportHealthPage',{
      apiFetch:async()=>response, Date:{now:()=>now},
      setTimeout(fn,delay){timers.set(++id,{fn,delay}); return id;},
      clearTimeout(timer){timers.delete(timer);},
      CustomEvent:function(type, options) {this.type=type; this.detail=options.detail;},
      window:{dispatchEvent(event){listeners.get(event.type)?.(event);}},
    });
    const names = () => Array.from(model.visibleProfiles,p=>p.name);
    const value = () => model.summaryCards.at(-1).value;
    assert.match(html, /@qeli-polling-change.window="transportPollingChanged\(\$event.detail.paused\)"/);
    listeners.set('qeli-polling-change',event=>model.transportPollingChanged(event.detail.paused));
    model.statusFilter = 'attention';
    await model.refresh();
    assert.deepEqual(names(),['down','up']);
    assert.equal(value(),'81');
    const expiry = timers.get(model.recentExpiryTimer);
    assert.equal(expiry.delay,60000);
    now += 60000;
    expiry.fn();
    assert.deepEqual(names(),['down']);
    assert.equal(value(),'—');
    await model.refresh();
    assert.equal(value(),'81');
    context.qeliPausePolling();
    assert.deepEqual(names(),['down']);
    assert.equal(value(),'—');
    assert.equal(alpineRuntime ? alpineRuntime.raw(model.priorityAlert(model.profiles[1])) : model.priorityAlert(model.profiles[1]),critical);
    await model.refresh(); // Manual refresh still works while the poll is paused.
    assert.equal(value(),'81');
    model.destroy();
    assert.equal(timers.size,0);
  });
  await check('direct-peer refusals identify the pair and translate LAN pacing', () => {
    const {model, html} = component('transport.html', 'transportHealthPage', {
      qeliT: key => ({
        'Waiting for LAN invitation slot': 'Ожидание очереди согласования LAN',
        sec: 'с',
      }[key] || key),
    });
    const entry = {
      endpoints: [{user: 'office-a', vpn_address: '10.77.0.2'}, {user: 'office-b', vpn_address: '10.77.0.3'}],
      reason: 'lan_proposal_pacing',
      age_secs: 3,
    };
    assert.match(html, /peerRejectionPair\(entry\)/);
    assert.equal(model.peerRejectionPair(entry),
      'office-a (10.77.0.2) ↔ office-b (10.77.0.3) · Ожидание очереди согласования LAN · 3 с');
  });
  await check('direct-peer path badges keep stale, unsupported and server reports neutral', () => {
    const {model} = component('transport.html','transportHealthPage');
    const endpoint = {telemetry_supported:true,report:{path:'udp',reason:'udp_verified'}};
    assert.equal(model.peerReportClass(endpoint),'badge-udp');
    assert.equal(model.peerReportClass({...endpoint,report:{path:'tcp'}}),'badge-tcp');
    for (const value of [
      {...endpoint,report:{path:'server'}},
      {...endpoint,report:{path:'udp',stale:true}},
      {...endpoint,report:null},
      {...endpoint,telemetry_supported:false},
    ]) assert.equal(model.peerReportClass(value),'badge-off');
    assert.match(model.reportLabel({...endpoint,report:{path:'udp',stale:true}}),/Stale report/);
    assert.equal(model.reportLabel({...endpoint,report:null}),'Waiting for client report');
    assert.equal(model.reportLabel({...endpoint,telemetry_supported:false}),'Client telemetry unavailable');
  });
  await check('direct-peer cipher is shared per pair and preserves transport and report freshness', () => {
    const {model} = component('transport.html','transportHealthPage');
    model.language = 'en';
    const endpoint = report => ({telemetry_supported:true, report});
    const udp = {udp_cipher:'chacha20_poly1305'};
    const pair = {endpoints:[endpoint({...udp}), endpoint({...udp})]};
    assert.equal(model.pairCipherLabel(pair),'ChaCha20-Poly1305');
    pair.endpoints[1].report.tcp_cipher='aes_256_gcm';
    assert.equal(model.pairCipherLabel(pair),'UDP · ChaCha20-Poly1305 / TCP · AES-256-GCM');
    pair.endpoints[1].report.udp_cipher='aes_128_gcm';
    assert.equal(model.pairCipherLabel(pair),'Cipher reports differ');
    pair.endpoints[1].report.stale=true;
    assert.equal(model.pairCipherLabel(pair),'ChaCha20-Poly1305');
    pair.endpoints[1].report.stale=false;
    pair.endpoints[1].telemetry_supported=false;
    assert.equal(model.pairCipherLabel(pair),'ChaCha20-Poly1305');
    pair.endpoints[0].report=null;
    assert.equal(model.pairCipherLabel(pair),'No data');
    pair.endpoints=[endpoint({udp_cipher:'aes_128_gcm',tcp_cipher:'aes_128_gcm'})];
    assert.equal(model.pairCipherLabel(pair),'AES-128-GCM');
    pair.endpoints=[endpoint({udp_cipher:'auto'})];
    assert.equal(model.pairCipherLabel(pair),'No data');
  });
  await check('direct peers show per-direction time only for fresh direct reports', () => {
    const {model, html} = component('transport.html', 'transportHealthPage');
    assert(html.includes('<span>Direct path since</span>'));
    const report = {path:'udp', stale:false, direct_since_unix_secs:1736179500};
    const iso = new Date(report.direct_since_unix_secs * 1000).toISOString();
    assert.equal(model.peerDirectSince({report}).toISOString(), iso);
    assert.equal(model.peerDirectSince({report:{...report, path:'tcp'}}).toISOString(), iso);
    assert.equal(model.peerDirectSince({report:{...report, path:'server'}}), null);
    assert.equal(model.peerDirectSince({report:{...report, stale:true}}), null);
    assert.equal(model.peerDirectSince({report:{path:'udp'}}), null);
    assert.equal(model.peerDirectSince({report:{...report, direct_since_unix_secs:1e15}}), null);
    assert.equal(model.peerDirectSince({report:null}), null);
  });
  await check('IPv4 route wizard accepts dual-stack gateways and excludes IPv6-only gateways', async () => {
    const {model} = component('transport.html', 'transportHealthPage', {
      apiFetch: async () => ({ok:true, users:[
        {username:'ipv6-only', enabled:true, profiles:['main'], client_subnets:['2001:db8:1::/64']},
        {username:'dual', enabled:true, profiles:['main'], client_subnets:['2001:db8:2::/64','192.0.2.0/24']},
        {username:'ipv4', enabled:true, profiles:['main'], client_subnets:['198.51.100.0/24']},
      ]}),
    });
    model.selectedName = 'main';
    await model.openOfficeRoutes();
    assert.deepEqual(Array.from(model.officeAccounts, account => account.username), ['dual','ipv4']);
  });
  await check('50 direct peer pairs use three pages and filtering returns to the first', async () => {
    let calls = 0;
    const pairs = Array.from({length:50}, (_, index) => ({id:index}));
    const {model, html} = component('transport.html', 'transportHealthPage', {
      URLSearchParams,
      apiFetch: async url => {
        calls++;
        const query = new URLSearchParams(url.split('?')[1]);
        const offset = Number(query.get('offset'));
        const matching = query.get('path') === 'udp' ? pairs.slice(0, 2) : pairs;
        return {ok:true, status:{offset, page_size:24, total:matching.length,
          pairs:matching.slice(offset, offset + 24), paused:[]}};
      },
    });
    model.selectedName = 'udp-quic';
    model.workerOk = true;
    const pager = html.indexOf('aria-label="Direct peer pages"');
    assert(pager > html.indexOf('pair in peers.pairs'), 'direct peer navigation follows the list');
    await model.selectPeers();
    assert.equal(model.peerPageRange(), 'Showing 1–24 of 50 pairs');
    await model.peerPage(1);
    assert.equal(model.peerPageRange(), 'Showing 25–48 of 50 pairs');
    await model.peerPage(1);
    assert.equal(model.peerPageRange(), 'Showing 49–50 of 50 pairs');
    assert.deepEqual(model.peers.pairs.map(pair => pair.id), [48, 49]);
    await model.peerPage(1);
    assert.equal(calls, 3);
    model.peerPath = 'udp';
    await model.filterPeers();
    assert.equal(model.peerPageRange(), 'Showing 1–2 of 2 pairs');
  });
  await check('direct cipher editing sends every supported value and preserves it when routing is disabled', async () => {
    const submitted = [];
    const {model, html} = component('config.html', 'configPage', {
      apiFetch: async (url, options) => {
        assert.equal(url, 'api/config');
        assert.equal(options.method, 'PUT');
        submitted.push(JSON.parse(options.body));
        return {ok:true, revision:'saved'};
      },
    });
    const control = html.match(/<select[^>]+x-model="cfg\.profiles\[activeTab\]\.routing\.peer_direct_cipher"[\s\S]*?<\/select>/);
    assert(control);
    const values = [...control[0].matchAll(/<option value="([^"]+)"/g)].map(entry => entry[1]);
    assert.deepEqual(values, ['auto', 'aes_128_gcm', 'aes_256_gcm', 'chacha20_poly1305']);
    const profile = {
      routing: {client_to_client:true, peer_direct:true, peer_direct_cipher:'auto'},
      tun: {device_type:'tun'},
    };
    model.cfg = {profiles:[profile]};
    model._original = JSON.stringify(model.cfg);
    model.loaded = true;
    model.view = 'form';
    model.revision = 'initial';
    for (const cipher of [...values.slice(1), 'auto']) {
      profile.routing.peer_direct_cipher = cipher;
      model.markDirty();
      assert(await model.save(), cipher);
      assert.equal(submitted.at(-1).config.profiles[0].routing.peer_direct_cipher, cipher);
    }
    profile.routing.peer_direct_cipher = 'aes_256_gcm';
    profile.routing.client_to_client = false;
    model.onPeerRoutingChange(0);
    assert.equal(profile.routing.peer_direct, false);
    assert.equal(profile.routing.peer_direct_cipher, 'aes_256_gcm');
  });
  await check('configuration navigation shares one wrapping row without changing config or dirty state', async () => {
    const {model,html}=component('config.html','configPage');
    const navigation=html.split('<!-- ── GLOBAL TAB ── -->')[0];
    assert(navigation.includes('config-profile-nav-title">Settings</span>'));
    assert(navigation.includes('General settings</span>'));
    assert(navigation.includes('role="group" aria-label="Configuration sections"'));
    assert(!navigation.includes('config-profile-list'));
    assert(!navigation.includes('config-profile-nav-count'));
    const common=navigation.match(/<button[^>]*class="config-profile-tab config-profile-global\b[^"]*"[\s\S]*?<\/button>/)[0];
    const profile=navigation.match(/<button[^>]*class="config-profile-tab\b(?! config-profile-global\b)[^"]*"[\s\S]*?<\/button>/)[0];
    const expression=(markup,attribute)=>markup.match(new RegExp(attribute+'="([^"]+)"'))[1];
    for (const dirty of [false,true]) {
      model.dirty=dirty;
      model.cfg={profiles:[{name:'reality-tls',bind:{transport:'tcp'}},{name:'fake-tls',bind:{transport:'tcp'}},{name:'udp-quic',bind:{transport:'udp'},enabled:false}]};
      const before=JSON.stringify(model.cfg);
      for (let i=0;i<model.cfg.profiles.length;i++) {
        const scope=vm.createContext({...model,i});
        // Alpine binds methods to the component scope; a bare VM global call
        // must explicitly emulate that binding for the persisted profile tab.
        scope.selectProfileTab=tab=>model.selectProfileTab.call(scope,tab);
        new vm.Script(expression(profile,'@click')).runInContext(scope);
        assert.equal(scope.activeTab,i);
        assert.equal(scope.preferredProfile,model.cfg.profiles[i].name);
        assert.equal(new vm.Script(expression(profile,':aria-pressed')).runInContext(scope),true);
        assert.equal(new vm.Script(expression(common,':aria-pressed')).runInContext(scope),false);
        new vm.Script(expression(common,'@click')).runInContext(scope);
        assert.equal(scope.activeTab,'__global');
        assert.equal(scope.preferredProfile,'');
        assert.equal(new vm.Script(expression(common,':aria-pressed')).runInContext(scope),true);
        assert.equal(scope.dirty,dirty);
        assert.equal(JSON.stringify(scope.cfg),before);
      }
    }
    const separator=navigation.match(/<span class="config-profile-separator"[\s\S]*?<\/span>/)[0];
    const visible=expression(separator,'x-show');
    for(const profiles of [[],[{}],null]) {
      assert.equal(new vm.Script(visible).runInNewContext({cfg:{profiles}}),(profiles||[]).length>0);
    }
    const css=fs.readFileSync(path.join(templates,'../../../web-assets/input.css'),'utf8');
    assert.match(css,/\.config-profile-nav-body\{[^}]*display:flex;[^}]*flex-wrap:wrap;/);
    assert.match(css,/@media \(max-width:639px\)\{[^}]*\}[\s\S]*?\.config-profile-separator\{ display:none; \}/);
    assert.match(css,/\.config-profile-tab:focus-visible/);
    assert(!/\.config-profile-global\s*\{[^}]*margin-bottom/.test(css));
    const built=fs.readFileSync(path.join(templates,'../assets/app.css'),'utf8');
    assert(built.includes('.config-profile-separator'));
    const dictionary=fs.readFileSync(path.join(templates,'../assets/i18n.js'),'utf8');
    const context={window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem(){return 'ru';}}};
    vm.createContext(context);new vm.Script(dictionary).runInContext(context);
    assert.equal(context.window.qeliT('Settings'),'Настройки');
    assert.equal(context.window.qeliT('General settings'),'Общие настройки');
    assert.equal(context.window.qeliT('Configuration sections'),'Разделы конфигурации');
  });
  await check('Recordizer defaults to opportunistic and preserves explicit timed plus rollback delays', async () => {
    const {model,html}=component('config.html','configPage');
    const cfg={profiles:[{obfuscation:{recordizer:{policy:'required',batch:{mode:'opportunistic',delay_min_ms:3,delay_max_ms:11}}}},{}]};
    model.normalizeProfiles(cfg);
    const batch=cfg.profiles[0].obfuscation.recordizer.batch;
    assert.equal(batch.mode,'opportunistic');
    assert.equal(batch.delay_min_ms,3);
    assert.equal(batch.delay_max_ms,11);
    assert.equal(cfg.profiles[1].obfuscation.recordizer.batch.mode,'opportunistic');
    batch.mode='timed';
    model.normalizeProfiles(cfg);
    assert.equal(batch.delay_min_ms,3);
    assert.equal(batch.delay_max_ms,11);
    assert(html.includes('x-model="cfg.profiles[activeTab].obfuscation.recordizer.batch.mode"'));
    assert.equal((html.match(/:disabled="cfg\.profiles\[activeTab\]\.obfuscation\.recordizer\.batch\.mode === 'opportunistic'"/g)||[]).length,2);
  });
  await check('adaptive UDP record sizing keeps independent manual drafts outside the server config', () => {
    const {model}=component('config.html','configPage');
    model.cfg.profiles=['udp','udp','tcp'].map(transport=>({bind:{transport}}));
    model.normalizeProfiles();
    const records=model.cfg.profiles.map(p=>p.obfuscation.recordizer.record);
    const initial=JSON.stringify(model.cfg);
    for (const [index,value] of [[0,0],[1,1]]) {
      model.selectProfileTab(index);
      assert(model.automaticFullProbability());
      model.toggleFullProbability();
      assert(model.dirty && !model.automaticFullProbability());
      assert.equal(records[index].full_probability,0.72);
      records[index].full_probability=value;
      model.toggleFullProbability();
      assert(model.automaticFullProbability());
      assert.equal(JSON.stringify(model.cfg),initial,'draft must never be serialized');
    }
    for (const index of [1,0]) {
      model.selectProfileTab(index);
      model.toggleFullProbability();
      assert.equal(records[index].full_probability_auto,false);
      assert.equal(records[index].full_probability,index);
    }
    model.selectProfileTab(2);
    model.dirty=false;
    assert(!model.automaticFullProbability());
    model.toggleFullProbability();
    assert(!model.dirty);
    assert.equal(records[2].full_probability_auto,true,'TCP does not change a saved UDP preference');
  });
  await check('Recordizer explains inactive adaptation and does not change other settings', () => {
    const {model}=component('config.html','configPage');
    model.cfg.profiles=[{bind:{transport:'udp'}}];
    model.normalizeProfiles();
    model.selectProfileTab(0);
    const tuning=model.cfg.profiles[0].obfuscation.recordizer;
    const normal=model.fullProbabilityHelp();
    tuning.batch.mode='timed';
    const hint=model.fullProbabilityHelp();
    assert.notEqual(normal,hint);
    tuning.batch.mode='opportunistic';tuning.fragment.enabled=false;
    assert.equal(model.fullProbabilityHelp(),hint);
    model.toggleFullProbability();
    assert.equal(tuning.fragment.enabled,false);
    assert.equal(tuning.batch.mode,'opportunistic');
    tuning.record.full_probability=0.4;
    model.toggleFullProbability();
    tuning.record={...tuning.record};
    model.toggleFullProbability();
    assert.equal(tuning.record.full_probability,0.72,'new configuration must not inherit another draft');
  });
  await check('TCP zero autotuning and manual buffers remain editable without normalization changes', async () => {
    const {model,html}=component('config.html','configPage');
    for (const field of ['send','recv']) {
      assert(html.includes(`min="0" x-model.number="cfg.profiles[activeTab].performance.tcp.${field}_buffer_size"`));
    }
    const cfg={profiles:[{performance:{tcp:{send_buffer_size:0,recv_buffer_size:262144}}}]};
    model.normalizeProfiles(cfg);
    assert.equal(cfg.profiles[0].performance.tcp.send_buffer_size,0);
    assert.equal(cfg.profiles[0].performance.tcp.recv_buffer_size,262144);
  });
  await check('background polls back off, reset after success, skip hidden tabs and stop after an in-flight read', async () => {
    const timers = new Map(); let id = 0, calls = 0, outcome = false, finish;
    const {context} = component('layout.html', 'app', {
      setTimeout(fn, delay) { timers.set(++id, {fn, delay}); return id; },
      clearTimeout(key) { timers.delete(key); },
    });
    const poll = context.qeliPoll(async () => { calls++; return outcome; }, 2000);
    async function tick(delay) {
      assert.equal(timers.size, 1);
      const [key, timer] = timers.entries().next().value;
      assert.equal(timer.delay, delay); timers.delete(key); await timer.fn();
    }
    await tick(2000); await tick(4000);
    outcome = true; await tick(8000); assert.equal([...timers.values()][0].delay, 2000);
    const count = calls; context.document.hidden = true; await tick(2000); assert.equal(calls, count);
    context.document.hidden = false; poll.stop(); assert.equal(timers.size, 0);
    const pending = context.qeliPoll(() => new Promise(resolve => { finish = resolve; }), 5000);
    const [key, timer] = timers.entries().next().value; timers.delete(key);
    const running = timer.fn(); assert.equal(timers.size, 0); pending.stop(); finish(false); await running;
    assert.equal(timers.size, 0);
  });
  await check('worker restart requires a new worker with the requested readiness', async () => {
    let now=0;
    const replies=[
      {ok:true,worker_ok:true,worker_pid:11,supervisor_instance:'parent'},
      {ok:false,worker_ok:true,worker_pid:12,supervisor_instance:'parent',kind:'profiles_not_ready',enabled_profiles:true},
      {ok:true,worker_ok:true,worker_pid:12,supervisor_instance:'other'},
      {ok:true,worker_ok:true,worker_pid:12,supervisor_instance:'parent'},
    ];
    let enabled=true;
    const {context}=component('layout.html','app',{
      Date:{now:()=>now},setTimeout(fn,delay){now+=delay;queueMicrotask(fn);},
      apiFetch:async(url, options)=>{
        if(url==='api/server/restart') {
          assert.equal(options.method,'POST');
          return {ok:true,worker_pid:11,supervisor_instance:'parent',enabled_profiles:enabled};
        }
        assert.equal(url,'api/ready');
        return replies.shift();
      },
    });
    assert.equal(await context.restartServer(),true);
    assert.equal(replies.length,0);
    enabled=false;
    replies.push({ok:false,worker_ok:true,worker_pid:12,supervisor_instance:'parent',kind:'profiles_not_ready',enabled_profiles:false});
    assert.equal(await context.restartServer(),true);
    enabled=true;
    replies.push({ok:true,worker_ok:true,worker_pid:11,supervisor_instance:'parent'});
    assert.equal(await context.restartServer(2000),false);
  });
  await check('worker restart rejects a different loaded configuration revision', async () => {
    let now=0;
    const {context}=component('layout.html','app',{
      Date:{now:()=>now},setTimeout(fn,delay){now+=delay;queueMicrotask(fn);},
      apiFetch:async(url, options)=>{
        if(url==='api/server/restart') {
          assert.deepEqual(JSON.parse(options.body),{expected_revision:'rev-a'});
          return {ok:true,worker_pid:11,supervisor_instance:'parent',enabled_profiles:true,config_revision:'rev-a'};
        }
        return {ok:true,worker_ok:true,worker_pid:12,supervisor_instance:'parent',config_revision:'rev-b'};
      },
    });
    await assert.rejects(context.restartServer(undefined,'rev-a'),/requested configuration revision/);
  });
  await check('full restart confirms a different panel and surfaces the old panel failure', async () => {
    let now=0;
    let loseResponse=false;
    const replies=[];
    const {context}=component('layout.html','app',{
      Date:{now:()=>now},setTimeout(fn,delay){now+=delay;queueMicrotask(fn);},
      fetch:async(url, options)=>{
        assert.equal(url,'api/server/full-restart');
        assert.equal(options.method,'POST');
        assert.deepEqual(JSON.parse(options.body),{expected_revision:'rev-a'});
        if(loseResponse) throw new Error('interrupted response');
        return {json:async()=>({ok:true,supervisor_instance:'old',restart_id:'attempt-b',config_revision:'rev-a'})};
      },
      apiFetch:async(url)=>{
        const [expectedUrl, response]=replies.shift();
        assert.equal(url,expectedUrl);
        return response;
      },
    });
    const old={ok:true,supervisor_instance:'old'};
    const fresh={ok:true,supervisor_instance:'new',config_revision:'rev-a'};
    const worker={...fresh,worker_ok:true,worker_pid:23};
    const statusUrl='api/status?restart_id=attempt-b';
    const apply=(timeout)=>context.fullRestartServer(timeout,'rev-a');
    replies.push(['api/status',old],
      [statusUrl,{...old,restart_id:'attempt-a',restart_error:'unrelated failure'}],
      [statusUrl,{...old,restart_id:'attempt-b',restart_error:'systemctl refused'}]);
    const failed=await apply();
    assert.equal(failed.ok,false);
    assert.equal(failed.error,'systemctl refused');
    assert.equal(replies.length,0);
    replies.push(['api/status',old],[statusUrl,{...old,restart_id:'attempt-b',restart_error:null}],
      [statusUrl,fresh],['api/ready',{...worker,ok:false,kind:'profiles_not_ready',enabled_profiles:true}],
      [statusUrl,fresh],['api/ready',worker]);
    assert.equal((await apply()).cameBack,true);
    replies.push(['api/status',old],[statusUrl,fresh],['api/ready',{...worker,config_revision:'rev-b'}]);
    assert.match((await apply()).error,/requested configuration revision/);
    replies.push(['api/status',old],[statusUrl,{...fresh,config_revision:'rev-b'}]);
    assert.match((await apply()).error,/requested configuration revision/);
    replies.push(['api/status',old],[statusUrl,old]);
    assert.equal((await apply(2000)).cameBack,false);
    loseResponse=true;
    replies.push(['api/status',old],['api/status',{...old,restart_error:'unrelated failure'}],
      ['api/status',fresh],['api/ready',worker]);
    assert.equal((await apply()).cameBack,true);
  });
  await check('full restart with a lost reply and no saved revision still waits for the VPN worker', async () => {
    let now = 0;
    let readinessChecks = 0;
    let statusChecks = 0;
    const { context } = component('layout.html', 'app', {
      Date: { now: () => now },
      setTimeout(fn, delay) { now += delay; queueMicrotask(fn); },
      fetch: async () => { throw new Error('interrupted response'); },
      apiFetch: async (url) => {
        if (url === 'api/status') {
          return { ok: true, supervisor_instance: statusChecks++ === 0 ? 'old' : 'new' };
        }
        assert.equal(url, 'api/ready');
        readinessChecks++;
        return { ok: false, supervisor_instance: 'new', worker_ok: false };
      },
    });
    const result = await context.fullRestartServer(3000);
    assert.equal(result.cameBack, false);
    assert.equal(readinessChecks, 2);
  });
  await check('panel header shows unknown session totals without marking the server offline', async () => {
    let response={ok:true,worker_ok:true,session_totals_available:true,client_count:9};
    const {model}=component('layout.html','app',{apiFetch:async()=>response});
    await model.fetchStatus();
    assert.equal(model.activeInboundSessions,9);
    response={...response,session_totals_available:false,client_count:0};
    await model.fetchStatus();
    assert.equal(model.activeInboundSessions,'—');
    assert(model.serverOk);
    response={ok:true,worker_ok:true,client_count:0};
    await model.fetchStatus();
    assert.equal(model.activeInboundSessions,0);
  });
  await check('three failed cycles pause every poll and only explicit resume can restart them', async () => {
    const timers = new Map(); let next=0, calls=0, finish;
    const {context, model, html}=component('layout.html','app',{
      setTimeout(fn,delay){timers.set(++next,{fn,delay});return next;},
      clearTimeout(id){timers.delete(id);},
    });
    const failing=context.qeliPoll(async()=>{calls++;return false;},1000,true);
    const slow=context.qeliPoll(()=>new Promise(resolve=>{finish=resolve;}),60000);
    async function tick(delay){const entry=[...timers.entries()].find(([,t])=>t.delay===delay);assert(entry,delay);timers.delete(entry[0]);return entry[1].fn();}
    await tick(1000); await tick(2000);
    const pending=tick(60000); await tick(4000);
    assert(context.qeliPolling.paused); assert.equal(timers.size,0); assert.equal(calls,3);
    // A late successful response must not unpause or install another timer.
    finish(true); await pending; assert.equal(timers.size,0);
    const added=context.qeliPoll(async()=>true,9000); assert.equal(timers.size,0);
    slow.stop();
    model.resumePolling(); assert(!context.qeliPolling.paused);
    assert.deepEqual([...timers.values()].map(t=>t.delay).sort((a,b)=>a-b),[0,0]);
    model.resumePolling(); assert.equal(timers.size,2);
    failing.stop();added.stop();assert.equal(timers.size,0);assert.equal(context.qeliPolling.polls.size,0);
    assert(html.includes('@qeli-polling-change.window'));assert(html.includes('@click="resumePolling()"'));
  });
  await check('polling pause and resume notify the page exactly once per transition', async () => {
    const events=[];
    const {context,html}=component('layout.html','app',{
      window:{dispatchEvent(event){events.push(event);}},
      CustomEvent:class{constructor(type,options){this.type=type;this.detail=options.detail;}},
    });
    context.qeliPausePolling();context.qeliPausePolling();
    assert.equal(events.length,1);assert.equal(events[0].type,'qeli-polling-change');assert.equal(events[0].detail.paused,true);
    context.qeliResumePolling();context.qeliResumePolling();
    assert.equal(events.length,2);assert.equal(events[1].type,'qeli-polling-change');assert.equal(events[1].detail.paused,false);
    assert(html.includes('@qeli-polling-change.window="pollingChanged($event.detail.paused)"'));
  });
  await check('a successful periodic read resets the consecutive failure threshold', async () => {
    const timers=new Map();let next=0,ok=false;
    const {context}=component('layout.html','app',{
      setTimeout(fn,delay){timers.set(++next,{fn,delay});return next;},clearTimeout(id){timers.delete(id);},
    });
    const poll=context.qeliPoll(async()=>ok,1000,true);
    async function cycle(value){ok=value;const [id,t]=[...timers.entries()][0];timers.delete(id);await t.fn();}
    for(const value of [false,false,true,false,false]){await cycle(value);assert(!context.qeliPolling.paused);}
    await cycle(false);assert(context.qeliPolling.paused);assert.equal(timers.size,0);
    poll.stop();assert.equal(context.qeliPolling.polls.size,0);
  });
  await check('hidden tabs and deliberate stops do not count failures; rejected reads do', async () => {
    const timers=new Map();let next=0,calls=0;
    const {context}=component('layout.html','app',{
      setTimeout(fn,delay){timers.set(++next,{fn,delay});return next;},clearTimeout(id){timers.delete(id);},
    });
    const poll=context.qeliPoll(async()=>{calls++;throw Error('offline');},1000,true);
    async function tick(){const [id,t]=[...timers.entries()][0];timers.delete(id);await t.fn();}
    context.document.hidden=true;for(let i=0;i<5;i++)await tick();assert.equal(calls,0);assert(!context.qeliPolling.paused);
    context.document.hidden=false;for(let i=0;i<3;i++)await tick();assert.equal(calls,3);assert(context.qeliPolling.paused);
    poll.stop();context.qeliResumePolling();assert.equal(timers.size,0);
  });
  await check('resume during an old in-flight read discards the obsolete failure', async () => {
    const timers=new Map();let next=0,finish;
    const {context}=component('layout.html','app',{
      setTimeout(fn,delay){timers.set(++next,{fn,delay});return next;},clearTimeout(id){timers.delete(id);},
    });
    const poll=context.qeliPoll(()=>new Promise(resolve=>{finish=resolve;}),1000);
    const [id,t]=[...timers.entries()][0];timers.delete(id);const pending=t.fn();
    context.qeliPausePolling();context.qeliResumePolling();assert.equal(timers.size,0);
    finish(false);await pending;assert(!context.qeliPolling.paused);assert.equal([...timers.values()][0].delay,1000);
    poll.stop();
  });
  await check('visibility handlers cannot bypass the paused circuit breaker', async () => {
    for(const [file,factory] of [['users.html','usersPage'],['dashboard.html','dashboard']]){
      let handler,calls=0;
      const {model,context}=component(file,factory,{document:{hidden:false,addEventListener(_name,fn){handler=fn;},removeEventListener(){}},apiFetch:async()=>{calls++;return {ok:false,error:'offline'};}});
      await model.init();context.qeliPausePolling();const before=calls;handler();await Promise.resolve();assert.equal(calls,before);
      model.destroy();
    }
  });
  await check('every user data column sorts in both directions without changing selection', async () => {
    const {model,html}=component('users.html','usersPage');
    model.users=[{username:'zeta',enabled:true,static_ip:'10.9.0.9',group:'z',profiles:['z'],max_sessions:9,bandwidth:{limit_mbps:9},created_at:200},
      {username:'alpha',enabled:true,static_ip:'10.9.0.1',group:'a',profiles:['a'],max_sessions:1,bandwidth:{limit_mbps:1},created_at:100}];
    model.usageByUser={zeta:{online:true,online_sessions:2,used_up:9},alpha:{online:false,online_sessions:0,used_up:1}};
    model.presenceAvailable=true;model.usageFresh=true;
    model.selected=['zeta'];
    for(const key of ['username','online','address','bandwidth','usage','group','profiles','sessions','created']){
      model.sortMode=key+'_desc';model.page=4;model.sortBy(key);assert.equal(model.sortMode,key+'_asc');assert.equal(model.page,1);
      assert.equal(model.filteredUsers[0].username,'alpha',key);assert.equal(model.sortState(key),'ascending');
      model.sortBy(key);assert.equal(model.filteredUsers[0].username,'zeta',key);assert.equal(model.sortState(key),'descending');
      assert(html.includes(':aria-sort="sortState(\''+key+'\')"'));assert(html.includes('@click="sortBy(\''+key+'\')"'));
      assert(html.includes('x-for="option in userSortOptions"'));
      for(const direction of ['asc','desc'])assert(model.userSortOptions.some(o=>o.value===key+'_'+direction&&o.label));
    }
    assert.deepEqual([...model.selected],['zeta']);
    const mode=model.sortMode;model.sortBy('__proto__');assert.equal(model.sortMode,mode);
  });
  await check('creation dates are honest for legacy users, stable on ties and unknown last in either direction', async () => {
    const {model}=component('users.html','usersPage');
    model.users=[{username:'legacy'},{username:'beta',created_at:100},{username:'alpha',created_at:100},{username:'new',created_at:200}];
    for(const [mode,expected] of [['created_asc',['alpha','beta','new','legacy']],['created_desc',['new','alpha','beta','legacy']]]){
      model.sortMode=mode;model.refreshUserView();assert.deepEqual([...model.filteredUsers].map(u=>u.username),expected);
    }
    for(const created_at of [undefined,null,'100',-1,Infinity,Number.MAX_SAFE_INTEGER])assert.equal(model.fmtCreated({created_at}),'Unknown time');
    assert.equal(model.createdTitle({created_at:0}),'1970-01-01T00:00:00.000Z');
    assert.notEqual(model.fmtCreated({created_at:100}),'Unknown time');
    model.search='beta';model.refreshUserView();assert.equal(model.filteredUsers.length,1);
  });
  await check('read and write deadlines cover the body without overriding caller cancellation', async () => {
    const timers = new Map(); let id = 0, request, bodyStarted = false;
    const {context} = component('layout.html', 'app', {
      AbortController,
      setTimeout(fn, delay) { timers.set(++id, {fn, delay}); return id; },
      clearTimeout(key) { timers.delete(key); },
    });
    // component() supplies a fake API; run the real head helper for this check.
    context.apiFetch = context.realApiFetch;
    context.fetch = async (_url, options) => {
      request = options;
      return {text: () => new Promise((_resolve, reject) => {
        bodyStarted = true;
        options.signal.addEventListener('abort', () => reject(new Error('timeout')));
      })};
    };
    const read = context.apiFetch('api/status');
    for (let n=0; n<10 && !bodyStarted; n++) await Promise.resolve();
    assert(bodyStarted);
    assert.equal([...timers.values()][0].delay, 15000); [...timers.values()][0].fn();
    assert.equal((await read).ok, false); assert.equal(timers.size, 0); assert(request.signal.aborted);
    bodyStarted=false;
    const write=context.apiFetch('api/users', {method:'POST'});
    for(let n=0;n<10&&!bodyStarted;n++) await Promise.resolve();
    assert(bodyStarted);assert.equal([...timers.values()][0].delay,60000);
    [...timers.values()][0].fn();const unknown=await write;assert.equal(unknown.ok,false);assert.equal(unknown.confirmation_unknown,true);assert.equal(timers.size,0);
    context.fetch = async (_url, options) => { request = options; return {ok:true, text:async () => '{"ok":true}'}; };
    await context.apiFetch('api/users', {method:'POST'}); assert(request.signal); assert.equal(timers.size, 0);
    const signal = new AbortController().signal; await context.apiFetch('api/status', {signal}); assert.equal(request.signal, signal); assert.equal(timers.size, 0);
    for(const [payload,unknown] of [
      [{ok:false,publication_started:false,error:'not enough space'},false],
      [{ok:false,error:'generic'},true],
      [{ok:false,publication_started:true,error:'partial'},true],
      [{ok:false,publication_started:false,error:'conflict',rollback_snapshot:'snap'},true],
    ]){
      context.fetch=async()=>({ok:false,status:500,text:async()=>JSON.stringify(payload)});
      const result=await context.apiFetch('api/restore?statistics=1',{method:'POST'});
      assert.equal(!!result.confirmation_unknown,unknown);assert.equal(result.error,payload.error);
      assert((await context.apiFetch('api/users',{method:'POST'})).confirmation_unknown);
    }
    for(const text of ['null','[]','{}','{"ok":"true"}']){
      context.fetch=async()=>({ok:true,status:200,text:async()=>text});
      assert.equal((await context.apiFetch('api/status')).ok,false);
      assert.equal((await context.apiFetch('api/users',{method:'POST'})).confirmation_unknown,true);
    }
  });
  await check('disabled profiles are labelled, remain exportable and are not preferred for new shares', async () => {
    const {model, html} = component('users.html', 'usersPage', {apiFetch:async () => ({ok:true, config:{profiles:[
      {name:'disabled',enabled:false,bind:{port:443}}, {name:'active',enabled:true,bind:{port:8443}}
    ]}}), window:{location:{hostname:'fixture.invalid'}}});
    await model.loadProfiles(); model.openShare({username:'alice'});
    assert.equal(model.share.profile, 'active'); assert.equal(model.shareProfileDisabled, false);
    model.share.profile = 'disabled'; assert.equal(model.shareProfileDisabled, true);
    assert.equal(model.profiles[0].enabled, false); assert.equal(model.profiles.length, 2);
    assert(html.includes('x-show="shareProfileDisabled"'));
    assert(html.includes('x-show="p.enabled === false"'));
  });
  await check('structured log levels do not come from words inside the JSON message', () => {
    const {model} = component('logs.html','logsPage');
    assert.equal(model.parseLevel('{"level":"INFO","message":"ERROR happened before"}'), 'INFO');
    assert.equal(model.parseLevel('{"message":"WARN"}'), '');
    assert.equal(model.parseLevel('{broken ERROR text'), '');
  });
  await check('operation search includes the displayed actor and the API token name', () => {
    const {model, context} = component('logs.html', 'logsPage');
    context.qeliT = value => value === 'Panel administrator' ? 'Администратор панели' : value;
    context.qeliTf = (pattern, name) => pattern === 'API token {}' ? `Токен API ${name}` : pattern;
    const panel = {target:'alice', action:'Update user', actor:null};
    const token = {target:'bob', action:'Issue connection link', actor:'automation'};
    model.operations = [panel, token];
    for (const [query, expected] of [['администратор панели', panel], ['токен api', token], ['automation', token], ['alice', panel]]) {
      model.operationFilter = query;
      assert.equal(model.filteredOperations.length, 1);
      assert.equal(alpineRuntime ? alpineRuntime.raw(model.filteredOperations[0]) : model.filteredOperations[0], expected);
    }
  });
  await check('operation results retain partial publication status and support older entries', () => {
    const {model, context} = component('logs.html', 'logsPage');
    context.qeliT = value => value;
    assert.equal(model.operationResult({accepted:false, status:200, outcome:'saved_unconfirmed'}),
      'Saved without worker confirmation · 200');
    assert.equal(model.operationResult({accepted:false, status:500, outcome:'partial_restore'}),
      'Restore may be partially applied · 500');
    assert.equal(model.operationResult({accepted:false, status:200}), 'Failed · 200');
  });
  await check('every polling page reports failed reads to the shared backoff and still permits manual refresh', async () => {
    for (const [file, factory, read] of [
      ['layout.html','app','fetchStatus'], ['dashboard.html','dashboard','load'],
      ['users.html','usersPage','load'], ['client.html','clientPage','refresh'],
      ['logs.html','logsPage','load'], ['blocked.html','blockedPage','load'],
      ['transport.html','transportHealthPage','refresh'],
    ]) {
      const timers = new Map(); let next = 0, calls = 0;
      const {model} = component(file, factory, {
        URLSearchParams,
        setTimeout(fn, delay) { timers.set(++next,{fn,delay}); return next; },
        clearTimeout(id) { timers.delete(id); }, setInterval() { return null; },
        apiFetch:async () => { calls++; return {ok:false,error:'offline'}; },
      });
      model.scrollBottom = () => {};
      if (factory === 'logsPage') { await model.load(); model.autoRefresh = true; model.handleAutoRefresh(); }
      else await model.init();
      for (let n=0; n<30; n++) await Promise.resolve();
      const first = [...timers.entries()]; assert(first.length > 0, factory);
      for (const [id, timer] of first) { timers.delete(id); await timer.fn(); }
      assert.deepEqual([...timers.values()].map(t => t.delay).sort(), first.map(([,t]) => t.delay*2).sort(), factory);
      const before = calls; await model[read](); assert(calls > before, factory);
      model.destroy(); assert.equal(timers.size, 0, factory);
    }
  });
  await check('user bandwidth displays the effective group cap and ignores legacy burst', async () => {
    const {model, html} = component('users.html', 'usersPage');
    model.groups = [{name:'limited', bandwidth_limit_mbps:3}];
    assert.equal(model.effectiveBandwidth({group:'limited', bandwidth:{limit_mbps:0,burst_mbps:50}}),3);
    assert.equal(model.effectiveBandwidth({group:'limited', bandwidth:{limit_mbps:1,burst_mbps:50}}),1);
    assert.equal(model.effectiveBandwidth({bandwidth:{limit_mbps:0,burst_mbps:50}}),0);
    assert.equal(model.effectiveBandwidth({group:'removed'}),0);
    assert(!html.includes('Legacy burst (not enforced)'));
    assert(!html.includes('form.bandwidth_burst'));
  });
  await check('create and edit submit only the enforced bandwidth limit', async () => {
    const sent = [];
    const {model} = component('users.html','usersPage', {
      apiFetch: async (url, options) => {
        sent.push({method: options.method, bandwidth: JSON.parse(options.body).bandwidth});
        return {ok:true};
      },
    });
    model.load = async () => {};
    model.openCreate();
    Object.assign(model.form, {username:'new-user', plainPassword:'fixture', bandwidth_limit:3});
    await model.create();
    model.openEdit({username:'legacy',revision:userRevision,bandwidth:{limit_mbps:0,burst_mbps:99}});
    model.form.bandwidth_limit = 2;
    await model.save();
    assert.deepEqual(sent, [
      {method:'POST', bandwidth:{limit_mbps:3}},
      {method:'PUT', bandwidth:{limit_mbps:2}},
    ]);
  });
  await check('configuration exposes Form and INI only', async () => {
    const { model, html } = component('config.html', 'configPage');
    assert(!html.includes("switchView('json')"));
    assert(!('onJsonEdit' in model)); assert(!('jsonText' in model));
    await model.switchView('json'); assert.equal(model.view, 'form');
  });
  await check('general firewall mode shows the saved value or managed by default and saves both choices', async () => {
    let revision = 'r1', savedMode = 'managed';
    const writes = [], routing = {client_to_client:true, forward_private:true, nat:{enabled:true}};
    const {model, html} = component('config.html', 'configPage', {
      apiFetch: async (url, opts) => {
        if (url === 'api/config/defaults') return {ok:true, profile:{}};
        assert.equal(url, 'api/config');
        if (opts?.method === 'PUT') {
          const body = JSON.parse(opts.body);
          assert.equal(body.expected_revision, revision);
          assert.equal(body.config.profiles[0].routing.client_to_client, true);
          assert.equal(body.config.profiles[0].routing.forward_private, true);
          assert.equal(body.config.profiles[0].routing.nat.enabled, true);
          writes.push(body.config.firewall);
          savedMode = body.config.firewall; revision = 'r' + (writes.length + 1);
        }
        return {ok:true, revision, needs_full_restart:savedMode !== 'managed',
          config:{...(savedMode === 'managed' ? {} : {firewall:savedMode}), profiles:[{routing}]}};
      },
    });
    const global = html.split('<!-- ── GLOBAL TAB ── -->')[1].split('<!-- Auth -->')[0];
    assert.match(global, /<label for="config-server-firewall"/);
    const select = global.match(/<select id="config-server-firewall"[\s\S]*?<\/select>/)[0];
    assert.match(select, /x-model="cfg.firewall" @change="markDirty\(\)"/);
    assert.deepEqual([...select.matchAll(/<option value="([^"]+)"/g)].map(m => m[1]), ['managed','external']);
    assert.match(select, /aria-describedby="config-server-firewall-detail config-server-firewall-help config-server-firewall-restart"/);
    assert.match(global, /requires a full restart of Qeli, not just of the VPN worker/);
    assert.match(html, /x-show="loaded && needsFullRestart"[^>]+role="status"/);

    model.loadIdentity = () => {};
    assert(await model.load());
    assert.equal(model.cfg.firewall, 'managed');
    assert(!model.dirty); assert(!model.needsFullRestart);
    assert(await model.save()); assert.deepEqual(writes, []);
    for (const mode of ['external','managed']) {
      model.cfg.firewall = mode; model.markDirty();
      assert(model.dirty); assert(model.changedPaths().includes('firewall'));
      assert(await model.save());
      assert.equal(model.needsFullRestart, mode === 'external');
      assert(await model.load());
      assert.equal(model.cfg.firewall, mode);
      assert(!model.dirty);
    }
    assert.deepEqual(writes, ['external','managed']);
  });
  await check('inter-profile isolation preserves exact peer pairs when toggled', async () => {
    let sent;
    const {model, html} = component('config.html', 'configPage', {
      apiFetch: async (url, opts) => {
        assert.equal(url, 'api/config'); assert.equal(opts.method, 'PUT');
        sent = JSON.parse(opts.body);
        return {ok:true, revision:'r2', needs_full_restart:false, requires_restart:true};
      },
    });
    assert.match(html, /role="switch" :aria-checked="cfg\.isolate_profiles \? 'true' : 'false'"/);
    assert(html.includes('@click="[cfg.isolate_profiles = !cfg.isolate_profiles, markDirty()]"'));
    for (const label of ['Left profile','Left user','Right profile','Right user']) assert(html.includes('aria-label="' + label + '"'));
    assert(html.includes('@click="addInterProfilePair()"'));
    assert(html.includes('@click="removeInterProfilePair(index)"'));
    assert.equal(model.cfg.isolate_profiles, false);
    model.loaded = true; model.revision = 'r1'; model._original = JSON.stringify(model.cfg);
    model.removeInterProfilePair(-1);
    assert(!model.dirty);
    model.addInterProfilePair();
    assert(model.dirty);
    model.cfg.inter_profile_allow[0] = 'office/alice <-> backup/bob';
    model.addInterProfilePair();
    model.removeInterProfilePair(1);
    model.cfg.isolate_profiles = true; model.markDirty();
    assert(await model.save());
    assert.equal(sent.config.isolate_profiles, true);
    assert.deepEqual(sent.config.inter_profile_allow, ['office/alice <-> backup/bob']);
    model.cfg.isolate_profiles = false; model.markDirty();
    assert(await model.save());
    assert.equal(sent.config.isolate_profiles, false);
    assert.deepEqual(sent.config.inter_profile_allow, ['office/alice <-> backup/bob']);
    assert(!model.needsFullRestart);
  });
  await check('profile rename only transfers access exceptions after explicit confirmation', async () => {
    let decision = false, details;
    const {model, html} = component('config.html', 'configPage', {
      qeliConfirm: async (_title, message, opts) => { details = [message(), opts]; return decision; },
    });
    assert(html.includes('renameProfile(activeTab, $event.target)'));
    model.cfg.profiles = [{name:'office'}, {name:'backup'}, {name:'lab'}];
    model.cfg.inter_profile_allow = ['office/alice <-> backup/bob', 'lab/qa <-> backup/help', 'backup/bob <-> office/support'];
    const input = {value:'HQ'};
    assert.equal(await model.renameProfile(0, input), false);
    assert.equal(input.value,'office');
    assert.match(details[0], /office\/alice <-> backup\/bob/);
    assert.match(details[0], /backup\/bob <-> office\/support/);
    assert(!details[0].includes('lab/qa'));
    assert.equal(details[1].alternateLabel,'Rename and keep exceptions');
    assert.equal(model.cfg.inter_profile_allow.length,3);
    decision = 'alternate';
    input.value = 'HQ';
    assert(await model.renameProfile(0,input));
    assert.equal(model.cfg.profiles[0].name,'HQ');
    assert.equal(input.value,'HQ');
    assert.deepEqual(Array.from(model.cfg.inter_profile_allow), [
      'HQ/alice <-> backup/bob','lab/qa <-> backup/help','backup/bob <-> HQ/support',
    ]);
    decision = true;
    input.value = 'HQ2';
    assert(await model.renameProfile(0,input));
    assert.deepEqual(Array.from(model.cfg.inter_profile_allow), ['lab/qa <-> backup/help']);
  });
  await check('profile removal only deletes reviewed pairs and refuses a stale confirmation', async () => {
    let resolve, described, label;
    const {model} = component('config.html', 'configPage', {
      qeliConfirm: (_title, message, opts) => {
        described = message(); label = opts.label; return new Promise(r=>resolve=r);
      },
    });
    model.cfg.profiles = [{name:'office'}, {name:'backup'}, {name:'lab'}];
    model.cfg.inter_profile_allow = ['office/alice <-> backup/bob', 'lab/qa <-> backup/help'];
    const stale = model.removeProfile(0);
    assert.equal(label,'Remove profile and exceptions');
    assert.match(described,/office\/alice <-> backup\/bob/);
    model.cfg.inter_profile_allow.unshift('lab/new <-> office/old');
    resolve(true);
    assert.equal(await stale,false);
    assert.equal(model.cfg.profiles.length,3);
    assert.equal(model.cfg.inter_profile_allow.length,3);
    const current = model.removeProfile(0);
    resolve(true);
    assert(await current);
    assert.deepEqual(Array.from(model.cfg.inter_profile_allow), ['lab/qa <-> backup/help']);
  });
  await check('structured save identifies the original profile after multiple draft renames', async () => {
    let sent;
    const {model} = component('config.html', 'configPage', {
      qeliConfirm: async () => true,
      apiFetch: async (_url, opts) => {
        sent = JSON.parse(opts.body);
        return {ok:true,revision:'new-revision',requires_restart:true};
      },
    });
    model.cfg.profiles = [{name:'office'}, {name:'backup'}];
    model.loaded = true;
    model.revision = 'old-revision';
    model._original = JSON.stringify(model.cfg);
    model.rememberProfileNames();
    assert(await model.renameProfile(0, {value:'temporary'}));
    assert(await model.renameProfile(0, {value:'HQ'}));
    model.cfg.profiles.push({name:'new-draft'});
    assert(await model.renameProfile(2, {value:'lab'}));
    assert(await model.save());
    assert.deepEqual(sent.profile_renames, [{from:'office',to:'HQ'}]);
    assert.equal(sent.expected_revision,'old-revision');
    assert.equal(model.profileRenames().length,0);
  });
  await check('a saved firewall mode change requires a full restart even in a container', async () => {
    let full = 0;
    const {model, events} = component('config.html', 'configPage', {
      apiFetch: async (url, opts) => {
        assert.equal(url, 'api/config'); assert.equal(opts.method, 'PUT');
        assert.equal(JSON.parse(opts.body).config.firewall, 'external');
        return {ok:true, revision:'r2', needs_full_restart:true, requires_restart:true};
      },
      fullRestartServer: async (_state, revision) => {
        full++; assert.equal(revision, 'r2');
        return {ok:false, kind:'no_systemd', container:true, error:'full restart required'};
      },
      restartServer: async () => assert.fail('must not fall back to restarting only the VPN worker'),
    });
    model.cfg = {firewall:'managed', profiles:[]};
    model._original = JSON.stringify(model.cfg); model.loaded = true; model.revision = 'r1';
    model.cfg.firewall = 'external'; model.markDirty();
    assert(await model.save()); assert.equal(full, 0); assert(model.needsFullRestart);
    assert.equal(await model.applyRestart(), false); assert.equal(full, 1);
    assert(events.some(([,detail]) => detail.type === 'error' && detail.msg === 'full restart required'));
    assert(model.needsFullRestart);
  });
  await check('manual IPv6 preserves NDP across route switches and saves the chosen mode', async () => {
    let sent;
    const { model, html } = component('config.html', 'configPage', {
      apiFetch: async (url, opts) => { sent = JSON.parse(opts.body); return { ok: true, revision: 'r2' }; },
    });
    assert(html.includes('<option value="manual">manual</option>'));
    const routing = { mode: 'route', ndp_proxy: 'required', ndp_proxy_interface: 'ens3' };
    model.cfg = { profiles: [{ tun: { ip_mode: 'dual' }, routing: { ipv6: routing } }] };
    model.loaded = true; model.revision = 'r1';
    model._original = JSON.stringify(model.cfg);
    routing.mode = 'manual'; model.onIpv6RoutingModeChange(0);
    assert.equal(routing.ndp_proxy, 'required'); assert.equal(routing.ndp_proxy_interface, 'ens3');
    await model.save(); assert.equal(sent.config.profiles[0].routing.ipv6.mode, 'manual');
    assert.equal(sent.config.profiles[0].routing.ipv6.ndp_proxy, 'required');
    routing.mode = 'route'; model.onIpv6RoutingModeChange(0); assert.equal(routing.ndp_proxy, 'required');
    for (const mode of ['off', 'nat66']) {
      routing.mode = mode; routing.ndp_proxy = 'required'; routing.ndp_proxy_interface = 'ens3';
      model.onIpv6RoutingModeChange(0);
      assert.equal(routing.ndp_proxy, 'off'); assert.equal(routing.ndp_proxy_interface, '');
    }
    routing.mode = 'manual'; routing.ndp_proxy = 'required';
    model.cfg.profiles[0].tun.ip_mode = 'ipv4'; model.onIpModeChange(0);
    assert.equal(routing.mode, 'off'); assert.equal(routing.ndp_proxy, 'off');
  });
  await check('failed load is visible and blocks writes', async () => {
    let writes = 0;
    const { model, events } = component('config.html', 'configPage', {
      apiFetch: async (url, opts) => { if (opts?.method) writes++; return { ok: false, error: 'fixture read failed' }; },
    });
    model.loadIdentity = () => {};
    await model.load(); assert.equal(model.loaded, false); assert.match(model.loadError, /fixture read failed/);
    assert(events.length); model.dirty = true;
    await model.save(); await model.saveRaw(); await model.applyRestart(); assert.equal(writes, 0);
  });
  await check('reload restores the pending full restart requirement', async () => {
    const { model } = component('config.html', 'configPage', {
      apiFetch: async () => ({ ok: true, config: { profiles: [] }, revision: 'r1', needs_full_restart: true }),
    });
    model.loadIdentity = () => {};
    await model.load(); assert(model.loaded); assert(model.needsFullRestart); assert.equal(model.loadError, '');
  });
  for (const raw of [false, true]) await check((raw ? 'INI' : 'form') + ' keeps edits made during a save dirty', async () => {
    let start, resolve, sent;
    const started = new Promise(r => { start = r; });
    const { model, context } = component('config.html', 'configPage');
    model.loaded = true; model.dirty = true; model.revision = 'r1'; model.view = raw ? 'raw' : 'form';
    model.cfg = { profiles: [], logging: { level: 'debug' } };
    model._original = JSON.stringify({ profiles: [], logging: { level: 'info' } });
    model.rawOriginal = 'old'; model.rawText = 'sent';
    context.apiFetch = async (url, opts) => { sent = JSON.parse(opts.body); start(); return new Promise(r => { resolve = r; }); };
    const saving = raw ? model.saveRaw() : model.save(); await started;
    if (raw) model.rawText = 'later'; else model.cfg.logging.level = 'trace';
    model.dirty = true; resolve({ ok: true, revision: 'r2', needs_full_restart: true }); await saving;
    assert(model.dirty); assert.equal(model.revision, 'r2'); assert(model.needsFullRestart);
    assert.equal(raw ? model.rawOriginal : JSON.parse(model._original).logging.level, raw ? 'sent' : 'debug');
    assert.equal(raw ? sent.raw : sent.config.logging.level, raw ? 'sent' : 'debug');
    context.apiFetch = async () => ({ ok: true, revision: 'r3' });
    await (raw ? model.saveRaw() : model.save()); assert(!model.dirty);
  });
  await check('INI socket changes never fall back to worker restart', async () => {
    let workers = 0;
    const { model, events } = component('config.html', 'configPage', {
      apiFetch: async () => ({ ok: true, revision: 'r2', needs_full_restart: true }),
      fullRestartServer: async () => ({ ok: false, kind: 'no_systemd', container: true, error: 'full restart required' }),
      restartServer: async () => { workers++; return true; },
    });
    model.loaded = true; model.revision = 'r1'; model.view = 'raw'; model.rawOriginal = 'old'; model.rawText = 'new'; model.dirty = true;
    await model.applyRestart(); assert.equal(workers, 0); assert(events.some(e => e[1].type === 'error'));
  });
  await check('failed INI reload remains explicit', async () => {
    const { model } = component('config.html', 'configPage', { apiFetch: async () => ({ ok: false, error: 'unavailable' }) });
    model.loaded = true; await model.readConfig('raw'); assert(!model.loaded); assert.match(model.loadError, /unavailable/);
  });
  const keys = ['gateway', 'quic', 'awg', 'autostart', 'route_local', 'allow_ipv4_leak', 'allow_ipv6_leak'];
  for (const literal of ['on', 'YES', 'True', '1', '"ON"']) await check('client INI accepts true spelling ' + literal, () => {
    const { model } = component('client.html', 'clientPage');
    const f = model.blankForm(); model.parseIni('[ qeli ]\nserver=fixture.invalid:443\n' + keys.map(k => `${k}=${literal}`).join('\n'), f);
    assert.equal(f.server, 'fixture.invalid:443'); for (const key of keys) assert.equal(f[key], true, key);
  });
  for (const literal of ['off', 'NO', 'False', '0']) await check('client INI accepts false spelling ' + literal, () => {
    const { model } = component('client.html', 'clientPage');
    const f = model.blankForm(); model.parseIni('[qeli]\nserver=fixture.invalid:443\n' + keys.map(k => `${k}=${literal}`).join('\n'), f);
    for (const key of keys) assert.equal(f[key], false, key);
  });
  await check('removing raw keys clears former field values', () => {
    const { model } = component('client.html', 'clientPage');
    model.form = model.blankForm(); Object.assign(model.form, { name: 'retained', editing: true, pass: 'old', gateway: false, key: 'old-key', rawMode: true, raw: '[qeli]\nserver=fixture.invalid:443\n' });
    model.toggleRaw(); assert.equal(model.form.pass, ''); assert.equal(model.form.gateway, true); assert.equal(model.form.key, '');
    assert.equal(model.form.name, 'retained'); assert(model.form.editing); assert(!model.form.rawMode);
  });
  await check('client edit displays effective gateway and saves an unchecked choice in both views', async () => {
    let raw = '[qeli]\nserver=fixture.invalid:443\n';
    const writes = [];
    const { model } = component('client.html', 'clientPage', {
      apiFetch: async (url, opts) => {
        if (!opts) return { ok: true, raw, revision: 'r1' };
        if (url === 'api/client/preview') return {ok:true,raw};
        writes.push(JSON.parse(opts.body)); return { ok: true };
      },
    });
    model.refresh = async () => {};
    await model.openEdit('test'); assert.equal(model.form.gateway, true);
    model.form.gateway = false;
    await model.save();
    assert.equal(writes[0].gateway, false);
    assert.equal(writes[0].raw, undefined);
    raw += 'gateway = false\n';
    await model.openEdit('test'); assert.equal(model.form.gateway, false);
    await model.toggleRaw(); assert.match(model.form.raw, /^gateway = false$/m);
    await model.save(); assert.match(writes[1].raw, /^gateway = false$/m);
    model.openCreate(); assert.equal(model.form.gateway, false);
    model.openRaw(); assert.match(model.form.raw, /^gateway = false$/m);
  });
  await check('outbound form reads client section and keys case-insensitively', () => {
    const {model} = component('client.html', 'clientPage');
    model.openCreate();
    model.parseIni('[QELI]\nSERVER = example.test:443\nGATEWAY = false\n[LOGGING]\nlevel = debug\n',model.form);
    assert.equal(model.form.server, 'example.test:443');
    assert.equal(model.form.gateway, false);
    assert.equal(model.form._extraQeli.length, 0);
    assert.equal(model.form._extraSections[0], '[LOGGING]');
  });
  await check('outbound status uses server freshness and shows cleanup failure after exit', () => {
    const {model} = component('client.html', 'clientPage', {Date:{now: () => 1}});
    const fresh = {connected:true,state:'up',diagnostics:{state:'running',updated_at_ms:1797200000000},diagnostics_stale:false};
    assert.equal(model.displayState(fresh), 'up');
    assert.equal(model.displayState({...fresh,diagnostics_stale:true}), 'unknown');
    assert.equal(model.displayState({...fresh,diagnostics:null}), 'connecting');
    const failed = {connected:false,state:'down',cleanup_error:'fixture cleanup unconfirmed'};
    assert.equal(model.statusLabel(failed), 'Network cleanup unconfirmed');
    assert.equal(model.profileIssue(failed), 'fixture cleanup unconfirmed');
  });
  await check('outbound delete displays partial cleanup warning', async () => {
    const {model,events} = component('client.html', 'clientPage', {
      apiFetch:async()=>({ok:true,warning:'profile deleted, but auxiliary cleanup failed: fixture'}),
    });
    model.refresh=async()=>{};
    await model.del({name:'fixture',revision:'checked'});
    assert.equal(events.at(-1)[1].msg, 'profile deleted, but auxiliary cleanup failed: fixture');
    assert.equal(events.at(-1)[1].type, 'warn');
  });
  await check('outbound save advances its revision without losing edits made during the request', async () => {
    const writes=[]; let first;
    const {model} = component('client.html','clientPage',{apiFetch:async(url, options)=>{
      writes.push(JSON.parse(options.body));
      return writes.length===1 ? new Promise(resolve=>{first=resolve;})
        : {ok:true,name:'branch',revision:'third',requires_reconnect:true};
    }});
    model.openCreate();
    Object.assign(model.form,{editing:true,name:'branch',revision:'first',server:'old.test:443'});
    model.refresh=async()=>{};
    const pending = model.save();
    model.form.server='new.test:443';
    first({ok:true,name:'branch',revision:'second',requires_reconnect:true});
    await pending;
    assert(model.formOpen);
    assert.equal(model.form.server,'new.test:443');
    await model.save();
    assert.equal(writes[1].expected_revision,'second');
    assert.equal(writes[1].server,'new.test:443');
    assert(!model.formOpen);
  });
  await check('invalid raw input preserves the draft and stays in INI', () => {
    const { model } = component('client.html', 'clientPage'); model.notify = () => {};
    for (const extra of ['gateway=maybe', 'gateway=', 'jc=1oops', 'jc=4294967296', 'jmin=65536', 'server=second.invalid:443', '[qeli]']) {
      model.form = model.blankForm(); model.form.rawMode = true; model.form.raw = '[qeli]\nserver=fixture.invalid:443\n' + extra;
      const raw = model.form.raw; model.toggleRaw(); assert(model.form.rawMode); assert.equal(model.form.raw, raw);
    }
  });
  await check('passwords reach the shared INI serializer exactly', async () => {
    let sent; const { model } = component('client.html', 'clientPage', {apiFetch:async(u,o)=>{sent=JSON.parse(o.body);return {ok:true,raw:'fixture response'};}});
    for (const secret of ['plain', '"secret"', ' secret ', '\tsecret\t', '\u00a0secret\u00a0', 'a\\b"c', '#;=']) {
      model.form = model.blankForm(); model.form.server = 'fixture.invalid:443'; model.form.pass = secret;
      assert.equal(await model.formToIni(),'fixture response'); assert.equal(sent.pass,secret);
    }
  });
  await check('repeated route lists and non-form sections reach the common serializer', async () => {
    let sent; const { model } = component('client.html', 'clientPage', {apiFetch:async(u,o)=>{sent=JSON.parse(o.body);return {ok:true,raw:'fixture response'};}}); const f = model.blankForm();
    model.parseIni('[qeli]\nserver=x:443\ninclude=10.0.0.0/8\ninclude=192.168.0.0/16\nkill_switch=true\npeer_direct=true\npeer_direct_idle=true\n[logging]\nlevel=debug\n', f);
    model.form = f; await model.formToIni(); assert.equal(sent.include,'10.0.0.0/8, 192.168.0.0/16'); assert(sent._extraQeli.includes('kill_switch=true'));
    assert.equal(sent.peer_direct, true);
    assert.equal(sent.peer_direct_idle, true);
    assert(!sent._extraQeli.some(line => line.startsWith('peer_direct')));
    assert(sent._extraSections.includes('[logging]')); assert(sent._extraSections.includes('level=debug'));
  });
  await check('Direct Peer fields preserve a dormant idle preference and are carried on older builds', async () => {
    const raw = '[qeli]\nserver=x:443\npeer_direct=off\npeer_direct_idle=yes\n';
    const { model } = component('client.html', 'clientPage');
    assert.equal(model.blankForm().peer_direct_idle, false);
    const form = model.blankForm();
    model.parseIni(raw, form);
    assert.equal(form.peer_direct, false);
    assert.equal(form.peer_direct_idle, true);
    assert.throws(() => model.parseIni(raw.replace('idle=yes', 'idle='), form), /Invalid INI boolean/);

    const { model: older } = component('client.html', 'clientPage', { peerDirectSupported: false });
    const existing = older.blankForm();
    older.parseIni(raw, existing);
    assert.equal(older.peerDirectSupported, false);
    assert.equal(existing.peer_direct_idle, false);
    assert.deepEqual(Array.from(existing._extraQeli), ['peer_direct=off', 'peer_direct_idle=yes']);
  });
  await check('changing quota preserves exact expiry; editing or clearing date remains supported', async () => {
    let sent; const { model } = component('users.html', 'usersPage', { apiFetch: async (u, opts) => { sent = JSON.parse(opts.body); return { ok: true }; } });
    model.load = async () => {};
    const expiry = 1790847000;
    model.openUsage('alice', { revision:userRevision, expire_at: expiry, data_limit_gb: 10 }, 'limit'); model.usageForm.data_limit_gb = 20;
    await model.saveLimit(); assert(!Object.hasOwn(sent, 'expire_at')); assert.equal(sent.data_limit_gb, 20);
    model.openUsage('alice', { revision:userRevision, expire_at: expiry, data_limit_gb: 20 }, 'limit');
    model.usageForm.expire_date = '2026-10-03'; model.syncFromDate(); await model.saveLimit();
    assert.equal(sent.expire_at, Math.floor(new Date('2026-10-03T23:59:59').getTime() / 1000));
    model.openUsage('alice', { revision:userRevision, expire_at: expiry, data_limit_gb: 20 }, 'limit');
    model.usageForm.expire_date = ''; model.syncFromDate(); await model.saveLimit(); assert.equal(sent.expire_at, null);
  });
  await check('quota save refreshes the account and its revision together', async () => {
    const newRevision = 'b'.repeat(64);
    const account = { username:'alice', revision:userRevision, data_limit_gb:10, expire_at:null, group:'staff', max_sessions:2 };
    const updated = { ...account, revision:newRevision, data_limit_gb:20, group:'ops' };
    let update, startRead;
    const reading = new Promise(resolve => { startRead = resolve; });
    const { model } = component('users.html', 'usersPage', {apiFetch:async (url, opts) => {
      if (url.endsWith('/limit')) return {ok:true};
      if (url === 'api/users') return new Promise(resolve => { startRead(resolve); });
      if (url.endsWith('/peer-policy')) return {ok:true};
      update = JSON.parse(opts.body);
      return {ok:false, error:'fixture'};
    }});
    model.loadGroups = model.loadProfiles = model.loadUsage = async () => {};
    model.users = [{...account}];
    model.openUsage('alice', account, 'limit');
    model.usageForm.data_limit_gb = 20;
    const pending = model.saveLimit();
    model.closeModal();
    const finishRead = await Promise.race([reading, pending.then(() => { throw new Error('Missing account refresh'); })]);
    assert.equal(model.users[0].revision, null);
    assert.equal(model.users[0].data_limit_gb, 10);
    finishRead({ok:true, users:[updated]});
    await pending;
    assert.equal(model.users[0].data_limit_gb, 20);
    model.openEdit(model.users[0]);
    assert.equal(model.form.group, 'ops');
    model.form.max_sessions = 3;
    await model.save();
    assert.equal(update.expected_revision, newRevision);
  });
  await check('quota edits entered during a save use the revision and values returned by that save', async () => {
    const account = {username:'alice', revision:userRevision, data_limit_gb:10, expire_at:null};
    const savedRevision = 'b'.repeat(64);
    const requests = [];
    let finish;
    const {model} = component('users.html', 'usersPage', {apiFetch:async (url, opts) => {
      requests.push([opts.headers['X-Qeli-Revision'], JSON.parse(opts.body)]);
      if (requests.length === 1) return new Promise(resolve => {finish = resolve;});
      return {ok:false, kind:'user_revision_conflict', error:'Changed by another administrator'};
    }});
    model.users = [{...account}];
    model.load = async () => model.applyUserList([{...account, revision:'c'.repeat(64), data_limit_gb:30}]);
    model.openUsage('alice', account, 'limit');
    model.usageForm.data_limit_gb = 20;
    model.usageForm.expire_date = '2029-01-03';
    model.syncFromDate();
    const pending = model.saveLimit();
    model.usageForm.data_limit_gb = 10;
    model.usageForm.expire_date = '';
    model.syncFromDate();
    finish({ok:true, revision:savedRevision});
    await pending;
    await model.saveLimit();
    assert.deepEqual(requests, [
      [userRevision, {data_limit_gb:20, expire_at:Math.floor(new Date('2029-01-03T23:59:59').getTime()/1000)}],
      [savedRevision, {data_limit_gb:10, expire_at:null}],
    ]);
    assert.equal(model.modal, 'usage');
    assert.equal(model.modalError, 'Changed by another administrator');
  });
  await check('usage reset keeps its original revision after an account is replaced', async () => {
    const account = {username:'alice', revision:userRevision};
    const writes = [];
    const {model} = component('users.html', 'usersPage', {apiFetch:async (url, opts) => {
      writes.push([url, opts.headers['X-Qeli-Revision']]);
      return {ok:false, kind:'user_revision_conflict', error:'This account changed'};
    }});
    model.load = async () => {};
    model.users = [account];
    model.openUsage('alice', {}, 'reset');
    model.applyUserList([{...account, revision:'b'.repeat(64)}]);
    await model.doReset();
    assert.deepEqual(writes, [['api/usage/alice/reset', userRevision]]);
    assert.equal(model.modal, 'usage');
    assert.equal(model.modalError, 'This account changed');
  });
  await check('shared Rust INI corpus reaches the serializer without password changes', async () => {
    const cases = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'conformance', 'panel-client-ini.json'), 'utf8'));
    let sent; const { model } = component('client.html', 'clientPage', {apiFetch:async(u,o)=>{sent=JSON.parse(o.body);return {ok:true,raw:'fixture response'};}});
    for (const test of cases) {
      const form = model.blankForm(); model.parseIni(test.raw, form);
      assert.equal(form.pass, test.password);
      model.form = form;
      await model.formToIni(); assert.equal(sent.pass,test.password);
    }
  });
  await check('notifications cannot save or send a test until initial load succeeds', async () => {
    let finish, writes = 0;
    const { model } = component('notifications.html', 'notificationsPage', {
      apiFetch: async (url, opts) => {
        if (opts?.method) { writes++; return { ok: true, revision: 'r2', config: { telegram_token_set: true } }; }
        return new Promise(resolve => { finish = resolve; });
      },
    });
    const loading = model.init();
    await model.save(); await model.testChan('telegram'); assert.equal(writes, 0);
    assert(!model.loaded); assert(model.loading);
    finish({ ok: true, revision: 'r1', config: { telegram_enabled: true, telegram_token_set: true, telegram_chat_id: 'fixture' } });
    await loading; assert(model.loaded); assert(!model.loading);
    await model.save(); assert.equal(writes, 1);
  });
  await check('failed notification load blocks writes and a successful save retains newer token edits', async () => {
    let writes = 0;
    const { model, context } = component('notifications.html', 'notificationsPage', {
      apiFetch: async (url, opts) => { if (opts?.method) writes++; return { ok: false, error: 'fixture' }; },
    });
    await model.init(); await model.save(); assert.equal(writes, 0); assert(model.loadFailed);
    model.loaded = true; model.revision = 'r1'; model.loadFailed = false; model.cfg.telegram_token = 'submitted-fixture';
    let finish;
    context.apiFetch = async () => new Promise(resolve => { finish = resolve; });
    const save = model.save(); model.cfg.telegram_token = 'later-fixture';
    finish({ ok: true, revision: 'r2', config: { telegram_token_set: true } }); await save;
    assert.equal(model.cfg.telegram_token, 'later-fixture');
  });
  await check('lockout policy cannot write before load, after failure, or during another save', async () => {
    let finish, writes = 0;
    const { model, context } = component('blocked.html', 'blockedPage', {
      apiFetch: async (url, opts) => {
        if (opts) { writes++; return { ok: true, revision: 'r2' }; }
        return new Promise(resolve => { finish = resolve; });
      },
    });
    await model.savePolicy(); assert.equal(writes, 0);
    const loading = model.loadPolicy(); await model.savePolicy(); assert.equal(writes, 0);
    finish({ ok: false, error: 'fixture read failed' }); await loading;
    await model.savePolicy(); assert.equal(writes, 0); assert(!model.policyLoaded);
    assert.match(model.policyMsg, /fixture read failed/);
    const retry = model.loadPolicy();
    finish({ ok: true, revision: 'r1', settings: { vpn: { max_attempts: 17 }, panel: { enabled: false } } });
    await retry; assert(model.policyLoaded); assert.equal(model.policy.vpn.max_attempts, 17);
    context.apiFetch = async () => { writes++; return new Promise(resolve => { finish = resolve; }); };
    const save = model.savePolicy(); await model.savePolicy(); assert.equal(writes, 1);
    finish({ ok: true, revision: 'r2', panel_applied: true }); await save;
    assert.equal(model.policyRevision, 'r2'); assert(!model.savingPolicy);
  });
  await check('lockout settings without a revision remain read-only', async () => {
    let writes = 0;
    const { model } = component('blocked.html', 'blockedPage', {
      apiFetch: async (url, opts) => {
        if (opts?.method) writes++;
        return { ok: true, settings: { vpn: { max_attempts: 7 } } };
      },
    });
    await model.loadPolicy(); await model.savePolicy(); assert(!model.policyLoaded); assert.equal(writes, 0);
  });
  await check('unavailable canonical defaults never create a fallback profile and recover on reload', async () => {
    let defaults = { ok: false, error: 'fixture defaults failed' };
    const { model, context } = component('config.html', 'configPage', {
      apiFetch: async url => url.endsWith('/defaults') ? defaults : { ok: true, revision: 'r1', config: { profiles: [] } },
      fetch: async () => ({ json: async () => defaults }),
    });
    model.loadIdentity = () => {};
    await model.load(); assert(model.loaded); model.addProfile();
    assert.equal(model.cfg.profiles.length, 0); assert(!model.dirty); assert(model.defaultsError);
    defaults = { ok: true, profile: { bind: {}, tun: { ip_mode: 'ipv4' }, pool: {}, dns: {}, extension: { retained: true } } };
    await model.load(); model.addProfile(); assert.equal(model.cfg.profiles.length, 1);
    assert(model.cfg.profiles[0].extension.retained); assert(!model.defaultsError);
    defaults = { ok: false, error: 'second read failed' }; await model.reloadCurrent();
    assert.equal(model.defaultProfile, null); model.addProfile(); assert.equal(model.cfg.profiles.length, 0);
  });

  for (const [file, factory, method, success, dataKey] of [
    ['logs.html', 'logsPage', 'load', { ok: true, lines: ['INFO fresh'], path: '/fresh' }, 'lines'],
    ['transport.html', 'transportHealthPage', 'refresh', { ok: true, profiles: [{ name: 'fresh', alerts: [] }], worker_ok: true }, 'profiles'],
    ['blocked.html', 'blockedPage', 'load', { ok: true, blocked: { vpn: [{ ip: 'fresh', unblock_in_secs: 8 }], panel: [] } }, 'blocked'],
  ]) {
    await check(factory + ' ignores obsolete responses and bounds background polls', async () => {
      const pending = [];
      const { model } = component(file, factory, {
        URLSearchParams, apiFetch: () => new Promise(resolve => pending.push(resolve)),
      });
      const old = model[method](); const fresh = model[method]();
      const background = model[method](true); assert.equal(pending.length, 2, 'a busy background poll must not start another request'); await background;
      pending[0]({ ok: false, error: 'obsolete failure' }); await old;
      assert(model.loading, 'obsolete completion must not clear current spinner');
      pending[1](success); await fresh; assert(!model.loading);
      assert.equal(model.error, '');
      const snapshot = JSON.stringify(model[dataKey]);
      const older = model[method](); const newer = model[method]();
      pending[3](success); await newer;
      pending[2]({ ok: true, lines: ['INFO obsolete'], profiles: [{ name: 'obsolete' }], blocked: { vpn: [], panel: [] } }); await older;
      assert.equal(JSON.stringify(model[dataKey]), snapshot);
    });
    await check(factory + ' preserves data on failure and suppresses writes after destroy', async () => {
      let finish; const cleared = [];
      const { model, context, html } = component(file, factory, {
        URLSearchParams, clearInterval: id => { if (id != null) cleared.push(id); }, apiFetch: async () => success,
      });
      await model[method](); const snapshot = JSON.stringify(model[dataKey]);
      context.apiFetch = async () => ({ ok: false, error: 'fixture unavailable' });
      await model[method](true); assert.match(model.error, /fixture unavailable/);
      assert.equal(JSON.stringify(model[dataKey]), snapshot);
      assert(html.includes('role="alert"'), 'load errors must be visible independently of filtered data');
      context.apiFetch = () => new Promise(resolve => { finish = resolve; });
      const pending = model[method](); model.destroy();
      finish({ ok: true, lines: ['INFO after destroy'], profiles: [], blocked: { vpn: [], panel: [] } }); await pending;
      assert.equal(JSON.stringify(model[dataKey]), snapshot);
      assert(!model.loading); assert.equal(model.pendingLoads, 0);
    });
  }
  await check('log errors are not log entries and cannot disappear under level/search filters', async () => {
    const { model, context, html } = component('logs.html', 'logsPage', {
      URLSearchParams, apiFetch: async () => ({ ok: true, lines: ['ERROR qeli: retained'] }),
    });
    await model.load(); model.selectedLevels = ['ERROR']; model.search = 'retained'; model.applyFilter();
    context.apiFetch = async () => ({ ok: false, error: 'Session expired' });
    await model.load(); assert.equal(model.filtered.length, 1); assert.match(model.error, /Session expired/);
    assert(html.includes('loaded && !loading && !error && filtered.length === 0'));
  });
  await check('blocked countdown cannot turn a stale snapshot into authoritative empty state', async () => {
    const { model, context, html } = component('blocked.html', 'blockedPage', {
      apiFetch: async () => ({ ok: true, blocked: { vpn: [{ ip: 'fixture', unblock_in_secs: 1 }], panel: [] } }),
    });
    await model.load(); model.tick(); model.tick();
    assert.equal(model.blocked.vpn.length, 1); assert.equal(model.blocked.vpn[0].unblock_in_secs, 0);
    context.apiFetch = async () => ({ ok: false, error: 'fixture unavailable' });
    await model.load(true); model.tick(); assert.equal(model.blocked.vpn.length, 1);
    assert(!model.vpnAvailable && !model.panelAvailable);
    assert(html.includes('loaded && !loading && vpnAvailable && blocked.vpn.length === 0'));
    assert(html.includes('loaded && !loading && panelAvailable && blocked.panel.length === 0'));
    context.apiFetch = async () => ({ ok: true, blocked: { vpn: [], panel: [] } });
    await model.load(); assert.equal(model.blocked.vpn.length, 0); assert.equal(model.error, '');
  });
  await check('polling timers are cleared and cannot start work after destroy', async () => {
    for (const [file, factory] of [['logs.html','logsPage'], ['blocked.html','blockedPage'], ['transport.html','transportHealthPage']]) {
      const callbacks = [], cleared = []; let calls = 0;
      const { model } = component(file, factory, {
        URLSearchParams, setInterval: fn => { callbacks.push(fn); return callbacks.length; },
        setTimeout: fn => { callbacks.push(fn); return callbacks.length; },
        clearInterval: id => { if (id != null) cleared.push(id); }, clearTimeout: id => { if (id != null) cleared.push(id); }, apiFetch: async () => { calls++; return { ok: true, lines: [], blocked: {}, profiles: [] }; },
      });
      model.loadPolicy = async () => {}; model.scrollBottom = () => {};
      if (factory === 'logsPage') { model.autoRefresh = true; model.handleAutoRefresh(); } else await model.init();
      assert(callbacks.length > 0);
      model.destroy(); const before = calls;
      for (const fn of callbacks) fn(); await Promise.resolve();
      assert.equal(calls, before); assert.equal(cleared.length, callbacks.length);
    }
  });

  for (const [file, factory, method, errorKey, success, dataKey] of [
    ['dashboard.html','dashboard','load','loadError',url => url.endsWith('status') ? {ok:true,profiles:[],warnings:[]} : clientPageReply(url,[{username:'fresh'}]),'clients'],
    ['client.html','clientPage','refresh','loadError',() => ({ok:true,profiles:[{name:'fresh'}]}),'profiles'],
    ['users.html','usersPage','load','loadError',url => url.endsWith('users') ? {ok:true,users:[{username:'fresh'}]} : {ok:true,usage:[],clients:[],groups:{},config:{profiles:[]}},'users'],
    ['layout.html','app','fetchStatus','statusError',() => ({ok:true,client_count:7,version:'0.8.2'}),'activeInboundSessions'],
  ]) {
    await check(factory + ' displays API refusal, preserves snapshot and recovers', async () => {
      const {model,context,html}=component(file,factory,{apiFetch:async()=>({ok:false,error:'fixture refused'})});
      await model[method](); assert.match(model[errorKey],/fixture refused/);
      assert(html.includes('role="alert"')); context.apiFetch=async url=>success(url);
      await model[method](); assert.equal(model[errorKey],'');
      const snapshot=JSON.stringify(model[dataKey]); context.apiFetch=async()=>({ok:false,error:'fixture later refused'});
      await model[method](true); assert.equal(JSON.stringify(model[dataKey]),factory === 'app' ? JSON.stringify('—') : snapshot); assert.match(model[errorKey],/fixture later refused/);
    });
    await check(factory + ' ignores obsolete reads, bounds polls and ignores completion after destroy',async()=>{
      const pending=[]; const {model,context}=component(file,factory,{apiFetch:url=>new Promise(resolve=>pending.push({url,resolve}))});
      if(factory==='usersPage'){model.loadGroups=async()=>{};model.loadProfiles=async()=>{};model.loadUsage=async()=>{};}
      const old=model[method](); const split=pending.length; const fresh=model[method](); const count=pending.length;
      const background=model[method](true); assert.equal(pending.length,count); await background;
      for(const req of pending.slice(split)) req.resolve(success(req.url)); await fresh;
      const snapshot=JSON.stringify(model[dataKey]);
      for(const req of pending.slice(0,split)) req.resolve({ok:false,error:'obsolete failure'}); await old;
      assert.equal(model[errorKey],''); assert.equal(JSON.stringify(model[dataKey]),snapshot);
      const after=model[method](); model.destroy(); for(const req of pending.slice(count)) req.resolve(success(req.url)); await after;
      assert.equal(JSON.stringify(model[dataKey]),snapshot);
    });
  }
  await check('dashboard pages and filters sessions without truncating server totals',async()=>{
    const requests=[];
    let matching=24000;
    let shrinkAgain=false;
    let totalsAvailable=true;
    const {model}=component('dashboard.html','dashboard',{apiFetch:async url=>{
      if(url==='api/status') return {ok:true,worker_ok:true,session_totals_available:totalsAvailable,
        profiles:[],client_count:24000,bytes_sent:9500,bytes_recv:4500};
      assert(url.startsWith('api/clients?'));
      const params=new URLSearchParams(url.split('?')[1]);
      requests.push(Object.fromEntries(params));
      if(shrinkAgain && params.get('page')==='2') matching=40;
      const start=(Number(params.get('page'))-1)*Number(params.get('per_page'));
      const rows=start>=matching?[]:[{username:'fixture'}];
      return clientPageReply(url,rows,matching);
    }});
    await model.load();
    assert.equal(model.totalClients,24000); assert.equal(model.sentBytes,9500);
    assert.equal(model.clients.length,1); assert.equal(model.pageCount,480);
    await model.setPage(480); assert.equal(requests.at(-1).page,'480');
    matching=51;
    shrinkAgain=true;
    await model.load(true);
    assert.deepEqual(requests.slice(-3).map(query=>query.page),['480','2','1']);
    assert.equal(model.safePage,1);
    assert.equal(model.clients[0].username,'fixture');
    matching=51;
    model.sortMode='drops_desc'; model.search='alice'; model.filterProfile='vpn';
    model.pageSize=25;
    await model.resetPage();
    assert.deepEqual(requests.at(-1),{page:'1',per_page:'25',sort:'drops_desc',search:'alice',profile:'vpn'});
    assert.equal(model.totalClients,24000); assert.equal(model.matchingCount,51);
    totalsAvailable=false;
    await model.load();
    assert.equal(model.sessionTotalsAvailable,false);
    assert.equal(model.totalSent,'—');
    assert.equal(model.totalRecv,'—');
    assert.equal(model.clients[0].username,'fixture');
  });

  await check('dashboard keeps page labels tied to rows when the next page fails',async()=>{
    let finish;
    const {model}=component('dashboard.html','dashboard',{apiFetch:async url=>{
      if(url==='api/status') return {ok:true,profiles:[],client_count:100};
      const params=new URLSearchParams(url.split('?')[1]);
      if(params.get('page')==='2') return new Promise(resolve=>{finish=resolve;});
      return clientPageReply(url,[{username:'page one'}],100);
    }});
    await model.load();
    const pending=model.setPage(2);
    assert.deepEqual([model.tablePager('sessions').page,model.tablePager('sessions').pages],[1,2]);
    assert.ok(model.tablePager('sessions').busy);
    assert.equal(model.clients[0].username,'page one');
    finish({ok:false,error:'fixture refusal'});
    await pending;
    assert.deepEqual([model.tablePager('sessions').page,model.tablePager('sessions').pages],[1,2]);
    assert.equal(model.clients[0].username,'page one');

    const retry=model.load(true);
    finish(clientPageReply('api/clients?page=2&per_page=50',[{username:'page two'}],100));
    await retry;
    assert.deepEqual([model.tablePager('sessions').page,model.tablePager('sessions').pages],[2,2]);
    assert.equal(model.pageFrom,51);
    assert.equal(model.clients[0].username,'page two');
  });

  await check('dashboard metrics own freshness and do not revive after destroy',async()=>{
    const pending=[];const {model}=component('dashboard.html','dashboard',{apiFetch:url=>new Promise(resolve=>pending.push({url,resolve}))});
    const old=model.loadMetrics(), fresh=model.loadMetrics(); const background=model.loadMetrics(true);assert.equal(pending.length,4);await background;
    for(const req of pending.slice(2))req.resolve(req.url.endsWith('system')?{ok:true,cpu_pct:17}:{ok:true,points:[{down_mbps:7}]});await fresh;
    for(const req of pending.slice(0,2))req.resolve({ok:false});await old;
    assert(!model.metricsErr);assert.equal(model.sys.cpu_pct,17);
    const after=model.loadMetrics();model.destroy();for(const req of pending.slice(4))req.resolve({ok:false});await after;assert(!model.metricsErr);
  });
  await check('dashboard resource colors, chart views and missing samples are honest',()=>{
    const {model,events}=component('dashboard.html','dashboard');
    model.sys={cpu_pct:74.9,mem_pct:75,disk_pct:90,proc:{rss_bytes:180000000},net:{rx_mbps:3,tx_mbps:4},down_mbps:1,up_mbps:2,clients:4};
    assert.deepEqual(Array.from(model.headerResources,r=>r.tone),['qeli-tone-success','qeli-tone-warning','qeli-tone-critical','qeli-tone-neutral']);
    model.points=[
      {t:100,down_mbps:1,up_mbps:2,wan_rx_mbps:3,wan_tx_mbps:4,cpu_pct:13,mem_pct:68,disk_pct:73,rss_bytes:180000000,clients:4,tunnel_available:true},
      {t:101,down_mbps:0,up_mbps:0,wan_rx_mbps:null,wan_tx_mbps:null,cpu_pct:20,mem_pct:69,disk_pct:74,rss_bytes:181000000,clients:0,tunnel_available:false},
      {t:102,down_mbps:2,up_mbps:3,wan_rx_mbps:5,wan_tx_mbps:9,cpu_pct:27,mem_pct:70,disk_pct:75,rss_bytes:182000000,clients:5,tunnel_available:true},
    ];
    const paths=new Set();
    for(const view of ['vpn','wan','cpu','ram','disk','rss','sessions']){
      model.selectChart(view);assert.equal(model.chartView,view);
      assert(model.chart.primaryPath.startsWith('M'));assert(!model.chart.primaryPath.includes('NaN'));
      assert.equal(model.chart.series.length,['vpn','wan'].includes(view)?2:1);
      paths.add(model.chart.primaryPath);
    }
    assert(paths.size >= 5);assert.equal(events.at(-1)[0],'qeli-dashboard-selected');
    model.selectChart('vpn');assert.equal((model.chart.primaryPath.match(/M/g)||[]).length,2);
    model.selectChart('wan');assert.equal((model.chart.primaryPath.match(/M/g)||[]).length,2);
    model.sys.cpu_available=false;model.sys.mem_available=false;model.sys.rss_available=false;model.sys.disk_pct=null;
    assert(model.headerResources.every(r=>r.value==='—' && r.tone==='qeli-tone-unknown'));
    model.selectChart('invalid');assert.equal(model.chartView,'wan');
  });
  await check('dashboard distinguishes ready listeners, authenticated roaming, recent drops and unknown health',async()=>{
    const {model,html}=component('dashboard.html','dashboard',{apiFetch:async()=>({ok:true,worker_ok:true,summary:{dropped_last_60s:2},profiles:[
      {name:'arbitrary',status:'active',runtime_available:true,listeners_ready:true,routing:{peer_direct:true},direct_pairs:2,dropped_last_60s:2,alerts:[{severity:'warning',code:'recent_session_drops',message:'recent'}]},
      {name:'tcp-name',status:'ready',runtime_available:true,listeners_ready:false,routing:{peer_direct:false},alerts:[{severity:'critical',message:'listener failed'}]},
      {name:'off',status:'disabled',runtime_available:true,listeners_ready:null,alerts:[]},
    ]})});
    model.statusFresh=true;model.statusAt=Date.now();model.workerOk=true;model.sessionTotalsAvailable=true;
    model.profiles=[
      {name:'arbitrary',enabled:true,client_count:4,bind:{transport:'udp'},roaming:{enabled:true,runtime_available:true,transport:'udp',udp:{commits_total:3,attempts_total:3}}},
      {name:'tcp-name',enabled:true,client_count:0,bind:{transport:'tcp'}},
    ];
    await model.loadOverview();assert.equal(model.readyProfilesLabel,'1/2');assert.equal(model.directPairsLabel,'2');assert.equal(model.recentDropsLabel,'2');
    assert.equal(model.roamingLabel,'3/3');assert.equal(model.profileState(model.profiles[1]),'unavailable');
    assert.equal(model.transportBadge(model.clientTransport({profile:'arbitrary'})),'badge-udp');
    assert.equal(model.transportBadge(model.clientTransport({profile:'tcp-name'})),'badge-tcp');
    assert.equal(model.transportBadge(model.clientTransport({profile:'missing'})),'badge-gray');
    assert(html.includes('x-show="c.bandwidth_limit_mbps > 0"'));assert(html.includes(':title="limitLabel(c)"'));
    model.healthRecent=false;assert.equal(model.recentDropsLabel,'—');assert.equal(model.directPairsLabel,'—');
    assert(!model.attention.some(a=>a.message==='recent'));assert(model.attention.some(a=>a.message==='listener failed'));
  });
  await check('dashboard independent accounting and outgoing reads do not invent values',async()=>{
    const requests=[];
    const {model}=component('dashboard.html','dashboard',{apiFetch:async url=>{
      requests.push(url);
      if(url==='api/usage/summary')return {ok:true,bytes_sent:82400,bytes_recv:16700};
      if(url==='api/logs/operations')return {ok:false,error:'journal failed'};
      if(url==='api/client/profiles')return {ok:true,profiles:[
        {name:'active',connected:true,state:'up',diagnostics:{stats:{tx_bytes:12,rx_bytes:34}},running_wire:{proto:'udp',mode:'fake-tls'}},
        {name:'stale',connected:true,state:'up',diagnostics_stale:true,diagnostics:{stats:{tx_bytes:100}}},
        {name:'stopped',connected:false,state:'down',diagnostics:{stats:{tx_bytes:900}}},
      ]};
      throw Error(url);
    }});
    await model.loadSlow();assert.equal(model.usage.bytes_sent,82400);assert.equal(model.eventError,'journal failed');
    assert.equal(model.outboundCountLabel,'1');assert.notEqual(model.outboundBytes(model.outbound[0],'tx_bytes'),'—');
    assert.equal(model.outboundBytes(model.outbound[1],'tx_bytes'),'—');assert.equal(model.outboundBytes(model.outbound[2],'tx_bytes'),'—');
    await model.selectConnections('outbound');assert.equal(model.connectionView,'outbound');assert(requests.includes('api/client/profiles'));
    model.outboundSearch='stale';assert.equal(model.filteredOutbound.length,1);
  });
  await check('dashboard outbound connection confirms gateway and preserves reviewed revision',async()=>{
    const writes=[];let confirmed=false;
    const {model}=component('dashboard.html','dashboard',{qeliConfirm:async()=>confirmed,apiFetch:async(url,opts)=>{
      if(opts?.method==='POST'){writes.push({url,opts});return {ok:true};}
      return {ok:true,profiles:[]};
    }});
    await model.changeOutbound({name:'full',connected:false,gateway:true,revision:'reviewed'});
    assert.equal(writes.length,0);
    confirmed=true;await model.changeOutbound({name:'full',connected:false,gateway:true,revision:'reviewed'});
    assert.equal(writes[0].opts.headers['X-Qeli-Revision'],'reviewed');
    await model.changeOutbound({name:'active',connected:true});
    assert(writes[1].url.endsWith('/disconnect'));assert.equal(writes[1].opts.headers,undefined);
  });
  await check('dashboard direct pairs use profile, filter and pagination and discard obsolete responses',async()=>{
    const requests=[];
    const {model}=component('dashboard.html','dashboard',{apiFetch:url=>new Promise(resolve=>requests.push({url,resolve}))});
    model.statusFresh=true;model.statusAt=Date.now();model.healthAt=Date.now();model.workerOk=true;model.healthWorkerOk=true;model.healthLoaded=true;model.healthRecent=true;
    model.healthProfiles=['one','two'].map(name=>({name,status:'active',runtime_available:true,routing:{peer_direct:true}}));
    const response=(offset=0)=>({ok:true,status:{offset,total:3,page_size:2,paused:[],pairs:[{id:'p',endpoints:[{user:'a',report:{path:'udp'}},{user:'b',report:{path:'tcp',stale:true}}],status:'authorized'}]}});
    const start=model.selectConnections('peers');
    assert(requests[0].url.includes('profile=one'));
    model.peerProfile='two';model.peerPath='udp';model.peerSearch='bob';
    const next=model.resetPeerPage();assert(requests[1].url.includes('profile=two')&&requests[1].url.includes('search=bob')&&requests[1].url.includes('path=udp'));
    requests[1].resolve(response());await next;requests[0].resolve({ok:false,error:'obsolete'});await start;
    assert.equal(model.peerError,'');assert.equal(model.peerDirection(model.peerRows[0],0),'Direct UDP');assert.equal(model.peerDirection(model.peerRows[0],1),'Outdated reports');
    const page=model.peerPage(1);assert(requests[2].url.includes('offset=2'));requests[2].resolve(response(2));await page;
    assert.equal(model.peerHasNext,false);
  });
  await check('dashboard header delegates graphs and settings owns restore actions',()=>{
    let clicked=0;
    const {model,events}=component('layout.html','app');model.page='dashboard';model.$refs={restoreFile:{click(){clicked++;}}};
    model.setDashboardResources([{key:'cpu',value:'90%'}]);assert.equal(model.dashboardResources.length,1);
    model.dashboardSelect('cpu');assert.equal(model.dashboardChart,'cpu');assert.equal(events.at(-1)[0],'qeli-dashboard-chart');
    model.settingsOpen=true;model.statisticsLoaded=true;model.chooseRestore();assert.equal(model.settingsOpen,false);assert.equal(clicked,1);
    assert.equal(typeof model.downloadBackup,'function');
  });
  await check('dashboard detail links open the selected transport, client and operation journal views',async()=>{
    const transport=component('transport.html','transportHealthPage',{window:{location:{search:'?profile=udp-quic&view=peers'}}});
    let profile,peerView=false;
    transport.model.refresh=async()=>{transport.model.profiles=[{name:'udp-quic'}];transport.model.resolveRequestedProfile();};
    transport.model.openDetails=p=>{profile=p.name;};
    transport.model.selectPeers=()=>{peerView=true;};
    transport.model.init();await Promise.resolve();await Promise.resolve();
    assert.equal(profile,'udp-quic');assert(peerView);
    const client=component('client.html','clientPage',{window:{location:{search:'?profile=office-link'}}});
    let outbound;
    client.model.load=async()=>{client.model.profiles=[{name:'office-link'}];client.model.resolveRequestedProfile();};
    client.model.openDiagnostics=p=>{outbound=p.name;};
    client.model.init();await Promise.resolve();await Promise.resolve();assert.equal(outbound,'office-link');
    const logs=component('logs.html','logsPage',{window:{location:{search:'?view=operations'}}});
    let operations=false;logs.model.showOperations=()=>{operations=true;};logs.model.init();assert(operations);
  });
  for(const ok of [true,false]) await check('dashboard bandwidth '+(ok?'success':'failure')+' owns its original modal',async()=>{
    let finish,writes=0;const {model}=component('dashboard.html','dashboard',{apiFetch:(url,opts)=>{
      if(!opts?.method)return {ok:true,user:{username:url.split('/').at(-1),bandwidth:{limit_mbps:0}},revision:userRevision};
      writes++;return new Promise(r=>finish=r);
    }});
    model.load=async()=>{}; model.statusFresh=true;model.inboundFresh=true;model.statusAt=model.inboundAt=Date.now();
    await model.openBw({username:'A',profile:'p',bandwidth_limit_mbps:1});model.bwModal.mbps=1;
    const save=model.saveBw();await model.saveBw();assert.equal(writes,1,'Enter/button cannot duplicate a pending write');
    await model.openBw({username:'B',profile:'p',bandwidth_limit_mbps:2});const next=model.bwModal;
    finish({ok,error:'old failure',message:'saved A'});await save;assert.equal(model.bwModal,next);assert(model.bwModal.show);assert.equal(model.bwModal.username,'B');
  });
  await check('client save and edit responses cannot close or replace a newer form',async()=>{
    let finish,writes=0;const {model,context}=component('client.html','clientPage',{apiFetch:()=>{writes++;return new Promise(r=>finish=r);}});
    model.refresh=async()=>{}; model.openCreate();model.form.name='A';const save=model.save();await model.save();assert.equal(writes,1);
    model.openCreate();model.form.name='B';finish({ok:true,name:'A'});await save;assert(model.formOpen);assert.equal(model.form.name,'B');
    context.apiFetch=()=>new Promise(r=>finish=r);const edit=model.openEdit('A');model.openCreate();model.form.name='B';
    finish({ok:true,raw:'[qeli]\nserver = fixture\n',revision:'r1'});await edit;assert.equal(model.form.name,'B');
  });
  for(const method of ['create','save','saveGroup','saveLimit','doReset']) for(const ok of [true,false]) await check('users '+method+' '+(ok?'success':'failure')+' preserves a newly opened modal',async()=>{
    const request=userMutationFixture();const {model}=component('users.html','usersPage',{apiFetch:request.apiFetch});
    model.load=async()=>{};model.loadGroups=async()=>{};model.loadUsage=async()=>{};
    if(method==='saveGroup')model.openGroup();else if(method==='saveLimit'||method==='doReset'){model.openUsage('A',{revision:userRevision,data_limit_gb:0,expire_at:null},method==='doReset'?'reset':'limit');model.usageForm.data_limit_gb=1;}else if(method==='save')model.openEdit({username:'A',revision:userRevision});else model.openCreate();
    model.form.username='A';model.form.plainPassword='fixture';model.groupForm.name='A';
    const save=model[method]();await model[method]();assert.equal(request.writes.length,1);
    model.openCreate();model.form.username='B';const next=model.form;request.finish({ok,error:'old failure',message:'saved A'});await save;
    assert.equal(model.modal,'create');assert.equal(model.form,next);assert.equal(model.modalError,'');assert.equal(model.modalSaving,false);
  });
  await check('late generated sharing credentials never enter another user modal',async()=>{
    let finish;const {model}=component('users.html','usersPage',{apiFetch:()=>new Promise(r=>finish=r)});
    model.profiles=[{name:'fixture-profile',enabled:true}];
    model.openShare({username:'A'});model.share.host='fixture';const request=model.generateShare();
    assert.equal(typeof finish,'function','the selected profile must let the request start');
    model.openShare({username:'B'});finish({ok:true,uri:'qeli://A',qr_svg:'<svg></svg>',reset:true,new_password:'A-fixture'});await request;
    assert.equal(model.share.user,'B');assert.equal(model.share.uri,'');assert.equal(model.share.newPassword,'');
  });
  await check('editing and deleting users use the revision of the displayed snapshot', async () => {
    const calls = [];
    const freshRevision = 'b'.repeat(64);
    const {model} = component('users.html', 'usersPage', {apiFetch: async (url, opts = {}) => {
      if (url.endsWith('/peer-policy')) return {ok:true};
      calls.push({url, ...opts});
      return {ok:false, kind:'user_revision_conflict', current_revision:freshRevision, error:'Account changed'};
    }});
    const account = {username:'alice', revision:userRevision, group:'staff', max_sessions:2};
    model.load = async () => { model.users = [{...account, revision:freshRevision, group:'guests'}]; };
    model.openEdit(account);
    await model.load();
    model.form.max_sessions = 3;
    await model.save();
    assert.equal(JSON.parse(calls[0].body).expected_revision, userRevision);
    assert.equal(model.form.revision, userRevision, 'a stale draft must not adopt a newer revision');
    assert.equal(model.modalError, 'Account changed');
    await model.del(account);
    assert.equal(calls[1].headers['X-Qeli-Revision'], userRevision);
    model.users = [account];
    model.selected = ['alice'];
    model.confirmDialog = async () => { await model.load(); return true; };
    await model.bulkAction('delete');
    assert.equal(calls[2].headers['X-Qeli-Revision'], userRevision);
  });
  await check('live refresh deselects replaced users before a bulk delete', async () => {
    const replaced = {username:'alice', revision:userRevision};
    const stable = {username:'bob', revision:'c'.repeat(64)};
    const current = [{...replaced, revision:'b'.repeat(64)}, stable];
    const writes = [];
    const {model} = component('users.html', 'usersPage', {apiFetch: async (url, opts) => {
      if (url === 'api/users') return {ok:true, users:current};
      if (opts?.method === 'DELETE') writes.push([url, opts.headers['X-Qeli-Revision']]);
      return {ok:true};
    }});
    model.users = [replaced, stable];
    model.selected = ['alice', 'bob'];
    await model.refreshUsers();
    assert.deepEqual(Array.from(model.selected), ['bob']);
    model.confirmDialog = async () => true;
    model.loadGroups = model.loadProfiles = model.loadUsage = async () => {};
    await model.bulkAction('delete');
    assert.deepEqual(writes, [['api/users/bob', stable.revision]]);
  });
  await check('account status changes keep the revision shown before confirmation', async () => {
    const calls = [];
    const account = {username:'alice', revision:userRevision};
    const changed = {...account, revision:'b'.repeat(64)};
    const {model} = component('users.html', 'usersPage', {apiFetch:async (url, opts) => {
      calls.push([url, opts.headers['X-Qeli-Revision']]);
      return {ok:false, kind:'user_revision_conflict'};
    }});
    model.load = async () => model.applyUserList([changed]);
    model.confirmDialog = async () => { await model.load(); return true; };
    model.users = [account];
    model.selected = ['alice'];
    await model.bulkAction('disable');
    await model.setEnabled(account, false);
    assert.deepEqual(calls, [
      ['api/users/alice/disable', userRevision],
      ['api/users/alice/disable', userRevision],
    ]);
  });
  await check('QR modal retains a password reset until the reply arrives', async () => {
    let finish;
    let sent;
    const {model, html} = component('users.html', 'usersPage', {apiFetch: (_url, request) => {
      sent = JSON.parse(request.body);
      return new Promise(resolve => { finish = resolve; });
    }});
    model.profiles = [{name:'fixture-profile', enabled:true}];
    model.openShare({username:'fixture', revision:userRevision});
    model.applyUserList([{username:'fixture', revision:'b'.repeat(64)}]);
    model.share.host = 'vpn.example.test';
    const pending = model.generateShare(true);
    assert.equal(sent.expected_user_revision, userRevision);
    assert.match(html, /modal-close\b[^"]*" @click="closeModal\(\)" :disabled="!!share.resetting"/);
    model.closeModal();
    assert.equal(model.modal, 'share');
    finish({ok:true, reset:true, new_password:'fixture-password', uri:'qeli://fixture'});
    await pending;
    assert.equal(model.share.newPassword, 'fixture-password');
    assert.equal(model.share.uri, 'qeli://fixture');
    model.closeModal();
    assert.equal(model.modal, null);
  });
  await check('group forms and confirmations keep the reviewed revision', async () => {
    const requests = [];
    const {model} = component('users.html', 'usersPage', {apiFetch: async (url, opts) => {
      if (opts) {
        requests.push({url, opts});
        return {ok:false, kind:'group_revision_conflict', error:'This group changed'};
      }
      return {ok:true, groups:{office:{max_sessions:7}}, revisions:{office:'b'.repeat(64)}};
    }});
    const old = {name:'office', revision:userRevision, max_sessions:2};
    model.openGroup(old);
    await model.loadGroups();
    await model.saveGroup();
    assert.equal(JSON.parse(requests[0].opts.body).expected_revision, userRevision);
    assert.equal(model.modal, 'group');
    assert.equal(model.modalError, 'This group changed');
    const target = {...old};
    model.confirmDialog = async () => {
      target.revision = 'b'.repeat(64);
      return true;
    };
    await model.delGroup(target);
    assert.equal(requests[1].opts.headers['X-Qeli-Revision'], userRevision);
  });
  await check('saved user and group changes refresh the list with a pending warning', async () => {
    const {model, events} = component('users.html', 'usersPage', {apiFetch: async () => ({
      ok:false, saved:true, error:'Worker confirmation unavailable',
    })});
    let userLoads = 0, groupLoads = 0;
    model.load = async () => { userLoads++; };
    model.loadGroups = async () => { groupLoads++; };
    model.openCreate();
    model.form.username = 'fixture';
    model.form.plainPassword = 'fixture-password';
    await model.create();
    model.openGroup();
    model.groupForm.name = 'staff';
    await model.saveGroup();
    await model.delGroup({name:'staff', revision:userRevision});
    assert.equal(model.modal, null);
    assert.equal(userLoads, 1);
    assert.equal(groupLoads, 2);
    assert.deepEqual(events.map(([, event]) => event.type), ['warn', 'warn', 'warn']);
  });
  await check('remaining panel timers/listeners and delayed client-connect reload have cleanup',async()=>{
    for(const [file,factory] of [['dashboard.html','dashboard'],['users.html','usersPage'],['client.html','clientPage'],['layout.html','app']]){
      const timers=[],cleared=[],listeners=[],removed=[];let calls=0;
      const {model,context}=component(file,factory,{setInterval:fn=>{timers.push(fn);return timers.length;},clearInterval:id=>{if(id!=null)cleared.push(id);},setTimeout:fn=>{timers.push(fn);return timers.length;},clearTimeout:id=>{if(id!=null)cleared.push(id);},document:{readyState:'loading',hidden:false,getElementById:()=>null,addEventListener:(type,fn)=>{if(type==='visibilitychange')listeners.push(fn);},removeEventListener:(type,fn)=>removed.push(fn)},apiFetch:async()=>{calls++;return{ok:false,error:'fixture'};}});
      await model.init();if(factory==='clientPage')await model.changeConnection({name:'fixture',revision:'r1'});model.destroy();const before=calls;
      for(const fn of timers)fn();for(const fn of listeners)fn();await Promise.resolve();assert.equal(calls,before);assert.equal(cleared.length,timers.length);assert.equal(removed.length,listeners.length);
    }
  });

  await check('pending dashboard/client saves preserve later edits and omit UI flags from API',async()=>{
    for(const kind of ['dashboard','client']){
      let finish,sent;const {model}=component(kind+'.html',kind==='client'?'clientPage':'dashboard',{apiFetch:(url,opts)=>{
        if(kind==='dashboard'&&!opts?.method)return {ok:true,user:{username:'A',bandwidth:{limit_mbps:0}},revision:userRevision};
        sent=JSON.parse(opts.body);return new Promise(r=>finish=r);
      }});
      model.load=async()=>{};model.refresh=async()=>{};
      if(kind==='client'){model.openCreate();model.form.name='A';}else {model.statusFresh=true;model.inboundFresh=true;model.statusAt=model.inboundAt=Date.now();await model.openBw({username:'A',profile:'p',bandwidth_limit_mbps:1});model.bwModal.mbps=1;}
      const pending=kind==='client'?model.save():model.saveBw();
      if(kind==='client')model.form.server='later';else model.bwModal.mbps=2;
      finish({ok:true,name:'A'});await pending;
      assert(kind==='client'?model.formOpen:model.bwModal.show);assert(!('saving' in sent));
    }
  });
  for(const method of ['create','save','saveGroup','saveLimit'])await check('users '+method+' keeps edits made during a successful save',async()=>{
    const request=userMutationFixture();const {model}=component('users.html','usersPage',{apiFetch:request.apiFetch});model.load=async()=>{};model.loadUsage=async()=>{};model.loadGroups=async()=>{};
    let owner;if(method==='saveGroup'){model.openGroup();model.groupForm.name='A';owner=model.groupForm;}else if(method==='saveLimit'){model.openUsage('A',{revision:userRevision,data_limit_gb:0,expire_at:null},'limit');model.usageForm.data_limit_gb=1;owner=model.usageForm;}else{if(method==='save')model.openEdit({username:'A',revision:userRevision});else model.openCreate();model.form.username='A';model.form.plainPassword='fixture';owner=model.form;}
    const pending=model[method]();owner.later_edit='retained';assert.equal(request.writes.length,1);request.finish({ok:true});await pending;assert(model.modal);assert.equal(owner.later_edit,'retained');assert(!model.modalSaving);
  });
  await check('users usage errors are visible and an obsolete failure cannot clear newer addresses',async()=>{
    const pending=[];const {model,context}=component('users.html','usersPage',{apiFetch:url=>new Promise(resolve=>pending.push({url,resolve}))});
    const old=model.loadUsage(),fresh=model.loadUsage();const background=model.loadUsage(true);assert.equal(pending.length,2);await background;
    assert(pending.every(req=>req.url==='api/usage'));
    pending[1].resolve({ok:true,usage:[{username:'A',online:true,active_addresses:['10.1.2.3','2001:db8::1']}]});await fresh;
    pending[0].resolve({ok:false,error:'obsolete'});await old;
    assert.equal(model.activeAddressesByUser.A[0],'10.1.2.3');assert.equal(model.readErrors.usage,'');
    model.reservationConfig={profiles:[{name:'p',enabled:true,tun:{ip_mode:'dual'},pool:{cidr:'10.1.2.0/24',ipv6:{cidr:'2001:db8::/64'}}}]};
    const addresses=model.addressRows({username:'A',static_ipv6:'2001:db8::1'});
    assert.equal(addresses.length,2);
    assert(addresses[1].active && addresses[1].fixed);
    context.apiFetch=async()=>({ok:false,error:'current failure'});await model.loadUsage();assert.match(model.readErrors.usage,/current failure/);assert.equal(Object.keys(model.activeAddressesByUser).length,0);assert.equal(model.usage.length,1);
  });
  await check('client import completion and duplicate submits belong to the original import modal',async()=>{
    let finish,writes=0;const {model}=component('client.html','clientPage',{apiFetch:()=>{writes++;return new Promise(r=>finish=r);}});model.refresh=async()=>{};
    model.openImport();model.importLink='A';const pending=model.doImport();await model.doImport();assert.equal(writes,1);
    model.openImport();model.importLink='B';finish({ok:true,name:'A'});await pending;assert(model.importOpen);assert.equal(model.importLink,'B');assert(!model.importSaving);
  });

  for(const kind of ['dashboard','client','users'])await check(kind+' rejects malformed collection replies without corrupting the snapshot',async()=>{
    const factory=kind==='client'?'clientPage':kind==='users'?'usersPage':'dashboard';const {model,context}=component(kind+'.html',factory);
    let healthy=true;context.apiFetch=async url=>url.startsWith('api/clients?')?(healthy?clientPageReply(url,[]):{ok:true,clients:'broken'}):url.endsWith('profiles')?{ok:true,profiles:healthy?[]:'broken'}:url.endsWith('users')?{ok:true,users:healthy?[]:'broken'}:url.endsWith('config')?{ok:true,config:{profiles:[]}}:{ok:true,profiles:[],usage:[],groups:{}};
    await model.load();healthy=false;await model.load();assert(model.loadError);assert(Array.isArray(kind==='dashboard'?model.clients:kind==='client'?model.profiles:model.users));
  });

  await check('shared layout exposes translations to CSP Alpine child expressions',async()=>{
    const {model}=component('layout.html','app',{window:{qeliT:s=>'translated '+s,qeliTf:(s,...v)=>s+v.join('/')}});assert.equal(model.qeliT('fixture'),'translated fixture');assert.equal(model.qeliTf('{}',1,2),'{}1/2');
  });
  const quickReply = () => ({ok:true,config:{profiles:[]},revision:'r1'});
  const builtReply = id => ({ok:true,profile:{name:id,bind:{port:8447,transport:'tcp'}}});
  await check('quickstart captures IP mode before reading and confirming, with one build/restart',async()=>{
    let read,writes=0,restarts=0,sent;
    const {model}=component('quickstart.html','quickstartPage',{
      apiFetch:(url,opts)=>url.startsWith('api/config/quickstart/') && !opts?.method ? Promise.resolve(builtReply('plain')) : opts?.method ? (writes++,sent=JSON.parse(opts.body),Promise.resolve(builtReply('plain'))) : new Promise(r=>read=r),
      restartServer:async()=>{restarts++;return true;},
    });
    const pending=model.quickStart(model.modes.find(m=>m.id==='plain'));
    await model.quickStart(model.modes[0]);read(quickReply());await pending;
    const selection=model.prepareLaunch('ipv4');read(quickReply());await selection;
    assert(model.canConfirmLaunch);model.ipMode='ipv6';assert(!model.canConfirmLaunch);
    model.ipMode='ipv4';await Promise.all([model.confirmLaunch(),model.confirmLaunch()]);
    assert.equal(sent.ip_mode,'ipv4');assert.equal(sent.expected_revision,'r1');assert.equal(writes,1);assert.equal(restarts,1);assert.equal(model.qs.busy,null);
    assert.equal(model.qs.done.ok,true);
  });
  for(const reply of [null,{ok:false,error:'fixture read failed'},{ok:true,config:null,revision:'r1'},{ok:true,config:{profiles:{}},revision:'r1'},{ok:true,config:{profiles:[null]},revision:'r1'},{ok:true,config:{profiles:[]}}])await check('quickstart invalid config/revision releases busy and never builds: '+JSON.stringify(reply),async()=>{
    let writes=0;const {model,events}=component('quickstart.html','quickstartPage',{apiFetch:async(url,opts)=>{if(opts?.method)writes++;return reply;}});
    await model.quickStart(model.modes[0]);assert.equal(model.qs.busy,null);assert.equal(writes,0);assert(model.launch.error);assert(!model.canConfirmLaunch);
  });
  await check('quickstart cancellation, stale revision and malformed build never restart',async()=>{
    for(const variant of ['cancel','conflict','bad build']){
      let writes=0,restarts=0;const {model}=component('quickstart.html','quickstartPage',{
        apiFetch:async(url,opts)=>opts?.method?(writes++,variant==='conflict'?{ok:false,kind:'config_conflict',error:'stale'}:{ok:true,profile:null}):url.startsWith('api/config/quickstart/')?builtReply('plain'):quickReply(),
        qeliConfirm:async()=>variant!=='cancel',restartServer:async()=>{restarts++;return true;},
      });
      await model.quickStart(model.modes.find(m=>m.id==='plain'));if(variant==='cancel')model.closeLaunch();await model.confirmLaunch();assert.equal(writes,variant==='cancel'?0:1);assert.equal(restarts,0);assert.equal(model.qs.busy,null);
    }
  });
  await check('quickstart delegates socket overlap to the server preview and never writes a rejected plan',async()=>{
    let writes=0;const {model,context}=component('quickstart.html','quickstartPage');
    const profiles=[{name:'plain',bind:{port:9443,transport:'udp'}},{name:'other',bind:{port:9443,transport:'udp'}}];
    context.apiFetch=async(url,opts)=>opts?.method?(writes++,builtReply('plain')):url.startsWith('api/config/quickstart/')?{ok:false,error:'socket overlap'}:{ok:true,revision:'r1',config:{profiles}};
    context.restartServer=async()=>true;await model.quickStart(model.modes.find(m=>m.id==='plain'));await model.confirmLaunch();assert.equal(writes,0);model.closeLaunch();
    const existing=()=>({ok:true,profile:{name:'plain',bind:{port:9443,transport:'udp'}}});
    context.apiFetch=async(url,opts)=>opts?.method?(writes++,existing()):url.startsWith('api/config/quickstart/')?existing():{ok:true,revision:'r1',config:{profiles}};
    profiles[1].bind.transport='tcp';await model.quickStart(model.modes.find(m=>m.id==='plain'));await model.confirmLaunch();assert.equal(writes,1);
    assert(model.modes.every(m=>Object.keys(m).every(k=>['id','name','transport','port','tag','flag','desc'].includes(k))));
  });
  await check('quickstart restart failure retains saved/unconfirmed result and clipboard failures are visible',async()=>{
    for(const failure of [false,'throw']){
      const {model,context,events}=component('quickstart.html','quickstartPage',{apiFetch:async(url,opts)=>opts?.method||url.startsWith('api/config/quickstart/')?builtReply('plain'):quickReply(),restartServer:async()=>{if(failure==='throw')throw Error('rejected');return false;},navigator:{}});
      await model.quickStart(model.modes.find(m=>m.id==='plain'));await model.confirmLaunch();assert.equal(model.qs.done.ok,false);assert.equal(events.at(-1)[1].type,failure==='throw'?'error':'warn');
      await model.copy('fixture');assert.equal(events.at(-1)[1].msg,'Copy failed');
      context.navigator.clipboard={writeText:async()=>{throw Error('permission');}};await model.copy('fixture');assert.equal(events.at(-1)[1].msg,'Copy failed');
      context.navigator.clipboard={writeText:async()=>{}};await model.copy('fixture');assert.equal(events.at(-1)[1].msg,'Copied');
    }
  });
  await check('destroyed quickstart stops after read, confirmation or build without restart',async()=>{
    for(const stop of ['read','preview','build']){
      let finish,writes=0,restarts=0;const {model}=component('quickstart.html','quickstartPage',{
        apiFetch:async(url,opts)=>opts?.method?(writes++,stop==='build'?new Promise(r=>finish=()=>r(builtReply('plain'))):builtReply('plain')):url.startsWith('api/config/quickstart/')?(stop==='preview'?new Promise(r=>finish=()=>r(builtReply('plain'))):builtReply('plain')):stop==='read'?new Promise(r=>finish=()=>r(quickReply())):quickReply(),
        restartServer:async()=>{restarts++;return true;},
      });
      const start=model.quickStart(model.modes.find(m=>m.id==='plain'));const pending=stop==='build'?start.then(()=>model.confirmLaunch()):start;for(let n=0;n<100&&!finish;n++)await Promise.resolve();assert(finish,'fixture request did not start');model.destroy();finish();await pending;
      assert.equal(restarts,0);assert.equal(writes,stop==='build'?1:0);assert.equal(model.qs.done,null);assert.equal(model.qs.busy,null);
    }
  });
  const notifyReply = revision => ({ok:true,revision,config:{server_name:'fixture',telegram_enabled:true,telegram_token_set:true,telegram_token_hint:'…last',telegram_chat_id:'123',webhook_enabled:true,webhook_url:'https://fixture.invalid'}});
  await check('notification missing revision/malformed config blocks edits, writes and tests; retry is atomic',async()=>{
    const {model,context}=component('notifications.html','notificationsPage');let writes=0;
    for(const reply of [{ok:true,config:{}}, {ok:true,config:[],revision:'r1'}, {ok:true,config:null,revision:'r1'}, {ok:false,error:'fixture read failed'}]){
      context.apiFetch=async(url,opts)=>{if(opts?.method)writes++;return reply;};await model.init();model.toggle('telegram_enabled');await model.save();await model.testChan('telegram');assert(model.loadFailed);assert(!model.canEdit());assert.equal(writes,0);assert.equal(model.cfg.server_name,'');
    }
    context.apiFetch=async()=>notifyReply('r1');await model.init();assert(model.canEdit());assert.equal(model.cfg.telegram_token,'');assert.equal(model.tokenHint,'…last');
  });
  await check('notification duplicate load and reload while saving are suppressed; pending drafts survive',async()=>{
    let finish,reads=0;const {model,context}=component('notifications.html','notificationsPage',{apiFetch:()=>{reads++;return new Promise(r=>finish=r);}});
    const pending=model.init();await model.init();model.cfg.telegram_token='new draft';finish(notifyReply('r1'));await pending;assert.equal(reads,1);assert(model.loadFailed);assert.equal(model.cfg.telegram_token,'new draft');
    context.apiFetch=async()=>notifyReply('r1');await model.init();assert(model.canEdit());assert.equal(model.cfg.telegram_token,'new draft');
    let writes=0;context.apiFetch=()=>{writes++;return new Promise(r=>finish=r);};const save=model.save();await model.init();await model.save();await model.testChan('telegram');assert.equal(writes,1);model.cfg.telegram_token='newer';finish(notifyReply('r2'));await save;assert.equal(model.cfg.telegram_token,'newer');assert.equal(model.revision,'r2');
  });
  await check('notification stale or missing save revision preserves draft and requires reload',async()=>{
    for(const reply of [{ok:false,kind:'config_conflict',error:'stale fixture'},{ok:true,config:{telegram_token_set:true}}]){
      const {model,context}=component('notifications.html','notificationsPage',{apiFetch:async()=>notifyReply('r1')});await model.init();model.cfg.telegram_token='draft';let writes=0;context.apiFetch=async()=>{writes++;return reply;};await model.save();await model.save();assert.equal(writes,1);assert(model.loadFailed);assert.equal(model.cfg.telegram_token,'draft');assert.equal(model.revision,'r1');
    }
  });
  await check('notification channel drafts stay separate and tests use only the selected destination', async () => {
    const calls = [];
    const {model,context} = component('notifications.html','notificationsPage',{apiFetch:async()=>notifyReply('r1')});
    await model.init();
    assert(!model.dirty);
    model.toggleChannel();
    assert(model.dirty);
    assert.equal(model.channelState('telegram'),'Will be disabled');
    assert(model.discardingToken());
    model.selectChannel('webhook');
    model.toggleEvent('webhook','on_server_start');
    assert(!model.eventEnabled('on_server_start'));
    assert(model.cfg.telegram_events.on_server_start);
    model.cfg.telegram_token = 'draft-telegram';
    context.apiFetch = async (url, opts) => {
      calls.push({url, body:JSON.parse(opts.body)});
      return {ok:true,result:{ok:true,status:204}};
    };
    await model.testChan('webhook');
    assert.deepEqual(calls[0].body,{channel:'webhook',server_name:'fixture',webhook_url:'https://fixture.invalid'});
    await model.testChan('telegram');
    assert.deepEqual(calls[1].body,{channel:'telegram',server_name:'fixture',telegram_token:'draft-telegram',telegram_chat_id:'123'});
    assert(model.resultOk('telegram') && model.resultOk('webhook'));
    const pending = model.snapshot(model.cfg);
    context.apiFetch = async () => ({ok:true,revision:'r2',config:{...pending,telegram_token_set:false}});
    await model.save();
    assert(!model.dirty);
    assert(!model.discardingToken());
    assert.equal(model.cfg.telegram_token,'');
    assert.equal(model.channelState('telegram'),'Disabled');
  });
  await check('notification tests remain independent, reject duplicates and hide results for edited credentials',async()=>{
    const {model,context,events}=component('notifications.html','notificationsPage',{apiFetch:async()=>notifyReply('r1')});await model.init();events.length=0;
    const pending=[];context.apiFetch=(url,opts)=>new Promise(resolve=>pending.push({body:JSON.parse(opts.body),resolve}));
    const tg=model.testChan('telegram'),wh=model.testChan('webhook');await model.testChan('telegram');await model.save();await model.init();assert.equal(pending.length,2);
    model.cfg.telegram_chat_id='456';pending[0].resolve({ok:true,result:{ok:true,status:200}});pending[1].resolve({ok:true,result:{ok:false,error:'fixture delivery refused'}});await Promise.all([tg,wh]);
    assert.equal(model.resultFor('telegram'),null);assert.equal(model.resultFor('webhook').ok,false);assert.equal(events.length,1);assert.equal(events[0][1].type,'error');assert(!model.testingTg&&!model.testingWh);
    context.apiFetch=async()=>{throw Error('network fixture');};await model.testChan('telegram');assert.equal(model.resultFor('telegram').ok,false);assert.equal(events.at(-1)[1].type,'error');
    context.apiFetch=async()=>({ok:true});await model.testChan('webhook');assert.equal(model.resultFor('webhook').ok,false);
  });
  await check('notification destroyed during load/save/test never mutates returned UI state',async()=>{
    for(const op of ['init','save','testChan']){
      const {model,context,events}=component('notifications.html','notificationsPage',{apiFetch:async()=>notifyReply('r1')});await model.init();events.length=0;let finish;context.apiFetch=()=>new Promise(r=>finish=r);
      const pending=model[op]('telegram');model.destroy();finish(op==='testChan'?{ok:true,result:{ok:true}}:notifyReply('r2'));await pending;
      assert.equal(events.length,0);assert.equal(model.revision,'r1');assert.equal(model.resultTg,null);
    }
  });
  function loginFixture(fetch) {
    const els={};let handler;for(const id of ['loginForm','err','btn','btnText','btnSpin','username','password'])els[id]={value:'',style:{},disabled:false,classList:{add(){},remove(){}}};
    els.loginForm.addEventListener=(event,fn)=>handler=fn;const context={document:{getElementById:id=>els[id]},window:{location:{href:'login'}},fetch,AbortSignal};vm.createContext(context);
    const html=fs.readFileSync(path.join(templates,'login.html'),'utf8');for(const m of html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g))vm.runInContext(m[1],context);
    return {els,context,submit:()=>handler({preventDefault(){}})};
  }
  await check('login Enter/repeated submit sends once, preserves exact password and retries after failure',async()=>{
    let finish,writes=0,sent;const f=loginFixture((url,opts)=>{writes++;sent=JSON.parse(opts.body);return new Promise(r=>finish=r);});f.els.username.value=' admin ';f.els.password.value='  exact#;pass  ';
    const pending=f.submit();await f.submit();assert.equal(writes,1);assert.equal(sent.username,'admin');assert.equal(sent.password,'  exact#;pass  ');assert(f.els.btn.disabled);
    finish({ok:false,json:async()=>({ok:false,error:'fixture refused'})});await pending;assert.equal(f.els.err.textContent,'fixture refused');assert(!f.els.btn.disabled);
    const retry=f.submit();finish({ok:true,json:async()=>({ok:true})});await retry;await f.submit();assert.equal(writes,2);assert.equal(f.context.window.location.href,'.');assert(f.els.btn.disabled);
  });
  await check('login malformed responses and network failures never redirect or leave busy',async()=>{
    for(const response of [null,{}, {ok:'true'}]){
      const f=loginFixture(async()=>({ok:true,json:async()=>response}));f.els.username.value='a';f.els.password.value='b';await f.submit();assert.equal(f.els.err.textContent,'Sign in failed');assert(!f.els.btn.disabled);assert.equal(f.context.window.location.href,'login');
    }
    for(const broken of ['json','network']){
      const f=loginFixture(async()=>{if(broken==='network')throw Error('fixture offline');return{ok:true,json:async()=>{throw Error('fixture invalid JSON');}};});f.els.username.value='a';f.els.password.value='b';await f.submit();assert(!f.els.btn.disabled);assert.equal(f.context.window.location.href,'login');
    }
    let writes=0;const f=loginFixture(async()=>{writes++;});await f.submit();assert.equal(writes,0);assert.equal(f.els.err.textContent,'Enter a username and password');
  });


  function readyEditor(raw=false, overrides={}) {
    const result=component('config.html','configPage',overrides),m=result.model;
    m.loaded=true;m.revision='r1';m.view=raw?'raw':'form';m.cfg={profiles:[],auth:{brute_force:{}},web:{brute_force:{}},logging:{level:'info'}};
    m._original=JSON.stringify(m.cfg);m.rawOriginal='original';m.rawText='original';result.identityRead=m.loadIdentity;m.loadIdentity=()=>{};return result;
  }
  const configRead=(revision='r1',level='info')=>({ok:true,revision,config:{profiles:[],logging:{level}}});
  await check('config serializes form/raw reads and rejects unconfirmed dirty reloads',async()=>{
    const pending=[];const {model,context}=readyEditor(false,{apiFetch:url=>new Promise(resolve=>pending.push({url,resolve}))});
    const read=model.load();await model.readConfig('raw');await model.load();assert.equal(pending.length,2);
    pending.find(r=>r.url.endsWith('defaults')).resolve({ok:false,error:'fixture defaults'});pending.find(r=>r.url.endsWith('config')).resolve(configRead());await read;
    assert(model.loaded);assert(!model.loading);assert(model.defaultsError);const cfg=JSON.stringify(model.cfg);model.cfg.logging.level='debug';model.dirty=true;
    await model.load();await model.readConfig('raw');assert.equal(pending.length,2);assert.notEqual(JSON.stringify(model.cfg),cfg);
    context.qeliConfirm=async()=>false;await model.reloadCurrent();assert.equal(pending.length,2);assert(model.dirty);
  });
  for(const kind of ['form','raw'])await check('config '+kind+' load preserves pending edits and rejects malformed/revisionless replies',async()=>{
    const {model,context}=readyEditor(kind==='raw');let finish;context.apiFetch=url=>url.endsWith('defaults')?Promise.resolve({ok:false}):new Promise(r=>finish=r);
    const p=kind==='raw'?model.readConfig('raw'):model.load();if(kind==='raw')model.rawText='later draft';else model.cfg.logging.level='later';model.dirty=true;
    finish(kind==='raw'?{ok:true,revision:'r2',raw:'disk'}:configRead('r2','disk'));await p;assert(!model.loaded);assert(model.loadError);assert(model.dirty);assert.equal(kind==='raw'?model.rawText:model.cfg.logging.level,kind==='raw'?'later draft':'later');
    model.dirty=false;
    for(const reply of [null,{ok:true,config:null,raw:null,revision:'r1'},{ok:true,config:{profiles:[null]},raw:1,revision:'r1'},{ok:true,config:{profiles:[]},raw:'disk'}]){
      context.apiFetch=async url=>url.endsWith('defaults')?{ok:false}:reply;await(kind==='raw'?model.readConfig('raw'):model.load());assert(!model.loaded);assert(model.loadError);assert.equal(model.revision,'r1');
    }
  });
  await check('default endpoint rejection remains independent of successful config read',async()=>{
    const {model}=readyEditor(false,{apiFetch:async url=>{if(url.endsWith('defaults'))throw Error('fixture defaults offline');return configRead();}});
    await model.load();assert(model.loaded);assert.equal(model.defaultProfile,null);assert(model.defaultsError);
  });
  for(const operation of ['switch','reload'])await check('config '+operation+' confirmation retains newer drafts and excludes competing actions',async()=>{
    let confirm,reads=0;const {model}=readyEditor(false,{qeliConfirm:()=>new Promise(r=>confirm=r),apiFetch:async()=>{reads++;return configRead();}});model.cfg.logging.level='debug';model.dirty=true;
    const p=operation==='switch'?model.switchView('raw'):model.reloadCurrent();await model.switchView('raw');await model.save();await model.applyRestart();assert.equal(reads,0);assert.equal(model.action,'view');
    model.cfg.logging.level='later';confirm(true);await p;assert.equal(model.view,'form');assert.equal(model.cfg.logging.level,'later');assert.equal(reads,0);assert(model.dirty);assert.equal(model.action,null);
  });
  for(const raw of [false,true])await check('config '+(raw?'INI':'form')+' save reserves review and writes captured revision/draft once',async()=>{
    let confirm,reply,writes=0,sent;const {model}=readyEditor(raw,{qeliConfirm:()=>new Promise(r=>confirm=r),apiFetch:(url,opts)=>{writes++;sent=JSON.parse(opts.body);return new Promise(r=>reply=r);}});
    if(raw)model.rawText='reviewed';else model.cfg.logging.level='reviewed';model.dirty=true;
    const p=raw?model.saveRaw():model.save();await(raw?model.saveRaw():model.save());await model.applyRestart();await model.reloadCurrent();assert.equal(writes,0);assert.equal(model.action,'save');
    if(raw)model.rawText='newer';else model.cfg.logging.level='newer';confirm(true);for(let n=0;n<100&&!reply;n++)await Promise.resolve();assert(reply,'fixture request did not start');assert.equal(writes,1);assert.equal(sent.expected_revision,'r1');assert.equal(raw?sent.raw:sent.config.logging.level,'reviewed');
    reply({ok:true,revision:'r2'});await p;assert(model.dirty);assert.equal(model.revision,'r2');assert.equal(raw?model.rawOriginal:JSON.parse(model._original).logging.level,'reviewed');assert.equal(model.action,null);
  });
  for(const raw of [false,true])await check('config '+(raw?'INI':'form')+' save aborts a changed review owner and fails closed on missing returned revision',async()=>{
    let confirm,writes=0;const {model,context}=readyEditor(raw,{qeliConfirm:()=>new Promise(r=>confirm=r),apiFetch:async()=>{writes++;return{ok:true,revision:'r3'};}});
    if(raw)model.rawText='draft';else model.cfg.logging.level='draft';model.dirty=true;const p=raw?model.saveRaw():model.save();model.revision='r2';confirm(true);await p;assert.equal(writes,0);assert.equal(model.revision,'r2');assert(model.dirty);
    context.qeliConfirm=async()=>true;context.apiFetch=async()=>{writes++;return{ok:true};};await(raw?model.saveRaw():model.save());assert(!model.loaded);assert(model.loadError);assert(model.dirty);assert.equal(model.revision,'r2');
  });
  await check('apply restart cancellation/failure/new draft never starts restart and uncertainty retains socket requirement',async()=>{
    for(const mode of ['cancel','fail','new draft']){
      let restarts=0;const {model}=readyEditor(false,{qeliConfirm:async()=>mode!=='cancel',apiFetch:async()=>{if(mode==='new draft')model.cfg.logging.level='later';return mode==='fail'?{ok:false,error:'fixture refused'}:{ok:true,revision:'r2'};},fullRestartServer:async()=>{restarts++;return{ok:true,cameBack:true};}});
      model.cfg.logging.level='draft';model.dirty=true;await model.applyRestart();assert.equal(restarts,0);assert.equal(model.action,null);assert(!model.restarting);
    }
    let finish,calls=0;const {model}=readyEditor(false,{fullRestartServer:(_,revision)=>{assert.equal(revision,model.revision);calls++;return new Promise(r=>finish=r);}});model.needsFullRestart=true;const p=model.applyRestart();await model.applyRestart();for(let n=0;n<100&&!finish;n++)await Promise.resolve();assert.equal(calls,1);finish({ok:true,cameBack:false});await p;assert(model.needsFullRestart);
  });
  await check('ambiguous writes in form, INI and history require a fresh read', async () => {
    for (const kind of ['form','raw','history']) {
      let writes = 0;
      const fixture = (kind === 'history' ? recoveryFixture : opts=>readyEditor(kind === 'raw',opts))({
        apiFetch:async (_, options) => {
          assert(options.signal);
          assert.equal(options.confirmWrite,true);
          writes++;
          return {ok:false,error:'Network error — the server may be restarting'};
        },
      });
      const {model,events,settings,entry}=fixture;
      if (kind !== 'history') { model.dirty = true; model.rawText = 'draft'; model.cfg.logging.level = 'draft'; }
      const submit = () => kind === 'history' ? settings.restoreHistory(entry)
        : kind === 'raw' ? model.saveRaw() : model.save();
      assert.equal(await submit(),false);
      assert.equal(model.loaded,false);
      assert.equal(model.revision,'r1');
      assert.match(model.loadError,/not confirmed.*reload/i);
      assert.equal(model.action,null);
      assert.equal(events.at(-1)[1].type,'error');
      assert.equal(await submit(),false);
      assert.equal(writes,1);
    }
  });
  await check('restart needs explicit confirmation after hot-only or mixed saves', async () => {
    for (const requiresRestart of [false,true]) {
      let restarts = 0, restartPrompts = 0;
      const {model} = readyEditor(false,{
        apiFetch:async () => ({ok:true,revision:'r2',requires_restart:requiresRestart}),
        qeliConfirm:async (title) => {
          if (title !== 'Restart server') return true;
          restartPrompts++;
          return false;
        },
        fullRestartServer:async () => { restarts++; },
      });
      model.cfg.logging.level='draft';
      model.dirty=true;
      if (requiresRestart) assert.equal(await model.applyRestart(),false);
      else {
        assert.equal(await model.save(),true);
        assert.equal(await model.applyRestart(),false);
      }
      assert.equal(model.revision,'r2');
      assert.equal(model.dirty,false);
      assert.equal(restartPrompts,1);
      assert.equal(restarts,0);
    }
  });
  await check('applying a compatible config in either editor never restarts the server', async () => {
    for (const raw of [false,true]) {
      let writes = 0;
      const {model,events} = readyEditor(raw,{
        apiFetch:async (url, opts) => {
          assert.equal(url, raw ? 'api/config/raw' : 'api/config');
          assert.equal(opts.method,'PUT');
          writes++;
          return {ok:true,revision:'r2',requires_restart:false,hot_applied:{dns:1}};
        },
        fullRestartServer:async () => assert.fail('hot apply must not restart'),
      });
      if (raw) model.rawText = 'dns.upstream = 192.0.2.53';
      else model.cfg.profiles.push({name:'office', dns:{upstream:['192.0.2.53']}});
      model.dirty = true;
      assert.equal(await model.applyRestart(),true);
      assert.equal(writes,1);
      assert.equal(model.revision,'r2');
      assert.equal(model.dirty,false);
      assert.equal(events.at(-1)[1].type,'success');
    }
  });
  await check('identity read failures retain keys, newest response wins and only public fields are retained',async()=>{
    const {model,context}=component('config.html','configPage');const pending=[];context.apiFetch=()=>new Promise(r=>pending.push(r));
    const old=model.loadIdentity(),fresh=model.loadIdentity();pending[1]({ok:true,profiles:[{name:'fresh',public_key:'a'.repeat(64),private_key:'must not be retained'}]});await fresh;pending[0]({ok:false,error:'obsolete'});await old;
    assert.equal(model.identity[0].name,'fresh');assert(!('private_key'in model.identity[0]));assert.equal(model.identityError,'');assert(!model.identityLoading);
    context.apiFetch=async()=>({ok:false,error:'current failure'});await model.loadIdentity();assert.match(model.identityError,/current failure/);assert.equal(model.identity[0].name,'fresh');
    context.apiFetch=async()=>({ok:true,profiles:[null]});await model.loadIdentity();assert(model.identityError);assert.equal(model.identity[0].name,'fresh');
    context.apiFetch=async()=>({ok:true,profiles:[]});await model.loadIdentity();assert(model.identityLoaded);assert.equal(model.identityError,'');assert.equal(model.identity.length,0);
  });
  await check('identity rotation reserves confirmation, prevents duplicates and aborts replaced key owner',async()=>{
    let confirm,writes=0;const {model,context}=readyEditor(false,{qeliConfirm:()=>new Promise(r=>confirm=r),apiFetch:async(url,opts)=>{if(opts?.method)writes++;return{ok:true,profiles:[]};}});model.identity=[{name:'A',public_key:'a'.repeat(64)}];
    const p=model.rotateIdentity('A');await model.rotateIdentity('A');await model.save();model.identity=[{name:'A',public_key:'b'.repeat(64)}];confirm(true);await p;assert.equal(writes,0);assert.equal(model.action,null);
    model.loadIdentity=async()=>true;context.qeliConfirm=async()=>true;let finish;context.apiFetch=()=>{writes++;return new Promise(r=>finish=r);};const rotate=model.rotateIdentity('A');for(let n=0;n<100&&!finish;n++)await Promise.resolve();assert(finish,'fixture request did not start');await model.rotateIdentity('A');assert.equal(writes,1);finish({ok:true});await rotate;assert.equal(model.identityRotating,null);
  });
  await check('password hash preserves newer plaintext and config ownership, and suppresses duplicate requests',async()=>{
    let finish,writes=0,sent;const {model,context}=readyEditor(false,{apiFetch:(url,opts)=>{writes++;sent=JSON.parse(opts.body);return new Promise(r=>finish=r);}});model.adminPw='  original#;  ';
    const p=model.hashAdminPw();await model.hashAdminPw();await model.save();assert.equal(writes,1);assert.equal(sent.password,'  original#;  ');model.adminPw='newer';finish({ok:true,hash:'old hash'});await p;
    assert.equal(model.adminPw,'newer');assert.equal(model.cfg.web.password_hash,undefined);assert.equal(model.adminPwStatus,'err');assert(!model.adminPwHashing);
    context.apiFetch=async()=>({ok:true,hash:'new hash'});await model.hashAdminPw();assert.equal(model.cfg.web.password_hash,'new hash');assert.equal(model.adminPw,'');assert(model.dirty);
  });
  function recoveryFixture(overrides={},withEditor=true) {
    const {model,context,events}=readyEditor(false,overrides);
    const layout=fs.readFileSync(path.join(templates,'layout.html'),'utf8');
    vm.runInContext(layout.slice(layout.indexOf('function qeliHistoryPeriod()'),layout.indexOf("document.addEventListener('alpine:init', () => Alpine.data('app',")),context);
    context.window.addEventListener ||= ()=>{};
    context.window.removeEventListener ||= ()=>{};
    if(withEditor){
      const load=model.load;model.load=()=>{};
      context.qeliManagedPage('config',model).init();
      model.load=load;
    }
    const settings=alpineRuntime?alpineRuntime.reactive(context.app()):context.app();
    settings.settingsOpen=true;settings.settingsTab='recovery';
    settings.$dispatch=(...args)=>events.push(args);
    const entry={id:'snapshot',revision:'r0',created:1,bytes:1024};
    settings.history=[entry];settings.historyLoaded=true;settings.historyRevision='r1';
    return {settings,model,context,events,entry:settings.history[0]};
  }
  await check('recovery cancels obsolete reads and blocks restoring from a failed list',async()=>{
    const pending=[];
    const {settings,context}=recoveryFixture({apiFetch:(url,opts)=>new Promise(resolve=>pending.push({resolve,signal:opts.signal}))});
    const old=settings.openHistory();
    settings.setSettingsTab('backup');assert(pending[0].signal.aborted);
    const fresh=settings.setSettingsTab('recovery');
    pending[1].resolve({ok:true,current_revision:'r1',entries:[{id:'new',revision:'r0',created:1,bytes:1}]});await fresh;
    pending[0].resolve({ok:true,current_revision:'r1',entries:[{id:'old',revision:'r0'}]});await old;
    assert.equal(settings.history[0].id,'new');assert(settings.historyLoaded);assert(!settings.historyLoading);
    context.apiFetch=async()=>({ok:false,error:'history offline'});
    const stale=settings.history[0];await settings.openHistory();
    assert(settings.historyError);assert.equal(settings.history.length,0);assert.equal(await settings.restoreHistory(stale),false);
  });
  await check('history restore captures both revisions, serializes review and retains later edits',async()=>{
    for(const when of ['review','POST']){
      let confirm,reply,writes=0,sent;
      const {model,settings,entry}=recoveryFixture({qeliConfirm:()=>new Promise(r=>confirm=r),apiFetch:(url,opts)=>{
        writes++;sent=JSON.parse(opts.body);return new Promise(r=>reply=r);
      }});
      const p=settings.restoreHistory(entry);
      await settings.restoreHistory(entry);await settings.closeSettings();settings.setSettingsTab('backup');
      assert(settings.settingsOpen);assert.equal(settings.settingsTab,'recovery');assert.equal(model.action,'restore');
      if(when==='review'){model.cfg.logging.level='later';model.dirty=true;}
      confirm(true);
      if(when==='POST'){
        for(let n=0;n<100&&!reply;n++)await Promise.resolve();
        assert(reply,'fixture request did not start');model.cfg.logging.level='later';model.dirty=true;reply({ok:true,revision:'r2'});
      }
      await p;
      assert.equal(writes,when==='review'?0:1);
      if(sent){assert.equal(sent.expected_revision,'r1');assert.equal(sent.expected_snapshot_revision,'r0');}
      assert.equal(model.cfg.logging.level,'later');assert(model.dirty);assert.equal(model.action,null);assert.equal(settings.historyRestoring,null);
      if(when==='POST')assert(!model.loaded);
    }
  });
  await check('recovery refuses unversioned snapshots and checks the active configuration revision',async()=>{
    const {model,settings,context,entry}=recoveryFixture();
    context.apiFetch=async()=>({ok:true,current_revision:'other',entries:[entry]});
    assert.equal(await settings.openHistory(),false);
    assert(settings.historyError);assert(settings.historyStale);
    context.apiFetch=async url=>url==='api/config/history'
      ? {ok:true,current_revision:'other',entries:[entry]} : configRead('other');
    assert(await settings.reloadHistory());assert.equal(model.revision,'other');assert(!settings.historyStale);
    context.apiFetch=async()=>({ok:true,entries:[entry]});
    assert.equal(await settings.openHistory(),false);assert(!settings.canRestoreHistory(settings.history[0]));
    assert.equal(settings.historyNotice(entry),'Comparison unavailable');
    assert.equal(settings.historyNotice({details:{changes:[]}}),'File differs, but no parameter changes were detected');
    context.apiFetch=async()=>({ok:true,current_revision:'other',entries:[{...entry,identical:true}]});
    assert(await settings.openHistory());
    assert.equal(await settings.restoreHistory(settings.history[0]),false);
    assert.equal(settings.historyNotice(settings.history[0]),'Matches the current file');
  });
  await check('clean recovery refreshes the editor and the list without restarting',async()=>{
    const {model,settings,entry,context}=recoveryFixture();
    context.apiFetch=async(url,opts)=>opts?.method?{ok:true,revision:'r2'}:url==='api/config/history'
      ?{ok:true,current_revision:'r2',entries:[{...entry,identical:true}]}
      :url.endsWith('defaults')?{ok:false}:{...configRead('r2','restored'),needs_full_restart:true};
    assert.equal(await settings.restoreHistory(entry),true);assert.equal(model.cfg.logging.level,'restored');
    assert.equal(model.revision,'r2');assert(model.needsFullRestart);assert(settings.settingsOpen);
    assert.equal(settings.historyRevision,'r2');assert.equal(settings.history[0].identical,true);
  });
  await check('recovery works outside the configuration page without a second editor',async()=>{
    const {settings,context,entry}=recoveryFixture({},false);
    let writes=0;
    context.apiFetch=async(url,opts)=>{
      if(opts?.method){
        writes++;assert.equal(url,'api/config/history/snapshot/restore');
        assert.deepEqual(JSON.parse(opts.body),{expected_revision:'r1',expected_snapshot_revision:'r0'});
        return {ok:true,revision:'r2'};
      }
      assert.equal(url,'api/config/history');return {ok:true,current_revision:'r2',entries:[]};
    };
    assert(await settings.restoreHistory(entry));assert.equal(writes,1);assert.equal(settings.historyRevision,'r2');
    assert.equal(settings.history.length,0);
  });
  await check('remove confirmation retains profile identity after index shifts and aborts changed contents',async()=>{
    for(const changed of [false,true]){
      let confirm;const {model}=readyEditor(false,{qeliConfirm:()=>new Promise(r=>confirm=r)});const target={name:'A'},other={name:'B'};model.cfg.profiles=[target,other];const p=model.removeProfile(0);
      model.cfg.profiles.unshift({name:'inserted'});if(changed)target.name='edited';confirm(true);await p;assert.equal(model.cfg.profiles.includes(target),changed);assert(model.cfg.profiles.includes(other));assert.equal(model.action,null);
    }
  });
  for(const operation of ['read','identity','save','hash','restart'])await check('config destroy suppresses late '+operation+' effects',async()=>{
    let finish;const {model,context,events,identityRead}=readyEditor(false,{window:{removeEventListener(){}}});
    if(operation==='identity')model.loadIdentity=identityRead;
    context.apiFetch=url=>url.endsWith('defaults')?Promise.resolve({ok:false}):new Promise(r=>finish=r);context.fullRestartServer=()=>new Promise(r=>finish=r);
    let p;if(operation==='read')p=model.load();else if(operation==='identity')p=model.loadIdentity();else if(operation==='save'){model.cfg.logging.level='draft';model.dirty=true;p=model.save();}else if(operation==='hash'){model.adminPw='fixture';p=model.hashAdminPw();}else p=model.applyRestart();
    for(let n=0;n<100&&!finish;n++)await Promise.resolve();assert(finish,'fixture request did not start');model.destroy();finish(operation==='restart'?{ok:true,cameBack:true}:operation==='identity'?{ok:true,profiles:[{name:'late'}]}:{...configRead('r2','late'),hash:'late'});await p;
    assert.equal(model.revision,'r1');assert.equal(events.length,0);assert.equal(model.cfg.web.password_hash,undefined);assert.equal(model.identity.length,0);
  });
  await check('config beforeunload protects only dirty drafts and unregisters the exact handler',async()=>{
    let added,removed;const {model,context}=readyEditor(false,{window:{addEventListener:(e,f)=>{if(e==='beforeunload')added=f;},removeEventListener:(e,f)=>{if(e==='beforeunload')removed=f;}}});model.load=()=>{};context.qeliManagedPage('config',model);model.init();let prevented=0;const event={preventDefault(){prevented++;}};
    added(event);assert.equal(prevented,0);model.dirty=true;added(event);assert.equal(prevented,1);assert.equal(event.returnValue,'');model.destroy();assert.equal(removed,added);
  });
  await check('shared confirmation focuses cancel, traps both tab directions and restores original focus once',async()=>{
    const frames=[],nodes={};let active;const make=id=>nodes[id]={__v_skip:true,id,disabled:false,isConnected:true,getClientRects:()=>[1],getAttribute:()=>null,focus(){active=this;}};const origin=make('origin'),close=make('close'),cancel=make('qeli-confirm-cancel'),apply=make('apply');active=origin;
    const dialog=make('qeli-confirm-dialog');dialog.querySelectorAll=()=>[close,cancel,apply];dialog.contains=el=>[dialog,close,cancel,apply].includes(el);const document={readyState:'loading',addEventListener(){},getElementById:id=>nodes[id],get activeElement(){return active;}};
    const {model}=component('layout.html','app',{document,requestAnimationFrame:f=>frames.push(f)});model.$nextTick=f=>f();let answer;
    model.onConfirmRequest({title:'fixture',message:'fixture',resolve:v=>answer=v});assert.equal(active,cancel);let prevented=0;model.confirmTab({shiftKey:true,preventDefault(){prevented++;}});assert.equal(active,close);model.confirmTab({shiftKey:true,preventDefault(){}});assert.equal(active,apply);model.confirmTab({shiftKey:false,preventDefault(){}});assert.equal(active,close);assert.equal(prevented,1);
    origin.focus();model.confirmFocusIn({target:origin});assert.equal(active,cancel);model.confirmResolve(false);assert.equal(answer,false);frames.splice(0).forEach(f=>f());assert.equal(active,origin);
    const answers=[];model.onConfirmRequest({resolve:v=>answers.push(['old',v])});model.onConfirmRequest({resolve:v=>answers.push(['new',v])});model.confirmResolve(true);frames.splice(0).forEach(f=>f());assert.deepEqual(answers,[['old',false],['new',true]]);assert.equal(active,origin);
  });

  await check('API catalog filters methods and produces commands for the selected endpoint', async () => {
    let factory;
    const methods = [
      {method:'GET',path:'/api/v1/status',en:'Status',ru:'Состояние'},
      {method:'PUT',path:'/api/v1/config',en:'Save configuration',ru:'Сохранить настройки'},
      {method:'GET',path:'/api/v1/users/{username}',en:'Read VPN user',ru:'Пользователь VPN'},
      {method:'POST',path:'/api/v1/clients/{username}/bandwidth',en:'Set bandwidth',ru:'Лимит скорости'},
    ];
    let copied;
    const {model,html} = component('api_access.html','apiAccessPage',{
      URL, qeliLang:()=> 'ru', qeliT:value=>value, apiAccessPage:()=>factory(),
      Alpine:{data:(name,fn)=>{assert.equal(name,'apiAccessPage');factory=fn;}},
      document:{baseURI:'https://qeli.example/qeli/',addEventListener:(name,fn)=>{if(name==='alpine:init')fn();}},
      window:{matchMedia:()=>({matches:false})},
      navigator:{clipboard:{writeText:async value=>{copied=value;}}},
      apiFetch:async url=>{assert.equal(url,'api/tokens/methods');return {ok:true,methods};},
    });
    model.notify=()=>{};
    await model.showMethods();
    assert.equal(model.activeMethod.path,'/api/v1/status');
    assert.match(model.endpointPath(), /^\/qeli\/api\/v1\/status$/);
    assert(!html.includes('<details'));
    model.verb='PUT';
    assert.equal(model.activeMethod.path,'/api/v1/config');
    await model.copyRequest();
    assert.match(copied,/expected_revision/);
    assert.match(copied,/server\/restart/);
    assert.match(copied,/\.requires_restart == false/);
    assert.match(copied,/--connect-timeout 10 --max-time 180/);
    model.verb='';
    model.filter='пользователь vpn';
    assert.equal(model.filteredMethods.length,1);
    const command=model.curlExample(model.activeMethod);
    assert.match(command,/jq -rn --arg value "\$\{QELI_USERNAME:\?\}"/);
    assert.match(command,/https:\/\/qeli\.example\/qeli\/api\/v1/);
    assert.doesNotMatch(command,/request\.json/);
    assert.match(model.curlExample(methods[3]),/--data-binary '\{"mbps":25,"profile":"main"\}'/);
    assert.match(model.curlExample({method:'PUT',path:'/api/v1/config/raw'}),/--data-binary @request\.json/);
    assert.match(model.curlExample({method:'GET',path:'/api/v1/metrics'}),/if type != "object" then \./);
    for (const endpoint of ['/backup','/client/profiles/{name}/log/download']) {
      const command = model.curlExample({method:'GET',path:'/api/v1'+endpoint});
      assert.match(command,/set -o noclobber/);
      assert.match(command,/ > qeli-(?:backup\.tar\.gz|client\.log)/);
      assert.doesNotMatch(command,/\| qeli_ok/);
    }
    assert.match(model.curlExample({method:'POST',path:'/api/v1/restore'}),/Content-Type: application\/gzip/);
    assert.match(model.curlExample({method:'GET',path:'/api/v1/transport/tcp'}),/--get --data-urlencode "profile=.+\n.+--data-urlencode "session=/);
    assert.match(model.curlExample({method:'DELETE',path:'/api/v1/users/{username}'}),/X-Qeli-Revision: \$revision/);
    model.filter='unmatched method';
    assert.equal(model.activeMethod,null);
    assert.equal(model.curlExample(model.activeMethod),'');
  });

  await check('login fallback cannot send credentials in a GET', () => {
    const html = fs.readFileSync(path.join(templates,'login.html'),'utf8');
    assert.match(html,/<form[^>]+method="post"[^>]+action="api\/login"/);
    assert.match(html,/<button[^>]+type="submit"[^>]+disabled/);
    assert(!loginFixture(async()=>{}).els.btn.disabled);
  });
  await check('API token conflict refreshes the list without applying the action to the replacement', async () => {
    let factory, confirm;
    const old = 'a'.repeat(43), fresh = 'b'.repeat(43);
    let entry = {name:'automation', revision:old}, reads=0;
    const writes = [];
    const {model,context} = component('api_access.html','apiAccessPage',{
      qeliLang:()=> 'en',
      apiAccessPage:()=>factory(), Alpine:{data:(_name,fn)=>{factory=fn;}},
      document:{addEventListener:(name,fn)=>{if(name==='alpine:init')fn();}},
      apiFetch:async (url,opts)=>{
        assert.equal(url,'api/tokens');
        if (!opts) {reads++;return {ok:true,tokens:entry ? [entry] : []};}
        const request=JSON.parse(opts.body);
        writes.push(request);
        if (request.expected_revision !== entry.revision)
          return {ok:false,kind:'token_revision_conflict',error:'Token changed'};
        entry=null;
        return {ok:true};
      },
    });
    await model.loadTokens();
    await model.mutate('DELETE','automation',null);
    assert.equal(writes.length,0);
    context.qeliConfirm=()=>new Promise(resolve=>{confirm=resolve;});
    const pending=model.mutate('DELETE',entry.name,model.tokens[0].revision);
    entry={...entry,revision:fresh};
    confirm(true);
    await pending;
    assert.deepEqual(writes,[{name:'automation',expected_revision:old}]);
    assert.equal(reads,2); assert.equal(model.tokens[0].revision,fresh);
    assert.equal(model.tokenError,'Token changed');
    context.qeliConfirm=async()=>true;
    await model.mutate('DELETE',entry.name,model.tokens[0].revision);
    assert.deepEqual(writes[1],{name:'automation',expected_revision:fresh});
    assert.equal(model.tokens.length,0);
  });
  await check('dashboard retains current worker warnings when sessions fail and keeps partial restore details', async () => {
    let response = {ok:false,publication_started:true,error:'partial fixture',rollback_snapshot:'rollback-fixture.tar.gz'};
    const {model} = component('dashboard.html','dashboard',{apiFetch:async url => {
      if (url === 'api/status') return {ok:true,worker_ok:false,session_totals_available:false,profiles:[],warnings:['VPN unavailable']};
      if (url.startsWith('api/restore')) return response;
      return {ok:false,error:'live session list unavailable'};
    }});
    await model.load();
    assert.equal(model.sessionTotalsAvailable,false);
    assert.deepEqual(Array.from(model.warnings),['VPN unavailable']);
    assert.match(model.loadError,/live session list/);
    const event=()=>({target:{files:[{name:'backup-fixture',arrayBuffer:async()=>new ArrayBuffer(0)}]}});
    const {model:settings}=component('layout.html','app',{window:{qeliT:s=>s},apiFetch:async()=>response});
    settings.statisticsLoaded=true;
    await settings.restore(event());
    assert.equal(settings.restoreIssue.snapshot,'rollback-fixture.tar.gz');
    response = {ok:false,error:'subsequent preflight failed'};
    await settings.restore(event());
    assert.equal(settings.restoreIssue.snapshot,'rollback-fixture.tar.gz');
    settings.acknowledgeRestore();
    response = {ok:true,rollback_snapshot:'saved-fixture.tar.gz'}; await settings.restore(event());
    assert.equal(settings.restoreIssue.kind,'saved');
    assert.equal(settings.restoreIssue.snapshot,'saved-fixture.tar.gz');
    settings.acknowledgeRestore(); assert.equal(settings.restoreIssue,null);
  });
  await check('backup inspection is read-only and replacing history is independent of exact restore',async()=>{
    const calls=[];
    let hasStatistics=true, include=false, mode=true, inspectOk=true;
    const {model,context}=component('layout.html','app',{window:{qeliT:s=>s},apiFetch:async(url,options)=>{
      calls.push(url);
      if(url==='api/restore?inspect=1')return {ok:inspectOk,has_statistics:hasStatistics};
      return {ok:true,statistics_restored:url.includes('statistics=1')};
    }});
    model.statisticsLoaded=true;model.backupStatisticsSupported=true;
    context.qeliConfirm=async(title,message,options)=>{
      assert.equal(!!options.option,hasStatistics);
      if(options.option){assert.equal(options.option.checked,false);options.option.checked=include;}
      return mode;
    };
    const run=async()=>{model.acknowledgeRestore();await model.restore({target:{files:[{name:'a.tgz',size:10,arrayBuffer:async()=>new ArrayBuffer(10)}]}});};
    await run();
    assert.deepEqual(calls.splice(0),['api/restore?inspect=1','api/restore?exact=1']);
    include=true;mode='alternate';await run();
    assert.deepEqual(calls.splice(0),['api/restore?inspect=1','api/restore?statistics=1']);
    hasStatistics=false;await run();
    assert.deepEqual(calls.splice(0),['api/restore?inspect=1','api/restore']);
    inspectOk=false;await run();
    assert.deepEqual(calls.splice(0),['api/restore?inspect=1']);assert.equal(model.restoreIssue,null);
    model.backupStatisticsSupported=false;await run();
    assert.deepEqual(calls.splice(0),['api/restore']);
  });
  await check('dashboard restore preflights size, persists unconfirmed results and requires acknowledgement', async () => {
    let reads=0,writes=0,selected=0;
    const storage=new Map();
    const options={window:{qeliT:s=>s},sessionStorage:{
      getItem:key=>storage.get(key)||null,setItem:(key,value)=>storage.set(key,value),removeItem:key=>storage.delete(key),
    },apiFetch:async()=>{writes++;return {ok:false,confirmation_unknown:true,error:'fixture'};}};
    const {model,context}=component('layout.html','app',options);
    context.qeliConfirm=async()=>true;
    model.$refs={restoreFile:{click:()=>selected++}};
    const event=size=>({target:{files:[{name:'fixture.gz',size,arrayBuffer:async()=>{reads++;return new ArrayBuffer(0);}}]}});
    model.statisticsLoaded=true;
    await model.restore(event(17*1024*1024));assert.equal(reads,0);assert.equal(writes,0);
    await model.restore(event(1));assert.equal(writes,1);assert.equal(model.restoreIssue.kind,'unknown');
    model.chooseRestore();assert.equal(selected,0);
    await model.restore(event(1));assert.equal(writes,1);
    const second=component('layout.html','app',options).model;
    second.recallRestore();assert.equal(second.restoreIssue.kind,'unknown');
    second.acknowledgeRestore();assert.equal(storage.size,0);
  });
  await check('restore recovery state follows the panel base path and blocks restart until acknowledged',async()=>{
    const storage=new Map(),sessionStorage={getItem:k=>storage.get(k)||null,setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)};
    const document={baseURI:'https://fixture.invalid/qeli/',readyState:'loading',hidden:false,addEventListener(){},removeEventListener(){},getElementById(){return null;}};
    let writes=0;
    const options={URL,document,sessionStorage,apiFetch:async()=>{writes++;return {ok:false,error:'fixture'};}};
    const dashboard=component('layout.html','app',{...options,window:{location:{pathname:'/qeli/'}}}).model;
    dashboard.rememberRestore({kind:'partial',message:'fixture',snapshot:'fixture.tgz'});
    const config=component('layout.html','app',{...options,window:{location:{pathname:'/qeli/config'}}});
    assert.equal(config.model.restoreIssue.kind,'partial');
    assert.match(config.html,/qeli-restore-state-change\.window/);
    await assert.rejects(config.context.restartServer(),/Check and acknowledge/);
    assert.equal((await config.context.fullRestartServer()).ok,false);
    assert.equal(writes,0);
    dashboard.acknowledgeRestore();assert.equal(storage.size,0);
    assert.equal(component('layout.html','app',options).model.restoreIssue,null);
    dashboard.rememberRestore({kind:'saved',message:'fixture',snapshot:'fixture.tgz'});
    assert.equal(component('layout.html','app',options).context.qeliRestoreRecoveryPending(),false);
  });
  await check('dashboard invalidates aged session state and keeps health fresh at the 60-second cadence',async()=>{
    let now=1000;
    const {model,events}=component('dashboard.html','dashboard',{
      Date:class extends Date{static now(){return now;}},
      apiFetch:async url=>url==='api/status'?{ok:true,worker_ok:true,profiles:[],client_count:0,session_totals_available:true}:
        url==='api/transport/health'?{ok:true,worker_ok:true,profiles:[],summary:{}}:clientPageReply(url,[]),
    });
    model.statusCadenceChanged(60000);await model.load();await model.loadOverview();
    assert(model.canUseInbound);assert(model.healthFresh);
    now+=60000;assert(model.healthFresh);assert(model.canUseInbound);
    now+=15001;assert(!model.canUseInbound);assert(!model.healthFresh);
    model.armDataExpiry();model.armHealthExpiry();assert(!model.statusFresh);assert(!model.healthRecent);
    assert(events.some(([name])=>name==='qeli-dashboard-stale'));
    await model.load();await model.loadOverview();assert(model.canUseInbound);
    model.invalidateDashboard();assert(!model.canUseInbound);assert.equal(model.statusAt,null);
  });
  await check('dashboard missing counters remain unknown and match the header',async()=>{
    const {model}=component('dashboard.html','dashboard',{apiFetch:async url=>url==='api/status'?{ok:true,worker_ok:true,profiles:[]}:clientPageReply(url,[])});
    await model.load();assert.equal(model.sessionCountLabel,'—');assert.equal(model.totalSent,'—');assert.equal(model.totalRecv,'—');
  });
  await check('user session actions stay profile-scoped and never disable the account',async()=>{
    const user={username:'fixture',enabled:true,revision:userRevision};
    const rows=['tcp','udp'].map(profile=>({username:user.username,profile,kick_reconnect_supported:true}));
    let clients=[...rows,{...rows[0],username:'fixture-other',profile:'another'}];
    const writes=[];
    const {model}=component('users.html','usersPage',{apiFetch:async(url,opts)=>{
      if(url==='api/clients?search=fixture')return {ok:true,clients};
      writes.push([url,JSON.parse(opts.body)]);return {ok:true};
    }});
    model.load=async()=>{};
    model.users=[user];model.presenceAvailable=true;model.usageByUser={fixture:{online:true}};
    await model.kickUser(user);
    assert.deepEqual(Array.from(model.kickModal.profiles),['tcp','udp']);
    assert.equal(model.kickModal.mode,'allow');
    await model.confirmKick();
    await model.kickUser(user);
    model.selectKickProfile('udp');model.kickModal.mode='stop';
    await model.confirmKick();
    assert.deepEqual(writes,[
      ['api/clients/fixture/kick',{profile:'tcp',reconnect_allowed:true}],
      ['api/clients/fixture/kick',{profile:'udp',reconnect_allowed:false}],
    ]);
    await model.kickUser(user);clients=[];await model.confirmKick();
    assert(!model.canConfirmKick);assert.equal(writes.length,2);
    model.closeKick();clients=[{...rows[0],kick_reconnect_supported:false}];
    await model.kickUser(user);assert.equal(model.kickModal.mode,'stop');
    await model.confirmKick();assert.deepEqual(writes[2],['api/clients/fixture/kick',{profile:'tcp'}]);
    model.usageByUser.fixture.online=false;
    await model.kickUser(user);assert(!model.kickModal.show);
  });
  await check('dashboard prevents duplicate kicks for the same account and profile while pending',async()=>{
    const writes=[];let resolve;
    const {model}=component('dashboard.html','dashboard',{apiFetch:(url,opts)=>{
      if(url==='api/clients?search=fixture')return {ok:true,clients:model.clients};
      assert.equal(url,'api/clients/fixture/kick');
      assert.equal(opts.method,'POST');writes.push(JSON.parse(opts.body));return new Promise(r=>resolve=r);
    }});
    model.statusFresh=model.inboundFresh=true;model.statusAt=model.inboundAt=Date.now();
    const row={username:'fixture',profile:'p',kick_reconnect_supported:true};
    model.clients=[row];
    await model.kick(row);
    assert.equal(model.kickModal.mode,'allow');
    assert.equal(writes.length,0);
    const first=model.confirmKick();await new Promise(r=>setImmediate(r));
    assert.deepEqual(writes,[{profile:'p',reconnect_allowed:true}]);assert(!model.canKick(row));
    model.closeKick();assert(model.kickModal.show);
    await model.confirmKick();assert.equal(writes.length,1);
    resolve({ok:false,error:'fixture'});await first;assert(model.canKick(row));
    await model.kick(row);model.kickModal.mode='stop';
    const second=model.confirmKick();await new Promise(r=>setImmediate(r));
    assert.deepEqual(writes[1],{profile:'p',reconnect_allowed:false});
    resolve({ok:false,error:'fixture'});await second;
    await model.kick(row);assert.equal(model.kickModal.mode,'allow');
    model.clients=[];await model.confirmKick();assert.equal(writes.length,2);
    model.closeKick();
    const legacyRow={...row,session_id:1,kick_reconnect_supported:false};
    model.clients=[legacyRow,{...row,session_id:2}];
    await model.kick(legacyRow);
    assert.equal(model.kickModal.count,2);assert(model.kickModal.mixed);
    assert.equal(model.kickModal.mode,'allow');
    model.clients=[legacyRow,{...row,session_id:3}];
    await model.confirmKick();assert.equal(writes.length,2);assert(!model.canConfirmKick);
    model.closeKick();
    for (const supported of [undefined,false]) {
      const old={...row,kick_reconnect_supported:supported};
      model.clients=[old];await model.kick(old);
      assert.equal(model.kickModal.mode,'stop');
      const legacy=model.confirmKick();await new Promise(r=>setImmediate(r));
      assert.deepEqual(writes.at(-1),{profile:'p'});
      resolve({ok:false,error:'fixture'});await legacy;
    }
  });
  await check('dashboard personal bandwidth does not turn inherited limits or blanks into writes',async()=>{
    let own=0,reply={ok:false,kind:'user_revision_conflict',error:'fixture'},writes=[];
    const {model}=component('dashboard.html','dashboard',{apiFetch:async(url,opts)=>{
      if(!opts?.method)return {ok:true,user:{username:'fixture',bandwidth:{limit_mbps:own}},revision:userRevision};
      writes.push({body:JSON.parse(opts.body),headers:opts.headers});return reply;
    }});
    model.load=async()=>{};model.statusFresh=model.inboundFresh=true;model.statusAt=model.inboundAt=Date.now();
    const row={username:'fixture',profile:'p',bandwidth_limit_mbps:25};
    await model.openBw(row);assert.equal(model.bwModal.mbps,0);assert.equal(model.bwModal.effective,25);
    await model.saveBw();assert.equal(writes.length,0);
    for (const invalid of [null,'',-1,1.5,4294967296]) {model.bwModal.mbps=invalid;await model.saveBw();}
    assert.equal(writes.length,0);
    model.bwModal.mbps=10;await model.saveBw();assert.equal(writes.length,1);assert.equal(writes[0].headers['X-Qeli-Revision'],userRevision);
    assert(!model.bwModal.loaded);await model.saveBw();assert.equal(writes.length,1);
    own=10;reply={ok:true,message:'fixture'};await model.reloadBw();model.bwModal.mbps=0;
    await model.saveBw();assert.equal(writes[1].body.mbps,0);assert(!model.bwModal.show);
  });
  await check('unconfirmed lockout policy save disables retry until reloaded',async()=>{
    let writes=0;
    const {model,context}=component('blocked.html','blockedPage',{apiFetch:async(_,opts)=>{
      if(opts?.method){writes++;return {ok:false,confirmation_unknown:true,error:'fixture'};}
      return {ok:true,settings:{vpn:{},panel:{}},revision:'new-fixture'};
    }});
    context.qeliConfirm=async()=>true;model.policyLoaded=true;model.policyRevision='old-fixture';
    await model.savePolicy();assert.equal(writes,1);assert(!model.policyLoaded);assert.equal(model.policyRevision,'');
    await model.savePolicy();assert.equal(writes,1);await model.loadPolicy();assert(model.policyLoaded);assert.equal(model.policyRevision,'new-fixture');
  });
  await check('settings backup handles failures, validates download metadata and suppresses duplicate requests', async () => {
    let resolve,reads=0,clicked=0,revoked=0;
    const link={click(){clicked++;},remove(){}};
    const {model}=component('layout.html','app',{
      window:{qeliT:s=>s},
      AbortController, URL:{createObjectURL:()=> 'blob:fixture',revokeObjectURL:()=>revoked++},
      document:{readyState:'loading',addEventListener(){},removeEventListener(){},getElementById(){return null;},createElement:()=>link,body:{appendChild(){}}},
      fetch:async()=>{reads++;return new Promise(r=>resolve=r);},
    });
    const response=(ok,headers={},detail='fixture')=>({ok,status:ok?200:409,headers:{get:k=>headers[k]||null},text:async()=>detail,blob:async()=>({size:12})});
    model.statisticsLoaded=true;
    let run=model.downloadBackup();await model.downloadBackup();assert.equal(reads,1);
    resolve(response(false));await run;assert.equal(model.backupError,true);assert.equal(clicked,0);assert.equal(model.backupMessage,'fixture');
    run=model.downloadBackup();resolve(response(true,{'Content-Type':'text/html'}));await run;assert.equal(clicked,0);assert.equal(model.backupError,true);
    run=model.downloadBackup();resolve(response(true,{'Content-Type':'application/gzip','Content-Disposition':'attachment; filename="qeli-backup-123.tar.gz"','X-Qeli-Backup-Warning':'1'}));await run;
    assert.equal(clicked,1);assert.equal(link.download,'qeli-backup-123.tar.gz');assert.match(model.backupMessage,/warnings/);assert.equal(model.backupBusy,false);
  });
  await check('identity UI separates saved and confirmed active keys and blocks copying after unknown rotation', async () => {
    let reply={ok:true,profiles:[{name:'p',public_key:'saved',active_state:'active',active_public_key:'active'}]};
    const {model,context}=component('config.html','configPage',{apiFetch:async()=>reply});
    context.qeliConfirm=async()=>true;
    const copied=[];model.copyText=async key=>copied.push(key);
    await model.loadIdentity();const entry=model.identity[0];
    await model.copyIdentityKey(entry,true);await model.copyIdentityKey(entry,false);
    assert.deepEqual(copied,['active','saved']);
    reply={ok:false,confirmation_unknown:true,error:'fixture'};
    await model.rotateIdentity('p');assert.match(model.identityError,/unconfirmed/);
    await model.copyIdentityKey(entry,true);assert.equal(copied.length,2);
    reply={ok:true,profiles:[{name:'p',public_key:'new',active_state:'unknown',active_public_key:'stale'}]};
    await model.loadIdentity();assert.equal(model.identity[0].active_public_key,'');
    await model.copyIdentityKey(entry,false);assert.equal(copied.length,2);
    await model.copyIdentityKey(model.identity[0],false);assert.equal(copied.at(-1),'new');
  });
  await check('API language event and unconfirmed token operations require explicit review', async () => {
    let factory,lang='en',writes=0;
    const {model,html}=component('api_access.html','apiAccessPage',{
      qeliLang:()=>lang,apiAccessPage:()=>factory(),Alpine:{data:(_,fn)=>factory=fn},
      document:{addEventListener:(name,fn)=>{if(name==='alpine:init')fn();}},
      apiFetch:async(_,opts)=>opts?.method ? (writes++,{ok:false,confirmation_unknown:true,error:'fixture'}) : {ok:true,tokens:[{name:'fixture',revision:'r'}]},
    });
    const entry={en:'English',ru:'Russian'};lang='ru';model.languageChanged();
    assert.match(html,/@qeli-language-change\.window/);assert.equal(model.methodDescription(entry),'Russian');
    await model.loadTokens();await model.mutate('PUT','fixture','r');
    assert.equal(writes,1);assert.equal(model.tokenUnconfirmed,true);assert.equal(model.secret,'');
    await model.mutate('PUT','fixture','r');assert.equal(writes,1);
  });
  await check('release comparison distinguishes prereleases and ignores build metadata', () => {
    const {context}=component('layout.html','app');
    assert(context.verNewer('v0.8.8','v0.8.8-rc.2'));
    assert(context.verNewer('v0.8.8-rc.10','v0.8.8-rc.2'));
    assert(!context.verNewer('v0.8.8-rc.1','v0.8.8'));
    assert(!context.verNewer('v0.8.8+build.2','v0.8.8+build.1'));
  });
  await check('office route save distinguishes queued reload from application and invalidates unconfirmed preview', async () => {
    let reply={ok:true,reload_requested:true};
    const {model}=component('transport.html','transportHealthPage',{apiFetch:async()=>reply});
    model.selectedName='p';model.officeSelected=['a','b'];model.officePlan={revision:'r'};
    await model.requestOfficeRoutes(true);assert.match(model.officeMessage,/not confirmed/);assert.equal(model.officePlan,null);
    model.officePlan={revision:'r'};reply={ok:false,confirmation_unknown:true,error:'fixture'};
    await model.requestOfficeRoutes(true);assert.match(model.officeError,/Preview/);assert.equal(model.officePlan,null);
  });
  await check('dashboard still updates the session table if the status feed fails', async () => {
    const {model} = component('dashboard.html','dashboard',{apiFetch:async url => {
      if (url === 'api/status') return {ok:false,error:'status fixture unavailable'};
      return clientPageReply(url,[{username:'alice',profile:'a'}]);
    }});
    await model.load();
    assert.equal(model.loaded,true);
    assert.equal(model.clients[0].username,'alice');
    assert.equal(model.loadError,'status fixture unavailable');
  });
  await check('lockout conflict blocks resubmission until a confirmed reload', async () => {
    let reads=0, writes=0, confirm=false;
    const {model,context} = component('blocked.html','blockedPage',{apiFetch:async(_url,opts)=>{
      if (opts?.method) {writes++;return {ok:false,kind:'config_conflict',error:'conflict'};}
      return {ok:true,revision:'r'+(++reads),settings:{vpn:{max_attempts:reads},panel:{}}};
    }});
    context.qeliConfirm=async()=>confirm;
    await model.loadPolicy();
    model.policy.vpn.max_attempts=99;
    await model.savePolicy(); await model.savePolicy();
    assert.equal(writes,1); assert.equal(model.policyLoaded,false); assert.equal(model.policy.vpn.max_attempts,99);
    await model.loadPolicy();assert.equal(reads,1);assert.equal(model.policy.vpn.max_attempts,99);
    confirm=true;await model.loadPolicy();
    assert.equal(reads,2); assert.equal(model.policyRevision,'r2');assert.equal(model.policy.vpn.max_attempts,2);
  });
  await check('config history cannot discard an uncommitted reservation', async () => {
    let calls=0;
    const {model,settings,entry}=recoveryFixture({apiFetch:async()=>{calls++;return {ok:true};}});
    model.cfg.profiles=[{name:'a'}];model.openReservationDraft(0);model.reservationDraft.user='alice';
    assert.equal(settings.historyDraftBlocked,true);
    assert.equal(await settings.restoreHistory(entry),false);
    assert.equal(model.reservationDraft.user,'alice');assert.equal(calls,0);
  });
  await check('client connect confirms full routing and keeps the originally reviewed revision', async () => {
    let finish, write;
    const {model,context}=component('client.html','clientPage',{
      apiFetch:async (url, opts)=>{if(opts?.method){write={url,opts};return {ok:false,error:'conflict'};}return {ok:true,profiles:[]};}});
    context.qeliConfirm=()=>new Promise(resolve=>{finish=resolve;});
    const profile={name:'fixture',gateway:true,connected:false,revision:'reviewed'};
    const attempt=model.changeConnection(profile);
    profile.revision='later';
    await model.changeConnection(profile);
    assert.equal(write,undefined);
    finish(true);await attempt;
    assert.match(write.url,/\/connect$/);
    assert.equal(write.opts.headers['X-Qeli-Revision'],'reviewed');
    assert.equal(model.connectionPending.length,0);
  });
  await check('peer diagnostics run only while the matching view is visible and supported', async () => {
    let reads=0;
    const {model}=component('transport.html','transportHealthPage',{apiFetch:async()=>{reads++;return {ok:true,status:{offset:0,total:0,page_size:50,pairs:[],paused:[]}};}});
    model.workerOk=true;model.selectedName='a';model.detailView='configuration';
    await model.refreshPeers(true);assert.equal(reads,0);
    model.peerSupported=false;await model.selectPeers();assert.equal(reads,0);
    model.peerSupported=true;await model.selectPeers();assert.equal(reads,1);
    model.detailView='offices';await model.refreshPeers(true);assert.equal(reads,1);
  });
  await check('only the primary supervisor poll may pause other endpoints', async () => {
    let id=0;const timers=new Map();
    const {context}=component('layout.html','app',{setTimeout(fn,delay){timers.set(++id,{fn,delay});return id;},clearTimeout(key){timers.delete(key);}});
    const local=context.qeliPoll(async()=>false,1000);
    const other=context.qeliPoll(async()=>true,3000);
    for(const delay of [1000,2000,4000,8000]){
      const [key,timer]=Array.from(timers).find(([,v])=>v.delay===delay);timers.delete(key);await timer.fn();
      assert.equal(context.qeliPolling.paused,false);
      assert(Array.from(timers.values()).some(t=>t.delay===3000));
    }
    local.stop();other.stop();
  });
  await check('failed clipboard fallback is not announced as a copy', async () => {
    let succeeds=false, cleaned=0, focused=0;
    const origin={focus(){focused++;}};
    const body={appendChild(field){field.parentNode=this;},removeChild(field){cleaned++;field.parentNode=null;}};
    const {context}=component('layout.html','app',{navigator:{},document:{
      readyState:'loading',getElementById:()=>null,addEventListener(){},activeElement:origin,body,
      createElement:()=>({style:{},focus(){},select(){}}),execCommand:()=>succeeds,
    }});
    assert.equal(await context.qeliCopyText('fixture'),false);
    succeeds=true;assert.equal(await context.qeliCopyText('fixture'),true);
    assert.equal(cleaned,2);assert.equal(focused,2);
  });
  await check('quickstart does not derive a public endpoint from local panel access; switches are native buttons', () => {
    const {model,html}=component('quickstart.html','quickstartPage',{window:{location:{hostname:'[::1]'}}});
    assert.equal(model.endpointFor({bind:{address:'::',port:443,transport:'tcp'}}),'SERVER_ADDRESS:443 · TCP');
    assert.equal(model.endpointFor({bind:{address:'::1',port:443,transport:'tcp'}}),'[::1]:443 · TCP');
    assert(!html.includes('portClash'));
    const config=component('config.html','configPage').html;
    assert(!/<div\b[^>]*class="[^"]*\btoggle-wrap\b[^"]*"[^>]*@click=/s.test(config));
    assert.equal([...config.matchAll(/<button type="button" role="switch"/g)].length,34);
    assert(!component('layout.html','app').html.includes('data-a11y'));
  });
  await check('log polling stops on the administrative journal and resumes on the server log', async () => {
    let ticket=0;
    const active=new Set();
    const {model,html}=component('logs.html','logsPage',{
      setTimeout:()=>{active.add(++ticket);return ticket;},
      clearTimeout:id=>active.delete(id),
      apiFetch:async()=>({ok:true,entries:[]}),
    });
    assert.match(html,/<button[^>]+role="switch"[^>]+:aria-checked="autoRefresh"/);
    model.autoRefresh=true;
    model.handleAutoRefresh();
    assert.equal(active.size,1);
    await model.showOperations();
    assert.equal(active.size,0);
    model.showLogs();
    assert.equal(active.size,1);
    model.autoRefresh=false;
    model.handleAutoRefresh();
    assert.equal(active.size,0);
  });
  await check('log parser recognizes all formatted prefixes, not severity words in continuation lines', () => {
    const {model}=component('logs.html','logsPage');
    for(const prefix of ['', '12:00:00.001 ', '2026-12-15 12:00:00.001 ', '2026-12-15T12:00:00.001Z ', '1700000000.001 ']){
      assert.equal(model.parseLevel(prefix+'WARN  qeli::fixture: INFO in message'),'WARN');
    }
    assert.equal(model.parseLevel('    context includes ERROR marker'),'');
  });

  passed += await require('./test_panel_inter_profile.cjs').run(component);
  passed += await require('./test_panel_operations.cjs').run(component);
  passed += await require('./test_panel_sidebar.cjs').run(component);
  passed += await require('./test_panel_eight_fixes.cjs').run(component);
  console.log(`Panel editor regressions: ${passed} passed`);
}
module.exports = {component};
if (require.main === module) main().catch(error => { console.error(error); process.exitCode = 1; });
