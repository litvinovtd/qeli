import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';
const html=readFileSync(new URL('../src/web/templates/dashboard.html',import.meta.url),'utf8');
const layout=readFileSync(new URL('../src/web/templates/layout.html',import.meta.url),'utf8');
const i18n=readFileSync(new URL('../src/web/assets/i18n.js',import.meta.url),'utf8');
const probeHelper=layout.slice(layout.indexOf('function qeliRestartProbeAdvice('),layout.indexOf('function qeliRowMenu()'));
const script=html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
function fixture(apiFetch=async()=>({ok:true,capability:'authorized'})){
  const c={window:{},document:{hidden:false,addEventListener(){}},qeliT:v=>v,URLSearchParams,qeliStatusRefreshMs:()=>10000,apiFetch};
  vm.runInNewContext(probeHelper,c);
  vm.runInNewContext(script,c);
  const m=c.dashboard();
  m.warnings=[];m.healthProfiles=[];m.sys={};m.restartAdvisoryAt=Date.now();m.systemMetricsErr=true;
  return m;
}
const message=(m,text)=>m.attention.find(item=>item.message.startsWith(text));
test('confirmed denial shows exact server suggestion, not an automatic operation',()=>{
  const m=fixture();m.restartAdvisory={capability:'denied',install_cmd:'sudo qeli install-polkit --unit qeli-example.service --user qeli'};
  const item=message(m,'Full restart permission denied');
  assert.equal(item.severity,'warning');assert.equal(item.command,m.restartAdvisory.install_cmd);
  assert.match(html,/x-show="item.command" class="dash-alert-command" x-text="item.command"/);
  assert.match(html,/@click="loadRestartAdvisory\(true\)"/);
  assert.equal(item.retry,true);
});
test('unknown probe is informational; an authorized check clears an earlier warning',()=>{
  const m=fixture();m.restartAdvisory={capability:'unknown',reason:'pkcheck_timeout'};
  const item=message(m,'Full restart check: pkcheck did not answer');
  assert.equal(item.severity,'info');assert.equal(item.retry,true);
  assert.equal(item.command,'systemctl status polkit --no-pager');
  m.restartAdvisory={capability:'authorized'};
  assert.equal(message(m,'Full restart permission denied'),undefined);
  assert.equal(message(m,'Full restart check:'),undefined);
});
test('all structured inconclusive reasons have localized, read-only remediation',()=>{
  const c={};vm.runInNewContext(probeHelper,c);
  const reasons=['pkcheck_missing','proc_stat_unreadable','proc_stat_invalid','pkcheck_timeout',
    'pkcheck_permission_denied','pkcheck_exec_unavailable','pkcheck_output_invalid','pkcheck_io',
    'pkcheck_signaled','polkit_unavailable','dbus_unavailable','pkcheck_exit'];
  const labels=new Set();
  for(const reason of reasons){
    const report={capability:'unknown',reason,exit_code:127,install_cmd:'sudo forbidden'};
    const probe=c.qeliRestartProbeAdvice(report);
    labels.add(probe.label);assert.equal(probe.exitCode,127);
    assert.ok(i18n.includes(JSON.stringify(probe.label)+':'));
    assert.ok(i18n.includes(JSON.stringify(probe.message)+':'));
    assert.match(probe.message,/check again/i);
    assert.match(probe.command,/^(?:$|command -v pkcheck$|systemctl status (?:polkit|dbus) --no-pager$|journalctl -u polkit -n 50 --no-pager$)/);
    const m=fixture();m.restartAdvisory=report;
    const item=m.attention.find(v=>v.message===probe.message);
    assert.equal(item.severity,'info');assert.equal(item.command,probe.command);assert.equal(item.retry,true);
  }
  assert.equal(labels.size,reasons.length);
  const fallback=c.qeliRestartProbeAdvice({});
  assert.equal(fallback.label,'Check details unavailable');
  assert.equal(fallback.exitCode,null);
  assert.equal(c.qeliRestartProbeAdvice({reason:'__proto__'}).label,fallback.label);
  assert.equal(c.qeliRestartProbeAdvice({reason:'future_reason',exit_code:'127'}).exitCode,null);
});
test('obsolete or failed observations do not claim permission denial',()=>{
  const m=fixture();m.restartAdvisory={capability:'denied'};
  assert.ok(message(m,'Full restart permission denied'));
  m.restartAdvisoryError='Request failed';
  assert.equal(message(m,'Full restart permission denied'),undefined);
  m.restartAdvisoryError='';m.restartAdvisoryAt=Date.now()-120001;
  assert.equal(message(m,'Full restart permission denied'),undefined);
});
test('manual recheck uses the read-only endpoint and clears resolved denial',async()=>{
  const requests=[];
  const m=fixture(async(url,opts)=>{requests.push([url,opts]);return {ok:true,capability:'authorized'};});
  m.restartAdvisory={capability:'denied'};
  await m.loadRestartAdvisory(true);
  assert.deepEqual(requests,[['api/server/restart-advisory?refresh=true',undefined]]);
  assert.equal(message(m,'Full restart permission denied'),undefined);
  assert.equal(m.restartAdvisoryPending,false);
});
