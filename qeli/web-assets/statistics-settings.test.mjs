import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
const layout=read('../src/web/templates/layout.html');
const script=layout.slice(layout.indexOf('function qeliHistoryPeriod()'),layout.indexOf("document.addEventListener('alpine:init', () => Alpine.data('app',"));
const dashboard=read('../src/web/templates/dashboard.html');
const defaults={enabled:false,raw_hours:1,minute_days:30,five_minute_days:365,user_five_minute_days:30,user_daily_days:365,session_days:30};

function fixture(reply={ok:true,settings:defaults,revision:0},write=null){
  const reads=[],actions=[],store=new Map();
  const c={window:{qeliT:v=>v},qeliPolling:{paused:false},qeliRefreshSeconds:10,qeliReadRestoreState:()=>null,
    URL,document:{baseURI:'http://example.test/panel/'},localStorage:{getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v)},
    apiFetch:async(url,opts)=>{reads.push([url,opts]);return opts?.method==='POST'?(write||{ok:true,settings:JSON.parse(opts.body),revision:1}):reply;}};
  vm.runInNewContext(layout.slice(layout.indexOf('const qeliPageSchemas'),layout.indexOf('function qeliRowMenu()')),c);
  vm.runInNewContext(script,c);
  const model=c.app();model.$dispatch=(...args)=>actions.push(args);
  return {model,reads,actions,store,c};
}

test('backup waits for capability, protects drafts and reflects the first database immediately',async()=>{
  let complete,opened=0;
  const {model,c}=fixture();
  model.$refs={restoreFile:{click(){opened++;}}};
  c.apiFetch=()=>new Promise(resolve=>{complete=resolve;});
  let pending=model.openSettings();
  model.chooseRestore();assert.equal(opened,0);assert.equal(model.backupUnavailable(),true);
  complete({ok:false});await pending;
  model.chooseRestore();assert.equal(opened,0);assert.equal(model.backupUnavailable(),true);
  pending=model.openSettings();
  complete({ok:true,settings:defaults,database_exists:false,backup_statistics_supported:true,revision:0});
  await pending;assert.equal(model.backupUnavailable(),false);assert.equal(model.backupDatabaseExists,false);
  model.statisticsDraft.enabled=true;model.chooseRestore();assert.ok(model.settingsOpen);assert.equal(opened,0);
  pending=model.saveStatistics();model.chooseRestore();assert.equal(opened,0);assert.ok(model.backupUnavailable());
  complete({ok:true,settings:{...defaults,enabled:true},database_exists:true,revision:1});await pending;
  assert.ok(model.backupDatabaseExists);assert.equal(model.includeBackupStatistics,false);
  model.chooseRestore();assert.equal(opened,1);
});

test('settings opt-in is explicit and validates every retention field',async()=>{
  const {model,reads,actions}=fixture();
  assert.equal(model.statisticsDraft.enabled,false);
  await model.openSettings();
  assert.equal(model.statisticsLoaded,true);
  assert.equal(reads.length,1);
  model.statisticsDraft.enabled=true;
  assert.equal(reads.length,1);
  model.statisticsDraft.session_days=0;
  await model.saveStatistics();
  assert.equal(reads.length,1);
  model.statisticsDraft.session_days=30;
  await model.saveStatistics();
  assert.equal(reads.length,2);
  assert.equal(JSON.parse(reads[1][1].body).enabled,true);
  assert.equal(reads[1][1].headers['X-Qeli-Revision'],'0');
  assert.equal(model.statisticsRevision,1);
  assert.equal(actions[0][0],'qeli-statistics-change');
});

test('stale statistics draft cannot silently re-enable recording or retry a conflict',async()=>{
  const {model,reads}=fixture({ok:true,settings:{...defaults,enabled:true},revision:8},
    {ok:false,kind:'statistics_revision_conflict',error:'Statistics settings changed. Reload before saving.',settings:defaults,revision:9});
  await model.openSettings();model.statisticsDraft.raw_hours=5;
  await model.saveStatistics();assert.equal(reads[1][1].headers['X-Qeli-Revision'],'8');
  assert.equal(model.statisticsNeedsReload,true);assert.equal(model.statisticsRevision,null);
  assert.equal(model.statisticsDraft.raw_hours,5);assert.equal(model.statisticsDirty(),true);
  await model.saveStatistics();assert.equal(reads.length,2);
});

test('database size limit is optional, validated and included in a revisioned save',async()=>{
  const {model,reads}=fixture();
  await model.openSettings();
  assert.equal(model.statisticsDraft.max_mib,null);
  for(const invalid of [15,4097,16.5,'x']){
    model.statisticsDraft.max_mib=invalid;
    assert.equal(model.statisticsValid,false);
    await model.saveStatistics();
  }
  assert.equal(reads.length,1);
  model.statisticsDraft.max_mib=512;
  await model.saveStatistics();
  assert.equal(JSON.parse(reads[1][1].body).max_mib,512);
  model.statisticsDraft.max_mib='';
  await model.saveStatistics();
  assert.equal(JSON.parse(reads[2][1].body).max_mib,null);
});

test('report time zone setting is revisioned, validated and omitted for older servers',async()=>{
  const zone=layout.match(/<section aria-labelledby="statistics-time-zone-label"[\s\S]*?<\/section>/)?.[0];
  assert.ok(zone);assert.match(zone,/x-model.number="statisticsDraft.report_utc_offset_minutes"/);
  const {model,reads}=fixture();await model.openSettings();await model.saveStatistics();
  assert.equal(JSON.parse(reads[1][1].body).report_utc_offset_minutes,undefined);
  const modern=fixture({ok:true,settings:{...defaults,report_utc_offset_minutes:0},revision:3});await modern.model.openSettings();
  assert.equal(modern.model.statisticsZoneAvailable,true);assert.equal(modern.model.reportZoneOptions.length,105);
  for(const invalid of [-735,853,91,3.5]){modern.model.statisticsDraft.report_utc_offset_minutes=invalid;assert.equal(modern.model.statisticsValid,false);await modern.model.saveStatistics();}
  assert.equal(modern.reads.length,1);
  modern.model.statisticsDraft.report_utc_offset_minutes=180;await modern.model.saveStatistics();assert.equal(JSON.parse(modern.reads[1][1].body).report_utc_offset_minutes,180);
  const i18n=read('../src/web/assets/i18n.js');assert.match(i18n,/"Report time zone: \{\}": "Часовой пояс отчётов: \{\}"/);
});

test('unversioned statistics snapshots remain read-only',async()=>{
  const {model,reads}=fixture({ok:true,settings:defaults});await model.openSettings();
  model.statisticsDraft.enabled=true;await model.saveStatistics();assert.equal(reads.length,1);
});

test('older servers cannot accidentally enable unknown storage settings',async()=>{
  const {model,reads}=fixture({ok:false,error:'not found'});
  await model.openSettings();
  assert.equal(model.statisticsLoaded,false);
  await model.saveStatistics();
  assert.equal(reads.length,1);
});

test('history preference is validated and scoped to the current panel',()=>{
  const {c,store}=fixture();
  assert.equal(c.qeliHistoryPeriod(),300);
  assert.equal(c.qeliSetHistoryPeriod(21600),21600);
  assert.equal(store.get('qeli-history-period:/panel/'),'21600');
  assert.equal(c.qeliHistoryPeriod(),21600);
  assert.equal(c.qeliSetHistoryPeriod(9999),300);
});

test('global settings owns backup and restore, while chart supports aggregate peaks and gaps',()=>{
  assert.match(layout,/id="qeli-settings-dialog"/);
  assert.doesNotMatch(layout,/<details class="dash-actions-menu/);
  assert.match(layout,/@click="downloadBackup\(\)"/);
  assert.match(layout,/@click="chooseRestore\(\)"/);
  assert.doesNotMatch(layout,/settingsTab === 'interface'/);
  assert.doesNotMatch(dashboard,/@click="downloadBackup\(\)"/);
  assert.match(dashboard,/aria-label="History period"/);
  assert.match(dashboard,/<div class="dash-graph-controls">[\s\S]*?class="dash-graph-picker"[\s\S]*?aria-label="History period"/);
  const heading=dashboard.slice(dashboard.indexOf('<div class="dash-heading-group">'),dashboard.indexOf('<div class="dash-chart-legend">'));
  assert.doesNotMatch(heading,/aria-label="History period"/);
  assert.match(dashboard,/m\.period_secs===period/);
  assert.match(dashboard,/peak_.*key/);
  assert.match(dashboard,/Math\.max\(5,this\.historyStep\*1\.5\)/);
});
