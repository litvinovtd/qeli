import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';
const html=readFileSync(new URL('../src/web/templates/transport.html',import.meta.url),'utf8');
const script=html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const pending={severity:'warning',code:'settings_pending',message:'Saved profile settings differ from the running worker. Restart to apply them.'};
const critical={severity:'critical',message:'Worker unavailable'};
const other={severity:'warning',code:'recent_session_drops',message:'Dropped 7 packets'};
const profile=(alerts=[pending],flag=true)=>({name:'fixture',status:'ready',pending_restart:flag,alerts});
function fixture(){
  const c={window:{},document:{addEventListener(){}},qeliT:v=>v};
  vm.runInNewContext(script,c);
  const m=c.transportHealthPage();m.language='en';
  m.profileState=p=>p.status;m.recentSnapshotFresh=()=>true;
  return m;
}

test('pending restart alone has no large list notice but still counts as needing attention',()=>{
  const m=fixture(),p=profile();
  m.profiles=[p];m.statusFilter='attention';
  assert.equal(m.rowPriorityAlert(p),null);
  assert.equal(m.priority(p),2);
  assert.equal(m.visibleProfiles.length,1);
  assert.equal(m.summaryCards[2].value,'1');
  assert.equal(m.displayAlerts(p).length,1,'profile details retain the explanatory alert');
  assert.match(html,/x-show="profile.pending_restart"[^>]*>Pending restart<\/span>/);
  assert.match(html,/x-show="rowPriorityAlert\(profile\)"/);
});

test('other warnings and critical errors remain visible, with correct extra count',()=>{
  const m=fixture(),p=profile([pending,other,critical]);
  assert.equal(m.rowPriorityAlert(p),critical);
  assert.equal(m.extraAlerts(p),'+1');
  assert.equal(m.priority(p),3);
  const onlyOther=profile([pending,other]);
  assert.equal(m.rowPriorityAlert(onlyOther),other);
  assert.equal(m.extraAlerts(onlyOther),'+0');
});

test('only the exact duplicate warning with a matching visible restart flag is removed',()=>{
  const m=fixture();
  assert.equal(m.rowPriorityAlert(profile([pending],false)),pending);
  const criticalRestart={...pending,severity:'critical'};
  assert.equal(m.rowPriorityAlert(profile([criticalRestart])),criticalRestart);
  m.recentSnapshotFresh=()=>false;
  assert.equal(m.rowPriorityAlert(profile([pending,other])),null);
});
