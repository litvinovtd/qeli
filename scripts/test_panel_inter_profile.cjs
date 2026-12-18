/* Focused regressions for the paired profile/account selectors. */
const assert = require('node:assert/strict');
const plain = value => JSON.parse(JSON.stringify(value));

async function run(component) {
  let passed = 0;
  const check = async (name, fn) => { await fn(); passed++; console.log('PASS inter-profile ' + name); };
  function fixture(overrides = {}) {
    const result = component('config.html', 'configPage', overrides);
    const m = result.model;
    m.cfg.profiles = [{name:'office',previous_names:['office-old']}, {name:'backup'}, {name:'lab'}];
    m.interProfileAccounts = [
      {username:'alice',profiles:['office']}, {username:'bob',profiles:['backup']},
      {username:'all',profiles:[]}, {username:'alias',profiles:['office-old']},
    ];
    m.interProfileUsersLoaded = true;
    m.loaded = true; m.revision = 'r1'; m.rememberProfileNames();
    m._original = JSON.stringify(m.cfg);
    return result;
  }
  await check('selectors filter users, keep sides distinct and reset only the changed side', () => {
    const {model:m, html} = fixture();
    for (const label of ['Left profile','Left user','Right profile','Right user']) assert(html.includes('aria-label="'+label+'"'));
    m.addInterProfilePair();
    assert(m.setInterProfilePart(0,'left','profile','office'));
    assert.deepEqual(plain(m.interProfileUsers(0,'left')),['alias','alice','all']);
    assert(!m.setInterProfilePart(0,'left','user','bob'));
    assert(m.setInterProfilePart(0,'left','user','alice'));
    assert(!m.interProfileProfiles(0,'right').includes('office'));
    assert(!m.setInterProfilePart(0,'right','profile','office'));
    assert(m.setInterProfilePart(0,'right','profile','backup'));
    assert(m.setInterProfilePart(0,'right','user','bob'));
    assert.equal(m.cfg.inter_profile_allow[0],'office/alice <-> backup/bob');
    assert(m.setInterProfilePart(0,'left','profile','lab'));
    assert.equal(m.interProfilePart(0,'left','user'),'');
    assert.equal(m.interProfilePart(0,'right','user'),'bob');
    assert(!m.validateInterProfilePairs());
  });
  await check('valid selections serialize to the existing API without editor-only data', async () => {
    const writes=[];
    const {model:m}=fixture({apiFetch:async(url,opts)=>{
      assert.equal(url,'api/config'); writes.push(JSON.parse(opts.body));
      return {ok:true,revision:'r2',requires_restart:true};
    }});
    m.addInterProfilePair();
    for(const [side,field,value] of [['left','profile','office'],['left','user','alice'],['right','profile','backup'],['right','user','bob']]) m.setInterProfilePart(0,side,field,value);
    assert(await m.save()); assert.equal(writes.length,1);
    assert.deepEqual(writes[0].config.inter_profile_allow,['office/alice <-> backup/bob']);
    assert(!Object.keys(writes[0].config).some(key=>key.startsWith('interProfile')));
  });
  await check('incomplete, same-profile and reversed duplicate grants never reach the API', async () => {
    let writes=0;
    const {model:m,events}=fixture({apiFetch:async()=>{writes++;throw Error('must not write');}});
    for(const pairs of [['office/ <-> backup/bob'],['office/alice <-> office/all'],['office/alice <-> backup/bob','backup/bob <-> office/alice']]){
      m.cfg.inter_profile_allow=pairs; m.markDirty();
      assert.equal(await m.save(),false); assert.equal(m.activeTab,'__global'); assert.equal(m.action,null);
    }
    assert.equal(writes,0); assert(events.some(([,value])=>value.type==='error'));
  });
  await check('stored unavailable selections stay visible and are never silently rewritten', () => {
    const {model:m}=fixture();const raw='retired/missing <-> backup/bob';m.cfg.inter_profile_allow=[raw];
    assert(m.interProfileProfiles(0,'left').includes('retired'));
    assert(m.interProfileUsers(0,'left').includes('missing'));
    assert(m.interProfileSelectionUnavailable(0));assert.equal(m.cfg.inter_profile_allow[0],raw);
    m.interProfileUsersLoaded=false;
    assert.equal(m.interProfileUsers(0,'left')[0],'missing');assert.equal(m.cfg.inter_profile_allow[0],raw);
  });
  await check('aliases and unsaved profile renames preserve account eligibility', async () => {
    const {model:m}=fixture({qeliConfirm:async()=> 'alternate'});
    m.cfg.inter_profile_allow=['office/alice <-> backup/bob'];
    assert(m.interProfileUsersFor('office').includes('alias'));
    assert(await m.renameProfile(0,{value:'renamed'}));
    assert.equal(m.cfg.inter_profile_allow[0],'renamed/alice <-> backup/bob');
    assert(m.interProfileUsersFor('renamed').includes('alice'));
    assert(m.interProfileUsersFor('renamed').includes('alias'));
  });
  await check('removal and partial profile renames retain the remaining endpoint identities', async () => {
    const {model:m}=fixture({qeliConfirm:async()=> 'alternate'});
    m.cfg.inter_profile_allow=['office/ <-> /','backup/bob <-> lab/all','lab/all <-> office/alice'];
    m.removeInterProfilePair(1); assert.equal(m.interProfilePart(1,'right','user'),'alice');
    assert(await m.renameProfile(0,{value:'renamed'}));
    assert.equal(m.cfg.inter_profile_allow[0],'renamed/ <-> /');
    assert.equal(m.cfg.inter_profile_allow[1],'lab/all <-> renamed/alice');
  });
  await check('a failed or malformed account load preserves config and supports retry', async () => {
    let reply={ok:false};
    const {model:m}=fixture({apiFetch:async url=>{assert.equal(url,'api/users');return reply;}});
    m.cfg.inter_profile_allow=['office/alice <-> backup/bob'];const before=JSON.stringify(m.cfg);
    assert.equal(await m.loadInterProfileUsers(),false);assert(m.interProfileUsersError);assert(!m.interProfileUsersLoaded);
    reply={ok:true,users:[{username:'alice',profiles:'office'}]};assert.equal(await m.loadInterProfileUsers(),false);
    reply={ok:true,users:[{username:'alice',profiles:[]},{username:'alice',profiles:[]}]};assert.equal(await m.loadInterProfileUsers(),false);
    reply={ok:true,users:[{username:'fresh',profiles:[]}]};assert(await m.loadInterProfileUsers());
    assert.equal(m.interProfileAccounts[0].username,'fresh');assert.equal(JSON.stringify(m.cfg),before);assert(!m.interProfileUsersLoading);
  });
  await check('out-of-order responses, config replacement and teardown cannot publish stale accounts', async () => {
    const pending=[];const {model:m}=fixture({apiFetch:()=>new Promise(resolve=>pending.push(resolve))});
    const first=m.loadInterProfileUsers(),second=m.loadInterProfileUsers();
    pending[1]({ok:true,users:[{username:'new',profiles:[]}]});assert(await second);
    pending[0]({ok:true,users:[{username:'old',profiles:[]}]});assert.equal(await first,false);
    assert.equal(m.interProfileAccounts[0].username,'new');
    const replaced=m.loadInterProfileUsers();m.cfg={...m.cfg};
    pending[2]({ok:true,users:[{username:'stale-owner',profiles:[]}]});assert.equal(await replaced,false);
    const destroyed=m.loadInterProfileUsers();m.destroy();
    pending[3]({ok:true,users:[{username:'stale-page',profiles:[]}]});assert.equal(await destroyed,false);
    assert.equal(m.interProfileAccounts[0].username,'new');
  });
  await check('the maximum row count and read-only action guards are respected', () => {
    const {model:m}=fixture();m.cfg.inter_profile_allow=Array(256).fill('office/alice <-> backup/bob');
    m.addInterProfilePair();assert.equal(m.cfg.inter_profile_allow.length,256);
    m.action='save';assert.equal(m.setInterProfilePart(0,'left','profile','lab'),false);
    assert.equal(m.cfg.inter_profile_allow[0],'office/alice <-> backup/bob');
  });
  await check('absent exceptions remain compatible while malformed lists cannot be saved', () => {
    const {model:m,events}=fixture();
    for (const value of [undefined,null]) {
      m.cfg.inter_profile_allow=value;const before=JSON.stringify(m.cfg);
      assert.equal(m.validateInterProfilePairs(),true);assert.equal(JSON.stringify(m.cfg),before);
    }
    for (const value of ['office/alice <-> backup/bob',{}]) {
      m.cfg.inter_profile_allow=value;
      assert.equal(m.validateInterProfilePairs(),false);
    }
    assert.equal(events.filter(([,value])=>value.type==='error').length,2);
  });
  return passed;
}
module.exports={run};
if(require.main===module)run(require('./test_panel_editors.cjs').component).then(count=>console.log('Inter-profile selector regressions: '+count+' passed')).catch(error=>{console.error(error);process.exitCode=1;});
