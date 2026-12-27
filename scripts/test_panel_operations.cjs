/* Focused administrative journal UI regressions. */
const assert = require('node:assert/strict');
async function run(component) {
  let passed=0;
  const check=async(name,fn)=>{await fn();passed++;console.log('PASS operations '+name);};
  const entry=(i)=>({at:1700000000+i,action:'Update user',target:'user-'+i,actor:null,status:200,accepted:true});
  await check('default page, boundaries and row sizes match other panel tables',()=>{
    const {model:m,html}=component('logs.html','logsPage');
    m.operations=Array.from({length:121},(_,i)=>entry(i));
    assert.equal(m.operationPageSize,50);assert.equal(m.operationPageCount,3);assert.equal(m.pagedOperations.length,50);
    m.setOperationPage(2);assert.equal(m.pagedOperations[0].target,'user-50');
    m.setOperationPage(99);assert.equal(m.safeOperationPage,3);assert.equal(m.pagedOperations.length,21);
    m.setOperationPage(-1);assert.equal(m.safeOperationPage,1);
    m.operationPageSize=25;m.operationPage=1;assert.equal(m.operationPageCount,5);assert.equal(m.pagedOperations.length,25);
    assert.match(html,/x-model.number="operationPageSize" @change="operationPage = 1"/);
    assert.match(html,/x-model="operationFilter" @input="operationPage = 1"/);
    assert.match(html,/in pagedOperations/);
  });
  await check('filter searches all pages and values while redacted values stay hidden',()=>{
    const {model:m}=component('logs.html','logsPage');
    m.operations=Array.from({length:80},(_,i)=>entry(i));
    m.operations[79].details={changes:[{field:'[profile:udp] bind.port',before:'443',after:'8443',redacted:false}]};
    m.setOperationPage(2);m.operationFilter='8443';
    assert.equal(m.filteredOperations.length,1);assert.equal(m.pagedOperations[0].target,'user-79');assert.equal(m.safeOperationPage,1);
    m.operationFilter='bind.port';assert.equal(m.filteredOperations.length,1);
    m.operations[79].details.changes[0].redacted=true;m.operationFilter='8443';assert.equal(m.filteredOperations.length,0);
  });
  await check('refresh clamps the page, errors preserve history and refresh never overlaps',async()=>{
    let release,calls=0;
    const {model:m}=component('logs.html','logsPage',{apiFetch:async()=>{calls++;return await new Promise(resolve=>release=resolve);}});
    m.operations=Array.from({length:150},(_,i)=>entry(i));m.setOperationPage(3);
    const loading=m.loadOperations();await m.loadOperations();assert.equal(calls,1);
    release({ok:true,entries:[entry(1)]});await loading;assert.equal(m.operationPage,1);assert.equal(m.operationsLoading,false);
    const failure=m.loadOperations();release({ok:false,error:'journal unavailable'});await failure;
    assert.equal(m.operations.length,1);assert.equal(m.operationsError,'journal unavailable');assert.equal(m.operationsLoading,false);
  });
  await check('old entries, removed/empty values and partial outcomes are explicit',()=>{
    const {model:m,html}=component('logs.html','logsPage');const old=entry(0);
    assert.equal(m.operationHasDetails(old),false);assert.equal(m.operationChanges(old).length,0);
    const next={...old,details:{changes:[{field:'[user:alice] enabled',before:'true',after:'false',redacted:false}],truncated:true}};
    assert.equal(m.operationHasDetails(next),true);assert.equal(m.operationDetailsTruncated(next),true);
    assert.equal(m.operationValue({before:null},'before'),'Not set');
    assert.equal(m.operationValue({field:'[user:alice] enabled',after:'',redacted:false},'after'),'Empty value');
    assert.equal(m.operationValue({after:''},'after'),'Hidden');
    assert.equal(m.operationValue({after:'do-not-display',redacted:true},'after'),'Hidden');
    assert.equal(m.operationValue({field:'[user:alice]',after:'present',redacted:false},'after'),'Present');
    assert(m.operationResult({...old,accepted:false,outcome:'saved_unconfirmed'}).includes('Saved without worker confirmation'));
    assert(!html.includes('x-html='));assert(html.includes('x-text="change.field"'));
  });
  await check('journal write failures remain visible even if a later read fails', async()=>{
    let response={ok:true,entries:[entry(1)],write_failures:2};
    const {model:m,html}=component('logs.html','logsPage',{apiFetch:async()=>response});
    await m.loadOperations();assert.equal(m.operationWriteFailures,2);
    response={ok:false,error:'fixture'};await m.loadOperations();assert.equal(m.operationWriteFailures,2);
    response={ok:true,entries:[],write_failures:0};await m.loadOperations();assert.equal(m.operationWriteFailures,0);
    assert.match(html,/operationWriteFailures > 0/);
  });
  return passed;
}
module.exports={run};
if(require.main===module)run(require('./test_panel_editors.cjs').component).then(n=>console.log(n+' operations tests passed')).catch(error=>{console.error(error);process.exitCode=1;});
