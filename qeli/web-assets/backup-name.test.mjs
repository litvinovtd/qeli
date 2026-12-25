import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const html=readFileSync(new URL('../src/web/templates/layout.html',import.meta.url),'utf8');
const script=html.slice(html.indexOf('function panelBackupController()'),html.indexOf('function app()'));
const original='qeli-backup-1234567890.tar.gz';
const response=(overrides={})=>({ok:true,status:200,headers:new Headers({'Content-Type':'application/gzip','Content-Disposition':`attachment; filename="${original}"`}),blob:async()=>({size:12}),...overrides});

function fixture({hostname,status,reply=response()}={}){
  const downloads=[],reads=[],backupReads=[];
  const context={window:{},AbortController,URLSearchParams,qeliStatusRefreshMs:()=>10000,qeliReadRestoreState:()=>null,
    setTimeout:()=>1,clearTimeout(){},qeliT:value=>value,
    document:{hidden:false,addEventListener(){},body:{appendChild(){}},createElement:()=>({click(){downloads.push(this.download);},remove(){}})},
    URL:{createObjectURL:()=> 'blob:fixture',revokeObjectURL(){}},
    apiFetch:async(url,options)=>{reads.push([url,options]);assert.equal(url,'api/status');return typeof status==='function'?status():status??{ok:true,hostname};},
    fetch:async(url,options)=>{backupReads.push([url,options]);return reply;},
  };
  vm.runInNewContext(script,context);
  const model=context.panelBackupController();
  model.qeliT=value=>value;model.destroyed=false;
  return {model,downloads,reads,backupReads};
}

test('statistics require both an existing database and explicit selection',async()=>{
  const {model,backupReads}=fixture({hostname:'msk'});
  model.backupDatabaseExists=true;
  await model.downloadBackup();
  model.includeBackupStatistics=true;
  await model.downloadBackup();
  model.backupDatabaseExists=false;
  await model.downloadBackup();
  assert.deepEqual(backupReads.map(([url])=>url),['api/backup','api/backup?statistics=1','api/backup']);
});

test('loaded server hostname is reused for the backup, retaining the server timestamp and archive format',async()=>{
  const {model,downloads,reads,backupReads}=fixture({hostname:'msk'});
  model.hostname='msk';
  await model.downloadBackup();
  assert.deepEqual(downloads,['qeli-backup-msk-1234567890.tar.gz']);
  assert.equal(reads.length,0);
  assert.equal(backupReads.length,1);
  assert.equal(model.backupError,false);
});

test('backup clicked before status is loaded resolves the real hostname once',async()=>{
  const {model,downloads,reads}=fixture({hostname:'fin.m5c.ru'});
  await model.downloadBackup();
  assert.deepEqual(downloads,['qeli-backup-fin.m5c.ru-1234567890.tar.gz']);
  assert.equal(reads.length,1);
  assert.equal(reads[0][1].timeoutMs,3000);
});

test('hostname is made safe for cross-platform filenames and bounded in length',()=>{
  const {model}=fixture();
  for(const [host,expected] of [['  msk\n','msk'],['../edge:1\\vpn','edge-1-vpn'],['m'.repeat(250),'m'.repeat(120)]]){
    model.hostname=host;
    assert.equal(model.backupDownloadName(original),`qeli-backup-${expected}-1234567890.tar.gz`);
  }
  for(const host of ['',null,'...', '////']) {
    model.hostname=host;
    assert.equal(model.backupDownloadName(original),original);
  }
});

test('unavailable hostname never prevents the validated backup from downloading',async()=>{
  for(const status of [{ok:false},{ok:true,hostname:null},()=>{throw Error('fixture status unavailable');}]){
    const {model,downloads}=fixture({status});
    await model.downloadBackup();
    assert.deepEqual(downloads,[original]);
    assert.equal(model.backupError,false);
    assert.equal(model.backupBusy,false);
  }
});

test('invalid backup responses remain rejected without hostname lookup or download',async()=>{
  for(const reply of [response({headers:new Headers({'Content-Type':'text/html'})}),response({blob:async()=>({size:0})})]){
    const {model,downloads,reads}=fixture({reply,hostname:'msk'});
    await model.downloadBackup();
    assert.deepEqual(downloads,[]);
    assert.equal(reads.length,0);
    assert.equal(model.backupError,true);
  }
});
