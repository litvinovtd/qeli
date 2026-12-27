import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
const html=read('../src/web/templates/api_access.html');
test('copy control is grouped with the endpoint path and names the full URL',()=>{
  assert.match(html,/<div class="api-endpoint-target">\s*<h2[^>]+>\s*<code[^>]+><\/code><\/h2>\s*<button[^>]+@click="copyEndpoint\(\)"[^>]+:title="t\('Copy full method URL'\)"/);
  for(const css of [read('./input.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/\.api-endpoint-target\s*\{[^}]*gap:\s*\.45rem/);
    assert.match(css,/\.api-endpoint h2\s*\{[^}]*flex:\s*0(?: 1)? auto/);
    assert.doesNotMatch(css,/\.api-endpoint h2\s*\{\s*flex-basis:\s*60%/);
  }
});

test('endpoint copy keeps the full URL, including panel base path',async()=>{
  let factory;const values=[];
  const context={qeliManagedPage:(_name,model)=>model,qeliLang:()=> 'en',URL,document:{baseURI:'http://127.0.0.1:8080/qeli/',addEventListener:(name,fn)=>{if(name==='alpine:init')fn();}},Alpine:{data:(_name,fn)=>{factory=fn;}}};
  vm.runInNewContext(html.match(/<script>\s*([\s\S]*?)<\/script>/)[1],context);
  const model=factory();model.methods=[{method:'GET',path:'/api/v1/status',en:'Status',ru:'Состояние'}];
  model.copyValue=async(value,label)=>values.push([value,label]);await model.copyEndpoint();
  assert.equal(model.endpointPath(),'/qeli/api/v1/status');
  assert.deepEqual(values,[['http://127.0.0.1:8080/qeli/api/v1/status','Method URL copied']]);
});

test('method copy tooltip and confirmation are localized',()=>{
  const ctx={window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem:()=> 'ru'}};
  vm.runInNewContext(read('../src/web/assets/i18n.js'),ctx);
  assert.equal(ctx.window.qeliT('Copy full method URL'),'Скопировать полный URL метода');
  assert.equal(ctx.window.qeliT('Method URL copied'),'URL метода скопирован');
});
