import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const template=name=>readFileSync(new URL('../src/web/templates/'+name+'.html',import.meta.url),'utf8');
test('page switches use shared segments while connection table keeps underlined tabs',()=>{
  for(const name of ['api_access','blocked','config','logs']){
    const html=template(name);
    const group=html.match(/<div class="segmented dui-join qeli-page-segments"[^>]*>([\s\S]*?)<\/div>/);
    assert.ok(group,name);
    assert.equal((group[1].match(/class="dui-btn dui-btn-sm dui-btn-ghost dui-join-item qeli-segment"/g)||[]).length,2,name);
    assert.equal((group[1].match(/:aria-pressed=/g)||[]).length,2,name);
    assert.doesNotMatch(html,/class="qeli-tab(?:s)?"/);
  }
  const dashboard=template('dashboard');
  assert.match(dashboard,/class="qeli-tabs dash-connection-tabs"/);
  for(const name of ['inbound','outbound','peers']) assert.match(dashboard,new RegExp(`class="qeli-tab"[^>]*@click="selectConnections\\('${name}'\\)`));
  assert.doesNotMatch(dashboard,/qeli-page-segments/);
});

test('page segments fit narrow screens without changing other segmented controls',()=>{
  for(const file of ['./ui.css','../src/web/assets/app.css']){
    const css=readFileSync(new URL(file,import.meta.url),'utf8');
    assert.match(css,/\.qeli-page-segments\s*\{[^}]*max-width:\s*100%/);
    assert.match(css,/\.qeli-page-segments\s+\.dui-btn\.qeli-segment\s*\{[^}]*white-space:\s*normal/);
    assert.match(css,/\.qeli-tab\[aria-pressed=(?:true|"true")\]\s*\{[^}]*border-bottom-color:/);
  }
});
