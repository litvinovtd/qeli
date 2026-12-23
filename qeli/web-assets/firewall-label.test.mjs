import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');

test('Firewall remains in Latin script for both panel languages',()=>{
  for(const lang of ['ru','en']){
    const ctx={window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem:()=>lang}};
    vm.runInNewContext(read('../src/web/assets/i18n.js'),ctx);
    for(const text of ['Firewall','managed','external']) assert.equal(ctx.window.qeliT(text),text);
    assert.equal(ctx.window.qeliT('Firewall mode'),lang==='ru'?'Режим Firewall':'Firewall mode');
  }
});

test('dashboard name and value bypass automatic translation',()=>{
  const html=read('../src/web/templates/dashboard.html');
  assert.match(html,/<dt data-i18n-skip>Firewall<\/dt><dd x-text="firewallLabel" data-i18n-skip><\/dd>/);
});
