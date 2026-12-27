import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
const sources=['./components.css','../src/web/assets/app.css'];
const token='var(--qeli-field-height)';

test('form remove buttons use the same square dimensions as normal inputs',()=>{
  for(const file of sources){
    const css=read(file);
    const block=css.match(/:root \.dui-btn\.btn-remove-field\s*\{([^}]+)\}/);
    assert.ok(block,file);
    const values=Object.fromEntries(block[1].split(';').filter(v=>v.includes(':')).map(v=>v.trim().split(/:\s*/,2)));
    for(const prop of ['width','min-width','height','min-height']) assert.equal(values[prop],token,file+' '+prop);
    assert.equal(values.padding,'0');
    assert.match(css,/:root \.dui-btn\.modal-close,:root \.dui-btn\.btn-copy\s*\{[^}]*width:\s*2rem/);
  }
});

test('form grids reserve room for full-height delete controls',()=>{
  for(const file of sources){
    const css=read(file);
    const routes=[...css.matchAll(/\.config-route-row\s*\{([^}]+)\}/g)].map(m=>m[1]);
    assert.equal(routes.length,2);
    for(const rule of routes) assert.match(rule,/grid-template-columns:[^;}]+var\(--qeli-field-height\)/);
    assert.match(css,/\.config-inter-pair\s*\{[^}]*minmax\(0,1fr\) 1\.5rem minmax\(0,1fr\) var\(--qeli-field-height\)/);
  }
});

test('dialog field deletion and notification log rules use the shared control',()=>{
  for(const file of ['./ui.css','../src/web/assets/app.css']){
    const css=read(file);
    assert.doesNotMatch(css,/\.qeli-dialog-body :is\([^)]*\.btn-remove-field/);
  }
  for(const page of ['config','users','notifications']){
    const html=read('../src/web/templates/'+page+'.html');
    const buttons=[...html.matchAll(/<button\b[^>]*aria-label="Remove (?:item|log rule)"[^>]*>/g)];
    assert.ok(buttons.length,page);
    for(const [button] of buttons) assert.match(button,/\bbtn-remove-field\b/,page);
  }
});
