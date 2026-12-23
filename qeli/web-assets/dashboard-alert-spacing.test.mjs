import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
test('warning profile links retain their own line and spacing instead of inheriting rail link layout',()=>{
  const html=read('../src/web/templates/dashboard.html');
  assert.match(html,/class="dash-alert-list"[^]*?<a x-show="item.profile"[^]*?class="qeli-link"[^]*?x-text="item.profile"[^]*?<span x-text="qeliT\(item.message\)"/);
  for(const file of ['./dashboard.css','../src/web/assets/app.css']){
    const css=read(file);
    const rule=css.match(/\.dash-alert-list li \.qeli-link\s*\{([^}]+)\}/);
    assert.ok(rule,file);
    assert.match(rule[1],/display:\s*block/);
    assert.match(rule[1],/margin:\s*0 0 \.2rem/);
    assert.match(rule[1],/max-width:\s*100%/);
    assert.match(css,/\.dash-alert-list li\s*>\s*div\s*\{\s*min-width:\s*0/);
  }
});
