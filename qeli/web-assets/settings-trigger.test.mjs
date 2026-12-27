import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');

test('settings is a compact accessible sidebar action next to logout',()=>{
  const layout=read('../src/web/templates/layout.html');
  const bottom=layout.match(/<div class="sidebar-console-bottom">([\s\S]*?)<\/section>/)?.[1];
  assert.ok(bottom);
  assert.equal((layout.match(/@click="openSettings\(\)"/g)||[]).length,1);
  assert.doesNotMatch(layout,/class="nav-link panel-settings-link"/);
  assert.match(bottom,/<div class="sidebar-console-actions">\s*<button[^>]*sidebar-icon-action panel-settings-link[^>]*aria-haspopup="dialog"[^>]*aria-controls="qeli-settings-dialog"[^>]*@click="openSettings\(\)"[^>]*:aria-label="qeliT\('Settings'\)"[^>]*:title="qeliT\('Settings'\)"/);
  assert.match(bottom,/<button[^>]*sidebar-icon-action sidebar-logout[^>]*@click="logout\(\)"/);
  assert.match(bottom,/role="status"/);
  for(const css of [read('./components.css'),read('../src/web/assets/app.css')]){
    const actions=css.match(/\.sidebar-console-actions\s*\{([^}]+)\}/)?.[1];
    assert.match(actions,/display:\s*flex/);
    assert.match(actions,/flex:\s*none/);
    assert.match(css,/\.dui-btn\.sidebar-icon-action\s*\{[^}]*width:\s*2rem[^}]*min-width:\s*2rem[^}]*border:\s*0/);
    assert.match(css,/\.sidebar-icon-action svg\s*\{[^}]*width:\s*1rem[^}]*height:\s*1rem/);
    assert.doesNotMatch(css,/\.panel-settings-link\s*\{[^}]*width:\s*100%/);
  }
});
