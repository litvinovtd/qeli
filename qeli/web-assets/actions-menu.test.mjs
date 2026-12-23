import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
test('settings replaces header actions, preserving resource menu styling',()=>{
  const layout=read('../src/web/templates/layout.html');
  const dashboard=read('../src/web/templates/dashboard.html');
  assert.doesNotMatch(layout,/<details class="dash-actions-menu/);
  assert.match(layout,/class="[^"]*sidebar-icon-action panel-settings-link"[^>]*@click="openSettings\(\)"/);
  assert.match(dashboard,/class="dui-menu dash-actions-popover dash-resource-menu"/);
  for(const css of [read('./components.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/\.dui-menu:is\(\.row-action-menu,\s*\.dash-actions-popover\)\s*\.dui-btn\s*\{[^}]*border:\s*0/);
    assert.match(css,/\.dui-menu:is\(\.row-action-menu,\s*\.dash-actions-popover\)\s*\.dui-btn:is\(:hover,\s*:focus-visible\):not\(:disabled\)\s*\{[^}]*background:\s*var\(--bg-card-2\)/);
  }
  for(const css of [read('./dashboard.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/\.dash-actions-popover\s*\{[^}]*top:\s*calc\(100% \+ \.25rem\)/);
    assert.match(css,/\.dash-actions-popover\s+\.btn:focus-visible\s*\{/);
  }
  assert.match(layout,/@click="downloadBackup\(\)"/);
  assert.match(layout,/@click="chooseRestore\(\)"/);
});
