import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
test('list dividers use the soft theme border on actual children in source and served CSS',()=>{
  assert.match(read('../src/web/templates/logs.html'),/<ul class="divide-y qeli-divider"/);
  for(const css of [read('./ui.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/\.qeli-divider:is\(\.divide-y,\s*\.divide-x\)\s*>\s*:not\(:last-child\)\s*\{[^}]*border-color:\s*var\(--line-soft\)/);
  }
});
