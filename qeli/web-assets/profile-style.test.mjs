import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
test('both profile tables use one control style and preserve their actions',()=>{
  const dashboard=read('../src/web/templates/dashboard.html');
  const transport=read('../src/web/templates/transport.html');
  assert.match(dashboard,/<a :href="profileLink\(p.name\)" class="dash-profile-link qeli-profile-link"/);
  assert.match(dashboard,/<a :href="outboundLink\(p.name\)" class="dash-profile-link qeli-profile-link">[^\n]*x-text="outboundProtocol\(p\)"[^\n]*<strong x-text="p.name"[^\n]*x-show="p.autostart"/);
  assert.match(dashboard,/data-label="Mode" x-text="outboundWire\(p\).mode \|\| '—'"/);
  assert.match(transport,/<button type="button" class="transport-profile-open qeli-profile-link" aria-haspopup="dialog" @click="openDetails\(profile\)"/);
  assert.match(dashboard,/<strong x-text="p.name" data-i18n-skip><\/strong>/);
  assert.match(transport,/<strong x-text="profile.name" data-i18n-skip><\/strong>/);
});

test('clickable table values use the same blue, medium-weight text and keyboard focus',()=>{
  for(const css of [read('./ui.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/\.qeli-table :is\(\.qeli-cell-link,\s*\.qeli-profile-link\)\s*\{[^}]*color:\s*var\(--blue-2\)[^}]*font-weight:\s*500[^}]*text-decoration:\s*none/);
    assert.match(css,/\.qeli-profile-link\s*>\s*strong\s*\{[^}]*font-weight:\s*inherit/);
    assert.match(css,/\.qeli-table \.qeli-cell-link:hover,\s*\.qeli-table \.qeli-profile-link:hover\s*>\s*strong\s*\{[^}]*text-decoration:\s*underline/);
    assert.match(css,/\.qeli-table :is\(\.qeli-cell-link,\s*\.qeli-profile-link\):focus-visible\s*\{[^}]*outline:/);
  }
  for(const css of [read('./input.css'),read('./dashboard.css'),read('../src/web/assets/app.css')]) assert.doesNotMatch(css,/\.transport-profile-open:hover|\.dash-profile-link:hover/);
});
