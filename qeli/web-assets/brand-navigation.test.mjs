import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');

test('sidebar brand is a normal keyboard-accessible link to the dashboard, including nested base paths',()=>{
  const layout=read('../src/web/templates/layout.html');
  const brand=layout.match(/<a href="\{\{baseroot\}\}" class="panel-brand-link[^"]*"[^>]*>([\s\S]*?)<\/a>/);
  assert.ok(brand);
  assert.match(brand[0],/:aria-label="[^"]*qeliT\('Dashboard'\)"/);
  assert.match(brand[1],/<(?:img|svg)\b/);
  assert.match(brand[1],/>Qeli VPN<\/div>/);
  assert.match(brand[0],/height:var\(--topbar-h\)/);
  for(const css of [read('./ui.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/\.panel-brand-link:hover\s*\{[^}]*text-decoration:none/);
    assert.match(css,/\.panel-brand-link:focus-visible\s*\{[^}]*outline:2px solid/);
  }
});
