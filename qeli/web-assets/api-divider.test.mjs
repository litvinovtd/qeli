import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

test('API token table suppresses the shared duplicate top border',()=>{
  const html=readFileSync(new URL('../src/web/templates/api_access.html',import.meta.url),'utf8');
  const input=readFileSync(new URL('./input.css',import.meta.url),'utf8');
  const built=readFileSync(new URL('../src/web/assets/app.css',import.meta.url),'utf8');
  assert.match(html,/class="api-token-list qeli-list-surface"/);
  for(const css of [input,built]){
    assert.match(css,/\.api-token-list\.qeli-list-surface\s*\{\s*border-top:\s*0(?:;|\})/);
    assert.match(css,/\.api-card-head\s*\{[^}]*border-bottom:\s*1px solid var\(--line\)/);
  }
});
