import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
test('only the desktop API method view uses the full-height two-column layout',()=>{
  assert.match(read('../src/web/templates/api_access.html'),/:class="\{'api-access-methods': view === 'methods'\}"/);
  for(const css of [read('./input.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/@media\s*\(min-width:\s*1000px\)/);
    assert.match(css,/#page-content:has\(\s*>\s*\.api-access-methods\s*\)\s*\{[^}]*height:\s*100%/);
    assert.match(css,/\.api-access-methods\s*>\s*\.api-browser\s*\{[^}]*align-items:\s*stretch/);
    assert.match(css,/\.api-access-methods\s+\.api-method-list\s*\{[^}]*max-height:\s*none[^}]*overflow:\s*auto/);
    assert.match(css,/\.api-access-methods\s+\.api-detail\s*\{[^}]*overflow:\s*auto/);
    assert.match(css,/@media\s*\(max-width:\s*999px\)\s*\{\s*\.api-browser\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/);
  }
});
