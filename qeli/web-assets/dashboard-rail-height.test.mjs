import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

test('dashboard workspace fills the available page height only in the two-column layout',()=>{
  for(const name of ['./dashboard.css','../src/web/assets/app.css']){
    const css=readFileSync(new URL(name,import.meta.url),'utf8');
    assert.match(css,/\.panel-main\[data-page=(?:dashboard|"dashboard")\]\s*#page-content\s*\{[^}]*min-height:\s*100%/);
    assert.match(css,/\.dashboard-console\s*\{[^}]*flex:\s*1 0 auto/);
    assert.match(css,/\.dash-workspace\s*\{[^}]*flex:\s*1 0 auto/);
    assert.match(css,/@container\s*\(max-width:\s*76rem\)\s*\{\s*\.dash-workspace\s*\{[^}]*flex:\s*none/);
  }
});
