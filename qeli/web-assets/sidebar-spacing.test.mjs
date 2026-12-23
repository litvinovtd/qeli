import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

test('sidebar preferences have explicit vertical spacing and a soft separated status row',()=>{
  for(const name of ['./components.css','../src/web/assets/app.css']){
    const css=readFileSync(new URL(name,import.meta.url),'utf8');
    const console=css.match(/\.sidebar-console\s*\{([^}]+)\}/)?.[1];
    const bottom=css.match(/\.sidebar-console-bottom\s*\{([^}]+)\}/)?.[1];
    assert.match(console,/display:\s*flex/);
    assert.match(console,/flex-direction:\s*column/);
    assert.match(console,/gap:\s*\.5rem/);
    assert.match(bottom,/margin-top:\s*\.25rem/);
    assert.match(bottom,/padding-top:\s*\.625rem/);
    assert.match(bottom,/border-top:\s*1px solid var\(--line-soft\)/);
  }
});
