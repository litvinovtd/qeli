import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const source = readFileSync(new URL('./ui.css',import.meta.url),'utf8');
const app = readFileSync(new URL('../src/web/assets/app.css',import.meta.url),'utf8');
const html = readFileSync(new URL('../src/web/templates/config.html',import.meta.url),'utf8');

test('configuration card surfaces are scoped to the form in both CSS source and served asset',()=>{
  for(const css of [source,app]){
    assert.match(css,/\.config-global-sections\s*>\s*\.card,\s*\.config-profile-sections\s*>\s*\.cfg-anchor\s*\{[^}]*background:var\(--config-section-bg\)[^}]*\}/);
    assert.match(css,/html\[data-theme=(?:light|"light")\]\s*\.config-page\s*\{[^}]*--config-section-bg:var\(--bg\)/);
    assert.match(css,/\.config-page\s*\{[^}]*--config-section-bg:var\(--bg-card\)/);
    assert.match(css,/background:var\(--config-group-bg\)/);
  }
});

test('only outer configuration blocks are borderless; nested groups retain their frames',()=>{
  for(const css of [source,app]){
    const section=css.match(/\.config-global-sections\s*>\s*\.card,\s*\.config-profile-sections\s*>\s*\.cfg-anchor\s*\{([^}]+)\}/)?.[1];
    const group=css.match(/\.config-page\s+:is\(\.config-tuning-panel,\s*\.config-inter-pair,\s*\.identity-table-surface\)\s*\{([^}]+)\}/)?.[1];
    assert.match(section,/\bborder:\s*0(?:;|$)/);
    assert.match(group,/\bborder:\s*1px solid var\(--line\)/);
  }
});

test('configuration stacks have a single gap source and keep the roaming heading',()=>{
  assert.match(html,/class="config-global-sections"/);
  assert.match(html,/class="config-profile-sections"/);
  assert.match(html,/class="config-roaming-head [^"]*"/);
  assert.match(html,/aria-labelledby="config-profile-roaming-label"/);
  for(const css of [source,app]) assert.match(css,/\.config-global-sections,\s*\.config-profile-sections\s*\{[^}]*gap:1rem/);
});

test('configuration has container-based layouts for narrower forms',()=>{
  for(const css of [source,app]){
    assert.match(css,/@container config-section\s*\(max-width:\s*45rem\)/);
    assert.match(css,/@container config-section\s*\(max-width:\s*32rem\)/);
  }
});
