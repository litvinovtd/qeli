import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');

test('all four dashboard tables share a single theme-aware top divider',()=>{
  const html=read('../src/web/templates/dashboard.html');
  const tables=[...html.matchAll(/<table\b[^>]*>/g)].map(m=>m[0]);
  assert.equal(tables.length,4);
  for(const table of tables) assert.match(table,/\bdash-table\b/);
  for(const file of ['./dashboard.css','../src/web/assets/app.css']){
    const css=read(file);
    const rules=[...css.matchAll(/\.dash-table\s*\{([^}]+)\}/g)];
    assert.equal(rules.length,1,file);
    assert.match(rules[0][1],/^\s*border-top:\s*1px solid var\(--line\)\s*;?\s*$/);
    assert.match(css,/\.dash-section\s*\{[^}]*border-bottom:\s*1px solid var\(--line\)/);
    assert.match(css,/\.dash-section:last-child\s*\{[^}]*border-bottom:\s*0/);
  }
});

test('session duration is capped and its spare width goes to the two address columns',()=>{
  const html=read('../src/web/templates/dashboard.html');
  for(const name of ['ip','peer','uptime'])assert.match(html,new RegExp('class="tbl-th dash-session-'+name+'"'));
  assert.match(html,/x-text="clientAddresses\(c\)" :title="clientAddresses\(c\)"/);
  assert.match(html,/x-text="c\.peer \|\| '—'" :title="c\.peer \|\| '—'"/);
  for(const file of ['./dashboard.css','../src/web/assets/app.css']){
    const css=read(file);
    assert.match(css,/\.dash-inbound-table\s*\{[^}]*container-type:\s*inline-size/);
    assert.match(css,/--dash-session-time-width:\s*min\(8cqw,\s*6\.5rem\)/);
    assert.match(css,/\.dash-session-ip\s*\{[^}]*width:\s*calc\(15cqw\s*-\s*var\(--dash-session-time-width\)\s*\/\s*2\)/);
    assert.match(css,/\.dash-session-peer\s*\{[^}]*width:\s*calc\(20cqw\s*-\s*var\(--dash-session-time-width\)\s*\/\s*2\)/);
    assert.match(css,/\.dash-session-uptime\s*\{[^}]*width:\s*var\(--dash-session-time-width\)/);
  }
});
