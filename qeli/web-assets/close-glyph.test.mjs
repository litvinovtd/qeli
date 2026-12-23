import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {test} from 'node:test';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
const templates=new URL('../src/web/templates/',import.meta.url);
const shared='<span class="qeli-icon qeli-icon-close" aria-hidden="true"></span>';

test('one closed filled silhouette is shared across uncompiled and compiled CSS',()=>{
  const cssFiles=['./ui.css','../src/web/assets/app.css'];
  let canonical;
  for(const file of cssFiles){
    const css=read(file);
    const definitions=[...css.matchAll(/--qeli-close-glyph:\s*url\(([^)]+)\)/g)];
    assert.equal(definitions.length,1,file);
    const uri=definitions[0][1].replace(/^["']|["']$/g,'');
    const svg=decodeURIComponent(uri.slice(uri.indexOf(',')+1));
    assert.match(svg,/viewBox="0 0 16 16"/);
    assert.equal((svg.match(/<path\b/g)||[]).length,1);
    const d=svg.match(/\bd="([^"]+)"/)[1];
    assert.match(d,/^M[^M]*Z$/);
    assert.doesNotMatch(svg,/\bstroke\s*=|<line\b|<g\b/);
    assert.match(css,/\.qeli-icon-close\s*\{[^}]*--qeli-icon:\s*var\(--qeli-close-glyph\)[^}]*width:\s*1rem[^}]*height:\s*1rem/);
    if(canonical) assert.equal(svg,canonical);
    canonical=svg;
  }
});

test('all panel close and field-removal controls use the shared icon without size overrides',()=>{
  let count=0,removers=0;
  for(const name of readdirSync(templates).filter(v=>v.endsWith('.html'))){
    const html=readFileSync(new URL(name,templates),'utf8');
    assert.doesNotMatch(html,/>\s*[×✕✖]\s*<\/button>/,name);
    assert.doesNotMatch(html,/qeli-icon-close\s+w-|qeli-icon-close\s+h-/,name);
    for(const [button] of html.matchAll(/<button\b[^>]*>[\s\S]*?<\/button>/g)){
      if(button.includes('qeli-icon-close')){
        assert.equal((button.match(/qeli-icon-close/g)||[]).length,1,name);
        assert.ok(button.includes(shared),name);
        assert.match(button,/aria-label=/,name);
        count++;
        if(button.includes('btn-remove-field')) removers++;
      }
      if(button.includes('modal-close')) assert.ok(button.includes(shared),name);
    }
  }
  assert.ok(count>=30,'close, dismiss, connection and remove buttons covered');
  assert.ok(removers>=16,'field removal buttons covered');
  assert.match(read('../src/web/templates/dashboard.html'),/x-text="'×' \+ c\.streams"/);
});

test('native search clearing and toast errors reuse the same silhouette',()=>{
  for(const css of [read('./input.css'),read('../src/web/assets/app.css')]){
    const rule=css.match(/\.inp\[type=search\]::-webkit-search-cancel-button\s*\{([^}]+)\}/);
    assert.ok(rule);
    assert.match(rule[1],/mask:\s*var\(--qeli-close-glyph\)/);
    assert.match(rule[1],/background-color:\s*var\(--txt-mut\)/);
  }
  const layout=read('../src/web/templates/layout.html');
  assert.match(layout,/x-show="toast.type === 'error'" class="qeli-icon qeli-icon-close"/);
  assert.match(layout,/<svg x-show="toast.type !== 'error'"/);
  assert.doesNotMatch(layout,/error:'M6 18L18 6/);
});
