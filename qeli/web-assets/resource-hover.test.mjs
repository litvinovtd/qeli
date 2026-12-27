import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
const html=read('../src/web/templates/dashboard.html');
const layout=readFileSync(new URL('../src/web/templates/layout.html',import.meta.url),'utf8');
const script=layout.slice(layout.indexOf('function qeliLatestReader('),layout.indexOf('function qeliRestartProbeAdvice('))+
  html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const mouse={pointerType:'mouse'};

function fixture(){
  const pending=new Map();let sequence=0,focused=0;
  const context={window:{},document:{addEventListener(){}},qeliStatusRefreshMs:()=>10000,
    setTimeout:(fn,delay)=>{const id=++sequence;pending.set(id,{fn,delay});return id;},clearTimeout:id=>pending.delete(id),
  };
  vm.runInNewContext(script,context);
  const model=context.dashboard();model.$refs={resourceMenuTrigger:{focus(){focused++;}}};model.$dispatch=()=>{};
  return {model,pending,get focused(){return focused;}};
}

test('resource trigger has no chevron, opens on pointer enter and keeps fixed width',()=>{
  const trigger=html.match(/<button[^>]+dash-resource-trigger[\s\S]*?<\/button>/)?.[0];
  assert.match(trigger,/@pointerenter="resourceMenuHover\(\$event\)"/);
  assert.match(trigger,/@click="toggleResourceMenu\(\$event\)"/);
  assert.doesNotMatch(trigger,/<svg/);
  for(const css of [read('./dashboard.css'),read('../src/web/assets/app.css')]){
    assert.match(css,/\.dash-graph-picker\s+\.dash-resource-trigger\s*\{[^}]*width:\s*5\.5rem/);
    assert.doesNotMatch(css,/\.dash-resource-trigger\s+svg/);
  }
});

test('mouse opens the menu without selecting a graph and can cross the gap',()=>{
  const {model,pending,focused}=fixture();
  model.selectChart('wan');model.resourceMenuHover(mouse);
  assert.equal(model.chartView,'wan');assert(model.resourceMenuOpen);
  model.toggleResourceMenu({...mouse,detail:1});assert(model.resourceMenuOpen);
  model.resourceMenuPointerLeave(mouse);assert(model.resourceMenuOpen);assert.equal(pending.size,1);
  model.resourceMenuPointerEnter(mouse);assert.equal(pending.size,0);assert(model.resourceMenuOpen);
  model.chooseResource('cpu');assert.equal(model.chartView,'cpu');assert.equal(model.resourceMenuOpen,false);assert.equal(pending.size,0);
  assert.equal(model.resourceMenuLabel,'CPU');
});

test('leaving the picker closes hover menus and hovering VPN or WAN closes them immediately',()=>{
  const {model,pending}=fixture();model.resourceMenuHover(mouse);model.resourceMenuPointerLeave(mouse);
  const callback=pending.get(model.resourceMenuCloseTimer);assert.equal(callback.delay,160);callback.fn();
  assert.equal(model.resourceMenuOpen,false);
  model.resourceMenuHover(mouse);model.resourceMenuHoverAway(mouse);assert.equal(model.resourceMenuOpen,false);
});

test('touch and keyboard preserve explicit opening, selection and Escape focus',()=>{
  const f=fixture(),{model,pending}=f;
  const touch={pointerType:'touch',detail:1};model.resourceMenuHover(touch);assert.equal(model.resourceMenuOpen,false);
  model.toggleResourceMenu(touch);assert(model.resourceMenuOpen);
  model.resourceMenuPointerLeave(touch);assert.equal(pending.size,0);
  model.toggleResourceMenu(touch);assert.equal(model.resourceMenuOpen,false);
  model.toggleResourceMenu({detail:0});assert(model.resourceMenuOpen);
  model.resourceMenuPointerLeave(mouse);assert.equal(pending.size,0);
  model.closeResourceMenu(true);assert.equal(model.resourceMenuOpen,false);assert.equal(f.focused,1);
});
