import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
const html=read('../src/web/templates/dashboard.html');
const layout=readFileSync(new URL('../src/web/templates/layout.html',import.meta.url),'utf8');
const script=layout.slice(layout.indexOf('function qeliLatestReader('),layout.indexOf('function qeliRestartProbeAdvice('))+
  html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const context=(extra={})=>{
  const c={window:{},document:{hidden:false,addEventListener(){}},qeliT:v=>v,URLSearchParams,qeliStatusRefreshMs:()=>10000,...extra};
  vm.runInNewContext(script,c); return c;
};

test('dashboard keeps the complete bounded journal rather than discarding entries after five',async()=>{
  const entries=Array.from({length:200},(_,i)=>({at:200-i,action:' fixture action '+i}));
  const c=context({apiFetch:async url=>{
    if(url==='api/logs/operations')return {ok:true,entries,write_failures:0};
    if(url==='api/usage/summary')return {ok:true,bytes_sent:1,bytes_recv:2};
    return {ok:false};
  }});
  const page=c.dashboard();page.loadOutbound=async()=>{};
  await page.loadSlow();
  assert.equal(page.events.length,200);
  assert.equal(page.events[199].action,' fixture action 199');
  assert.equal(page.eventsLoaded,true);
});

test('variable-height entries fit as a complete newest-first prefix, with no arbitrary count',()=>{
  const c=context();
  const fit=(bottoms,budget)=>({...c.fitDashboardEventRows(bottoms,budget)});
  assert.deepEqual(fit([30,82,108,148],107),{count:2,height:82});
  assert.deepEqual(fit([30,82,108,148],108),{count:3,height:108});
  assert.deepEqual(fit([30,82,108,148],29),{count:0,height:0});
  assert.deepEqual(fit([],400),{count:0,height:0});
  assert.deepEqual(fit(Array.from({length:25},(_,i)=>(i+1)*20),400),{count:20,height:400});
  assert.equal(c.dashboardEventBudget(800,500,532,42,false),226);
  assert.equal(c.dashboardEventBudget(600,550,582,42,false),0);
  assert.equal(c.dashboardEventBudget(600,700,732,42,false),526);
  assert.equal(c.dashboardEventBudget(600,1200,1232,42,true),526);
});

test('resize, content changes and page scroll keep only complete rows; fitting is disposed',()=>{
  let frame=0, callback=null, resized, changed, disconnected=0, removed=0;
  let sectionTop=420,listTop=450;
  const attributes=()=>new Set();
  const rows=[35,90,120,185,215,250,280,310].map(bottom=>({
    bottom, attrs:attributes(), getBoundingClientRect(){return {bottom:listTop-main.scrollTop+this.bottom};},
    toggleAttribute(key,on){if(on)this.attrs.add(key);else this.attrs.delete(key);}
  }));
  const main={clientHeight:720,clientTop:0,scrollTop:0,getBoundingClientRect:()=>({top:0}),styleValue:{paddingBottom:'24px'}};
  const rail={children:[],styleValue:{display:'flex'}};
  const journal={getBoundingClientRect:()=>({height:18}),styleValue:{marginTop:'8px',marginBottom:'0px'}};
  const list={clientWidth:250,styleValue:{marginBottom:'0px'},height:'',
    getBoundingClientRect:()=>({top:listTop-main.scrollTop}),querySelectorAll:()=>rows,
    style:{getPropertyValue(){return list.height;},setProperty(_,v){list.height=v;}}
  };
  const section={styleValue:{paddingBottom:'14px',borderBottomWidth:'0px'},
    getBoundingClientRect:()=>({top:sectionTop-main.scrollTop}),
    closest(sel){return sel==='.panel-main'?main:sel==='.dash-rail'?rail:null;},
    querySelector(sel){return sel==='.dash-events'?list:journal;}
  };
  rail.children=[section];
  const c=context({
    getComputedStyle:node=>node.styleValue,
    requestAnimationFrame:fn=>{callback=fn;return ++frame;},cancelAnimationFrame:()=>{callback=null;},
    ResizeObserver:class{constructor(fn){resized=fn;}observe(){}disconnect(){disconnected++;}},
    MutationObserver:class{constructor(fn){changed=fn;}observe(){}disconnect(){disconnected++;}},
    window:{addEventListener(){},removeEventListener(){removed++;}}
  });
  const flush=()=>{const fn=callback;callback=null;assert.ok(fn);fn();};
  const visible=()=>rows.map((r,i)=>r.attrs.has('data-event-visible')?i:-1).filter(i=>i>=0);
  const stop=c.mountDashboardEventFit(section);
  flush();
  assert.deepEqual(visible(),[0,1,2,3]);assert.equal(list.height,'185px');
  assert.ok(rows[3].attrs.has('data-event-last'));
  main.clientHeight=850;resized();flush();
  assert.deepEqual(visible(),[0,1,2,3,4,5,6,7]);assert.equal(list.height,'310px');
  main.scrollTop=100;resized();flush();
  assert.equal(list.height,'310px'); // no additional misleading rows as the page scrolls
  main.clientHeight=650;resized();flush();
  assert.deepEqual(visible(),[0,1,2]);assert.equal(list.height,'120px');
  assert.ok(!rows[3].attrs.has('data-event-last'));
  // An expanded warning above the journal or a wrapped title reduces space.
  sectionTop+=65;listTop+=65;resized();flush();
  assert.deepEqual(visible(),[0]);assert.equal(list.height,'35px');
  for(const row of rows)row.bottom+=65;
  changed([{type:'characterData',target:rows[0]}]);flush();
  assert.deepEqual(visible(),[]);assert.equal(list.height,'0px');
  stop();resized();assert.equal(callback,null);assert.equal(disconnected,2);assert.equal(removed,1);
});

test('journal is not scrollable or keyboard focusable, and its full history link remains separate',()=>{
  assert.match(html,/<section class="dash-section dash-events-section">/);
  assert.match(html,/<ul class="dash-events"[^>]*>[\s\S]*?<\/ul>\s*<a href="logs\?view=operations" class="qeli-link dash-journal-link">/);
  assert.doesNotMatch(html,/<ul class="dash-events"[^>]*tabindex/);
  assert.match(html,/mountDashboardEventFit\(this\.\$el\?\.querySelector\('\.dash-events-section'\)\)/);
  assert.match(html,/this\.stopEventFit\?\.\(\)/);
  for(const name of ['./dashboard.css','../src/web/assets/app.css']){
    const css=read(name);
    assert.match(css,/\.dash-events-section \.dash-events\s*\{[^}]*height:var\(--dash-events-height,0px\)[^}]*overflow:clip/);
    assert.match(css,/\.dash-events\s*>\s*li:not\(\[data-event-visible\]\)\s*\{[^}]*visibility:hidden/);
    assert.doesNotMatch(css,/\.dash-events-section \.dash-events\s*\{[^}]*(?:overflow-y:\s*auto|scrollbar-gutter|contain:\s*size)/);
  }
});
