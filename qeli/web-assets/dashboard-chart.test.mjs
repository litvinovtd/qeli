import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const html=readFileSync(new URL('../src/web/templates/dashboard.html',import.meta.url),'utf8');
const layout=readFileSync(new URL('../src/web/templates/layout.html',import.meta.url),'utf8');
const script=layout.slice(layout.indexOf('function qeliLatestReader('),layout.indexOf('function qeliRestartProbeAdvice('))+
  html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const end=Date.UTC(2026,11,23,13,5)/1000;
const fixture=(apiFetch)=>{
  const c={window:{qeliLang:()=> 'en-GB',qeliT:s=>s,dur:s=>s+'s'},document:{hidden:false,addEventListener(){}},URLSearchParams,clearTimeout,
    qeliTf:(s,...v)=>s.replace(/\{\}/g,()=>String(v.shift())),qeliStatusRefreshMs:()=>10000,apiFetch};
  vm.runInNewContext(script,c);
  const m=c.dashboard();
  m.historyEnd=end;m.historyPeriod=86400;m.historyStep=300;m.sys={t:end};
  return m;
};
const move=(m,x,width=1000)=>m.inspectChart({type:'pointermove',pointerType:'mouse',clientX:x*width+10,
  currentTarget:{getBoundingClientRect:()=>({left:10,width})}});
const sample=(t,mean,peak)=>({t,down_mbps:mean,peak_down_mbps:peak,up_mbps:mean/2,peak_up_mbps:peak/2,
  tunnel_available:true,wan_rx_mbps:mean,peak_wan_rx_mbps:peak,cpu_pct:mean,peak_cpu_pct:peak,clients:mean,peak_clients:peak});

test('a partial day occupies its real time window and averages do not inherit the peak scale',()=>{
  const m=fixture();m.points=[sample(end-9*3600,1.5,64),sample(end-9*3600+300,2.1,50),sample(end-300,3.2,32)];
  const average=m.chart;
  assert.equal(average.start,end-86400);assert.equal(average.end,end);
  assert.ok(average.inspectable[0].x>.6&&average.inspectable[0].x<.65);
  assert.ok(average.max>=3.2&&average.max<10);
  assert.match(average.series[0].peakLabel,/64/);
  assert.ok(average.times.length>=8&&average.times.length<=9);
  assert.ok(average.times.every(t=>!/:\d\d:\d\d/.test(t.label)));
  m.setHistoryValueMode('peak');const peaks=m.chart;
  assert.ok(peaks.max>=64);assert.notEqual(peaks.primaryPath,average.primaryPath);
  assert.equal(peaks.series[0].peakLabel,average.series[0].peakLabel);
  assert.equal(peaks.start,average.start);assert.equal(peaks.end,average.end);
});

test('current system failure never disables successful history or its tooltip; failed history retains previous window',async()=>{
  let historyFails=false;
  const m=fixture(async url=>{
    if(url==='api/system')throw Error('offline');
    if(historyFails)throw Error('history unavailable');
    return {ok:true,period_secs:86400,step_secs:300,until:end,points:[sample(end-300,.01,.03)]};
  });
  await m.loadMetrics();assert.equal(m.systemMetricsErr,true);assert.equal(m.metricsErr,false);
  assert.equal(m.chart.end,end);assert.equal(m.chart.series[0].current,'—');
  move(m,m.chart.inspectable[0].x);assert.equal(m.chartHover.rows[0].value,'0.01 Mbps');
  historyFails=true;await m.loadMetrics();assert.equal(m.historyReadError,true);assert.equal(m.metricsErr,false);
  assert.equal(m.chart.inspectable.length,1);assert.equal(m.chartHover.rows[0].value,'0.01 Mbps');
});

test('hover shows recorded bucket time, current plotted statistic and the other statistic; no gap snapping',()=>{
  const m=fixture();m.points=[sample(end-9*3600,1.5,64),sample(end-9*3600+300,2,32),sample(end-300,0,1)];
  move(m,.1);assert.equal(m.chartHover,null);
  const point=m.chart.inspectable[0];move(m,point.x);
  assert.equal(m.chartHover.t,point.t);
  assert.equal(m.chartHover.rows[0].value,'1.5 Mbps');
  assert.equal(m.chartHover.rows[0].detail,'Peak 64 Mbps');
  assert.match(m.chartHover.interval,/300s · Average/);
  assert.match(m.chartHover.time,/2026/);
  assert.equal(m.chartHover.dots.length,2);
  const prior=m.chartHover;
  move(m,.8);assert.equal(m.chartHover,null);
  assert.ok(prior.side==='dash-tooltip-before');
  m.setHistoryValueMode('peak');move(m,point.x);
  assert.equal(m.chartHover.rows[0].value,'64 Mbps');
  assert.equal(m.chartHover.rows[0].detail,'Average 1.5 Mbps');
  m.leaveChart({pointerType:'mouse'});assert.equal(m.chartHover,null);
});

test('gaps, duplicate samples and isolated observations are honest',()=>{
  const m=fixture();m.points=[sample(end-300,2,10),sample(end-3600,1,8),
    sample(end-3600,1.25,9),{t:end-3300,down_mbps:null,tunnel_available:false}];
  const chart=m.chart;
  assert.equal(chart.inspectable.length,2);
  assert.equal((chart.primaryPath.match(/M/g)||[]).length,2);
  assert.equal(chart.dots.filter(d=>d.key.startsWith('down_mbps:')).length,2);
  assert.equal(chart.inspectable[0].values[0].mean,1.25);
  m.points=[{t:end-300,down_mbps:3,tunnel_available:true}];
  m.setHistoryValueMode('peak');
  assert.equal(m.chart.inspectable.length,0,'unknown stored peaks are not invented');
});

test('live hover, keyboard and view changes remain consistent with actual samples',()=>{
  const m=fixture();m.historyPeriod=300;m.historyStep=1;
  m.points=[sample(end-2,0,10),sample(end-1,.023,50),sample(end,1,90)];
  const chart=m.chart;assert.equal(chart.peakMode,false);assert.equal(chart.max,1);
  move(m,chart.inspectable[1].x);
  assert.equal(m.chartHover.rows[0].value,'0.023 Mbps');assert.equal(m.chartHover.rows[0].detail,'');
  const key=k=>m.chartKeyboard({key:k,preventDefault(){}});
  key('Home');assert.equal(m.chartHover.t,end-2);
  key('ArrowRight');assert.equal(m.chartHover.t,end-1);
  key('End');assert.equal(m.chartHover.t,end);
  m.selectChart('cpu');assert.equal(m.chartHover,null);
  move(m,m.chart.inspectable.at(-1).x);
  assert.equal(m.chartHover.rows[0].value,'1%');assert.equal(m.chartHover.rows.length,1);
  m.points=[];m.refreshChartHover();assert.equal(m.chartHover,null);
  key('End');assert.equal(m.chartHover,null);
});
