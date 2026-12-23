import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');

test('direct path badges do not repeat the transport and preserve fallback information',()=>{
  const c={window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem:()=> 'ru'}};
  vm.runInNewContext(read('../src/web/assets/i18n.js'),c);
  c.qeliT=c.window.qeliT;
  const script=read('../src/web/templates/transport.html').match(/<script>\s*([\s\S]*?)<\/script>/)[1];
  vm.runInNewContext(script,c);
  const page=c.transportHealthPage();
  const report=(path,reason)=>page.reportLabel({telemetry_supported:true,report:{path,reason}});
  assert.equal(report('udp','udp_verified'),'UDP · Проверен');
  assert.equal(report('tcp','udp_unavailable_tcp_verified'),'TCP · Проверен; UDP недоступен');
  assert.equal(report('udp','tcp_unavailable_udp_verified'),'UDP · Проверен; TCP недоступен');
  assert.equal(report('tcp','tcp_preferred'),'TCP · Предпочтительный');
});
