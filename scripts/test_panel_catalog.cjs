const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs'),paths=require('node:path');
const src=f=>fs.readFileSync(paths.join(__dirname,'..',f),'utf8').replace(/\r/g,'');
const v1=Array.from(src('qeli/src/web/api/v1.rs').matchAll(/^\s*(GET|POST|DELETE|PUT) "([^"]+)" => ([^,]+), "((?:\\.|[^"])*)", "((?:\\.|[^"])*)";/gm),m=>({method:m[1],path:'/api/v1'+m[2],handler:m[3],en:m[4],ru:m[5]}));
const panel=[];
const route=(file,regex)=>{
const s=src(file);
for(const match of s.matchAll(regex)){
  const [whole,p,body]=match;
  for(const a of body.matchAll(/\b(get|put|post|delete)\(([\w:]+)\)/g))panel.push({method:a[1].toUpperCase(),path:'/api'+p,handler:a[2]});
}};
route('qeli/src/web/api/mod.rs',/\.route\(\s*"([^"]+)",\s*([\s\S]*?)(?=\.route\(|\.layer\(axum::extract::DefaultBodyLimit::max\(MAX_BODY_BYTES\))/g);
route('qeli/src/web/mod.rs',/\.route\(\s*"(\/tokens[^"]*)",\s*([\s\S]*?)\)\s*(?=\.route\(|\.layer\()/g);
const doc=src('docs/api/openapi.yaml').split(/^paths:\n/m)[1].split(/^webhooks:|^components:/m)[0];
const yaml=[];let current;
for(const line of doc.split('\n')){
  if(line.match(/^  \/[^:]+:$/))current=line.slice(2,-1);
  const op=line.match(/^    (get|post|put|delete|patch|head|options):$/);
  if(op)yaml.push({path:current,method:op[1].toUpperCase()});
}
const key=x=>x.method+' '+x.path,keys=rows=>new Set(rows.map(key));
for(const [rows,docs] of [[v1,yaml.filter(x=>x.path.startsWith('/api/v1/'))],[panel,yaml.filter(x=>!x.path.startsWith('/api/v1/'))]]){
  assert.equal(keys(rows).size,rows.length);
  assert.equal(keys(docs).size,docs.length);
  assert.deepEqual(keys(rows),keys(docs));
}
const catalog=v1.map(x=>({...x,required_scope:scope(x.method,x.path)}));
function scope(method,path){
  const suffix=path.slice('/api/v1'.length);
  if(method==='GET'&&/^\/(ready|system|metrics)$/.test(suffix))return 'monitoring';
  if(method==='GET'&&/^\/(status|clients|usage|users|groups)$/.test(suffix)||/^(GET|PUT|DELETE)$/.test(method)&&/^\/users\/[^/]+$/.test(suffix)||method==='POST'&&/^\/(users|users\/[^/]+\/(enable|disable|bandwidth)|clients\/[^/]+\/(kick|bandwidth)|usage\/[^/]+\/(limit|reset))$/.test(suffix))return 'vpn_operator';
  return 'admin';
}
const source=src('qeli/src/web/templates/api_access.html');
const js=source.match(/<script>([\s\S]*?)<\/script>/)[1];
const context={document:{baseURI:'https://fixture.invalid/qeli/',addEventListener(n,fn){if(n==="alpine:init")fn();}},window:{},URL,URLSearchParams,qeliManagedPage:(_,m)=>m,Alpine:{data:(_,fn)=>context.factory=fn},qeliLang:()=> 'en',qeliT:s=>s};
vm.runInNewContext(js,context);const m=context.factory();
m.methods=catalog;
let bad=[],incomplete=[],hint=[],noBilingual=[],missingPaths=[];
const operations=new Map();let path,k;
for(const line of doc.split('\n')){
 if(line.match(/^  \/[^:]+:$/)){path=line.slice(2,-1);k=null;}
 const op=line.match(/^    (get|post|put|delete):$/);
 if(op){k=op[1].toUpperCase()+' '+path;operations.set(k,[]);}
 if(k)operations.get(k).push(line);
}
for(const row of catalog){
 const id=key(row);m.selectedKey=id;
 const op=operations.get(id).join('\n'),cmd=m.curlExample(row);
 if(!op.includes('x-qeli-ru:')||!op.includes('requestEn:')||!op.includes('requestRu:'))noBilingual.push(id);
 if(!cmd.includes('QELI_API_TOKEN')||!cmd.includes('curl ')||!cmd.includes('/qeli/api/v1')||!m.activeMethodScope)bad.push(id);
 for(const p of op.matchAll(/- name: ([^\n]+)\n\s+in: (header|query)\n\s+required: true/g)){
   if(!cmd.toLowerCase().includes(p[1].toLowerCase()))incomplete.push([id,p[1]]);
 }
 if(/requestBody:\n\s+required: true/.test(op)&&!cmd.includes('--data-binary'))incomplete.push([id,'requestBody']);
 if(m.usesBodyFile(row)&&!op.includes('requestBody:'))hint.push(id);
 if(!m.endpointPath().startsWith('/qeli/api/v1/'))missingPaths.push(id);
}
for(const list of [bad,incomplete,noBilingual,missingPaths,hint])assert.deepEqual(list,[]);
for(const entry of catalog.filter(x=>x.path.startsWith('/api/v1/statistics/'))){
  assert.equal(entry.required_scope,'admin');
  assert.ok(operations.get(key(entry).replace('/v1','')).includes('      x-qeli-alias-for: '+entry.path));
}
console.log('Verified '+catalog.length+' integration methods and '+panel.length+' panel methods, including curl examples.');
