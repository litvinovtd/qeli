/* Sidebar preference and availability regressions, using the shipped code. */
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const source=fs.readFileSync(path.join(__dirname,'../qeli/src/web/assets/theme.js'),'utf8');
function themeFixture({saved,dark=false,blocked=false,legacy=false,mediaSupported=true}={}){
  const attributes=new Map(),storageEvents={},mediaEvents={},documentEvents={},writes=[];
  const media={matches:dark};
  if(legacy)media.addListener=fn=>mediaEvents.change=fn;
  else media.addEventListener=(name,fn)=>mediaEvents[name]=fn;
  const window={addEventListener:(name,fn)=>storageEvents[name]=fn,Alpine:{reactive:state=>new Proxy(state,{})}};
  if(mediaSupported)window.matchMedia=()=>media;
  const document={documentElement:{setAttribute:(name,value)=>attributes.set(name,value),removeAttribute:name=>attributes.delete(name)},addEventListener:(name,fn)=>documentEvents[name]=fn};
  const localStorage={getItem:()=>{if(blocked)throw Error('disabled');return saved??null;},setItem:(key,value)=>{if(blocked)throw Error('disabled');writes.push({key,value});}};
  vm.runInNewContext(source,{window,document,localStorage});
  return {window,media,writes,events:storageEvents,mediaEvents,documentEvents,light:()=>attributes.get('data-theme')==='light'};
}
async function run(component){
  let passed=0;const check=async(name,fn)=>{await fn();passed++;console.log('PASS sidebar '+name);};
  await check('saved choices apply before paint while absent and invalid preferences keep the dark default',()=>{
    for(const dark of [true,false])for(const saved of [undefined,'invalid','dark','light','system']){
      const f=themeFixture({dark,saved});
      assert.equal(f.window.qeliTheme.preference,['light','dark','system'].includes(saved)?saved:'dark');
      assert.equal(f.light(),saved==='light'||(saved==='system'&&!dark));assert.equal(f.writes.length,0);
    }
  });
  await check('system changes follow the OS and fixed choices remain fixed',()=>{
    for(const legacy of [false,true]){
      const f=themeFixture({saved:'dark',dark:false,legacy});f.documentEvents['alpine:init']();
      assert(f.window.qeliTheme.setPreference('system'));assert(f.light());
      f.media.matches=true;f.mediaEvents.change();assert(!f.light());
      f.window.qeliTheme.setPreference('light');f.mediaEvents.change();assert(f.light());
      assert.equal(f.writes.length,2);assert.equal(f.writes[0].value,'system');
    }
  });
  await check('blocked storage, missing matchMedia and malformed values cannot break controls',()=>{
    const f=themeFixture({blocked:true});assert(!f.light());assert(f.window.qeliTheme.setPreference('light'));assert(f.light());
    assert(!f.window.qeliTheme.setPreference('bad'));assert.equal(f.window.qeliTheme.preference,'light');
    const missing=themeFixture({saved:'system',mediaSupported:false});assert(!missing.light());assert(missing.window.qeliTheme.setPreference('light'));assert(missing.light());
  });
  await check('another tab updates the selected preference and clearing storage restores the default',()=>{
    const f=themeFixture({saved:'light'});
    f.events.storage({key:'unrelated',newValue:'dark'});assert(f.light());
    f.events.storage({key:'qeli_theme',newValue:'dark'});assert(!f.light());assert.equal(f.window.qeliTheme.preference,'dark');
    f.events.storage({key:'qeli_theme',newValue:'system'});assert(f.light());
    f.events.storage({key:null,newValue:null});assert(!f.light());assert.equal(f.window.qeliTheme.preference,'dark');assert.equal(f.writes.length,0);
  });
  function shell(){
    let language='ru';const choices=[];
    const window={qeliT:s=>s,qeliTf:s=>s,QELI_LANGS:[{code:'en',name:'English'},{code:'ru',name:'Русский'}],qeliLang:()=>language,setQeliLang:code=>{language=code;choices.push(code);},qeliTheme:themeFixture().window.qeliTheme};
    const result=component('layout.html','app',{window});return {...result,choices};
  }
  await check('language buttons retain native names and delegate only supported locale choices',()=>{
    const {model:m,choices}=shell();assert.equal(m.selectedLanguage,'ru');assert.equal(m.languageCode(m.availableLanguages[0]),'EN');
    m.setLanguage('en');assert.equal(m.selectedLanguage,'en');m.setLanguage('bad');assert.deepEqual(choices,['en']);
  });
  await check('sidebar theme selection follows the same persisted controller',()=>{
    const {model:m}=shell();assert.equal(m.selectedTheme,'dark');m.setTheme('light');assert.equal(m.selectedTheme,'light');m.setTheme('system');assert.equal(m.selectedTheme,'system');m.setTheme('invalid');assert.equal(m.selectedTheme,'system');
  });
  await check('server status distinguishes loading, network errors, worker loss and confirmed online state',()=>{
    const {model:m}=shell();assert.equal(m.sidebarStatus,'loading');assert.equal(m.sidebarStatusLabel,'Loading…');
    m.statusLoaded=true;assert.equal(m.sidebarStatus,'offline');
    m.serverOk=true;assert.equal(m.sidebarStatus,'online');assert.equal(m.sidebarStatusLabel,'Server online');
    m.workerOk=false;assert.equal(m.sidebarStatus,'worker');assert.equal(m.sidebarStatusDescription,'Panel online; VPN worker unavailable');
    m.statusError='offline';m.serverOk=false;assert.equal(m.sidebarStatus,'unavailable');assert.equal(m.sidebarStatusLabel,'Unavailable');
  });
  return passed;
}
module.exports={run};
if(require.main===module)run(require('./test_panel_editors.cjs').component).then(n=>console.log(n+' sidebar tests passed')).catch(error=>{console.error(error);process.exitCode=1;});
