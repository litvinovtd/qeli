import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const html = readFileSync(new URL('../src/web/templates/config.html', import.meta.url), 'utf8');
const i18n = readFileSync(new URL('../src/web/assets/i18n.js', import.meta.url), 'utf8');
const script = html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
const layout = readFileSync(new URL('../src/web/templates/layout.html', import.meta.url), 'utf8');
const warning = html.match(/<div x-show="([^"]*bind_static_to_session[^"]*)"[^>]*role="alert">([^<]+)<\/div>/);

test('retired server controls are absent, related active settings remain', () => {
  assert.doesNotMatch(html, /config-auth-bind-static-to-session-label|config-auth-password-hash|config-profile-obfuscation-cipher/);
  assert.doesNotMatch(html, /cfg\.auth\.password_hash|\.obfuscation\.cipher|bind_static_to_session\s*=(?!=)|\b0\.7\.\d+\b/);
  assert.doesNotMatch(i18n, /\b0\.7\.\d+\b|H-1 · default on|Data-plane authenticated cipher/);
  for (const binding of ['cfg.auth.require_client_key_proof', 'cfg.web.password_hash', 'routing.peer_direct_cipher', 'dhcp.lease_time_secs']) {
    assert.ok(html.includes(binding), `active setting ${binding} must stay`);
  }
  assert.ok(warning, 'disabled identity binding must still be visible as a warning');
  assert.match(warning[0], /data-kind="warning"/);
});

for (const state of [true, false, undefined]) {
  test(`configuration load and form save preserve identity binding ${state}`, async () => {
    const auth = {users_file:'/fixture/users.conf', require_client_key_proof:true};
    if (state !== undefined) auth.bind_static_to_session = state;
    const config = {auth, profiles:[{name:'fixture', obfuscation:{mode:'fake-tls'}}], web:{}, logging:{}};
    let submitted;
    const context = {
      window:{}, document:{addEventListener(){}},
      qeliConfirm:async()=>true, qeliT:value=>value, qeliTf:value=>value, AbortSignal,
      apiFetch:async(url, options={})=>{
        if (url === 'api/config/defaults') return {ok:true,profile:{}};
        if (url !== 'api/config') throw new Error('unexpected fixture URL '+url);
        if (options.method === 'PUT') {
          submitted = JSON.parse(options.body);
          return {ok:true,revision:'updated',requires_restart:false};
        }
        return {ok:true,config,revision:'original'};
      },
    };
    vm.runInNewContext(layout.slice(layout.indexOf('async function qeliConfigWrite('),layout.indexOf('function qeliManagedPage(')),context);
    vm.runInNewContext(script,context);
    const model = context.configPage();
    model.$dispatch = ()=>{};
    model.loadIdentity = ()=>{};
    assert.equal(await model.load(),true);
    const visible = new Function('loaded','cfg',`return ${warning[1]}`);
    assert.equal(visible(false,model.cfg),false);
    assert.equal(visible(true,model.cfg),state === false);
    model.cfg.auth.users_file = '/fixture/new-users.conf';
    model.markDirty();
    assert.equal(await model.save(),true);
    assert.equal(submitted.expected_revision,'original');
    assert.equal(submitted.config.auth.users_file,'/fixture/new-users.conf');
    assert.equal(Object.hasOwn(submitted.config.auth,'bind_static_to_session'),state !== undefined);
    assert.equal(submitted.config.auth.bind_static_to_session,state);
    assert.equal(submitted.config.auth.require_client_key_proof,true);
    assert.equal(Object.hasOwn(submitted.config.auth,'password_hash'),false);
    assert.equal(Object.hasOwn(submitted.config.profiles[0].obfuscation,'cipher'),false);
  });
}

test('new warning and simplified explanations have Russian translations', () => {
  const context = {window:{},document:{readyState:'loading',addEventListener(){}},localStorage:{getItem:()=> 'ru'}};
  vm.runInNewContext(i18n,context);
  for (const message of [warning[2], 'Path to the users file (INI). Users from this file take precedence over inline users with the same name.', 'Each profile has its own public key. Use the corresponding key in the client profile to verify the server identity.', 'HTTP/2 is used automatically in reality-tls. No additional setting is required.']) {
    assert.ok(html.includes(message));
    assert.notEqual(context.window.qeliT(message),message);
    assert.match(context.window.qeliT(message),/[А-Яа-яЁё]/);
  }
});
