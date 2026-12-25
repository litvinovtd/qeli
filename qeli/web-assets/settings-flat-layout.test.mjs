import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');

test('settings uses a flat layout for all tabs without nested card frames or notices',()=>{
  const layout=read('../src/web/templates/layout.html');
  const start=layout.indexOf('id="qeli-settings-dialog"');
  const end=layout.indexOf('</dialog>',start);
  const dialog=layout.slice(start,end);
  assert.match(dialog,/class="qeli-dialog qeli-settings-dialog dui-card"/);
  assert.match(dialog,/class="settings-nav"/);
  assert.doesNotMatch(dialog,/\bsettings-section\b|\bqeli-notice\b|\btransport-detail-nav\b/);
  assert.match(dialog,/class="settings-retention-group"/);
  assert.equal((dialog.match(/x-model\.number="statisticsDraft\.[a-z_]+"/g)||[]).length,8);
  assert.match(dialog,/aria-label="Maximum database size \(MiB\)"[^>]*min="16" max="4096"/);
  assert.match(dialog,/@click="downloadBackup\(\)"/);
  assert.match(dialog,/@click="chooseRestore\(\)"/);
  assert.match(dialog,/@click="setSettingsTab\('recovery'\)"/);
  assert.match(dialog,/@click="restoreHistory\(entry\)"/);
  assert.match(dialog,/class="settings-pane settings-recovery"/);
  assert.doesNotMatch(read('../src/web/templates/config.html'),/openHistory\(|config-history-title|restoreHistory\(entry\)/);
  assert.match(dialog,/@click="saveStatistics\(\)"/);
  assert.doesNotMatch(dialog,/x-show="backupBusy \|\| backupMessage"/);
  assert.match(layout,/this\.\$dispatch\('notify',\{msg:'Statistics settings saved',type:'success'\}\)/);
});

test('compiled styles retain responsive flat group and action layouts',()=>{
  for(const name of ['./ui.css','../src/web/assets/app.css']){
    const css=read(name);
    assert.doesNotMatch(css,/\.settings-section\s*\{/);
    assert.match(css,/\.qeli-settings-dialog\s*\{[^}]*--qeli-dialog-width:\s*39rem/);
    assert.match(css,/\.settings-backup-row\s*\{[^}]*display:\s*grid/);
    assert.match(css,/\.settings-retention-grid\s*\{[^}]*grid-template-columns:\s*repeat\(2,minmax\(0,1fr\)\)/);
    assert.match(css,/\.settings-retention-row\s*\{[^}]*grid-template-columns:\s*minmax\(0,1fr\)\s+4\.65rem\s+2\.45rem/);
    assert.match(css,/\.settings-retention-row \.inp\s*\{[^}]*text-align:\s*left/);
    assert.match(css,/\.settings-retention-row input\[type=number\]::-webkit-inner-spin-button\s*\{[^}]*margin-inline-start:\s*\.3rem/);
    assert.match(css,/@media\s*\(max-width:549px\)\{\.settings-retention-grid\{grid-template-columns:minmax\(0,1fr\)/);
  }
});

test('diagnostic help, command and status are part of the same flat check row',()=>{
  const layout=read('../src/web/templates/layout.html');
  const pane=layout.slice(layout.indexOf('class="settings-pane settings-diagnostics"'),layout.indexOf('<!-- Toast -->'));
  assert.match(pane,/class="settings-diagnostic-toolbar"/);
  assert.match(pane,/x-text="diagnosticSummary"/);
  const row=pane.slice(pane.indexOf('class="settings-diagnostic-row"'),pane.indexOf('</dl>'));
  for(const name of ['settings-diagnostic-value','settings-diagnostic-details','settings-diagnostic-command-line'])assert.ok(row.includes(name));
  assert.match(row,/x-text="row.command"/);
  assert.match(row,/@click="copyDiagnosticCommand\(\)"/);
  assert.doesNotMatch(pane,/class="settings-diagnostic-help"|\bqeli-notice\b|\bdui-card\b/);
  for(const file of ['./ui.css','../src/web/assets/app.css']){
    const css=read(file);
    const rowRule=css.match(/\.settings-diagnostic-row\s*\{([^}]+)\}/)?.[1];
    assert.ok(rowRule);assert.match(rowRule,/display:\s*grid/);assert.match(rowRule,/border-top:/);
    assert.match(css,/\.settings-diagnostic-command-line\s*\{[^}]*justify-content:\s*flex-start/);
    assert.doesNotMatch(css,/\.settings-diagnostic-help\s/);
  }
});
