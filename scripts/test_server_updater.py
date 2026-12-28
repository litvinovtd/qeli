#!/usr/bin/env python3
"""Q33 updater transactions with genuine fixture .deb packages/dpkg in Linux chroots.

apt, HTTP, systemctl and sleep are explicit seams; no real daemon/repository or
production maintainer script is executed. Run as root inside private namespaces.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

if sys.platform == 'linux':
    import fcntl

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(os.environ.get('QELI_UPDATER_SOURCE', ROOT / 'update-qeli-server.sh'))
INSTALLER = Path(os.environ.get('QELI_INSTALLER_SOURCE', ROOT / 'install-qeli-server.sh'))

@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux root/chroot required')
class UpdaterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory(prefix='qeli-updater-tests-')
        cls.base = Path(cls.workspace.name)/'base';cls.base.mkdir()
        cls.chroot = shutil.which('chroot');assert cls.chroot
        for program in ['bash','id','date','awk','sed','sort','head','tail','grep','find','xargs','cut','cp','cmp','chmod','rm','rmdir','mv','install','stat','dirname','basename','mktemp','sha256sum','flock','dpkg','dpkg-deb','dpkg-query','jq','tar','diff','ldconfig','start-stop-daemon','dpkg-split']:
            source = Path(shutil.which(program));dest=cls.base/'usr/bin'/program;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source,dest)
            for lib in re.findall(r'(/[^\s]+)',subprocess.run(['ldd',str(source)],capture_output=True,text=True).stdout):
                target=cls.base/lib.lstrip('/');target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(lib,target)
        (cls.base/'bin').mkdir();(cls.base/'bin/bash').symlink_to('../usr/bin/bash');(cls.base/'bin/sh').symlink_to('bash')
        for name in ['tmp','run','etc/qeli/identity','etc/qeli/client-links','var/lib/dpkg/info','var/lib/dpkg/updates','var/lib/dpkg/triggers','var/lib/qeli','var/cache/qeli','usr/local/bin','records','fixtures','dev']:(cls.base/name).mkdir(parents=True,exist_ok=True)
        (cls.base/'var/lib/dpkg/status').touch();(cls.base/'dev/null').touch();(cls.base/'etc/passwd').write_text('root:x:0:0:root:/root:/bin/bash\n');(cls.base/'etc/group').write_text('root:x:0:\n');(cls.base/'var/cache/qeli').chmod(0o700)
        (cls.base/'update.sh').write_bytes(SOURCE.read_bytes());(cls.base/'install.sh').write_bytes(INSTALLER.read_bytes())
        for version,arch,name in [('0.8.1','amd64','qeli'),('0.8.1-1','amd64','qeli'),('0.8.2','amd64','qeli'),('0.8.2','arm64','qeli'),('0.8.2','all','qeli'),('0.8.2','amd64','other')]:
            staging=Path(cls.workspace.name)/f'{name}-{version}-{arch}';(staging/'DEBIAN').mkdir(parents=True);(staging/'usr/bin').mkdir(parents=True)
            (staging/'DEBIAN/control').write_text(f'Package: {name}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: Audit <audit@localhost>\nDescription: inert Q33 fixture\n')
            binary=staging/'usr/bin'/name
            binary.write_text('#!/bin/bash\n' + f"""
case "$1" in
  --version) printf 'qeli {version.split("-")[0]}\\n';;
  server-ready)
    [[ "$2" != --help ]] || exit 0
    [[ "$2" == --supervisor-pid && "$3" == 123 ]] || exit 2
    mode="$(< /records/mode)"
    if [[ "$mode" == worker_unavailable && "$(/usr/bin/qeli --version)" == 'qeli 0.8.2' ]]; then
      echo "fixture worker not ready" >&2
      exit 1
    fi
    if [[ "$mode" == repack_fail ]] && grep -q '^# candidate repack$' /usr/bin/qeli; then
      exit 1
    fi
    printf '321\\n'
    ;;
  *) exit 2;;
esac
""")
            binary.chmod(0o755)
            subprocess.run(['dpkg-deb','--root-owner-group','-Zxz','--build',str(staging),str(cls.base/'fixtures'/f'{name}_{version}_{arch}.deb')],check=True,capture_output=True)
            if (version, arch, name) == ('0.8.1', 'amd64', 'qeli'):
                with binary.open('a') as stream:
                    stream.write('# candidate repack\n')
                subprocess.run(['dpkg-deb','--root-owner-group','-Zxz','--build',str(staging),
                                str(cls.base/'fixtures'/'qeli-repack.deb')],check=True,capture_output=True)
        record_dir = os.environ.get('QELI_UPDATER_FIXTURE_RECORDS')
        if record_dir:
            record = Path(record_dir);record.mkdir(parents=True,exist_ok=True)
            rows=[]
            for package in (cls.base/'fixtures').glob('*.deb'):
                shutil.copy2(package,record/package.name)
                rows.append({'path':package.name,'size':package.stat().st_size,'sha256':hashlib.sha256(package.read_bytes()).hexdigest()})
            (record/'packages.json').write_text(json.dumps(rows,indent=2))
        for name in ['server.conf','users.conf','identity/default.key','client-links/phone.txt']:(cls.base/'etc/qeli'/name).write_text('preserve '+name+'\n')
        cls.stub('apt-get',r'''printf '%s\n' "$*" >> /records/apt.log
mode="$(< /records/mode)";last="${!#}"
if [[ "$*" == *--allow-downgrades* ]]; then
 [[ "$mode" != rollback_false ]] || exit 0
 [[ "$mode" != rollback_fail ]] || exit 1
elif [[ "$last" == *.deb && "$mode" == install_refused ]]; then exit 1
fi
if [[ "$last" == *.deb ]]; then exec /usr/bin/dpkg -i "$last"; fi
exit 0''')
        cls.stub('dpkg',r'''if [[ "$1" == -i && "$(< /records/mode)" == install_refused ]]; then exit 1; fi
exec /usr/bin/dpkg "$@"''')
        cls.stub('systemctl',r'''printf '%s\n' "$*" >> /records/systemctl.log
mode="$(< /records/mode)";version="$(/usr/bin/qeli --version)"
case "$1" in
 restart) [[ "$mode" != restart_fail || "$version" != 'qeli 0.8.2' ]] ;;
 show)
  [[ "$mode" != empty_pid ]] || exit 0
  if [[ "$mode" == rollback_flaps && "$version" == 'qeli 0.8.1' ]]; then
   n=0;[[ ! -f /records/pid-count ]] || n="$(< /records/pid-count)";n=$((n+1));printf '%s' "$n" > /records/pid-count;echo "$((100+n))"
  else echo 123;fi ;;
 is-active) [[ "$mode" != crash_new && "$mode" != rollback_false && "$mode" != rollback_fail && "$mode" != rollback_flaps ]] || [[ "$version" != 'qeli 0.8.2' ]] ;;
 *) exit 0 ;;
esac''')
        cls.stub('sleep','exit 0')
        cls.stub('curl',r'''printf '%s\n' "$*" >> /records/curl.log
out='';while [[ "$#" -gt 0 ]]; do case "$1" in -o) out="$2";shift 2 ;; *) url="$1";shift ;; esac;done
case "$url" in
 */releases) /usr/bin/cp /fixtures/releases.json /dev/stdout ;;
 */SHA256SUMS) /usr/bin/cp /fixtures/SHA256SUMS "$out" ;;
 *.deb)
  if [[ "$(< /records/mode)" == download_failure ]]; then printf partial > "$out";exit 22;fi
  /usr/bin/cp "/fixtures/${url##*/}" "$out" ;;
 *) exit 22 ;;
esac'''.replace('/usr/bin/cp /fixtures/releases.json /dev/stdout','while IFS= read -r line; do printf "%s\\n" "$line";done < /fixtures/releases.json'))
        (cls.base/'records/mode').write_text('normal')

    @classmethod
    def stub(cls,name,text):
        p=cls.base/'usr/local/bin'/name;p.write_text('#!/bin/bash\n'+text+'\n');p.chmod(0o755)

    @classmethod
    def tearDownClass(cls):cls.workspace.cleanup()

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=self.workspace.name);self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)/'root';shutil.copytree(self.base,self.root,symlinks=True)
        self.env=dict(os.environ,PATH='/usr/local/bin:/usr/bin:/bin',LC_ALL='C',QELI_DEB='/fixtures/qeli_0.8.2_amd64.deb',TMPDIR='/tmp')
        for key in list(self.env):
            if key.startswith('QELI_') and key!='QELI_DEB':self.env.pop(key)
        self.old='0.8.1';self.install_old(self.old)
        self.snap={p.relative_to(self.root).as_posix():p.read_bytes() for p in (self.root/'etc/qeli').rglob('*') if p.is_file()}

    def install_old(self,version):
        self.old=version;p=subprocess.run([self.chroot,str(self.root),'/usr/bin/dpkg','-i',f'/fixtures/qeli_{version}_amd64.deb'],capture_output=True,text=True);assert p.returncode==0,p.stderr
        shutil.copy2(self.root/f'fixtures/qeli_{version}_amd64.deb',self.root/f'var/cache/qeli/qeli_{version}_amd64.deb')

    def mode(self,name):(self.root/'records/mode').write_text(name)

    def run_update(self,installer=False,*,noexec_run=False):
        argv = [self.chroot,str(self.root),'/bin/bash','/install.sh' if installer else '/update.sh']
        if noexec_run:
            # Mount only this fixture's /run, in a child namespace. The mount
            # disappears on exit and the host's /run is never touched.
            argv = ['unshare','--mount','--propagation','private','--','/bin/bash','-ec',r'''
                mount -t tmpfs -o noexec,nosuid,nodev tmpfs "$2/run"
                cp "$2/usr/bin/qeli" "$2/run/canary"
                rc=0
                "$1" "$2" /run/canary --version 2>/dev/null || rc=$?
                [[ "$rc" == 126 ]] || exit 90
                exec "$@"
            ''','fixture',*argv]
        p=subprocess.run(argv,env=self.env,capture_output=True,text=True,timeout=20)
        for name,data in self.snap.items():self.assertEqual((self.root/name).read_bytes(),data,name)
        self.assertFalse(list((self.root/'usr/bin').glob('.qeli-probe.*')))
        return p

    def version(self):return subprocess.check_output([self.chroot,str(self.root),'/usr/bin/dpkg-query','-W','-f=${Version}','qeli'],text=True)
    def binary_version(self):return subprocess.check_output([self.chroot,str(self.root),'/usr/bin/qeli','--version'],text=True).strip()

    def online(self,with_sums=True,crlf=False):
        self.env.pop('QELI_DEB',None);assets=[{'name':f'qeli_0.8.2_{arch}.deb','browser_download_url':f'https://fixture/qeli_0.8.2_{arch}.deb'} for arch in ['arm64','amd64']]
        if crlf:assets=assets[1:]
        if with_sums:assets.append({'name':'SHA256SUMS','browser_download_url':'https://fixture/SHA256SUMS'})
        (self.root/'fixtures/releases.json').write_text(json.dumps([{'tag_name':'v0.8.2','draft':False,'assets':assets}])+'\n')
        sums=''.join(hashlib.sha256((self.root/'fixtures'/a['name']).read_bytes()).hexdigest()+'  '+a['name']+('\r\n' if crlf else '\n') for a in assets if a['name'].endswith('.deb'))
        (self.root/'fixtures/SHA256SUMS').write_bytes(sums.encode())

    def test_local_success_preserves_state_and_caches(self):
        p=self.run_update();self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(self.version(),'0.8.2');self.assertEqual((self.root/'var/cache/qeli/qeli_0.8.2_amd64.deb').stat().st_mode&0o777,0o600)

    def test_local_update_needs_no_curl(self):
        (self.root/'usr/local/bin/curl').unlink()
        p=self.run_update();self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(self.version(),'0.8.2')

    def test_noexec_run_with_legacy_installed_binary(self):
        old = self.root/'usr/bin/qeli'
        old.write_text('#!/bin/bash\nif [[ "$1" == --version ]]; then echo "qeli 0.8.1"; exit 0; fi\n'
                       'echo "unrecognized subcommand \'server-ready\'" >&2\nexit 2\n')
        result = self.run_update(noexec_run=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.version(), '0.8.2')
        self.assertEqual(self.binary_version(), 'qeli 0.8.2')
        self.assertIn('restart qeli', (self.root/'records/systemctl.log').read_text())

    def candidate_with_binary(self, script):
        package = Path(self.temp.name)/'candidate'
        subprocess.run(['dpkg-deb','-R',str(self.root/'fixtures/qeli_0.8.2_amd64.deb'),str(package)],check=True)
        (package/'usr/bin/qeli').write_text('#!/bin/bash\n'+script)
        subprocess.run(['dpkg-deb','--root-owner-group','--build',str(package),
                        str(self.root/'fixtures/candidate.deb')],check=True,capture_output=True)
        self.env['QELI_DEB'] = '/fixtures/candidate.deb'

    def test_bad_candidate_reports_cause_before_install_even_with_working_backup(self):
        self.candidate_with_binary('echo "fixture loader failure" >&2\nexit 126\n')
        result = self.run_update()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('fixture loader failure', result.stderr)
        self.assertIn('exit 126', result.stderr)
        self.assertNotIn('neither package', result.stderr)
        self.assertEqual(self.version(), self.old)
        self.assertFalse((self.root/'records/apt.log').exists())
        self.assertFalse((self.root/'records/systemctl.log').exists())

    def test_legacy_candidate_uses_the_installed_probe(self):
        self.candidate_with_binary('if [[ "$1" == --version ]]; then echo "qeli 0.8.2"; exit 0; fi\n'
                                   'echo "error: unrecognized subcommand \'server-ready\'" >&2\nexit 2\n')
        result = self.run_update(noexec_run=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.version(), '0.8.2')

    def test_writable_probe_parent_is_rejected_before_install(self):
        (self.root/'usr/bin').chmod(0o777)
        result = self.run_update()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unsafe probe parent', result.stderr)
        self.assertFalse((self.root/'records/apt.log').exists())
        self.assertFalse((self.root/'records/systemctl.log').exists())

    def test_required_attestation_without_gh_refuses(self):
        self.online();self.env['QELI_VERIFY_ATTESTATION']='1';p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertIn('gh',p.stderr);self.assertFalse((self.root/'records/apt.log').exists());self.assertFalse(list((self.root/'tmp').iterdir()))

    def test_restart_failure_rolls_back_package(self):
        self.mode('restart_fail');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertEqual(self.version(),self.old);self.assertIn('rolled back',p.stderr)

    def test_install_refusal_is_not_success(self):
        self.mode('install_refused');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertEqual(self.version(),self.old);self.assertNotIn('Done —',p.stdout)

    def test_missing_local_file_refuses_before_download(self):
        self.online(False);self.env['QELI_DEB']='/fixtures/absent.deb';p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertFalse((self.root/'records/curl.log').exists());self.assertEqual(self.version(),self.old)

    def test_installer_missing_local_file_refuses_early(self):
        self.env['QELI_DEB']='/fixtures/absent.deb';p=self.run_update(True);self.assertNotEqual(p.returncode,0);self.assertIn('QELI_DEB',p.stderr);self.assertFalse((self.root/'records/apt.log').exists())

    def test_online_selects_host_architecture(self):
        self.online();p=self.run_update();self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(self.version(),'0.8.2');self.assertNotIn('arm64.deb',(self.root/'records/apt.log').read_text())

    def test_checksum_crlf(self):
        self.online(crlf=True);p=self.run_update();self.assertEqual(p.returncode,0,p.stderr)

    def test_checksum_mismatch_refuses(self):
        self.online();(self.root/'fixtures/SHA256SUMS').write_text('0'*64+'  qeli_0.8.2_amd64.deb\n');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertEqual(self.version(),self.old);self.assertFalse((self.root/'records/apt.log').exists());self.assertFalse(list((self.root/'tmp').iterdir()))

    def test_download_failure_cleans_owned_files(self):
        self.online();self.mode('download_failure');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertFalse(list((self.root/'tmp').iterdir()));self.assertEqual(self.version(),self.old)

    def test_legacy_cache_is_not_imported_or_deleted(self):
        legacy=self.root/'var/lib/qeli/packages';legacy.mkdir();p=legacy/'legacy.deb';p.write_bytes(b'untrusted');p.chmod(0o666);out=self.run_update();self.assertEqual(out.returncode,0,out.stderr);self.assertTrue(p.exists());self.assertFalse((self.root/'var/cache/qeli/legacy.deb').exists())

    def test_empty_pid_cannot_pass_health(self):
        self.mode('empty_pid');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertNotIn('Done —',p.stdout)

    def test_unavailable_vpn_worker_rolls_back_despite_stable_supervisor(self):
        self.mode('worker_unavailable')
        result = self.run_update()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.version(), self.old)
        self.assertIn('rolled back', result.stderr)
        self.assertIn('fixture worker not ready', result.stderr)
        self.assertFalse((self.root/'var/cache/qeli/qeli_0.8.2_amd64.deb').exists())

    def test_same_version_reinstall_keeps_the_original_rollback_bytes(self):
        self.mode('repack_fail')
        live = self.root/'usr/bin/qeli'
        cache = self.root/'var/cache/qeli/qeli_0.8.1_amd64.deb'
        old_binary, old_package = live.read_bytes(), cache.read_bytes()
        self.env['QELI_DEB'] = '/fixtures/qeli-repack.deb'
        result = self.run_update()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rolled back', result.stderr)
        self.assertEqual(live.read_bytes(), old_binary)
        self.assertEqual(cache.read_bytes(), old_package)
        self.assertIn('--allow-downgrades --reinstall', (self.root/'records/apt.log').read_text())

    def test_crash_new_rolls_back_package(self):
        self.mode('crash_new');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertEqual(self.version(),self.old);self.assertIn('rolled back',p.stderr)

    def test_rollback_false_success_falls_back_to_binary(self):
        self.mode('rollback_false');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertEqual(self.binary_version(),'qeli 0.8.1');self.assertEqual(self.version(),'0.8.2');self.assertIn('only the BINARY',p.stderr)

    def test_rollback_crash_loop_is_not_recovery(self):
        self.mode('rollback_flaps');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertEqual(self.version(),self.old);self.assertIn('is DOWN',p.stderr)

    def test_debian_revision_rollback_uses_package_version(self):
        self.install_old('0.8.1-1');self.mode('crash_new');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertEqual(self.version(),'0.8.1-1')

    def test_wrong_name_architecture_and_corruption_refuse(self):
        for package in ['other_0.8.2_amd64.deb','qeli_0.8.2_arm64.deb','corrupt.deb']:
            if package=='corrupt.deb':(self.root/'fixtures/corrupt.deb').write_text('not a deb')
            self.env['QELI_DEB']='/fixtures/'+package;p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertEqual(self.version(),self.old);self.assertFalse((self.root/'records/apt.log').exists())

    def test_architecture_all_is_admitted(self):
        self.env['QELI_DEB']='/fixtures/qeli_0.8.2_all.deb';p=self.run_update();self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(self.version(),'0.8.2')

    def test_lock_excludes_second_transaction(self):
        folder=self.root/'run/qeli-updater';folder.mkdir(mode=0o700)
        with (folder/'lock').open('w') as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertIn('in progress',p.stderr);self.assertEqual(self.version(),self.old);self.assertFalse((self.root/'records/apt.log').exists())
        p=self.run_update();self.assertEqual(p.returncode,0,p.stderr)

    def test_lock_link_and_cache_link_refuse(self):
        folder=self.root/'run/qeli-updater';folder.mkdir(mode=0o700);(folder/'lock').symlink_to('/records/canary');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertFalse((self.root/'records/canary').exists())
        (folder/'lock').unlink();cache=self.root/'var/cache/qeli';shutil.rmtree(cache);cache.symlink_to('/records');p=self.run_update();self.assertNotEqual(p.returncode,0);self.assertFalse((self.root/'records/apt.log').exists())



def run_bash_fixture(script, mode):
    bash = shutil.which('bash')
    if os.name == 'nt':
        git_bash = Path(os.environ.get('ProgramFiles', 'C:/Program Files'))/'Git/bin/bash.exe'
        if git_bash.is_file():
            bash = str(git_bash)
    if not bash:
        raise unittest.SkipTest('Bash is required for the updater fixture')
    with tempfile.TemporaryDirectory(prefix='qeli-updater-') as workdir:
        return subprocess.run([bash, '--noprofile', '--norc', '-s', '--', mode],
                              input=script, cwd=workdir, encoding='utf-8',
                              capture_output=True, timeout=20)


class UpdaterChecksumTests(unittest.TestCase):
    def test_only_the_selected_package_checksum_admits_installation(self):
        source = SOURCE.read_text(encoding='utf-8')
        checksum = source[source.index('\nALLOW_UNVERIFIED='):source.index('# Optional: verify')]
        fixture = r"""
set -euo pipefail
unset QELI_DEB QELI_ALLOW_UNVERIFIED
QELI_TMP_PATHS=()
DEB_NAME=qeli_example_arm64.deb
TMP_DEB=download.deb
printf '%s' 'fixture package' > "$TMP_DEB"
printf '%s' 'other architecture' > qeli_example_amd64.deb
sha256sum qeli_example_amd64.deb > releases.sha
SHA_URL=https://example.invalid/SHA256SUMS
case "$1" in
  matching) printf '%s  %s\n' "$(sha256sum "$TMP_DEB" | awk '{print $1}')" "$DEB_NAME" >> releases.sha ;;
  mismatch) printf '%064d  %s\n' 0 "$DEB_NAME" >> releases.sha ;;
  no-manifest) SHA_URL= ;;
esac
curl() { cp releases.sha "$5"; }
die() { printf '%s\n' "$*" >&2; exit 1; }
"""
        for mode, expected in [('matching', 'install-admitted'), ('other-only', 'not listed'),
                               ('no-manifest', 'no SHA256SUMS'), ('mismatch', 'SHA256 mismatch')]:
            with self.subTest(mode=mode):
                result = run_bash_fixture(fixture + checksum + '\necho install-admitted\n', mode)
                if mode == 'matching':
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(expected, result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected, result.stderr)
                    self.assertNotIn('install-admitted', result.stdout)


class UpdaterReadinessTests(unittest.TestCase):
    def run_package(self, mode):
        source = SOURCE.read_text(encoding='utf-8')
        transaction = source[source.index('# ── 4. install the package'):]
        fixture = r'''
set -euo pipefail
MODE="$1"
SERVICE=qeli
CUR=0.8.7
DEB_VERSION=0.8.7
PREV_PKG_VERSION=0.8.7
DEB_ARCH=amd64
HOST_DEB_ARCH=amd64
LATEST_TAG=''
QELI_TMP_PATHS=()
QBIN="$PWD/qeli"
BAK="$PWD/qeli.backup"
PKG_CACHE="$PWD/cache"
PREV_DEB="$PKG_CACHE/qeli_0.8.7_amd64.deb"
CANDIDATE="$PWD/candidate"
TMP_DEB="$PWD/new.deb"
PROBE=probe
mkdir cache
printf '#!/usr/bin/env bash\nprintf "qeli 0.8.7\\\\n"\n# original\n' > "$PREV_DEB"
printf '#!/usr/bin/env bash\nprintf "qeli 0.8.7\\\\n"\n# candidate\n' > "$CANDIDATE"
cp "$PREV_DEB" "$QBIN"
cp "$PREV_DEB" "$BAK"
cp "$CANDIDATE" "$TMP_DEB"
log() { printf '%s\n' "$*"; }
die() {
  if cmp -s "$QBIN" "$BAK" && cmp -s "$PREV_DEB" "$BAK"; then
    echo 'original payload and cache intact'
  fi
  printf '%s\n' "$*" >&2
  exit 1
}
sleep() { :; }
dpkg-query() { echo 'install ok installed 0.8.7 amd64'; }
dpkg-deb() {
  case "$3" in
    Package) echo qeli;;
    Version) echo 0.8.7;;
    Architecture) echo amd64;;
    *) return 2;;
  esac
}
apt-get() {
  if [[ "$*" == *--allow-downgrades* ]]; then
    [[ "$*" == *--reinstall* ]]
    cp "$PREV_DEB" "$QBIN"
  else
    cp "$TMP_DEB" "$QBIN"
  fi
}
systemctl() {
  if [[ "$1" = show ]]; then echo 123; fi
}
probe() {
  [[ "$*" = 'server-ready --supervisor-pid 123' ]] || return 2
  if grep -q '^# candidate$' "$QBIN"; then
    case "$MODE" in
      unavailable) return 1;;
      flapping)
        local next=300
        if [ -f worker ]; then next="$(<worker)"; fi
        next=$((next+1))
        echo "$next" > worker
        echo "$next"
        return 0;;
    esac
  fi
  [[ "$MODE" != rollback_not_ready ]] || return 1
  echo 321
}
'''
        return run_bash_fixture(fixture + transaction, mode)

    def test_stable_supervisor_with_unready_or_restarting_worker_restores_previous_package(self):
        for mode in ('unavailable', 'flapping'):
            with self.subTest(mode=mode):
                result = self.run_package(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('rolled back', result.stderr)
                self.assertIn('original payload and cache intact', result.stdout)
                self.assertNotIn('Done', result.stdout)

    def test_rollback_readiness_failure_is_reported_as_down(self):
        result = self.run_package('rollback_not_ready')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('is DOWN', result.stderr)
        self.assertIn('original payload and cache intact', result.stdout)


class ComposeUpdaterTests(unittest.TestCase):
    def run_compose(self, mode):
        source = SOURCE.read_text(encoding='utf-8')
        start = source.index('\nCONTAINER=""')
        end = source.index('\n# ── 1. resolve', start)
        docker_branch = source[start:end]
        fixture = r'''
set -euo pipefail
SERVICE=qeli
MODE="$1"
old_id=0123456789abcdef
new_id=023456789abcdef0
old_hash="$(printf '%064d' 1)"
new_hash="$(printf '%064d' 2)"
QELI_TMP_PATHS=()
trap 'for path in "${QELI_TMP_PATHS[@]}"; do rm -f -- "$path"; done' EXIT
touch 'base qeli.yml' override.yml custom.env
log() { printf '%s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }
dpkg() { return 1; }
sleep() { :; }
docker() {
    case "$1" in
      ps) echo qeli-server ;;
      inspect)
        case "$3" in
          *Config.Image*) echo registry.example.invalid/qeli:test ;;
          *com.docker.compose.config-hash*)
            if [[ "$MODE" = no_hash ]]; then
              echo '<no value>'
            elif [[ "$MODE" = changed_after_admission && "$4" = "$new_id" ]]; then
              echo "$new_hash"
            else
              echo "$old_hash"
            fi ;;
          *project.config_files*)
            if [[ "$MODE" = missing ]]; then echo "$PWD/missing.yml"; else echo "$PWD/base qeli.yml,$PWD/override.yml"; fi ;;
          *project.working_dir*) echo "$PWD" ;;
          *project.environment_file*) echo "$PWD/custom.env" ;;
          *compose.project* )
            if [[ "$MODE" = standalone ]]; then echo '<no value>'; else echo production; fi ;;
          *compose.service* ) echo vpn ;;
          *State.Running*)
            if [ -f rollback ] || [[ "$MODE" = stale ]]; then echo 'true sha256:old'; else echo 'true sha256:new'; fi ;;
          *Id*)
            if [[ "$4" = "$new_id" ]]; then echo "$new_id"; else echo "$old_id"; fi ;;
          *'.Image'*) echo sha256:old ;;
          *) return 2 ;;
        esac ;;
      image)
        if [ "$2" = tag ]; then
            [ "$3" = sha256:old ] && [ "$4" = registry.example.invalid/qeli:test ]
            touch rollback
        else
            if [[ "$MODE" = same_legacy ]]; then echo sha256:old; else echo sha256:new; fi
        fi ;;
      exec)
        [[ "$*" == *server-ready* ]] || return 2
        [[ "$MODE" != same_legacy ]] || return 2
        if [[ "$MODE" = legacy_* ]]; then
            [ -f rollback ] || return 1
            [[ "$*" != *--help* && "$2" = -i && "${@: -1}" = legacy ]] || return 2
            [ "$(cat)" = 'candidate probe' ] || return 2
            [[ "$MODE" != legacy_unready ]] || return 1
        fi
        if [[ "$MODE" = unready ]] && [ ! -f rollback ]; then return 1; fi
        echo 42 ;;
      run)
        [[ "$*" = 'run --rm --network none --read-only --entrypoint /bin/cat sha256:new /usr/local/bin/qeli' ]]
        printf 'candidate probe' ;;
      restart) echo 'unexpected restart' ;;
      pull) : ;;
      compose)
        [[ "$2" != version ]] || return 0
        [[ "$2" = --project-name && "$3" = production && "$4" = --project-directory && "$5" = "$PWD" ]]
        if [[ "$6" = --profile && "$7" = '*' && "$8" = -f && "$9" = - ]]; then
          [[ "${*:10}" = 'config --hash vpn' ]] || return 2
          case "$(cat)" in
            'original model'|'updated project resources') printf 'vpn %s\n' "$old_hash" ;;
            'changed service env') printf 'vpn %s\n' "$new_hash" ;;
            *) return 2 ;;
          esac
          return
        fi
        [[ "$6" = -f && "$7" = "$PWD/base qeli.yml" && "$8" = -f && "$9" = "$PWD/override.yml" ]]
        shift 9
        [[ "$1" = --env-file && "$2" = "$PWD/custom.env" ]]
        shift 2
        case "$*" in
          'config --images vpn')
            if [[ "$MODE" = changed ]]; then echo registry.example.invalid/qeli:other; else echo registry.example.invalid/qeli:test; fi ;;
          'config vpn')
            if [[ "$MODE" = changed_env ]]; then
              echo 'changed service env'
            elif [[ "$MODE" = changed_before_rollback && -f up ]]; then
              echo 'updated project resources'
            else
              echo 'original model'
            fi ;;
          'ps -aq vpn')
            if [[ "$MODE" = multiple ]]; then
              printf '%s\n' "$old_id" "$new_id"
            elif [ -f up ] || [[ "$MODE" = other_container ]]; then
              echo "$new_id"
            else
              echo "$old_id"
            fi ;;
          'up -d --no-deps --no-build --pull never --scale vpn=1 vpn')
            echo 'targeted compose up vpn'
            touch up
            [[ "$MODE" != changed_before_rollback ]] ;;
          *) return 2 ;;
        esac ;;
      *) return 2 ;;
    esac
}
'''
        return run_bash_fixture(fixture + docker_branch, mode)

    def test_exact_project_overrides_env_and_service_use_the_pulled_image(self):
        result = self.run_compose('healthy')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('targeted compose up vpn', result.stdout)
        self.assertIn('running sha256:new', result.stdout)

    def test_drift_or_missing_configuration_refuses_before_recreation(self):
        cases = [('missing', 'original Compose file'), ('changed', 'no longer resolves'),
                 ('other_container', 'did not select'), ('multiple', 'did not select'),
                 ('no_hash', 'verifiable Compose service configuration hash'),
                 ('changed_env', 'configuration differs from the running container')]
        for mode, message in cases:
            with self.subTest(mode=mode):
                result = self.run_compose(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertNotIn('targeted compose up vpn', result.stdout)

    def test_new_standalone_image_is_not_applied_with_a_restart(self):
        result = self.run_compose('standalone')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('plain restart would keep', result.stderr)
        self.assertNotIn('unexpected restart', result.stdout)
        self.assertNotIn('Done', result.stdout)

    def test_old_image_after_recreation_cannot_be_reported_as_success(self):
        result = self.run_compose('stale')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('targeted compose up vpn', result.stdout)
        self.assertIn('not running from the pulled image', result.stderr)
        self.assertNotIn('Done', result.stdout)

    def test_changed_project_is_refused_before_rollback(self):
        result = self.run_compose('changed_before_rollback')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.count('targeted compose up vpn'), 1)
        self.assertIn('configuration changed during the update', result.stderr)

    def test_replacement_model_is_verified_before_reporting_success(self):
        result = self.run_compose('changed_after_admission')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not running from the pulled image', result.stderr)
        self.assertNotIn('Done', result.stdout)

    def test_running_container_with_unready_worker_rolls_back(self):
        result = self.run_compose('unready')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.count('targeted compose up vpn'), 2)
        self.assertIn("rolled back to 'sha256:old' and confirmed VPN readiness", result.stderr)
        self.assertNotIn('Done', result.stdout)

    def test_legacy_086_rollback_uses_candidate_probe_and_requires_ready_worker(self):
        for mode, message in (
            ('legacy_ready', "rolled back to 'sha256:old' and confirmed VPN readiness"),
            ('legacy_unready', 'VPN readiness could not be confirmed'),
        ):
            with self.subTest(mode=mode):
                result = self.run_compose(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout.count('targeted compose up vpn'), 2)
                self.assertIn(message, result.stderr)
                self.assertNotIn('Done', result.stdout)

    def test_existing_legacy_image_is_not_recreated_or_restarted(self):
        result = self.run_compose('same_legacy')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('left running', result.stderr)
        self.assertNotIn('targeted compose up vpn', result.stdout)
        self.assertNotIn('unexpected restart', result.stdout)


if __name__=='__main__':unittest.main(verbosity=2)
