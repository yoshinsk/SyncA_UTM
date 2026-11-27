"""scripts/test-os-security-update.py - OS更新の範囲・改変検知・適用前条件を検証する。"""
import hashlib
import contextlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import time
import unittest
import sys
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / 'payload/server-gui/server_gui/os_security_update.py'
spec = importlib.util.spec_from_file_location('os_update', SOURCE)
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


def pkg(name, evr='1-1', arch='x86_64', repo='baseos', obsoletes=()):
    return SimpleNamespace(name=name, evr=evr, arch=arch, reponame=repo, obsoletes=obsoletes)


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        replacement = patch.object(module, 'ROOT', self.root); replacement.start(); self.addCleanup(replacement.stop)

    def test_only_stable_repositories_are_eligible(self):
        self.assertNotIn('almalinux-testing', module.STABLE_REPOS)
        self.assertNotIn('elrepo', module.STABLE_REPOS)
        self.assertNotIn('epel', module.STABLE_REPOS)

    def test_supported_almalinux_releases(self):
        """os-releaseのIDとマイナーバージョンを両方確認する。"""
        for distro, version, supported in (
                ('almalinux', '8.10', True), ('almalinux', '9.8', True),
                ('almalinux', '9.9', True), ('almalinux', '9.10', False),
                ('almalinux', '10.0', False), ('rocky', '9.9', False)):
            with self.subTest(distro=distro, version=version), patch.object(
                    Path, 'read_text', return_value='ID="{0}"\nVERSION_ID="{1}"\n'.format(distro, version)):
                if supported:
                    self.assertEqual(module.release(), version)
                else:
                    with self.assertRaises(RuntimeError):
                        module.release()

    def test_old_plan_is_refused_after_minor_release_change(self):
        """外部のDNF更新で9.9になった後は、保存済みの9.8計画を再利用できない。"""
        plan_id = 'a' * 32
        module.write_json(self.root / plan_id / 'plan.json', {'created_at': time.time(), 'os': '9.8'})
        with patch.object(module, 'release', return_value='9.9'):
            with self.assertRaisesRegex(RuntimeError, 'OSの変更'):
                module.checked_plan(plan_id)

    def test_replace_previous_version_is_allowed(self):
        base = SimpleNamespace(transaction=SimpleNamespace(install_set=[pkg('curl', '2-1')], remove_set=[pkg('curl')]))
        self.assertEqual(module.validate_transaction(base)[0]['evr'], '2-1')

    def test_unrelated_removal_is_blocked(self):
        base = SimpleNamespace(transaction=SimpleNamespace(install_set=[pkg('curl')], remove_set=[pkg('NetworkManager')]))
        with self.assertRaises(RuntimeError): module.validate_transaction(base)

    def test_el8_dbxtool_obsolete_requires_exact_fwupd_metadata(self):
        base = SimpleNamespace(transaction=SimpleNamespace(
            install_set=[pkg('fwupd', obsoletes=['dbxtool < 9'])], remove_set=[pkg('dbxtool')]))
        module.validate_transaction(base)
        base.transaction.install_set[0].obsoletes = []
        with self.assertRaises(RuntimeError): module.validate_transaction(base)

    def test_transaction_drift_is_blocked(self):
        base = SimpleNamespace(transaction=SimpleNamespace(install_set=[pkg('curl', '3-1')], remove_set=[]))
        with self.assertRaises(RuntimeError):
            module.validate_transaction(base, [module.package_row(pkg('curl', '2-1'))])

    def test_empty_transaction_is_supported(self):
        self.assertEqual(module.validate_transaction(SimpleNamespace(transaction=None)), [])

    def test_network_and_boot_impact_are_visible(self):
        rows = [module.package_row(pkg(name)) for name in ('NetworkManager', 'firewalld', 'glibc', 'kernel-core', 'grub2-common')]
        impact = module.impact(rows)
        self.assertIn('NetworkManager', impact['WAN/LAN・DHCP・VPN'])
        self.assertIn('glibc', impact['OS基盤・認証'])
        self.assertIn('grub2-common', impact['カーネル・起動環境'])

    def test_apply_requires_both_confirmations_before_any_side_effect(self):
        with patch.object(module, 'checked_plan') as load:
            for maintenance, recovery in ((False, False), (True, False), (False, True)):
                with self.assertRaises(RuntimeError): module.apply_update('a'*32, maintenance, recovery)
            load.assert_not_called()

    def test_traversal_plan_id_is_rejected(self):
        with self.assertRaises(RuntimeError): module.checked_plan('../etc')

    def test_expired_plan_is_rejected(self):
        job = self.root / ('a'*32);job.mkdir()
        module.write_json(job/'plan.json', {'created_at': time.time()-module.MAX_AGE-1, 'os':'9.8'})
        with patch.object(module, 'release', return_value='9.8'):
            with self.assertRaises(RuntimeError): module.checked_plan('a'*32)

    def test_rpmdb_drift_is_rejected_before_local_rpms_are_added(self):
        base=Mock();base.close=Mock()
        with patch.object(module,'base_for',return_value=base), patch.object(module,'rpmdb_hash',return_value='changed'):
            with self.assertRaises(RuntimeError): module.local_transaction(self.root, {'rpmdb_hash':'original'})
            base.add_remote_rpms.assert_not_called()

    def test_payload_hash_change_is_rejected(self):
        path=self.root/'package.rpm';path.write_bytes(b'changed')
        row=dict(module.package_row(pkg('curl')),path=str(path),sha256=hashlib.sha256(b'original').hexdigest())
        plan={'rpmdb_hash':'same','payload':[row],'packages':[module.package_row(pkg('curl'))]}
        base=Mock()
        with patch.object(module,'base_for',return_value=base),patch.object(module,'rpmdb_hash',return_value='same'):
            with self.assertRaises(RuntimeError):module.local_transaction(self.root,plan)
            base.add_remote_rpms.assert_not_called()

    def test_health_regression_is_reported(self):
        before={'services':{'sshd':'active'},'route':'default via test','local_gui':True,'mitigation_active':True}
        after={'services':{'sshd':'inactive'},'route':'','local_gui':False,'mitigation_active':False}
        self.assertEqual(len(module.compare_health(before,after)),4)

    def test_health_no_change_is_not_an_error(self):
        state={'services':{'sshd':'active'},'route':'default via test','local_gui':True,'mitigation_active':True}
        self.assertEqual(module.compare_health(state,state),[])

    def test_atomic_state_write(self):
        module.save_state({'phase':'ready'})
        self.assertEqual(module.read_json(self.root/'state.json')['phase'],'ready')
        self.assertFalse((self.root/'state.tmp').exists())

    def test_apply_requires_successful_test(self):
        with patch.object(module,'checked_plan',return_value=(self.root,{})),patch.object(module,'preflight') as preflight:
            with self.assertRaises(RuntimeError):module.apply_update('a'*32,True,True)
            preflight.assert_not_called()

    def test_base_excludes_testing_and_forces_signature_checks(self):
        stable=SimpleNamespace(id='baseos',enabled=True,gpgkey=['file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux'])
        app=SimpleNamespace(id='appstream',enabled=True,gpgkey=stable.gpgkey)
        testing=SimpleNamespace(id='almalinux-testing',enabled=True,disable=Mock())
        third=SimpleNamespace(id='elrepo',enabled=True,disable=Mock())
        base=Mock();base.conf=SimpleNamespace(read=Mock());base.repos.all.return_value=[stable,app,testing,third]
        with patch.dict(sys.modules,{'dnf':SimpleNamespace(Base=lambda:base)}):
            module.base_for(self.root,test=True)
        testing.disable.assert_called_once();third.disable.assert_called_once()
        self.assertTrue(base.conf.gpgcheck);self.assertTrue(base.conf.localpkg_gpgcheck)
        self.assertEqual(base.conf.installonly_limit,0)
        self.assertEqual(base.conf.tsflags,['test'])

    def test_foreign_repo_key_is_blocked(self):
        repo=SimpleNamespace(id='baseos',enabled=True,gpgkey=['file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Other'])
        base=Mock();base.conf=SimpleNamespace(read=Mock());base.repos.all.return_value=[repo]
        with patch.dict(sys.modules,{'dnf':SimpleNamespace(Base=lambda:base)}):
            with self.assertRaises(RuntimeError):module.base_for(self.root)
        base.fill_sack.assert_not_called()

    def test_local_rpm_bad_signature_is_blocked(self):
        path=self.root/'package.rpm';path.write_bytes(b'payload')
        row=dict(module.package_row(pkg('curl')),path=str(path),sha256=hashlib.sha256(b'payload').hexdigest())
        plan={'rpmdb_hash':'same','payload':[row],'packages':[module.package_row(pkg('curl'))]}
        base=Mock();base.add_remote_rpms.return_value=[pkg('curl')];base.package_signature_check.return_value=(2,'bad signature')
        base.add_remote_rpms.return_value[0].localPkg=lambda: str(path)
        with patch.object(module,'base_for',return_value=base),patch.object(module,'rpmdb_hash',return_value='same'), \
                patch.object(module,'keyring',return_value=(self.root/'key',self.root/'keydb')), \
                patch.object(module,'verify_signed_rpm',side_effect=RuntimeError('bad signature')):
            with self.assertRaises(RuntimeError):module.local_transaction(self.root,plan)
            base.package_install.assert_not_called()

    def test_unknown_primary_fingerprint_is_rejected(self):
        output='pub::::::::::\nfpr:::::::::0000000000000000000000000000000000000000:\n'
        with patch.object(module,'release',return_value='9.8'), \
                patch.object(module,'command',return_value=SimpleNamespace(stdout=output)) as run:
            with self.assertRaises(RuntimeError):module.keyring(self.root)
            self.assertEqual(run.call_count,1)

    def test_keyring_selects_only_the_signing_key_of_the_os_major(self):
        """公式主鍵で隔離DBへ取り込み、別系列の正規鍵でも取り込み前に拒否する。"""
        el8_key = '5E9B8F5617B5066CE92057C3488FCF7C3ABB34F8'
        el9_key = 'BF18AC2876178908D6E71267D36CB86CB86B3716'
        for version, filename, fingerprint, allowed in (
                ('8.10', 'RPM-GPG-KEY-AlmaLinux', el8_key, True),
                ('9.8', 'RPM-GPG-KEY-AlmaLinux-9', el9_key, True),
                ('9.9', 'RPM-GPG-KEY-AlmaLinux-9', el9_key, True),
                ('9.9', 'RPM-GPG-KEY-AlmaLinux-9', el8_key, False)):
            output = 'pub::::::::::\nfpr:::::::::{0}:\n'.format(fingerprint)
            with self.subTest(version=version, allowed=allowed), patch.object(
                    module, 'release', return_value=version), patch.object(
                    module, 'command', return_value=SimpleNamespace(stdout=output)) as run:
                if allowed:
                    key, database = module.keyring(self.root)
                    self.assertEqual(key.name, filename)
                    run.assert_called_with(['rpmkeys', '--dbpath', str(database), '--import', str(key)])
                else:
                    with self.assertRaisesRegex(RuntimeError, 'fingerprint'):
                        module.keyring(self.root)
                    self.assertEqual(run.call_count, 1)
                (inspect_argv,), _ = run.call_args_list[0]
                self.assertEqual(Path(inspect_argv[-1]).name, filename)

    def test_unsigned_rpm_is_rejected_even_with_success_exit_code(self):
        with patch.object(module,'command',return_value=SimpleNamespace(stdout='Header SHA256 digest: OK\nPayload SHA256 digest: OK')):
            with self.assertRaises(RuntimeError):module.verify_signed_rpm(self.root/'unsigned.rpm',self.root/'keydb')

    def exercise_apply(self,reboot_after=False,issues=(),queue_fail=False,transaction_fail=False):
        """RPM・サービス・再起動コマンドを模擬し、実機を変更せず結果だけ検証する。"""
        row=module.package_row(pkg('kernel-core','2-1'))
        plan={'transaction_test_ok':True,'packages':[row],'download_bytes':1,'os':'9.8','reboot_expected':True}
        state={'services':{name:'active' for name in ('NetworkManager','firewalld','sshd','server-gui')},
               'route':'default via test','local_gui':True,'mitigation_active':True,'direct_rules':[]}
        transaction=Mock();transaction.__enter__=Mock(return_value=transaction);transaction.__exit__=Mock(return_value=False)
        if transaction_fail:transaction.do_transaction.side_effect=[None,RuntimeError('RPM transaction failed')]
        verification=Mock();verification.__enter__=Mock(return_value=verification);verification.__exit__=Mock(return_value=False)
        verification.sack.query.return_value.installed.return_value=[pkg('kernel-core','2-1')]
        @contextlib.contextmanager
        def backup(path,*args,**kwargs):
            Path(path).write_bytes(b'test archive');yield Mock()
        def run(argv,**kwargs):
            if argv[0]=='systemd-run' and queue_fail:raise RuntimeError('timer failed')
            return SimpleNamespace(returncode=0,stdout='',stderr='')
        with patch.object(module,'checked_plan',return_value=(self.root,plan)), \
                patch.object(module,'preflight'),patch.object(module,'local_transaction',return_value=transaction), \
                patch.object(module,'health',return_value=state),patch.object(module.tarfile,'open',side_effect=backup), \
                patch.object(module,'keyring',return_value=(self.root/'key',self.root/'keydb')), \
                patch.object(module,'command',side_effect=run) as command,patch.object(module,'base_for',return_value=verification), \
                patch.object(module,'compare_health',return_value=list(issues)), \
                patch.object(module,'kernel_state',return_value={'cve_2026_98432_running_fixed':False}), \
                patch.object(module,'boot_id',return_value='before-reboot'):
            if transaction_fail:
                with self.assertRaises(RuntimeError):module.apply_update('a'*32,True,True,reboot_after)
            else:module.apply_update('a'*32,True,True,reboot_after)
        # EL8のPython 3.6でもコマンド引数を取り出せるよう、呼び出し記録をタプルとして読む。
        commands = [argv for (argv,), _ in command.call_args_list]
        return module.read_json(self.root/'state.json'), commands

    def test_apply_displays_reboot_message_without_reboot_command(self):
        result,calls=self.exercise_apply()
        self.assertEqual(result['phase'],'applied');self.assertTrue(result['reboot_required'])
        self.assertIn('OSを再起動',result['message'])
        self.assertFalse(any(argv[0] in ('systemd-run','reboot','shutdown') for argv in calls))

    def test_successful_apply_can_schedule_reboot_after_30_seconds(self):
        result,calls=self.exercise_apply(reboot_after=True)
        self.assertEqual(result['phase'],'reboot_scheduled');self.assertTrue(result['reboot_pending'])
        schedules = [argv for argv in calls if argv[0] == 'systemd-run']
        self.assertEqual(len(schedules),1);self.assertIn('--on-active=30s',schedules[0])
        self.assertIn('reboot',schedules[0]);self.assertIn('--plan-id',schedules[0])
        self.assertNotIn('/usr/bin/systemctl',schedules[0])
        self.assertTrue((self.root/'last-apply.json').exists())
        self.assertTrue((self.root/'result.json').exists())

    def test_health_issue_prevents_reboot(self):
        result,calls=self.exercise_apply(reboot_after=True,issues=['sshd unavailable'])
        self.assertEqual(result['phase'],'attention')
        self.assertFalse(any(argv[0] == 'systemd-run' for argv in calls))

    def test_transaction_failure_prevents_reboot(self):
        result,calls=self.exercise_apply(reboot_after=True,transaction_fail=True)
        self.assertEqual(result['phase'],'applying')
        self.assertFalse(any(argv[0] == 'systemd-run' for argv in calls))
        self.assertFalse((self.root/'last-apply.json').exists())

    def test_timer_failure_does_not_misreport_rpm_update_as_failed(self):
        result,calls=self.exercise_apply(reboot_after=True,queue_fail=True)
        self.assertEqual(result['phase'],'attention');self.assertTrue(result['reboot_required'])
        self.assertIn('更新は完了',result['message'])

    def test_previous_apply_is_visible_during_new_plan(self):
        module.record_apply(self.root,{'phase':'applied','plan_id':'a'*32,'plan':{'packages':[{}]},'message':'completed'})
        module.save_state({'phase':'planning','plan_id':'b'*32})
        state=module.status()
        self.assertEqual(state['phase'],'planning')
        self.assertEqual(state['last_apply']['phase'],'applied')
        self.assertEqual(state['last_apply']['package_count'],1)

    def test_timer_callback_checks_success_record_before_reboot(self):
        result={'phase':'reboot_scheduled','plan_id':'a'*32,'applied_boot_id':'first','issues':[]}
        module.write_json(self.root/'result.json',result);module.write_json(self.root/'state.json',result)
        with patch.object(module,'checked_plan',return_value=(self.root,{})), \
                patch.object(module,'boot_id',return_value='first'),patch.object(module,'command') as run:
            module.reboot_if_ready('a'*32)
            run.assert_called_once_with(['/usr/bin/systemctl','reboot'])

    def test_timer_callback_refuses_failed_or_changed_current_state(self):
        result={'phase':'reboot_scheduled','plan_id':'a'*32,'applied_boot_id':'first','issues':[]}
        module.write_json(self.root/'result.json',result)
        module.write_json(self.root/'state.json',dict(result,phase='failed',error='state write failed'))
        with patch.object(module,'checked_plan',return_value=(self.root,{})), \
                patch.object(module,'boot_id',return_value='first'),patch.object(module,'command') as run:
            with self.assertRaises(RuntimeError):module.reboot_if_ready('a'*32)
            run.assert_not_called()

    def test_reboot_prompt_clears_only_after_os_boot_id_changes(self):
        module.save_state({'phase':'applied','reboot_required':True,'applied_boot_id':'first'})
        with patch.object(module,'release',return_value='9.8'), \
                patch.object(module,'kernel_state',return_value={'cve_2026_98432_running_fixed':False}), \
                patch.object(module,'boot_id',return_value='first'):
            self.assertTrue(module.status()['reboot_required'])
        with patch.object(module,'release',return_value='9.8'), \
                patch.object(module,'kernel_state',return_value={'cve_2026_98432_running_fixed':False}), \
                patch.object(module,'boot_id',return_value='second'):
            state=module.status();self.assertFalse(state['reboot_required'])
            self.assertFalse(state['kernel']['cve_2026_98432_running_fixed'])

    def test_forwarding_rule_change_is_reported_with_services_still_active(self):
        before={'services':{'firewalld':'active'},'route':'default via test','local_gui':True,
                'mitigation_active':True,'direct_rules':['ipv4 nat POSTROUTING 1 -j MASQUERADE']}
        after=dict(before,direct_rules=[])
        self.assertIn('directルール',module.compare_health(before,after)[0])

    def test_custom_kernel_is_not_declared_fixed_by_version_alone(self):
        with patch.dict(sys.modules,{'rpm':SimpleNamespace(labelCompare=lambda a,b:1)}), \
                patch.object(module.os,'uname',return_value=SimpleNamespace(release='6.6.1-1.elrepo.x86_64'),create=True), \
                patch.object(module,'command',return_value=SimpleNamespace(stdout='')):
            self.assertFalse(module.kernel_state('9.8')['cve_2026_98432_running_fixed'])

    def test_official_kernel_at_or_above_minimum_is_reported_fixed(self):
        """8.10と9.8でも、公式下限の直前と下限に達した稼働版を区別する。"""
        rpm = SimpleNamespace(labelCompare=lambda a, b: (a > b) - (a < b))
        for version, older, minimum in (
                ('8.10', '4.18.0-553.180.1.el8_10', '4.18.0-553.182.1.el8_10'),
                ('9.8', '5.14.0-687.61.1.el9_8', '5.14.0-687.64.1.el9_8')):
            with self.subTest(version=version), patch.dict(sys.modules, {'rpm': rpm}):
                self.assertFalse(module._fixed_kernel(version, older + '.x86_64'))
                self.assertTrue(module._fixed_kernel(version, minimum + '.x86_64'))

    def test_el99_kernel_boundary_and_reboot_state(self):
        """9.9の修正前・下限・GAと、旧カーネルを起動中の状態を区別する。"""
        minimum = '5.14.0-741.20.1.el9_9'
        installed = minimum + '.x86_64'
        # この表の同一系列のビルド番号は桁数が等しい。実RPMでの境界判定も隔離環境で照合する。
        rpm = SimpleNamespace(labelCompare=lambda a, b: (a > b) - (a < b))
        for running, fixed in (
                ('5.14.0-741.14.1.el9_9', False), (minimum, True),
                ('5.14.0-741.22.1.el9_9', True), ('5.14.0-687.64.1.el9_8', True),
                ('5.14.0-687.61.1.el9_8', False), ('5.14.0-741.27.1.el9_90', False),
                ('5.14.0-741.27.1.el9_9.custom', False), ('6.6.1-1.elrepo', False)):
            with self.subTest(running=running), patch.dict(sys.modules, {'rpm': rpm}), patch.object(
                    module.os, 'uname', return_value=SimpleNamespace(release=running + '.x86_64'), create=True), \
                    patch.object(module, 'command', return_value=SimpleNamespace(stdout=installed)):
                state = module.kernel_state('9.9')
                self.assertEqual(state['cve_2026_98432_minimum'], minimum)
                self.assertEqual(state['cve_2026_98432_running_fixed'], fixed)
                self.assertTrue(state['cve_2026_98432_installed_fixed'])

    def test_el99_plan_adds_fixed_kernel_even_when_an_el98_kernel_is_retained(self):
        """9.8の退避用カーネルや9.9の修正前ビルドで、9.9修正版の選定を打ち切らない。"""
        retained = pkg('kernel', '5.14.0-687.66.2.el9_8')
        old = pkg('kernel', '5.14.0-741.14.1.el9_9')
        fixed = pkg('kernel', '5.14.0-741.20.1.el9_9')
        other_repo = pkg('kernel', '5.14.0-741.27.1.el9_9', repo='almalinux-testing')
        base = Mock()
        query = base.sack.query.return_value
        query.installed.return_value.filter.return_value = [retained, old]
        query.available.return_value.filter.return_value = [old, fixed, other_repo]
        rpm = SimpleNamespace(labelCompare=lambda a, b: (a > b) - (a < b))
        with patch.dict(sys.modules, {'rpm': rpm}), patch.object(
                module.os, 'uname', return_value=SimpleNamespace(machine='x86_64'), create=True):
            module.mark_fixed_kernel(base, '9.9')
        base.package_install.assert_called_once_with(fixed)

    def test_unadvised_official_kernel_is_added_to_security_plan(self):
        old=pkg('kernel','5.14.0-687.61.1.el9_8')
        fixed=pkg('kernel','5.14.0-687.64.1.el9_8')
        fixed.version='5.14.0';fixed.release='687.64.1.el9_8'
        base=Mock()
        base.sack.query.return_value.installed.return_value.filter.return_value=[old]
        base.sack.query.return_value.available.return_value.filter.return_value=[fixed]
        with patch.dict(sys.modules,{'rpm':SimpleNamespace(labelCompare=lambda a,b:(a>b)-(a<b))}), \
                patch.object(module.os,'uname',return_value=SimpleNamespace(machine='x86_64'),create=True):
            module.mark_fixed_kernel(base,'9.8')
        base.package_install.assert_called_once_with(fixed)

    def test_no_updates_reports_installed_kernel_waiting_for_reboot(self):
        module.save_state({'phase':'no_updates','plan':{'packages':[]}})
        kernel={'cve_2026_98432_running_fixed':False,'cve_2026_98432_installed_fixed':True}
        with patch.object(module,'release',return_value='9.8'),patch.object(module,'kernel_state',return_value=kernel):
            state=module.status()
        self.assertTrue(state['reboot_required'])
        self.assertIn('再起動',state['message'])


if __name__ == '__main__':
    unittest.main()
