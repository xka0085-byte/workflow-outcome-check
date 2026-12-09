"""CLI contract tests for env_check.py."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'checks' / 'env_check.py'
FIXTURE = ROOT / 'fixtures' / '.env.example'


class EnvCheckCliTests(unittest.TestCase):
    def run_cli(self, *args, env=None):
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=ROOT, env=env,
                              capture_output=True, text=True, encoding='utf-8', check=False)

    def test_missing_and_present_keys_have_shared_json_schema(self):
        env = dict(os.environ)
        env.pop('N8N_HOST', None)
        env['N8N_PROTOCOL'] = 'https'
        env['WEBHOOK_SECRET'] = 'secret-example'
        proc = self.run_cli('--required-file', str(FIXTURE), '--json', env=env)
        data = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(set(data['checks'][0]), {'check', 'status', 'evidence'})
        self.assertEqual(data['checks'][0]['status'], 'FAIL')
        self.assertEqual(data['exit_code'], 1)
        self.assertNotIn('secret-example', proc.stdout)
        self.assertIn('This must be run inside the process', proc.stderr)

    def test_all_present_current_process_passes(self):
        env = dict(os.environ, N8N_HOST='local', N8N_PROTOCOL='https', WEBHOOK_SECRET='value')
        proc = self.run_cli('--required-file', str(FIXTURE), '--json', env=env)
        data = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(sum(item['status'] == 'PASS' for item in data['checks']), 3)

    def test_nonexistent_pid_is_unknown(self):
        proc = self.run_cli('--required-file', str(FIXTURE), '--pid', '999999999', '--process-name', 'n8n-scheduler', '--json')
        data = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 2)
        self.assertTrue(any(item['status'] == 'UNKNOWN' for item in data['checks']))

    @unittest.skipUnless(sys.platform == 'win32', 'Windows PID behavior')
    def test_windows_live_pid_is_unknown(self):
        proc = self.run_cli('--required-file', str(FIXTURE), '--pid', str(os.getpid()),
                            '--process-name', 'python', '--json')
        self.assertEqual(proc.returncode, 2)
        data = json.loads(proc.stdout)
        self.assertTrue(all(item['status'] == 'UNKNOWN' for item in data['checks']))
        self.assertIn('unsupported on Windows', data['checks'][0]['evidence']['reason'])

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Requires Linux /proc')
    def test_child_pid_requires_exact_process_name(self):
        env = dict(os.environ, N8N_HOST='local', N8N_PROTOCOL='https', WEBHOOK_SECRET='fixture-value')
        with subprocess.Popen([sys.executable, '-c', 'import sys; print("ready", flush=True); sys.stdin.read()'],
                              env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            try:
                self.assertEqual(child.stdout.readline().strip(), 'ready')
                actual = Path(f'/proc/{child.pid}/comm').read_text(encoding='utf-8').strip()
                passed = self.run_cli('--required-file', str(FIXTURE), '--pid', str(child.pid), '--process-name', actual, '--json')
                self.assertEqual(passed.returncode, 2, passed.stdout)
                data = json.loads(passed.stdout)
                self.assertTrue(all(item['status'] == 'PASS' for item in data['checks'] if item['check'].startswith('environment:')))
                self.assertTrue(any(item['check'] == 'process_identity' and item['status'] == 'PASS' for item in data['checks']))
                self.assertTrue(any(item['check'] == 'config_load_timing' and item['status'] == 'UNKNOWN' for item in data['checks']))
                for wrong_name in ('not-this-process', actual.swapcase()):
                    failed = self.run_cli('--required-file', str(FIXTURE), '--pid', str(child.pid), '--process-name', wrong_name, '--json')
                    self.assertEqual(failed.returncode, 1)
                    self.assertTrue(any(item['check'] == 'process_identity' and item['status'] == 'FAIL' for item in json.loads(failed.stdout)['checks']))
            finally:
                child.communicate(timeout=3)

    def test_exact_identity_and_config_timing_with_controlled_snapshot(self):
        import contextlib
        import io
        from unittest.mock import patch
        sys.path.insert(0, str(ROOT))
        from checks import env_check
        values = {'N8N_HOST': 'local', 'N8N_PROTOCOL': 'https', 'WEBHOOK_SECRET': 'fixture'}
        source = {'actual_process_name': 'Scheduler', 'source': 'pid:123'}
        for name, expected_code, expected_identity in (('Scheduler', 2, 'PASS'), ('scheduler', 1, 'FAIL')):
            with self.subTest(name=name), patch.object(env_check, 'process_environment', return_value=(values, source)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    code = env_check.main(['--required-file', str(FIXTURE), '--pid', '123', '--process-name', name, '--json'])
                self.assertEqual(code, expected_code)
                checks = json.loads(output.getvalue())['checks']
                self.assertTrue(any(item['check'] == 'process_identity' and item['status'] == expected_identity for item in checks))
                self.assertTrue(any(item['check'] == 'config_load_timing' and item['status'] == 'UNKNOWN' for item in checks))

    def test_process_name_requires_pid(self):
        proc = self.run_cli('--required-file', str(FIXTURE), '--process-name', 'n8n-scheduler', '--json')
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stdout)['exit_code'], 3)
        self.assertIn('--process-name requires --pid', json.loads(proc.stdout)['checks'][0]['evidence']['reason'])

    def test_invalid_encoding_has_redacted_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'private-required-file.env'
            path.write_bytes(b'PRIVATE_VALUE=\xffsecret-content')
            proc = self.run_cli('--required-file', str(path), '--json')
        self.assertEqual(proc.returncode, 3)
        reason = json.loads(proc.stdout)['checks'][0]['evidence']['reason']
        self.assertEqual(reason, 'Invalid required-file encoding (UnicodeDecodeError)')
        for private in ('secret-content', 'private-required-file', '0xff', 'Traceback'):
            self.assertNotIn(private, proc.stdout + proc.stderr)

    def test_invalid_arguments_exit_three(self):
        bad = self.run_cli('--required-file', str(FIXTURE), '--bogus', '--json')
        self.assertEqual(bad.returncode, 3)
        self.assertEqual(json.loads(bad.stdout)['exit_code'], 3)


if __name__ == '__main__':
    unittest.main()
