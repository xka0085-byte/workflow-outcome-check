"""CLI contract tests for endpoint_ping.py using the local-only HTTP fixture."""
import json
import os
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'checks' / 'endpoint_ping.py'
FIXTURE = ROOT / 'fixtures' / 'ping.json'


class EndpointPingCliTests(unittest.TestCase):
    def test_missing_secret_is_unknown_without_network(self):
        env = dict(os.environ)
        env.pop('CHECK_MISSING_SECRET', None)
        proc = subprocess.run([sys.executable, str(SCRIPT), '--url', 'http://127.0.0.1:1/ping',
                               '--secret-env', 'CHECK_MISSING_SECRET', '--body', str(FIXTURE), '--json'],
                              cwd=ROOT, env=env, capture_output=True, text=True, encoding='utf-8', check=False)
        self.assertEqual(proc.returncode, 2)
        data = json.loads(proc.stdout)
        self.assertEqual(set(data['checks'][0]), {'check', 'status', 'evidence'})
        self.assertEqual(data['checks'][0]['status'], 'UNKNOWN')

    def test_bad_target_or_arguments_exit_three(self):
        env = dict(os.environ, CHECK_WEBHOOK_SECRET='sample-secret')
        proc = subprocess.run([sys.executable, str(SCRIPT), '--url', 'file:///etc/passwd', '--secret-env',
                               'CHECK_WEBHOOK_SECRET', '--body', str(FIXTURE), '--json'],
                              cwd=ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stdout)['exit_code'], 3)
        bad = subprocess.run([sys.executable, str(SCRIPT), '--json', '--bad'], cwd=ROOT, capture_output=True,
                             text=True, check=False)
        self.assertEqual(bad.returncode, 3)

    def test_invalid_ports_and_control_characters_exit_three(self):
        for url in ('http://127.0.0.1:abc/', 'http://127.0.0.1:65536/',
                    'http://127.0.0.1:0/', 'http://127.0.0.1:/',
                    'http://127.0.0.1:1/a\nb', 'http://127.0.0.1:1/a\tb',
                    'http://127.0.0.1:1/a\x7fb'):
            with self.subTest(url=url):
                proc = subprocess.run([sys.executable, str(SCRIPT), '--url', url, '--secret-env',
                                       'CHECK_WEBHOOK_SECRET', '--body', str(FIXTURE), '--json'],
                                      cwd=ROOT, capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 3)
                self.assertEqual(json.loads(proc.stdout)['exit_code'], 3)
                self.assertNotIn('Traceback', proc.stderr)

    def test_non_ascii_url_error_does_not_echo_path(self):
        url = 'http://127.0.0.1:1/private-webhook-秘密?token=private-marker'
        proc = subprocess.run([sys.executable, str(SCRIPT), '--url', url, '--secret-env',
                               'CHECK_WEBHOOK_SECRET', '--body', str(FIXTURE), '--json'],
                              cwd=ROOT, capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(proc.returncode, 3)
        self.assertIn('ASCII', json.loads(proc.stdout)['checks'][0]['evidence']['reason'])
        for private in ('private-webhook', 'private-marker', 'Traceback'):
            self.assertNotIn(private, proc.stdout + proc.stderr)

    def test_invalid_json_bodies_exit_three_offline(self):
        bodies = [b'{"private":NaN}', b'{"private":Infinity}', b'{"private":-Infinity}',
                  b'[' * 10000 + b'0' + b']' * 10000, b'x' * (1024 * 1024 + 1)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'private-body.json'
            for body in bodies:
                with self.subTest(size=len(body), prefix=body[:20]):
                    path.write_bytes(body)
                    proc = subprocess.run([sys.executable, str(SCRIPT), '--url', 'http://127.0.0.1:1/',
                                           '--secret-env', 'CHECK_WEBHOOK_SECRET', '--body', str(path), '--json'],
                                          cwd=ROOT, env=dict(os.environ, CHECK_WEBHOOK_SECRET='fixture'),
                                          capture_output=True, text=True, encoding='utf-8')
                    self.assertEqual(proc.returncode, 3, proc.stderr)
                    self.assertEqual(json.loads(proc.stdout)['exit_code'], 3)
                    self.assertNotIn('Traceback', proc.stderr)
                    self.assertNotIn('private-body', proc.stdout)

    def test_body_read_is_bounded_and_no_request_is_sent(self):
        from unittest.mock import patch, mock_open
        sys.path.insert(0, str(ROOT))
        from checks import endpoint_ping
        opened = mock_open(read_data=b'x' * (endpoint_ping.MAX_BODY_BYTES + 1))
        with patch.object(endpoint_ping.Path, 'open', opened), patch.dict(os.environ, CHECK_WEBHOOK_SECRET='fixture'), patch.object(endpoint_ping, 'send_once') as send:
            with self.assertRaises(ValueError):
                endpoint_ping.run('http://127.0.0.1:1/', 'CHECK_WEBHOOK_SECRET', 'unused', 'X-Signature', 1, 1)
            opened().read.assert_called_once_with(endpoint_ping.MAX_BODY_BYTES + 1)
            send.assert_not_called()

    def test_transport_headers_are_rejected_before_network(self):
        for header in ('Host', 'CONTENT-LENGTH', 'Transfer-Encoding', 'Content-Type',
                       'Connection', 'Trailer', 'TE', 'Upgrade', 'Expect', 'Proxy-Connection'):
            with self.subTest(header=header):
                proc = subprocess.run([sys.executable, str(SCRIPT), '--url', 'http://127.0.0.1:1/',
                                       '--secret-env', 'CHECK_WEBHOOK_SECRET', '--body', str(FIXTURE),
                                       '--header', header, '--json'], cwd=ROOT,
                                      capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 3)
                self.assertIn('transport or content', json.loads(proc.stdout)['checks'][0]['evidence']['reason'])


if __name__ == '__main__':
    unittest.main()
