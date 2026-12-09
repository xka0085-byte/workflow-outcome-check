"""Exercise the endpoint CLI against a separate loopback HTTP child process."""
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'checks' / 'endpoint_ping.py'
SERVER = ROOT / 'tests' / 'http_test_server.py'
BODY = ROOT / 'fixtures' / 'ping.json'


class EndpointSubprocessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = subprocess.Popen([sys.executable, str(SERVER), '--port', '0'], cwd=ROOT,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = cls.server.stdout.readline().strip()
        if not line.isdigit():
            raise RuntimeError('loopback fixture failed to start')
        cls.base = f'http://127.0.0.1:{line}'

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        try:
            cls.server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.server.kill()
            cls.server.wait(timeout=3)

        cls.server.stdout.close()
        cls.server.stderr.close()

    def run_ping(self, path, timeout=2, repeat=1):
        env = dict(os.environ, CHECK_FIXTURE_SECRET='local-test-key')
        proc = subprocess.run([sys.executable, str(SCRIPT), '--url', self.base + path,
                               '--secret-env', 'CHECK_FIXTURE_SECRET', '--body', str(BODY),
                               '--timeout', str(timeout), '--repeat', str(repeat), '--json'], cwd=ROOT, env=env,
                              capture_output=True, text=True, encoding='utf-8', timeout=8)
        return proc.returncode, json.loads(proc.stdout), proc

    def test_200_500_and_timeout_are_distinct(self):
        code, data, _ = self.run_ping('/ok')
        self.assertEqual(code, 0)
        self.assertEqual(data['checks'][0]['status'], 'PASS')
        code, data, _ = self.run_ping('/500')
        self.assertEqual(code, 1)
        self.assertEqual(data['checks'][0]['status'], 'FAIL')
        code, data, _ = self.run_ping('/timeout', timeout=0.1)
        self.assertEqual(code, 2)
        self.assertEqual(data['checks'][0]['status'], 'UNKNOWN')

    def test_hmac_and_empty(self):
        self.assertEqual(self.run_ping('/hmac')[0], 0)
        self.assertEqual(self.run_ping('/empty')[0], 2)

    def test_redirect_is_not_followed(self):
        code, data, _ = self.run_ping('/redirect')
        self.assertEqual(code, 1)
        self.assertEqual(data['checks'][1]['evidence']['http_status'], 307)
        _, counts, _ = self.run_ping('/redirect-count')
        self.assertEqual(counts['checks'][0]['evidence']['response_sha256'], hashlib.sha256(b'0').hexdigest())

    def test_oversized_and_changing_responses_are_unknown(self):
        code, data, _ = self.run_ping('/oversized')
        self.assertEqual(code, 2)
        self.assertTrue(data['checks'][1]['evidence']['response_truncated'])
        self.assertEqual(data['checks'][1]['evidence']['response_bytes'], 1024 * 1024)
        code, data, _ = self.run_ping('/changing', repeat=2)
        self.assertEqual(code, 2)
        self.assertTrue(all(item['status'] == 'UNKNOWN' for item in data['checks']))
        self.assertFalse(data['checks'][0]['evidence']['response_hash_stable'])

    def test_protocol_errors_preserve_observed_http_failure(self):
        for path, expected in (('/disconnect', 2), ('/incomplete', 2), ('/short-length', 2),
                               ('/500-incomplete', 1), ('/500-timeout', 1)):
            with self.subTest(path=path):
                code, data, proc = self.run_ping(path, timeout=0.1)
                self.assertEqual(code, expected, proc.stderr)
                self.assertEqual(data['exit_code'], expected)
                self.assertNotIn('Traceback', proc.stderr)
                if expected == 1:
                    self.assertEqual(data['checks'][1]['evidence']['http_status'], 500)


if __name__ == '__main__':
    unittest.main()
