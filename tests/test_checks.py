"""Local-only tests for runtime, endpoint and report checks."""
import hashlib
import hmac
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from checks import common, endpoint_ping, env_check, report


class EnvironmentRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / '.env.example'
        self.path.write_text('# comment\nA_KEY=value\nEMPTY_KEY=\nMISSING_KEY\nA_KEY=again\n', encoding='utf-8')

    def tearDown(self):
        self.temp.cleanup()

    def test_required_key_parsing(self):
        self.assertEqual(env_check.required_keys(self.path), ['A_KEY', 'EMPTY_KEY', 'MISSING_KEY'])

    def test_missing_empty_and_present_statuses(self):
        results = env_check.check(env_check.required_keys(self.path), {'A_KEY': 'a value', 'EMPTY_KEY': ''}, {'source': 'current_process'})
        self.assertEqual([item['status'] for item in results], ['PASS', 'FAIL', 'FAIL'])
        self.assertEqual([item['evidence']['state'] for item in results], ['present', 'empty', 'missing'])
        self.assertNotIn('value', json.dumps(results))
        self.assertEqual(common.exit_code(results), 1)

    def test_all_present_passes(self):
        results = env_check.check(['A', 'B'], {'A': 'x', 'B': 'y'}, {'source': 'current_process'})
        self.assertEqual([item['status'] for item in results], ['PASS', 'PASS'])
        self.assertEqual(common.exit_code(results), 0)

    def test_unreadable_pid_is_unknown_and_windows_pid_is_unknown(self):
        result = env_check.check(['KEY'], None, {'reason': 'unavailable'})
        self.assertEqual(result[0]['status'], 'UNKNOWN')
        self.assertEqual(common.exit_code(result), 2)
        old_name = env_check.os.name
        try:
            env_check.os.name = 'nt'
            values, evidence = env_check.process_environment(999999, {})
        finally:
            env_check.os.name = old_name
        self.assertIsNone(values)
        self.assertIn('unsupported on Windows', evidence['reason'])

    def test_process_name_must_match(self):
        actual = {'process_identity': 'n8n-scheduler'}
        good = env_check.result('identity', 'PASS', {"matches": True, **actual})
        bad = env_check.result('identity', 'FAIL', {"matches": False, **actual})
        self.assertEqual(common.exit_code([good]), 0)
        self.assertEqual(common.exit_code([bad]), 1)


class ResponseHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(length)
        self.server.requests.append((self.path, body, self.headers.get('X-Hub-Signature-256')))
        if self.path == '/timeout':
            time.sleep(0.3)
            return
        if self.path == '/500':
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'error')
            return
        if self.path == '/empty':
            self.send_response(204)
            self.end_headers()
            return
        response = b'{"received":true}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *_args):
        pass


class EndpointPingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), ResponseHandler)
        cls.server.requests = []
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.body = Path(self.temp.name) / 'ping.json'
        self.body.write_text('{"hello":"world"}', encoding='utf-8')
        os.environ['CHECK_WEBHOOK_SECRET'] = 'test-secret-value'
        self.server.requests.clear()

    def tearDown(self):
        os.environ.pop('CHECK_WEBHOOK_SECRET', None)
        self.temp.cleanup()

    def invoke(self, path, timeout=1, repeat=1):
        return endpoint_ping.run(self.base + path, 'CHECK_WEBHOOK_SECRET', str(self.body), 'X-Hub-Signature-256', repeat, timeout)

    def test_signed_local_request_pass(self):
        results = self.invoke('/ok')
        self.assertEqual(results[0]['check'], 'endpoint_ping')
        self.assertEqual(results[0]['status'], 'PASS')
        recorded = self.server.requests[0]
        expected = 'sha256=' + hmac.new(b'test-secret-value', self.body.read_bytes(), hashlib.sha256).hexdigest()
        self.assertEqual(recorded[2], expected)
        self.assertEqual(results[0]['evidence']['response_sha256'], hashlib.sha256(b'{"received":true}').hexdigest())
        self.assertNotIn('test-secret-value', json.dumps(results))
        self.assertNotIn('test-secret-value', recorded[2])

    def test_http_500_is_fail(self):
        checks = self.invoke('/500')
        self.assertEqual(checks[0]['status'], 'FAIL')
        self.assertEqual(checks[1]['status'], 'FAIL')

    def test_timeout_and_empty_response_are_unknown(self):
        self.assertEqual(self.invoke('/timeout', timeout=0.1)[0]['status'], 'UNKNOWN')
        self.assertEqual(self.invoke('/empty')[0]['status'], 'UNKNOWN')

    def test_repeat_has_consistency_hint(self):
        checks = self.invoke('/ok', repeat=2)
        self.assertEqual(len([x for x in self.server.requests if x[0] == '/ok']), 2)
        self.assertEqual(checks[0]['status'], 'PASS')
        self.assertEqual(checks[0]['evidence']['requests'], 2)
        self.assertIn('Compare downstream event count', checks[0]['evidence']['hint'])
        self.assertEqual(checks[1]['status'], 'PASS')

    def test_missing_secret_is_unknown_and_never_sends(self):
        before = len(self.server.requests)
        os.environ.pop('CHECK_WEBHOOK_SECRET', None)
        results = endpoint_ping.run(self.base + '/ok', 'CHECK_WEBHOOK_SECRET', str(self.body), 'X-Hub-Signature-256', 1, 1)
        self.assertEqual(results[0]['status'], 'UNKNOWN')
        self.assertEqual(len(self.server.requests), before)

    def test_secret_url_is_not_written_into_evidence(self):
        results = self.invoke('/webhook/' + 'x' * 40 + '?token=secret')
        serialized = json.dumps(results)
        self.assertNotIn('x' * 40, serialized)
        self.assertNotIn('token=secret', serialized)


class ReportTests(unittest.TestCase):
    @staticmethod
    def artifact(status='CLEAN', **extra):
        value = {"name":"Fixture","target":"3.0.0","rules_version":"2.0.0","last_updated":"2026-12-08",
                 "nodes":[],"risks":[],"removed":[],"behaviour_notes":[],"credentials":[],"suspicious":[],
                 "unknown":[],"summary":{"nodes":0,"risky":0,"removed":0,"credential_refs":0},"status":status,"exit_code":0}
        value.update(extra)
        return value

    @staticmethod
    def layer(status='PASS', check='example', evidence=None):
        return {"checks":[{"check":check,"status":status,"evidence":evidence or {"key":"ENV_KEY"}}]}

    def test_unknown_report_never_claims_no_issues_or_all_fine(self):
        artifact = self.artifact()
        artifact['nodes'] = [{"name":"Manual", "type":"n8n-nodes-base.manualTrigger", "typeVersion":1, "community":False, "covered":True}]
        artifact['summary']['nodes'] = 1
        text, checks = report.render(artifact, self.layer('UNKNOWN'), self.layer())
        self.assertIn('1 checks unresolved.', text)
        self.assertNotIn('all fine', text.lower())
        self.assertNotIn('no issues found', text.lower())
        self.assertIn('## Artifact', text)
        self.assertIn('## Runtime', text)
        self.assertIn('## External', text)
        self.assertTrue(text.endswith(report.FIXED_DISCLAIMER))

    def test_all_pass_and_fail_precedence(self):
        artifact = self.artifact()
        artifact['nodes'] = [{"name":"Manual", "type":"n8n-nodes-base.manualTrigger", "typeVersion":1, "community":False, "covered":True}]
        artifact['summary']['nodes'] = 1
        text, _ = report.render(artifact, self.layer(), self.layer())
        self.assertTrue(text.startswith('No issues found in the three layers.'))
        text, checks = report.render(artifact, self.layer('UNKNOWN'), self.layer('FAIL'))
        self.assertIn('1 checks unresolved.', text)
        self.assertIn('Issues were also found.', text)
        self.assertEqual(common.exit_code(checks), 1)

    def test_values_are_escaped_and_secret_masked(self):
        evidence = {"key":"A|B", "note":"Bearer abcdefghijklmnopqrstuvwxyz", "value":"SensitiveValue", "webhook_secret":"LongSecretValue"}
        text, _ = report.render(self.artifact(), self.layer(evidence=evidence), self.layer())
        self.assertIn('A\\|B', text)
        self.assertIn('abcd\\*\\*\\*', text)
        self.assertIn('Sens\\*\\*\\*', text)
        self.assertIn('Long\\*\\*\\*', text)
        self.assertNotIn('abcdefghijklmnopqrstuvwxyz', text)
        self.assertNotIn('SensitiveValue', text)
        self.assertNotIn('LongSecretValue', text)
        sanitized = common.sanitize_value({"nested": {"password": "LongPassword", "credentialId": "IDVALUE1234"}})
        self.assertNotIn("LongPassword", json.dumps(sanitized))
        self.assertNotIn("IDVALUE1234", json.dumps(sanitized))

    def test_artifact_unknown_is_not_pass(self):
        bad = {"status":"CLEAN"}
        text, checks = report.render(bad, self.layer(), self.layer())
        self.assertIn('UNKNOWN', text)
        self.assertEqual(common.exit_code(checks), 2)


if __name__ == '__main__':
    unittest.main()
