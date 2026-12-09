"""CLI tests for the three-section Markdown report."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'checks' / 'report.py'
sys.path.insert(0, str(ROOT))
from checks import report


class ReportCliTests(unittest.TestCase):
    def test_unknown_report_exit_and_markdown(self):
        artifact = {"name":"A","target":"3.0.0","rules_version":"2.0.0","last_updated":"2026-12-08",
                    "nodes":[],"risks":[],"removed":[],"behaviour_notes":[],"credentials":[],"suspicious":[],
                    "unknown":[],"summary":{"nodes":0,"risky":0,"removed":0,"credential_refs":0},"status":"CLEAN","exit_code":0}
        runtime = {"checks":[{"check":"environment:KEY","status":"UNKNOWN","evidence":{"key":"KEY"}}]}
        external = {"checks":[{"check":"endpoint_ping","status":"PASS","evidence":{"http_status":200}}]}
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for name, value in (("a.json",artifact),("r.json",runtime),("e.json",external)):
                path=Path(directory)/name; path.write_text(json.dumps(value),encoding='utf-8'); paths.append(path)
            out=Path(directory)/'report.md'
            proc=subprocess.run([sys.executable,str(SCRIPT),'--artifact',str(paths[0]),'--runtime',str(paths[1]),
                                 '--external',str(paths[2]),'--out',str(out),'--json'],cwd=ROOT,
                                capture_output=True,text=True,encoding='utf-8',check=False)
            self.assertEqual(proc.returncode,2,proc.stderr)
            self.assertEqual(json.loads(proc.stdout)['exit_code'],2)
            text=out.read_text(encoding='utf-8').lower()
            self.assertIn('checks unresolved',text)
            self.assertNotIn('all fine',text)
            self.assertNotIn('no issues found',text)
            self.assertIn(report.FIXED_DISCLAIMER, out.read_text(encoding='utf-8'))
            for heading in ('## Artifact','## Runtime','## External'):
                self.assertIn(heading,out.read_text(encoding='utf-8'))

    def test_exit_two_unknown_only_pipeline_smoke(self):
        """Real CLI chain: clean artifact + present env + absent signing key, no FAIL."""
        import os
        env = dict(os.environ, N8N_HOST='fixture.local', N8N_PROTOCOL='http',
                   WEBHOOK_SECRET='fixture-value')
        env.pop('CHECK_SMOKE_ABSENT_SECRET', None)
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            def invoke(arguments, expected_code):
                proc = subprocess.run([sys.executable, '-B', *arguments], cwd=ROOT, env=env,
                                      capture_output=True, text=True, encoding='utf-8', timeout=10)
                self.assertEqual(proc.returncode, expected_code, proc.stdout + proc.stderr)
                data = json.loads(proc.stdout)
                self.assertEqual(data['exit_code'], expected_code)
                return data

            artifact = invoke(['diff.py', 'fixtures/clean.json', '--target', '3.0.0', '--json'], 0)
            runtime = invoke(['checks/env_check.py', '--required-file', 'fixtures/.env.example', '--json'], 0)
            external = invoke(['checks/endpoint_ping.py', '--url', 'http://127.0.0.1:1/unused',
                               '--secret-env', 'CHECK_SMOKE_ABSENT_SECRET', '--body', 'fixtures/ping.json', '--json'], 2)
            self.assertEqual(artifact['status'], 'CLEAN')
            self.assertTrue(all(c['status'] == 'PASS' for c in runtime['checks']))
            self.assertEqual([c['status'] for c in external['checks']], ['UNKNOWN'])
            for name, data in (('artifact', artifact), ('runtime', runtime), ('external', external)):
                (directory / (name + '.json')).write_text(json.dumps(data), encoding='utf-8')
            merged = invoke(['checks/report.py', '--artifact', str(directory/'artifact.json'),
                             '--runtime', str(directory/'runtime.json'), '--external', str(directory/'external.json'),
                             '--out', str(directory/'report.md'), '--json'], 2)
            statuses = [c['status'] for c in merged['checks']]
            self.assertNotIn('FAIL', statuses)
            self.assertEqual(statuses.count('UNKNOWN'), 1)
            self.assertEqual(merged['summary'], '1 checks unresolved.')
            markdown = (directory/'report.md').read_text(encoding='utf-8')
            self.assertEqual(markdown.splitlines()[0], '1 checks unresolved.')
            self.assertNotIn('no issues', markdown.lower())
            self.assertNotIn('all fine', markdown.lower())
            self.assertNotIn('fixture-value', json.dumps(merged) + markdown)

    def test_invalid_arguments_exit_three(self):
        proc=subprocess.run([sys.executable,str(SCRIPT),'--json'],cwd=ROOT,capture_output=True,text=True,check=False)
        self.assertEqual(proc.returncode,3)
        self.assertEqual(json.loads(proc.stdout)['exit_code'],3)


class ReportIntegrityTests(unittest.TestCase):
    @staticmethod
    def artifact():
        import diff
        return diff.analyze({'nodes': [{'name': 'Manual', 'type': 'n8n-nodes-base.manualTrigger',
                                      'typeVersion': 1}]}, '3.0.0', diff.load_rules())

    @staticmethod
    def layer(status='PASS', code=0):
        return {'checks': [{'check': 'example', 'status': status, 'evidence': {}}], 'exit_code': code}

    def test_conflicting_envelope_never_passes(self):
        from checks.common import exit_code
        for code in (1, 2, 3, True, '0', [], -1):
            with self.subTest(code=code):
                text, checks = report.render(self.artifact(), self.layer(code=code), self.layer())
                self.assertIn('checks unresolved', text.splitlines()[0])
                self.assertEqual(exit_code(checks), 2)
        text, checks = report.render(self.artifact(), self.layer('FAIL', 1), self.layer('UNKNOWN', 2))
        self.assertEqual(exit_code(checks), 1)
        self.assertIn('Issues were also found', text.splitlines()[0])

    def test_malformed_artifact_never_passes(self):
        mutations = [
            lambda a: a['summary'].update(risky=1),
            lambda a: a['summary'].update(nodes=True),
            lambda a: a['summary'].update(nodes=-1),
            lambda a: a.update(exit_code=1),
            lambda a: a.update(status=[]),
            lambda a: a.update(nodes=[None]),
            lambda a: a.update(nodes=[]),
            lambda a: a['nodes'][0].update(covered=False),
            lambda a: a['nodes'][0].update(community=True),
            lambda a: a['nodes'][0].update(typeVersion=None),
            lambda a: a['nodes'][0].update(typeVersion=True),
            lambda a: a['nodes'][0].update(name=''),
            lambda a: a['summary'].pop('risky'),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                artifact = self.artifact()
                mutate(artifact)
                checks = report.collect(artifact, 'artifact')
                self.assertTrue(any(c['status'] == 'UNKNOWN' for c in checks))
                self.assertFalse(any(c['status'] == 'PASS' for c in checks))

    def test_real_artifacts_and_duplicate_names_are_accepted(self):
        import diff
        from checks.common import valid_artifact
        for name in ('clean', 'ai_agent_1_7', 'gmail_trigger_1_2'):
            value = json.loads((ROOT / 'fixtures' / (name + '.json')).read_text(encoding='utf-8'))
            artifact = diff.analyze(value, '3.0.0', diff.load_rules())
            self.assertTrue(valid_artifact(artifact)[0], artifact)
        node = {'name': 'same', 'type': '@n8n/n8n-nodes-langchain.agent', 'typeVersion': 1.7,
                'retryOnFail': True, 'continueOnFail': True}
        artifact = diff.analyze({'nodes': [node, copy.deepcopy(node)]}, '3.0.0', diff.load_rules())
        self.assertEqual(artifact['summary']['risky'], 2)
        self.assertEqual(len(artifact['suspicious']), 4)
        self.assertTrue(valid_artifact(artifact)[0])

    def test_malformed_check_and_evidence_words_do_not_crash(self):
        for item in (None, {'check': '', 'status': 'PASS', 'evidence': {}},
                     {'check': 'x', 'status': [], 'evidence': {}},
                     {'check': 'x', 'status': 'PASS', 'evidence': []}):
            checks = report.collect({'checks': [item]}, 'runtime')
            self.assertEqual(checks[0]['status'], 'UNKNOWN')
        layer = self.layer('UNKNOWN', 2)
        layer['checks'][0]['evidence'] = {'note': 'upstream said all fine'}
        text, _ = report.render(self.artifact(), layer, self.layer())
        self.assertIn('checks unresolved', text.splitlines()[0])

    def test_direct_script_from_other_cwd_masks_json_and_markdown(self):
        layer = self.layer('UNKNOWN', 2)
        layer['checks'][0]['evidence'] = {'url': 'https://example.invalid/private?token=abcdefghi',
                                        'note': 'Bearer LongSensitiveValue', 'apiKey': 'LongSensitiveValue'}
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            for name, data in (('a', self.artifact()), ('r', layer), ('e', self.layer())):
                (directory / (name + '.json')).write_text(json.dumps(data), encoding='utf-8')
            proc = subprocess.run([sys.executable, str(SCRIPT), '--artifact', str(directory/'a.json'),
                                   '--runtime', str(directory/'r.json'), '--external', str(directory/'e.json'),
                                   '--out', str(directory/'report.md'), '--lang', 'zh', '--json'],
                                  cwd=directory, capture_output=True, text=True, encoding='utf-8', timeout=10)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertIn('未确定', parsed['summary'])
            text = (directory/'report.md').read_text(encoding='utf-8')
            for secret in ('LongSensitiveValue', '/private', 'abcdefghi'):
                self.assertNotIn(secret, proc.stdout + text)

    def test_bad_json_is_exit_three_without_traceback(self):
        for content in (b'\xff\x00', b'{', b'{"x":NaN}', b'[' * 1200 + b'0' + b']' * 1200):
            with self.subTest(content=content[:20]), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'bad.json'
                path.write_bytes(content)
                proc = subprocess.run([sys.executable, str(SCRIPT), '--artifact', str(path), '--runtime', str(path),
                                       '--external', str(path), '--out', str(Path(directory)/'report.md'), '--json'],
                                      capture_output=True, text=True, encoding='utf-8', timeout=10)
                self.assertEqual(proc.returncode, 3, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)['exit_code'], 3)
                self.assertNotIn('Traceback', proc.stderr)


if __name__ == '__main__':
    unittest.main()
