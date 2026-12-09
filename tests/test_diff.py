import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import diff

TARGET = "3.0.0"
MANUAL = "n8n-nodes-base.manualTrigger"
AGENT = "@n8n/n8n-nodes-langchain.agent"
GMAIL = "n8n-nodes-base.gmailTrigger"


def node(kind=MANUAL, version=1, **fields):
    return {"name": "Node", "type": kind, "typeVersion": version, **fields}


class DiffCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = diff.load_rules()

    def analyze(self, nodes, rules=None):
        return diff.analyze({"nodes": nodes}, TARGET, rules or self.rules)

    def test_report_schema_and_registered_versions(self):
        config = self.rules["targets"][TARGET]
        self.assertEqual(self.rules["rules_version"], "2.0.0")
        self.assertEqual(config["removed_types"], [])
        self.assertEqual(config["removed_type_versions"], {})
        for kind, versions in config["known_versions"].items():
            for version in versions:
                with self.subTest(kind=kind, version=version):
                    report = self.analyze([node(kind, version)])
                    self.assertTrue(report["nodes"][0]["covered"])
                    self.assertFalse(report["nodes"][0]["community"])
                    self.assertEqual(report["unknown"], [])
                    self.assertEqual(report["removed"], [])
        report = self.analyze([node()])
        self.assertEqual(set(report), {"name", "target", "rules_version", "last_updated", "nodes", "risks",
                                      "removed", "behaviour_notes", "credentials", "suspicious", "unknown",
                                      "summary", "status", "exit_code"})
        self.assertEqual(set(report["nodes"][0]), {"name", "type", "typeVersion", "community", "covered"})
        self.assertEqual(report["status"], "CLEAN")

    def test_legacy_nodes_review_not_removed_and_latest_has_no_notes(self):
        for kind, old, latest in ((AGENT, 1.7, 3.1), (GMAIL, 1.2, 1.4)):
            old_report = self.analyze([node(kind, old)])
            self.assertEqual(old_report["status"], "REVIEW")
            self.assertEqual(old_report["summary"]["risky"], 1)
            self.assertEqual(old_report["removed"], [])
            self.assertEqual(len(old_report["behaviour_notes"]), 1)
            latest_report = self.analyze([node(kind, latest, parameters={"maxResults": 50, "filters": {"includeDrafts": True}})])
            self.assertEqual(latest_report["status"], "CLEAN")
            self.assertEqual(latest_report["behaviour_notes"], [])
        self.assertIn("Tools Agent", self.analyze([node(AGENT, 1.7)])["behaviour_notes"][0]["note"])
        note = self.analyze([node(GMAIL, 1.2)])["behaviour_notes"][0]["note"]
        self.assertIn("your configured", note)
        self.assertNotIn("14 -> 10", note)

    def test_unknown_is_independent_of_community(self):
        for kind, version, community in ((MANUAL, 2, False), ("n8n-nodes-base.fake", 1, False),
                                         ("@n8n/fake", 1, False), ("vendor.magic", 1, True),
                                         ("__proto__", 1, True)):
            report = self.analyze([node(kind, version)])
            self.assertEqual(report["status"], "REVIEW")
            self.assertEqual(report["summary"]["risky"], 1)
            self.assertEqual(report["nodes"][0]["community"], community)
            self.assertFalse(report["nodes"][0]["covered"])
            self.assertEqual(report["unknown"], report["nodes"])

    def test_credential_references_do_not_change_compatibility(self):
        report = self.analyze([node(credentials={"oauth": {"name": "Account", "id": 42}, "empty": {}})])
        self.assertEqual(report["status"], "CLEAN")
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["summary"], {"nodes": 1, "risky": 0, "removed": 0, "credential_refs": 2})
        self.assertEqual(report["credentials"][1], {"node": "Node", "credentialType": "empty", "name": None, "id": None})

    def test_flags_and_duplicate_names_count_by_node_index(self):
        report = self.analyze([node(AGENT, 1.7, continueOnFail=True,
                                    parameters={"continueOnFail": True, "retryOnFail": True, "alwaysOutputData": True}),
                               node(AGENT, 1.7)])
        self.assertEqual(report["summary"]["risky"], 2)
        self.assertEqual(len(report["suspicious"]), 3)
        self.assertEqual(len(report["risks"]), 2)
        for flag in diff.FLAGS:
            self.assertEqual(self.analyze([node(**{flag: True})])["status"], "REVIEW")
            self.assertEqual(self.analyze([node(parameters={flag: True})])["status"], "REVIEW")
            self.assertEqual(self.analyze([node(**{flag: False})])["status"], "CLEAN")

    def test_version_equality_and_synthetic_removed_threshold(self):
        for left, right in ((2, "2.0"), (3, "3.0"), (1.0, "1.0.0"), ("0002.00", 2)):
            self.assertEqual(diff.compare_versions(left, right), 0)
        self.assertLess(diff.compare_versions("1.9", "1.10"), 0)
        self.assertLess(diff.compare_versions("9007199254740992", "9007199254740993"), 0)
        self.assertEqual(diff.compare_versions(1e-7, "0.0000001"), 0)
        self.assertEqual(diff.compare_versions(1e21, "1000000000000000000000"), 0)
        rules = copy.deepcopy(self.rules)
        rules["targets"][TARGET]["known_versions"]["test.synthetic"] = [1, 2, 3]
        rules["targets"][TARGET]["removed_type_versions"]["test.synthetic"] = "2.0"
        for version, status in ((1, "BLOCK"), (2, "CLEAN"), ("2.0", "CLEAN"), (3, "CLEAN")):
            self.assertEqual(self.analyze([node("test.synthetic", version)], rules)["status"], status)
        rules["targets"][TARGET]["removed_types"] = [MANUAL]
        report = self.analyze([node()], rules)
        self.assertEqual(report["status"], "BLOCK")
        self.assertEqual(report["summary"]["risky"], 1)

    def test_parse_envelopes_bom_and_whole_batch(self):
        workflow = {"name": "中文 😀", "nodes": [node()]}
        for data in (workflow, [workflow], {"workflows": [workflow]}):
            self.assertEqual(diff.parse_workflows("\ufeff" + json.dumps(data, ensure_ascii=False)), [workflow])
        with self.assertRaisesRegex(ValueError, "Workflow 2, node 1"):
            diff.parse_workflows(json.dumps([workflow, {"nodes": [None]}]))
        self.assertEqual(diff.parse_workflows(json.dumps({"nodes": [node(parameters={})]}))[0]["nodes"][0]["parameters"], {})

    def test_invalid_nodes_and_values(self):
        invalid_nodes = [None, [], True, 4, "node", {}, {"name": "x", "type": MANUAL},
                         node(name=""), node(name="  "), node(name=1), node(type=[]), node(type="")]
        for field in ("parameters", "credentials"):
            invalid_nodes.extend(node(**{field: value}) for value in (None, [], True, 0, "", "oops"))
        invalid_nodes.extend(node(version=value) for value in (None, True, False, 0, -1, "0.0", "", "v1", "1..2", "1e2", "NaN", float("nan"), float("inf")))
        invalid_nodes.extend(node(credentials={"oauth": value}) for value in (None, [], True, "x", 2))
        invalid_nodes.extend(node(credentials={"oauth": {field: value}}) for field in ("name", "id")
                             for value in (None, True, [], {}, float("nan"), float("inf")))
        invalid_nodes.extend(node(**{flag: value}) for flag in diff.FLAGS for value in (1, "true", None, []))
        invalid_nodes.extend(node(parameters={flag: value}) for flag in diff.FLAGS for value in (0, "false", None, {}))
        for invalid in invalid_nodes:
            with self.subTest(node=invalid), self.assertRaises(ValueError):
                self.analyze([invalid])
        for invalid in (None, [], {}, {"nodes": []}, {"nodes": {}}, {"workflows": {}}, {"nodes": [node()], "name": 1}):
            with self.subTest(workflow=invalid), self.assertRaises(ValueError):
                diff.parse_workflows(json.dumps(invalid))

    def test_limits_and_byte_check_before_json_parse(self):
        workflow = {"nodes": [node()]}
        self.assertEqual(len(diff.parse_workflows(json.dumps([workflow] * 50))), 50)
        self.assertEqual(len(diff.parse_workflows(json.dumps({"nodes": [node()] * 1000}))[0]["nodes"]), 1000)
        for invalid, expected in (([workflow] * 51, "50 workflows"),
                                  ({"nodes": [node()] * 1001}, "1000 total nodes"),
                                  ([{"nodes": [node()] * 600}] * 2, "1000 total nodes")):
            with self.assertRaisesRegex(ValueError, expected):
                diff.parse_workflows(json.dumps(invalid))
        base = json.dumps({"nodes": [node()], "padding": ""})
        exact = base[:-2] + "a" * (diff.MAX_BYTES - len(base.encode("utf-8"))) + '"}'
        self.assertEqual(len(exact.encode("utf-8")), diff.MAX_BYTES)
        self.assertEqual(len(diff.parse_workflows(exact)), 1)
        for oversized in (exact + " ", "汉" * (diff.MAX_BYTES // 3 + 1), "😀" * (diff.MAX_BYTES // 4 + 1)):
            with patch.object(diff.json, "loads", side_effect=AssertionError("JSON parsed before size check")):
                with self.assertRaisesRegex(ValueError, "over 5 MB"):
                    diff.parse_workflows(oversized)

    def test_rules_sources_and_byte_identical_samples(self):
        self.assertEqual(len(self.rules["sources"]), 3)
        for source in self.rules["sources"]:
            self.assertTrue(source["url"].startswith("https://raw.githubusercontent.com/n8n-io/n8n/"))
            self.assertEqual(source["checked"], "2026-12-08")
        for fixture in (ROOT / "fixtures").glob("*.json"):
            if fixture.name == "ping.json":
                continue
            self.assertEqual(fixture.read_bytes(), (ROOT / "web/samples" / fixture.name).read_bytes())
        self.assertLessEqual(len((ROOT / "diff.py").read_text(encoding="utf-8").splitlines()), 250)


class DiffCliTests(unittest.TestCase):
    def run_file(self, path, *options):
        return subprocess.run([sys.executable, str(ROOT / "diff.py"), str(path), "--target", TARGET, *options],
                              cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=False)

    def test_fixtures_cli_and_json(self):
        for filename, code, status in (("clean.json", 0, "CLEAN"), ("ai_agent_1_7.json", 1, "REVIEW"),
                                       ("gmail_trigger_1_2.json", 1, "REVIEW")):
            path = ROOT / "fixtures" / filename
            text = self.run_file(path)
            machine = self.run_file(path, "--json")
            report = json.loads(machine.stdout)
            self.assertEqual(text.returncode, code, text.stderr)
            self.assertEqual(machine.returncode, code, machine.stderr)
            self.assertEqual(report["status"], status)
            self.assertEqual(report["removed"], [])
            self.assertIn("{nodes} nodes, {risky} risky, {removed} removed, {credential_refs} credential refs (exit {code})".format(
                **report["summary"], code=report["exit_code"]), text.stdout)
            self.assertEqual(report, diff.analyze(diff.parse_workflows(path.read_text(encoding="utf-8"))[0], TARGET, diff.load_rules()))

    def test_invalid_cli_exit_two_without_traceback(self):
        invalid = [b'\xff\x00\xfe', b'{', b'{"nodes":[]}', b'{"nodes":[null]}', b'{"workflows":[]}',
                   json.dumps([{"nodes": [node()]}]).encode(),
                   json.dumps({"workflows": [{"nodes": [node()]}]}).encode(),
                   json.dumps({"nodes": [node(parameters=[])]}).encode(),
                   json.dumps({"nodes": [node(credentials="oops")]}).encode(),
                   b'{"nodes":[{"name":"x","type":"x","typeVersion":NaN}]}',
                   ("[" * 1100 + "0" + "]" * 1100).encode(), b" " * (diff.MAX_BYTES + 1)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "workflow.json"
            for data in invalid:
                with self.subTest(data=data[:90]):
                    path.write_bytes(data)
                    result = self.run_file(path, "--json")
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertEqual(result.stdout, "")
            path.write_text(json.dumps([{"nodes": [node()]}]), encoding="utf-8")
            self.assertIn("not a bundle", self.run_file(path).stderr)
            missing = self.run_file(Path(directory) / "missing.json")
            self.assertEqual(missing.returncode, 2)
            self.assertNotIn("Traceback", missing.stderr)

    def test_cli_bom_unicode_and_credential_only(self):
        workflow = {"name": "中文 😀", "nodes": [node(name="触发器 😀", credentials={"oauth": {"id": 0, "name": "帐号"}})]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "workflow.json"
            path.write_text(json.dumps(workflow, ensure_ascii=False), encoding="utf-8-sig")
            result = self.run_file(path, "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["name"], workflow["name"])
            result = self.run_file(path, "--lang", "zh")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("中文 😀", result.stdout)
            self.assertIn("0 个风险", result.stdout)


if __name__ == "__main__":
    unittest.main()
