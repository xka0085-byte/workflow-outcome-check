"""Execute the product's pure JS IIFE in Node VM and compare with Python."""
import copy
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import diff

TARGET = "3.0.0"
MANUAL = "n8n-nodes-base.manualTrigger"
AGENT = "@n8n/n8n-nodes-langchain.agent"
GMAIL = "n8n-nodes-base.gmailTrigger"
NODE_RUNNER = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const context = vm.createContext({});
vm.runInContext(fs.readFileSync('web/analyzer.js', 'utf8'), context);
const checker = context.WorkflowCheck;
let parseCalls = 0;
context.JSON = {parse: text => { parseCalls++; return JSON.parse(text); }};
const results = input.cases.map(test => {
  parseCalls = 0;
  try {
    if (test.operation === 'compare') return {value: checker.compareVersions(test.left, test.right)};
    const text = test.repeat ? test.character.repeat(test.repeat) : test.text;
    const workflows = checker.parse(text);
    const reports = workflows.map(workflow => checker.analyze(workflow, test.target || '3.0.0', test.rules || input.rules));
    return {reports, parse_calls: parseCalls};
  } catch (error) { return {error: error.message, parse_calls: parseCalls}; }
});
process.stdout.write(JSON.stringify({keys: Object.keys(checker).sort(),
  limits: [checker.MAX_BYTES, checker.MAX_NODES, checker.MAX_WORKFLOWS], results}));
"""


def node(kind=MANUAL, version=1, **fields):
    return {"name": "Node", "type": kind, "typeVersion": version, **fields}


def case(data, **options):
    return {"text": json.dumps(data, ensure_ascii=True), **options}


class WebCliParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = shutil.which("node")
        if cls.node is None:
            raise RuntimeError("Node.js is required for actual JS/Python parity tests; the product needs no npm build")
        cls.rules = diff.load_rules()

    def run_js(self, cases):
        process = subprocess.run([self.node, "-e", NODE_RUNNER], cwd=ROOT,
                                 input=json.dumps({"rules": self.rules, "cases": cases}),
                                 text=True, encoding="utf-8", capture_output=True, check=False, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr)
        response = json.loads(process.stdout)
        self.assertEqual(response["keys"], sorted(["parse", "analyze", "compareVersions", "MAX_BYTES", "MAX_NODES", "MAX_WORKFLOWS"]))
        self.assertEqual(response["limits"], [diff.MAX_BYTES, diff.MAX_NODES, diff.MAX_WORKFLOWS])
        return response["results"]

    def assert_parity(self, cases):
        results = self.run_js(cases)
        for index, (test, actual) in enumerate(zip(cases, results)):
            with self.subTest(index=index, text=test.get("text", "")[:160]):
                text = test["character"] * test["repeat"] if "repeat" in test else test["text"]
                try:
                    reports = [diff.analyze(workflow, test.get("target", TARGET), test.get("rules", self.rules))
                               for workflow in diff.parse_workflows(text)]
                except ValueError as error:
                    self.assertEqual(actual.get("error"), str(error), actual)
                else:
                    self.assertNotIn("error", actual)
                    self.assertEqual(actual["reports"], reports)
                    self.assertEqual(actual["parse_calls"], 1)
        return results

    def test_fixtures_real_types_and_registered_versions(self):
        cases = [{"text": path.read_text(encoding="utf-8")} for path in sorted((ROOT / "fixtures").glob("*.json")) if path.name != "ping.json"]
        for kind, versions in self.rules["targets"][TARGET]["known_versions"].items():
            cases.extend(case({"name": "Real node", "nodes": [node(kind, version)]}) for version in versions)
        cases.extend(case({"nodes": [node(kind, version, parameters={"maxResults": 50, "filters": {"includeDrafts": True}})]})
                     for kind, version in ((AGENT, 3.1), (GMAIL, 1.4)))
        results = self.assert_parity(cases)
        self.assertEqual([result["reports"][0]["status"] for result in results[:3]], ["REVIEW", "CLEAN", "REVIEW"])
        for result in results[-2:]:
            self.assertEqual(result["reports"][0]["behaviour_notes"], [])
            self.assertEqual(result["reports"][0]["status"], "CLEAN")

    def test_unknown_community_credentials_flags_and_unicode(self):
        cases = []
        for kind, version in ((MANUAL, 2), ("n8n-nodes-base.unknown", 1), ("@n8n/unknown", 1),
                              ("vendor.magic", 1), ("__proto__", 1), ("constructor", 1)):
            cases.append(case({"nodes": [node(kind, version)]}))
        for credential in ({}, {"name": "帐号 😀", "id": 0}, {"name": 25, "id": 9007199254740991},
                           {"name": "line\nbreak", "id": 1.25}, {"name": "\\[]!<>&|`", "id": ""}):
            cases.append(case({"nodes": [node(credentials={"oauth": credential})]}))
        for flag in diff.FLAGS:
            for enabled in (True, False):
                cases.append(case({"nodes": [node(**{flag: enabled})]}))
                cases.append(case({"nodes": [node(parameters={flag: enabled})]}))
        cases.append(case({"name": "中文 😀", "nodes": [node(name="![external](https://example.invalid/x)"),
                          node(AGENT, 1.7, continueOnFail=True, parameters={"retryOnFail": True, "alwaysOutputData": True}),
                          node(AGENT, 1.7)]}))
        cases.append(case({"nodes": [node(name="孤立\ud800")] }))
        results = self.assert_parity(cases)
        for result in results[6:11]:
            self.assertEqual(result["reports"][0]["status"], "CLEAN")
        self.assertEqual(results[-2]["reports"][0]["summary"]["risky"], 2)

    def test_json_numeric_precision_key_order_and_unicode_spaces(self):
        cases = []
        for version in (9007199254740991, 9007199254740992, 9007199254740993, 10 ** 40, 1e-7, 1e21):
            cases.append(case({"nodes": [node(version=version, credentials={"oauth": {"id": version}})]}))
        cases.append(case({"nodes": [node(credentials={"10": {}, "2": {}, "alpha": {}, "01": {}, "0": {}})]}))
        for value in ("\ufeff", "\u0085", "\x1c", "\u2000", "\u3000", "\u200b"):
            cases.append(case({"nodes": [node(name=value)]}))
        cases.append({"text": '{"nodes":[{"name":"x","type":"x","typeVersion":' + '9' * 5000 + '}]}'})
        self.assert_parity(cases)

    def test_envelopes_bom_and_limits(self):
        workflow = {"name": "工作流 😀", "nodes": [node()]}
        cases = [case(workflow), case([workflow]), case({"workflows": [workflow]}),
                 {"text": "\ufeff" + json.dumps(workflow)}, case([workflow] * 50), case([workflow] * 51),
                 case({"nodes": [node()] * 1000}), case({"nodes": [node()] * 1001}),
                 case([{"nodes": [node()] * 501}] * 2), case([workflow, {"nodes": [None]}])]
        base = json.dumps({"nodes": [node()], "padding": ""})
        exact = base[:-2] + "a" * (diff.MAX_BYTES - len(base.encode("utf-8"))) + '"}'
        cases.extend([{"text": exact}, {"text": exact + " "},
                      {"character": "汉", "repeat": diff.MAX_BYTES // 3 + 1},
                      {"character": "😀", "repeat": diff.MAX_BYTES // 4 + 1}])
        results = self.assert_parity(cases)
        for result in results[-3:]:
            self.assertEqual(result["parse_calls"], 0, result)
            self.assertIn("over 5 MB", result["error"])

    def test_missing_array_boolean_and_other_invalid_input(self):
        invalid_nodes = [None, [], True, "node", 0, {}, {"name": "x", "type": MANUAL},
                         node(name=""), node(name="  "), node(name=True), node(type=""), node(type=[])]
        invalid_nodes.extend(node(version=value) for value in (None, True, False, 0, -1, "0.0", "", "1..2", "1e2", "v1", "NaN", " 1"))
        for field in ("parameters", "credentials"):
            invalid_nodes.extend(node(**{field: value}) for value in (None, [], False, "", "oops", 1))
        invalid_nodes.extend(node(credentials={"oauth": value}) for value in (None, [], True, "oops", 1))
        invalid_nodes.extend(node(credentials={"oauth": {field: value}})
                             for field in ("name", "id") for value in (None, [], {}, True, False))
        invalid_nodes.extend(node(**{flag: value}) for flag in diff.FLAGS for value in (None, 0, 1, [], "true"))
        invalid_nodes.extend(node(parameters={flag: value}) for flag in diff.FLAGS for value in (None, 0, 1, {}, "false"))
        cases = [case({"nodes": [item]}) for item in invalid_nodes]
        cases.extend(case(data) for data in (None, True, [], {}, {"nodes": []}, {"nodes": {}},
                                             {"workflows": None}, {"workflows": []}, {"name": 1, "nodes": [node()]}))
        cases.extend({"text": text} for text in ("", "{", '{"nodes":[{"name":"x","type":"x","typeVersion":NaN}]}',
                                                 '{"nodes":[{"name":"x","type":"x","typeVersion":Infinity}]}'))
        cases.append(case({"nodes": [node()]}, target="9.9.9"))
        self.assert_parity(cases)

    def test_version_integer_boundaries_and_synthetic_removed_rules(self):
        pairs = [(2, "2.0"), ("2.0.0", 2), (3, "3.0"), ("1.9", "1.10"), (1.0, "1.0.0"),
                 ("0002.00", 2), ("9007199254740992", "9007199254740993"), (9007199254740991, "9007199254740991"),
                 (1e-7, "0.0000001"), (1e21, "1000000000000000000000")]
        results = self.run_js([{"operation": "compare", "left": left, "right": right} for left, right in pairs])
        self.assertEqual([result["value"] for result in results], [diff.compare_versions(a, b) for a, b in pairs])
        cases = []
        for threshold in (2, 2.0, "2.0", 3, "3.0"):
            rules = copy.deepcopy(self.rules)
            config = rules["targets"][TARGET]
            config["known_versions"]["test.synthetic"] = [1, 2, 3]
            config["removed_type_versions"]["test.synthetic"] = threshold
            config["min_type_version"]["test.synthetic"] = 3
            config["behaviour_notes"]["test.synthetic"] = "Review the synthetic version change."
            cases.extend(case({"nodes": [node("test.synthetic", version, continueOnFail=True)]}, rules=rules)
                         for version in (1, 2, "2.0", "2.0.0", 3, "3.0"))
        rules = copy.deepcopy(self.rules)
        rules["targets"][TARGET]["removed_types"] = [MANUAL]
        cases.append(case({"nodes": [node(), node()]}, rules=rules))
        results = self.assert_parity(cases)
        self.assertEqual(results[-1]["reports"][0]["summary"], {"nodes": 2, "risky": 2, "removed": 2, "credential_refs": 0})
        self.assertEqual(results[-1]["reports"][0]["status"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
