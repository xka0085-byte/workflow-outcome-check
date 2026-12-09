"""Real browser acceptance: optional Playwright; set CHECK_BROWSER for another binary."""
import copy
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
try:
    from playwright.sync_api import sync_playwright, expect
except ImportError:
    sync_playwright = None


class ProductHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def do_GET(self):
        if self.path.split('?')[0] not in ('/web/', '/web/index.html', '/web/app.js', '/web/analyzer.js', '/web/styles.css', '/rules.json', '/favicon.ico'):
            self.send_error(404)
            return
        super().do_GET()

    def log_message(self, *_args):
        pass


@unittest.skipUnless(sync_playwright, 'Install Playwright to run browser checks')
class BrowserAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        binary = os.environ.get('CHECK_BROWSER') or shutil.which('chrome') or r'C:\Program Files\Google\Chrome\Application\chrome.exe'
        cls.pw = sync_playwright().start()
        if not Path(binary).exists():
            binary = cls.pw.chromium.executable_path
        if not Path(binary).exists():
            cls.pw.stop()
            raise unittest.SkipTest('Install Chromium or set CHECK_BROWSER to Chrome/Edge')
        cls.browser = cls.pw.chromium.launch(headless=True, executable_path=binary)
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), ProductHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f'http://127.0.0.1:{cls.server.server_port}/web/'

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        self.context = self.browser.new_context(viewport={'width': 375, 'height': 812}, permissions=['clipboard-read', 'clipboard-write'])
        self.page = self.context.new_page()
        self.requests, self.page_errors, self.dialogs = [], [], []
        self.page.on('request', lambda r: self.requests.append((r.resource_type, r.url, r.method)))
        self.page.on('pageerror', lambda e: self.page_errors.append(str(e)))
        self.page.on('dialog', lambda d: (self.dialogs.append(d.message), d.dismiss()))
        self.page.goto(self.url)
        expect(self.page.locator('#choose-file')).to_be_enabled()
        self.one = {'name': 'Simple workflow', 'nodes': [{'name': 'Manual Trigger', 'type': 'n8n-nodes-base.manualTrigger', 'typeVersion': 1, 'parameters': {}}]}

    def tearDown(self):
        self.assertEqual(self.page_errors, [])
        self.context.close()

    def file(self, data, name='workflow.json'):
        content = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.page.locator('#file-input').set_input_files({'name': name, 'mimeType': 'application/json', 'buffer': content})

    def checked(self, name=None):
        expect(self.page.locator('#results')).to_be_visible()
        expect(self.page.locator('#input-status')).to_contain_text('checked.')
        if name:
            expect(self.page.locator('.report-title h3').first).to_have_text(name)

    def download(self):
        with self.page.expect_download() as pending:
            self.page.locator('#download-md').click()
        return Path(pending.value.path()).read_text(encoding='utf-8')

    def paste(self, text):
        self.page.locator('#paste-panel').evaluate('e=>e.open=true')
        self.page.locator('#workflow-input').fill(text)

    def test_file_auto_checks_without_json_or_extra_click(self):
        self.assertFalse(self.page.locator('#workflow-input').is_visible())
        self.page.locator('#export-help summary').click()
        expect(self.page.locator('#export-help')).to_contain_text('Download')
        self.file(self.one)
        self.checked('Simple workflow')
        expect(self.page.locator('.badge')).to_contain_text('CLEAN')
        self.assertFalse(self.page.locator('.technical').evaluate('e=>e.open'))
        self.assertEqual(self.page.locator('#workflow-input').input_value(), '')
        self.assertIn('Test a copy', self.page.locator('.next-steps').inner_text())
        self.assertEqual(len(self.page.locator('.node-table-wrap').all()), 0)

    def test_three_shapes_samples_and_correct_agent_review(self):
        for data, count in ((self.one, 1), ([self.one, self.one], 2), ({'workflows': [self.one]}, 1)):
            self.file(data)
            self.checked()
            expect(self.page.locator('.report-card')).to_have_count(count)
        for key in ('clean.json', 'ai_agent_1_7.json', 'gmail_trigger_1_2.json'):
            self.page.locator(f'[data-sample="{key}"]').click()
            self.checked()
            expect(self.page.locator('.badge')).to_contain_text('CLEAN' if key == 'clean.json' else 'REVIEW')
            self.assertNotIn('14 -> 10', self.page.locator('#batch-results').inner_text())
        self.page.locator('[data-sample="ai_agent_1_7.json"]').click()
        self.checked()
        expect(self.page.locator('.next-steps')).to_contain_text('still load')
        expect(self.page.locator('.badge')).not_to_contain_text('BLOCK')

    def test_invalid_shapes_binary_and_bom_are_freshly_tested(self):
        cases = [({}, 'nodes'), ({'nodes': []}, 'no nodes'), ({'nodes': [None]}, 'object'), ({'nodes': [[]]}, 'object'),
                 (b'not json', 'invalid JSON'), (bytes([255, 0, 254]), 'not a readable text export')]
        for data, message in cases:
            self.file(self.one)
            self.checked()
            self.file(data)
            expect(self.page.locator('#error')).to_be_visible()
            expect(self.page.locator('#error')).to_contain_text(message)
            expect(self.page.locator('#results')).to_be_hidden()
            expect(self.page.locator('#download-md')).to_be_disabled()
        self.file(b'\xef\xbb\xbf' + json.dumps(self.one).encode())
        self.checked()
        self.paste('\ufeff' + json.dumps(self.one))
        self.checked()

    def test_valid_4_9_mib_and_5_1_guard_before_parse(self):
        raw = json.dumps(self.one)
        self.file((raw + ' ' * (int(4.9 * 1024 * 1024) - len(raw))).encode())
        self.checked()
        self.page.evaluate('''() => {const original=JSON.parse;window.parseCount=0;
            JSON.parse=(...args)=>{window.parseCount++;return original(...args)};}''')
        self.paste(raw + ' ' * (int(5.1 * 1024 * 1024) - len(raw)))
        expect(self.page.locator('#error')).to_contain_text('over 5 MB')
        self.assertEqual(self.page.evaluate('window.parseCount'), 0)
        self.file((raw + ' ' * (int(5.1 * 1024 * 1024) - len(raw))).encode())
        expect(self.page.locator('#error')).to_contain_text('over 5 MB')
        self.assertEqual(self.page.evaluate('window.parseCount'), 0)

    def test_edit_invalidates_previous_report_immediately(self):
        self.file(self.one)
        self.checked()
        self.paste('{')
        expect(self.page.locator('#results')).to_be_hidden()
        expect(self.page.locator('#copy-md')).to_be_disabled()
        self.assertEqual(self.page.locator('.report-card').count(), 0)
        second = copy.deepcopy(self.one)
        second['name'] = 'Second workflow'
        self.paste(json.dumps(second))
        self.checked('Second workflow')
        self.assertEqual(self.page.evaluate('document.activeElement.id'), 'results-title')
        self.assertIn('Second workflow', self.download())
        self.assertNotIn('Simple workflow', self.download())

    def test_late_file_read_does_not_restore_cleared_or_newer_data(self):
        self.page.evaluate('''() => {const original=File.prototype.arrayBuffer;
            window.releaseRead=null;File.prototype.arrayBuffer=function(){
            if(this.name!=='slow.json')return original.call(this);
            return new Promise(resolve=>{window.releaseRead=()=>original.call(this).then(resolve)});};}''')
        self.file(self.one, 'slow.json')
        self.page.wait_for_function('window.releaseRead !== null')
        self.page.locator('[data-sample="ai_agent_1_7.json"]').click()
        self.checked('AI Agent Version Sample')
        self.page.evaluate('window.releaseRead()')
        expect(self.page.locator('.report-title h3')).to_have_text('AI Agent Version Sample')
        self.page.locator('#clear').click()
        expect(self.page.locator('#results')).to_be_hidden()
        self.assertEqual(self.page.locator('#workflow-input').input_value(), '')
        self.assertEqual(self.page.locator('.report-card').count(), 0)

    def test_masked_by_default_export_and_entire_dom(self):
        workflow = copy.deepcopy(self.one)
        workflow['nodes'][0]['credentials'] = {'oauth': {'name': 'private-name-42', 'id': 'private-id-42'}}
        self.file([workflow, workflow])
        self.checked()
        expect(self.page.locator('#mask-credentials')).to_be_checked()
        self.assertEqual(self.page.locator('#mask-credentials').count(), 1)
        for details in self.page.locator('.technical').all():
            details.locator('summary').click()
        expect(self.page.locator('#batch-results')).to_contain_text('credential_2')
        dom = self.page.content() + self.page.locator('#workflow-input').input_value()
        self.assertNotIn('private-name-42', dom)
        self.assertNotIn('private-id-42', dom)
        markdown = self.download()
        self.assertNotIn('private-id-42', markdown)
        self.assertIn('credential\\_2', markdown)
        self.page.locator('#mask-credentials').uncheck()
        self.assertIn('private\\-id\\-42', self.download())
        self.page.locator('#mask-credentials').check()
        self.assertNotIn('private\\-id\\-42', self.download())

    def test_markdown_and_dom_treat_names_as_data(self):
        data = copy.deepcopy(self.one)
        data['nodes'][0]['name'] = '\"><img src=x onerror=alert(1)> | `code` ![image](https://example.invalid/img)'
        self.file(data)
        self.checked()
        self.page.locator('.technical summary').click()
        self.assertEqual(self.page.locator('#batch-results img').count(), 0)
        self.assertEqual(self.dialogs, [])
        markdown = self.download()
        self.assertIn('\\|', markdown)
        self.assertIn('\\`code\\`', markdown)
        self.assertNotIn('![image](', markdown)
        self.assertNotIn('<img src=', markdown)
        self.assertIn('\\!\\[image\\]\\(', markdown)

    def test_copy_success_and_real_failure_feedback(self):
        self.file(self.one)
        self.checked()
        self.page.locator('#copy-md').click()
        expect(self.page.locator('#share-status')).to_contain_text('Report copied.')
        self.assertIn('Workflow check', self.page.evaluate('navigator.clipboard.readText()'))
        self.page.evaluate('''() => {Object.defineProperty(navigator,'clipboard',{value:{writeText:()=>Promise.reject(new Error('test denied'))},configurable:true});document.execCommand=()=>false;}''')
        self.page.locator('#copy-md').click()
        expect(self.page.locator('#share-status')).to_contain_text('Copy did not work')
        self.assertNotIn('Report copied', self.page.locator('#share-status').inner_text())
        self.assertEqual(self.page.locator('.copy-helper').count(), 0)

    def test_only_rules_fetch_on_interactions_and_csp_blocks_external(self):
        self.file(self.one)
        self.checked()
        self.page.locator('[data-sample="gmail_trigger_1_2.json"]').click()
        self.checked()
        self.page.locator('#copy-md').click()
        self.download()
        data_requests = [r for r in self.requests if r[0] in ('fetch', 'xhr')]
        self.assertEqual(len(data_requests), 1)
        self.assertTrue(data_requests[0][1].endswith('/rules.json'))
        self.assertEqual(data_requests[0][2], 'GET')
        self.assertTrue(all(r[1].startswith(self.url.split('/web/')[0] + '/') for r in self.requests))
        self.page.evaluate("window.violations=[];document.addEventListener('securitypolicyviolation',e=>window.violations.push(e.violatedDirective))")
        blocked = self.page.evaluate("async()=>{try{await fetch('https://example.invalid/test');return false}catch(e){return true}}")
        self.assertTrue(blocked)
        self.page.wait_for_function("window.violations.includes('connect-src')")

    def test_mobile_hit_targets_and_scrollable_table(self):
        sizes = self.page.locator('button:visible').evaluate_all('buttons=>buttons.map(b=>b.getBoundingClientRect().height)')
        self.assertTrue(all(size >= 44 for size in sizes), sizes)
        self.file(self.one)
        self.checked()
        self.page.locator('.technical summary').click()
        wrap = self.page.locator('.node-table-wrap')
        expect(wrap).to_be_visible()
        geometry = wrap.evaluate('e=>({width:e.clientWidth,scroll:e.scrollWidth,overflow:getComputedStyle(e).overflowX})')
        self.assertGreater(geometry['scroll'], geometry['width'])
        self.assertEqual(geometry['overflow'], 'auto')
        self.assertLessEqual(self.page.evaluate('document.documentElement.scrollWidth'), 375)

    def test_1000_nodes_lazy_table_and_over_limit(self):
        workflow = copy.deepcopy(self.one)
        workflow['nodes'] = [dict(self.one['nodes'][0], name=f'Node {i}') for i in range(1000)]
        start = time.monotonic()
        self.file(workflow)
        self.checked()
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(self.page.locator('tbody tr').count(), 0)
        self.page.locator('.technical summary').click()
        expect(self.page.locator('tbody tr')).to_have_count(50)
        self.page.get_by_role('button', name='Show more nodes').click()
        expect(self.page.locator('tbody tr')).to_have_count(100)
        workflow['nodes'].append(workflow['nodes'][0])
        self.file(workflow)
        expect(self.page.locator('#error')).to_contain_text('1000')
        expect(self.page.locator('#results')).to_be_hidden()

    def test_web_cli_summary_parity_real_fixtures_and_integer_boundary(self):
        sys.path.insert(0, str(ROOT))
        import diff
        rules = json.loads((ROOT / 'rules.json').read_text(encoding='utf-8'))
        cases = [json.loads(path.read_text(encoding='utf-8')) for path in (ROOT / 'fixtures').glob('*.json') if path.name != 'ping.json']
        cases += [{'name': 'Boundary', 'nodes': [dict(self.one['nodes'][0], type='@n8n/n8n-nodes-langchain.agent', typeVersion=v)]} for v in (2, 2.0, '2.0', 3.1)]
        cases.append({'nodes': [dict(self.one['nodes'][0], type='vendor.community', retryOnFail=True)]})
        for value in cases:
            self.file(value)
            self.checked()
            report = diff.analyze(value, '3.0.0', rules)
            text = self.page.locator('.technical-summary').text_content()
            numbers = [int(part.split()[0]) for part in text.split(' · ')]
            self.assertEqual(numbers, list(report['summary'].values()))
            expect(self.page.locator('.badge')).to_contain_text(report['status'])

    def test_slow_rules_auto_checks_queued_paste(self):
        # Keep native fetch pending; deliver it after input's debounce has fired.
        self.page.add_init_script('''const nativeFetch=window.fetch;
            window.releaseRules=()=>{};
            window.fetch=(...args)=>String(args[0]).includes('rules.json') ?
                new Promise(resolve=>{window.releaseRules=()=>nativeFetch(...args).then(resolve)}) : nativeFetch(...args);''')
        self.page.reload(wait_until='domcontentloaded')
        self.paste(json.dumps(self.one))
        expect(self.page.locator('#input-status')).to_contain_text('will be checked when ready')
        expect(self.page.locator('#error')).to_be_hidden()
        self.page.evaluate('window.releaseRules()')
        self.checked()
        expect(self.page.locator('#error')).to_be_hidden()

    def test_copy_locks_mask_until_clipboard_settles(self):
        data = copy.deepcopy(self.one)
        data['nodes'][0]['credentials'] = {'oauth': {'name': 'private-name', 'id': 'private-id'}}
        self.file(data)
        self.checked()
        self.page.locator('#mask-credentials').uncheck()
        self.page.evaluate('''() => {window.rejectCopy=null;
            Object.defineProperty(navigator,'clipboard',{value:{writeText:()=>new Promise((resolve,reject)=>{window.rejectCopy=reject})},configurable:true});
            document.execCommand=()=>false;}''')
        self.page.locator('#copy-md').click()
        expect(self.page.locator('#mask-credentials')).to_be_disabled()
        self.page.evaluate("window.rejectCopy(new Error('test denied'))")
        expect(self.page.locator('#share-status')).to_contain_text('Copy did not work')
        expect(self.page.locator('#mask-credentials')).to_be_enabled()
        self.assertEqual(self.page.evaluate('document.activeElement.id'), 'copy-md')
        self.page.locator('#mask-credentials').check()
        text = self.download()
        self.assertNotIn('private-id', text)
        self.assertNotIn('private\\-id', text)

    def test_malformed_rules_and_reset_show_recovery(self):
        rules = json.loads((ROOT / 'rules.json').read_text(encoding='utf-8'))
        rules['targets']['3.0.0']['known_versions']['n8n-nodes-base.manualTrigger'] = 1
        self.page.route('**/rules.json', lambda route: route.fulfill(status=200, content_type='application/json', body=json.dumps(rules)))
        self.page.reload()
        expect(self.page.locator('#error')).to_contain_text('Checks did not load')
        expect(self.page.locator('#reload')).to_be_visible()
        self.page.locator('#clear').click()
        expect(self.page.locator('#error')).to_contain_text('Reload checks')
        expect(self.page.locator('#choose-file')).to_be_disabled()
        self.assertNotIn('some is not a function', self.page.locator('#error').inner_text())

    def test_rules_failure_and_future_version_refresh(self):
        self.page.route('**/rules.json', lambda route: route.fulfill(status=404, body='missing'))
        self.page.reload()
        expect(self.page.locator('#error')).to_contain_text('Checks did not load')
        expect(self.page.locator('#choose-file')).to_be_disabled()
        expect(self.page.locator('#reload')).to_be_visible()
        self.page.unroute('**/rules.json')
        rules = json.loads((ROOT / 'rules.json').read_text(encoding='utf-8'))
        rules['targets']['3.4.x'] = copy.deepcopy(rules['targets']['3.0.0'])
        rules['targets']['3.4.x']['removed_types'] = ['n8n-nodes-base.manualTrigger']
        self.page.route('**/rules.json', lambda route: route.fulfill(status=200, content_type='application/json', body=json.dumps(rules)))
        self.page.locator('#reload').click()
        expect(self.page.locator('#choose-file')).to_be_enabled()
        self.file(self.one)
        self.checked()
        self.page.locator('#settings-panel summary').click()
        self.page.locator('#target').select_option('3.4.x')
        expect(self.page.locator('.badge')).to_contain_text('BLOCK')
        self.assertIn('Target: n8n 3.4.x', self.download())
        self.assertEqual(self.page.locator('#target option:checked').text_content(), '3.4.x')


if __name__ == '__main__':
    unittest.main()
