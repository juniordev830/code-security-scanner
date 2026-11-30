import json
import tempfile
import unittest
from pathlib import Path
from scanner import scan, sarif_report

class CoverageTests(unittest.TestCase):
    def scan_one(self,name,content):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(content)
            return scan(Path(d))
    def test_secrets_are_detected_without_values_in_json_or_sarif(self):
        secret='ghp_'+'a'*36
        for name in ['settings.json','.env','Dockerfile','client.ts']:
            findings=self.scan_one(name,'TOKEN='+secret)
            self.assertEqual(findings[0]['rule'],'SECRET-CREDENTIAL')
            self.assertNotIn(secret,json.dumps(findings));self.assertNotIn(secret,json.dumps(sarif_report(findings)))
    def test_parameterized_sql_and_verified_tls_are_clean(self):
        self.assertEqual(self.scan_one('app.py','db.execute("select * from t where id=?", (id,))\nrequests.get(url,verify=True)'),[])
    def test_interpolation_and_tls_bypass(self):
        found=self.scan_one('app.py','db.execute(f"select {user}")\nrequests.get(url, verify=False)')
        self.assertEqual([x['rule'] for x in found],['PY-SQL-INTERPOLATION','TLS-VERIFY-DISABLED'])
    def test_unsafe_deserialization(self):
        found=self.scan_one('app.py','pickle.loads(data)\nyaml.unsafe_load(data)')
        self.assertEqual(len(found),2)
    def test_privileged_workflow_and_docker(self):
        found=self.scan_one('.github/workflows/ci.yml','on: pull_request_target\nref: ${{ github.event.pull_request.head.sha }}\npermissions: write-all')
        self.assertEqual({x['rule'] for x in found},{'CI-UNTRUSTED-HEAD','CI-WRITE-ALL'})
        self.assertEqual(self.scan_one('Dockerfile','FROM python\nUSER root')[0]['rule'],'DOCKER-ROOT')
    def test_safe_workflow_and_placeholder(self):
        self.assertEqual(self.scan_one('.github/workflows/ci.yml','on: pull_request\npermissions:\n  contents: read'),[])
        self.assertEqual(self.scan_one('.env.example','TOKEN=change-me'),[])

    def test_multiline_workflow_shell_interpolation(self):
        expression = '$' + '{{ github.event.pull_request.title }}'
        for marker in ('|', '>-'):
            content = 'jobs:\n  test:\n    steps:\n      - run: ' + marker + '\n          echo "' + expression + '"\n'
            self.assertIn('CI-SHELL-INTERPOLATION', {x['rule'] for x in self.scan_one('.github/workflows/ci.yml', content)})
        safe = 'jobs:\n  test:\n    steps:\n      - run: |\n          echo "$TITLE"\n        env:\n          TITLE: ' + expression + '\n'
        self.assertNotIn('CI-SHELL-INTERPOLATION', {x['rule'] for x in self.scan_one('.github/workflows/ci.yml', safe)})
