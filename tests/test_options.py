import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scanner.py'


class ScannerOptionsTests(unittest.TestCase):
    def test_exclusion_and_severity_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'fixtures').mkdir()
            (root / 'fixtures' / 'sample.py').write_text('eval(user_input)', encoding='utf-8')
            (root / 'app.js').write_text('node.innerHTML = value;', encoding='utf-8')
            result = subprocess.run([sys.executable, str(SCRIPT), str(root), '--exclude', 'fixtures', '--fail-on', 'medium'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual([item['rule'] for item in json.loads(result.stdout)['findings']], ['WEB-INNERHTML'])
            report = subprocess.run([sys.executable, str(SCRIPT), str(root), '--exclude', 'fixtures', '--fail-on', 'none'], capture_output=True, text=True)
            self.assertEqual(report.returncode, 0)

    def test_sarif_encodes_relative_file_uri_without_changing_json_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'src').mkdir()
            relative = 'src/relatório #1%.py'
            (root / relative).write_bytes(bytes([255]))
            command = [sys.executable, str(SCRIPT), str(root), '--fail-on', 'none']

            plain = subprocess.run(command, capture_output=True, text=True)
            sarif = subprocess.run(command + ['--format', 'sarif'], capture_output=True, text=True)

            self.assertEqual(plain.returncode, 2, plain.stderr)
            self.assertEqual(sarif.returncode, 2, sarif.stderr)
            self.assertEqual(json.loads(plain.stdout)['findings'][0]['file'], relative)
            finding = json.loads(sarif.stdout)['runs'][0]['results'][0]
            location = finding['locations'][0]['physicalLocation']
            self.assertEqual(location['artifactLocation']['uri'], 'src/relat%C3%B3rio%20%231%25.py')
            self.assertEqual(location['region']['startLine'], 1)
            self.assertEqual(finding['ruleId'], 'SCAN-INCOMPLETE')

    def test_exclusion_is_a_name_not_a_path(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, str(SCRIPT), directory, '--exclude', '../outside'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('without path separators', result.stderr)


if __name__ == '__main__':
    unittest.main()
