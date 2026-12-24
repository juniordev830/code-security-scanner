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

    def test_counts_format_hides_source_paths_and_preserves_incomplete_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "private-fictional.py"
            source.write_text("value = 1\n", encoding="utf-8")
            command = [sys.executable, str(SCRIPT), directory, "--format", "counts", "--fail-on", "none"]
            clean = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            self.assertEqual(json.loads(clean.stdout), {"total": 0, "counts": {"high": 0, "medium": 0}, "incomplete": 0})
            source.write_bytes(bytes([255]))
            pending = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(pending.returncode, 2, pending.stderr)
            self.assertEqual(json.loads(pending.stdout), {"total": 1, "counts": {"high": 1, "medium": 0}, "incomplete": 1})
            self.assertNotIn("private-fictional", pending.stdout)
            self.assertEqual(source.read_bytes(), bytes([255]))

    def test_utf8_bom_keeps_valid_python_on_ast_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "example.py"
            raw = b"\xef\xbb\xbf" + b"def eval():\n    return 1\n"
            source.write_bytes(raw)
            result = subprocess.run([sys.executable, str(SCRIPT), str(root), '--format', 'counts'],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {"total": 0, "counts": {"high": 0, "medium": 0}, "incomplete": 0})
            self.assertEqual(source.read_bytes(), raw)

    def test_exclusion_is_a_name_not_a_path(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, str(SCRIPT), directory, '--exclude', '../outside'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('without path separators', result.stderr)


if __name__ == '__main__':
    unittest.main()
