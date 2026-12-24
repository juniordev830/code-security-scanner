"""Run the actual packaged CLI from a clean directory."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/package_cli.py'
PREFIX = 'code-security-scanner-0.1.0/'


class PackageTests(unittest.TestCase):
    def test_package_reproducible_and_read_only(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            first, second = root / 'first.zip', root / 'second.zip'
            for destination in (first, second):
                result = subprocess.run([sys.executable, str(SCRIPT), str(destination)],
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            original = first.read_bytes()
            result = subprocess.run([sys.executable, str(SCRIPT), str(first)],
                                    capture_output=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(first.read_bytes(), original)
            with zipfile.ZipFile(first) as archive:
                self.assertEqual(set(archive.namelist()), {
                    PREFIX + name for name in ('scanner.py', 'security_rules.py',
                                               'README.md', 'SHA256SUMS')})
                self.assertIsNone(archive.testzip())
                archive.extractall(root / 'clean')
            app = root / 'clean' / PREFIX
            for line in (app / 'SHA256SUMS').read_text().splitlines():
                expected, filename = line.split('  ', 1)
                self.assertEqual(hashlib.sha256((app / filename).read_bytes()).hexdigest(),
                                 expected)

            source = root / 'fictional'
            source.mkdir()
            clean, review = source / 'clean.py', source / 'review.js'
            clean.write_text('print("fictional")\n', encoding='utf-8')
            review.write_text('panel.innerHTML = label;\n', encoding='utf-8')
            originals = {p.name: p.read_bytes() for p in source.iterdir()}

            def run(*args):
                return subprocess.run(
                    [sys.executable, '-S', str(app / 'scanner.py'), str(source), *args],
                    cwd=app, capture_output=True, timeout=30)

            counts = run('--format', 'counts', '--fail-on', 'medium')
            self.assertEqual(counts.returncode, 1, counts.stderr)
            self.assertEqual(json.loads(counts.stdout), {
                'total': 1, 'counts': {'high': 0, 'medium': 1}, 'incomplete': 0})
            self.assertNotIn(b'review.js', counts.stdout)
            report = run('--format', 'sarif')
            self.assertEqual(report.returncode, 0, report.stderr)
            self.assertEqual(json.loads(report.stdout)['runs'][0]['results'][0]['ruleId'],
                             'WEB-INNERHTML')
            self.assertEqual({p.name: p.read_bytes() for p in source.iterdir()}, originals)
            oversized = source / 'large.py'
            oversized.write_bytes(b'x' * 256001)
            incomplete = run('--format', 'counts', '--fail-on', 'none')
            self.assertEqual(incomplete.returncode, 2, incomplete.stderr)
            self.assertEqual(json.loads(incomplete.stdout)['incomplete'], 1)
            self.assertEqual(oversized.stat().st_size, 256001)
