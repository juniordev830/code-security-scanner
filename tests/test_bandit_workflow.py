"""Exercise the exact reusable workflow's inline Bandit wrapper."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from textwrap import dedent
import unittest


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/security.yml"
WRAPPER = dedent(
    WORKFLOW.read_text(encoding="utf-8")
    .split("python - <<'PYTHON'\n", 1)[1]
    .split("          PYTHON\n", 1)[0]
)

# Simulate Bandit's noisy progress stream with a separate Python process.
FAKE_BANDIT = """
import json
import os
from pathlib import Path
import sys
print('Working... (synthetic progress)')
mode = os.environ['BANDIT_TEST_MODE']
report = {'results': [], 'errors': []}
if mode == 'finding':
    report['results'].append({'test_id': 'B999', 'test_name': 'synthetic',
        'filename': './example.py', 'line_number': 1, 'issue_severity': 'HIGH',
        'issue_confidence': 'MEDIUM', 'more_info': 'https://example.invalid',
        'code': 'PRIVATE_EXCERPT', 'issue_text': 'PRIVATE_MESSAGE'})
elif mode == 'error':
    report['errors'].append({'filename': './example.py', 'reason': 'PRIVATE_MESSAGE'})
elif mode == 'wrong-shape':
    report = {'results': []}
elif mode == 'wrong-item':
    report['errors'].append('PRIVATE_MESSAGE')
if '-o' in sys.argv:
    target = Path(sys.argv[sys.argv.index('-o') + 1])
    assert not target.resolve().is_relative_to(Path.cwd())
    Path('output-path.txt').write_text(str(target))
    if mode != 'missing':
        target.write_text('{' if mode == 'truncated' else
                          json.dumps(report), encoding='utf-8')
else:
    print(json.dumps(report))
sys.exit(1 if mode == 'finding' else 3 if mode == 'tool-failure' else 0)
"""


class BanditWorkflowTests(unittest.TestCase):
    def run_wrapper(self, mode):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / 'scan'
            root.mkdir()
            module_dir = Path(folder) / 'tools'
            module_dir.mkdir()
            (module_dir / 'bandit.py').write_text(FAKE_BANDIT, encoding='utf-8')
            env = dict(os.environ, PYTHONPATH=str(module_dir),
                       BANDIT_TEST_MODE=mode, RUNNER_TEMP=folder)
            result = subprocess.run([sys.executable, '-c', WRAPPER],
                                    cwd=root, env=env, capture_output=True, text=True)
            artifact = root / 'security-reports/bandit.json'
            if (root / 'output-path.txt').exists():
                temp_report = Path((root / 'output-path.txt').read_text())
                self.assertFalse(temp_report.exists())
                self.assertFalse(temp_report.parent.exists())
            return result, artifact.read_text() if artifact.exists() else None

    def test_progress_does_not_corrupt_report(self):
        result, artifact = self.run_wrapper('clean')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(artifact)['findings'], [])
        self.assertNotIn('Working...', artifact)

    def test_high_finding_preserves_gate_and_redacts(self):
        result, artifact = self.run_wrapper('finding')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(artifact)['findings'][0]['test_id'], 'B999')
        self.assertNotIn('PRIVATE_', artifact + result.stdout + result.stderr)

    def test_analysis_error_fails_even_when_tool_exit_is_zero(self):
        result, artifact = self.run_wrapper('error')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(artifact)['errors'],
                         [{'filename': './example.py', 'message': 'analysis failed'}])
        self.assertNotIn('PRIVATE_', artifact + result.stdout + result.stderr)

    def test_missing_truncated_and_invalid_shape_fail_closed(self):
        for mode in ('missing', 'truncated', 'wrong-shape', 'wrong-item'):
            with self.subTest(mode=mode):
                result, artifact = self.run_wrapper(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertIsNone(artifact)
                self.assertNotIn('PRIVATE_', result.stdout + result.stderr)

    def test_other_tool_failure_preserved(self):
        result, artifact = self.run_wrapper('tool-failure')
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIsNotNone(artifact)


if __name__ == "__main__":
    unittest.main()
