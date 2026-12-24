"""Measure serial local scans with generated source files, not real projects."""
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

SCANNER = Path(__file__).resolve().parents[1] / 'scanner.py'


def main():
    print(sys.version.split()[0])
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        previous = 0
        for count in (100, 1000, 5000):
            for number in range(previous, count):
                (root / f'module_{number:05}.py').write_text(
                    'def example(value):\n    return value + 1\n', encoding='utf-8')
            previous = count
            samples = []
            for iteration in range(12):
                start = time.perf_counter()
                result = subprocess.run(
                    [sys.executable, str(SCANNER), str(root), '--format', 'counts'],
                    capture_output=True, timeout=60, check=True)
                elapsed = (time.perf_counter() - start) * 1000
                if json.loads(result.stdout) != {
                    'total': 0, 'counts': {'high': 0, 'medium': 0}, 'incomplete': 0,
                }:
                    raise ValueError('unexpected synthetic scan')
                if iteration >= 2:
                    samples.append(elapsed)
            print(json.dumps({'files': count, 'samples': len(samples),
                              'median_ms': round(statistics.median(samples), 2),
                              'max_ms': round(max(samples), 2)}))


if __name__ == '__main__':
    main()
