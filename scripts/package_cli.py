"""Build the deterministic local CLI candidate; no network or installation."""
import argparse
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PREFIX = 'code-security-scanner-0.1.0/'
FILES = {
    'scanner.py': 'scanner.py',
    'security_rules.py': 'security_rules.py',
    'README.md': 'docs/USO_CANDIDATO.md',
}


def build(destination):
    entries = {}
    for name, relative in FILES.items():
        source = ROOT / relative
        if source.resolve(strict=True) != source or not source.is_file():
            raise ValueError('candidate input is not a regular local file')
        entries[name] = source.read_bytes()
    entries['SHA256SUMS'] = ''.join(
        f'{hashlib.sha256(data).hexdigest()}  {name}\n'
        for name, data in sorted(entries.items())).encode('utf-8')

    # The caller uses a trusted private directory; never replace a destination.
    with destination.open('xb') as output:
        try:
            with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_STORED) as archive:
                for name, data in sorted(entries.items()):
                    info = zipfile.ZipInfo(PREFIX + name, (1980, 1, 1, 0, 0, 0))
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    archive.writestr(info, data)
        except BaseException:
            destination.unlink()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    try:
        build(args.destination)
    except (OSError, ValueError):
        parser.exit(2, 'Candidate refused: check input and exclusive output destination.\n')


if __name__ == '__main__':
    main()
