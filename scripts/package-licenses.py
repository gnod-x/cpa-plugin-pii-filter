#!/usr/bin/env python3
"""Package the notices that accompany the single-library plugin archives."""

import argparse
import hashlib
from pathlib import Path
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not args.version or any(c not in '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ._-' for c in args.version):
        parser.error('version must contain only ASCII letters, digits, dots, underscores or hyphens')
    root = Path(__file__).resolve().parents[1]
    files = [root / 'LICENSE', root / 'THIRD_PARTY_NOTICES.md']
    files.extend(sorted((root / 'docs/licenses').glob('*.txt')))
    if len(files) < 3 or any(not path.is_file() for path in files):
        parser.error('license sources are missing')
    args.output.mkdir(parents=True, exist_ok=True)
    archive = args.output / f'pii-filter_{args.version}_licenses.zip'
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as bundle:
        for path in files:
            info = zipfile.ZipInfo(path.relative_to(root).as_posix())
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            bundle.writestr(info, path.read_bytes())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix('.zip.sha256').write_text(f'{digest}  {archive.name}\n')
    print(archive)


if __name__ == '__main__':
    main()
