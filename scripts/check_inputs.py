"""Verify historical archive hashes against the study manifests"""

import argparse
import hashlib
import json
import zipfile
from pathlib import Path
from typing import NamedTuple

ANALYSIS = Path(__file__).resolve().parents[1] / 'analysis'
PROVENANCE = (
    'webpki_granularity_confirmation/provenance.json',
    'webpki_cross_event/provenance.json',
    'webpki_hierarchy_confirmation/provenance.json',
)
SQL_MEMBER = 'crawler.sql.gz'


class ArchiveIdentity(NamedTuple):
    filename: str
    sha256: str
    member_crc32: str | None = None


def load_manifest():
    archives = {}
    for source in PROVENANCE:
        records = json.loads((ANALYSIS / source).read_text(encoding='utf-8'))
        for date, record in records['archives'].items():
            identity = ArchiveIdentity(record['name'], record['sha256'], record['member_crc32'])
            if date in archives and archives[date] != identity:
                raise ValueError(f'Conflicting archive metadata for {date} in {source}')
            archives[date] = identity

    retirement = json.loads((ANALYSIS / 'amazon_retirement.json').read_text(encoding='utf-8'))
    for date, record in retirement.items():
        year, month, day = date.split('-')
        identity = ArchiveIdentity(f'{day}-{month}-{year}.zip', record['archive_sha256'])
        if date in archives:
            previous = archives[date]
            if (previous.filename, previous.sha256) != (identity.filename, identity.sha256):
                raise ValueError(f'Conflicting retirement archive metadata for {date}')
        else:
            archives[date] = identity
    return archives


def verify_archive(path, identity):
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if digest != identity.sha256:
        raise ValueError(f'{path.name}: unexpected SHA-256 {digest}')

    if identity.member_crc32 is not None:
        with zipfile.ZipFile(path) as archive:
            crc = archive.getinfo(SQL_MEMBER).CRC
        if f'{crc:08x}' != identity.member_crc32:
            raise ValueError(f'{path.name}: unexpected SQL member CRC')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive_dir', type=Path)
    parser.add_argument('dates', nargs='*', metavar='YYYY-MM-DD')
    args = parser.parse_args()
    try:
        archives = load_manifest()
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f'Cannot load archive manifests: {error}') from error

    dates = args.dates or sorted(archives)
    missing_dates = [date for date in dates if date not in archives]
    if missing_dates:
        parser.error(f'no archive metadata for {", ".join(missing_dates)}')

    for date in dates:
        identity = archives[date]
        try:
            verify_archive(args.archive_dir / identity.filename, identity)
        except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
            raise SystemExit(str(error)) from error
        print(f'{identity.filename}: verified')


if __name__ == '__main__':
    main()
