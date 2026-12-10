"""Count verified presentations of the intermediates in incident 1743943"""

import argparse
import hashlib
import json
import re
import secrets
import sys
import warnings
from collections import Counter
from datetime import timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning

ANALYSIS = Path(__file__).resolve().parents[1] / 'analysis'
sys.path[:0] = [str(ANALYSIS / name) for name in (
    'webpki_matched_independent', 'webpki_chain_granularity',
    'webpki_granularity_confirmation', 'webpki_cross_event',
)]
import inspect_schema as schema
import matched_replication as core
from confirm import archive_name, read_rows
from measure_event import reported_group
from verify_chain import verify_record

COLUMNS = ('ca', 'raw', 'certs')
OLD_ISSUER = ('Amazon', 'Server CA 1B')
INCIDENT_FINGERPRINTS = {
    '4A1FF6BBF481170D3B773CEC1F3A84DE3B5096575CDBF8B08432209318CA0FBD',
    'F55F9FFCB83C73453261601C7E044DB15A0F034B93C05830F28635EF889CF670',
}
HTTP_DATE = re.compile(r'(?im)^date\s*:\s*([^\r\n]+)')


def classify_leaf(presented_chain, response_headers):
    dates = HTTP_DATE.findall(response_headers)
    if not dates:
        return 'observation_time_missing'
    try:
        observed = parsedate_to_datetime(dates[-1].strip())
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=timezone.utc)
        leaf_pem = json.loads(presented_chain)[0]['Cert']
        leaf = x509.load_pem_x509_certificate(leaf_pem.encode())
    except (TypeError, ValueError, KeyError, IndexError, OverflowError):
        return 'observation_or_leaf_unreadable'
    if observed > leaf.not_valid_after_utc:
        return 'leaf_expired'
    if observed < leaf.not_valid_before_utc:
        return 'leaf_not_yet_valid'
    return 'within_printed_leaf_dates'


def scan(path):
    secret = secrets.token_bytes(16)
    counts = Counter()
    rows = read_rows(path, core, schema, selected=COLUMNS)
    for row_number, (raw_issuer, headers, presented_chain) in enumerate(rows, 1):
        counts['rows'] = row_number
        if row_number % 100_000 == 0:
            print(path.name, row_number, 'rows', flush=True)
        issuer = core.issuer_label(raw_issuer)
        if reported_group(core.reported_org(issuer)) != 'amazon':
            continue
        counts['amazon_labeled'] += 1
        if (core.field(issuer, 'CN'), core.field(issuer, 'OU')) != OLD_ISSUER:
            continue
        counts['old_issuer_name'] += 1
        signer, _ = verify_record(presented_chain, issuer, core, secret)
        if signer and signer[2] in INCIDENT_FINGERPRINTS:
            counts['exact_incident_chain'] += 1
            counts[classify_leaf(presented_chain, headers)] += 1

    with path.open('rb') as stream:
        archive_hash = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(sorted({**counts, 'archive_sha256': archive_hash}.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('dates', nargs='+', metavar='YYYY-MM-DD')
    args = parser.parse_args()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', CryptographyDeprecationWarning)
        result = {
            date: scan(args.archive_dir / archive_name(date)) for date in sorted(args.dates)
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    schema.write_json(args.output, result)


if __name__ == '__main__':
    main()
