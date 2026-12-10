"""Exercise SQL decoding, signer verification, and HHI with synthetic data"""

import gzip
import json
import sys
import tempfile
import unittest
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ANALYSIS = Path(__file__).resolve().parents[1] / 'analysis'
sys.path[:0] = [str(ANALYSIS / name) for name in (
    'webpki_matched_independent', 'webpki_chain_granularity',
    'webpki_granularity_confirmation', 'webpki_hierarchy_confirmation',
)]
import inspect_schema as schema
import matched_replication as core
from confirm import read_rows
from measure import intervals
from measure_hierarchy import ConditionalHHI
from verify_chain import verify_record

ISSUER = 'O = Example CA, CN = Example Intermediate'
COLUMNS = ('hostname', 'server', 'ca', 'certs')
VALID_FROM = datetime(2024, 1, 1, tzinfo=timezone.utc)
VALID_TO = datetime(2026, 1, 1, tzinfo=timezone.utc)


def make_certificate(subject, issuer, key, signer, serial, *, is_ca=False):
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(VALID_FROM)
        .not_valid_after(VALID_TO)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .sign(signer, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM).decode('ascii')


def mysql_string(value):
    escaped = value.replace('\\', '\\\\').replace("'", "\\'").replace('\n', '\\n')
    return f"'{escaped}'"


def make_chain(*certificates):
    return json.dumps([{'Cert': certificate} for certificate in certificates])


class MeasurementTests(unittest.TestCase):
    def test_parser_and_verified_spki(self):
        ca = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Example CA'),
            x509.NameAttribute(NameOID.COMMON_NAME, 'Example Intermediate'),
        ])
        site = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test.example')])
        ca_key, leaf_key, wrong_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
        issuer = make_certificate(ca, ca, ca_key, ca_key, 1, is_ca=True)
        reissued = make_certificate(ca, ca, ca_key, ca_key, 2, is_ca=True)
        wrong_issuer = make_certificate(ca, ca, wrong_key, wrong_key, 3, is_ca=True)
        leaf = make_certificate(site, ca, leaf_key, ca_key, 4)

        values = ('test.example', "server's test", ISSUER, make_chain(leaf, issuer))
        columns = ',\n'.join(f'  `{column}` text' for column in COLUMNS)
        row = ','.join(map(mysql_string, values))
        sql = f'CREATE TABLE `results` (\n{columns}\n) ENGINE=InnoDB;\nINSERT INTO `results` VALUES ({row});\n'
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / 'test.zip'
            with zipfile.ZipFile(archive_path, 'w') as archive:
                archive.writestr('crawler.sql.gz', gzip.compress(sql.encode('utf-8')))
            parsed = list(read_rows(archive_path, core, schema, selected=COLUMNS))
        self.assertEqual(parsed, [values])

        salt = b'synthetic test'
        exact, status = verify_record(parsed[0][3], ISSUER, core, salt)
        shared, _ = verify_record(make_chain(leaf, issuer, reissued), ISSUER, core, salt)
        _, wrong_status = verify_record(make_chain(leaf, wrong_issuer), ISSUER, core, salt)
        self.assertEqual(status, 'verified')
        self.assertEqual(exact[0], shared[0])
        self.assertEqual(shared[2], '')
        self.assertEqual(wrong_status, 'no_verified_presented_parent')

    def test_fixed_owner_and_missing_key(self):
        metric = ConditionalHHI()
        for key, count in [('a', 50), ('b', 30), ('c', 20)]:
            for _ in range(count):
                metric.add(('Root', 'Operator'), ('a', key))
        self.assertEqual(metric.result()['conditional_HHI'], [1, .38])
        self.assertEqual(intervals(Counter(a=2, b=1), 4)['HHI'], [5 / 16, 10 / 16])


if __name__ == '__main__':
    unittest.main()
