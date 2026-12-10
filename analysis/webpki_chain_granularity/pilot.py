"""Check issuing-key coverage on a bounded sample of each frozen archive"""

import argparse
import secrets
import sys
import warnings
from collections import Counter
from contextlib import closing
from pathlib import Path

from cryptography.utils import CryptographyDeprecationWarning

from measure import STABLE_GROUPS, read_snapshot
from verify_chain import verify_record

HERE = Path(__file__).resolve().parent
SELECTED_COLUMNS = ("server", "ca", "certs")
SAMPLE_SIZE = 2_000


def check_coverage(rows, core, secret):
    counts = Counter()
    eligible = 0
    for server, reported_issuer, pem in rows:
        issuer = core.issuer_label(reported_issuer)
        if not issuer or core.provider_label(server) not in STABLE_GROUPS:
            continue
        chain, status = verify_record(pem, issuer, core, secret)
        eligible += 1
        counts[status] += 1
        if chain:
            counts["unique_presented_parent_certificate"] += bool(chain[1])
            counts["unique_terminal_presented_key"] += bool(chain[3])
        if eligible == SAMPLE_SIZE:
            break
    return {"eligible": eligible, "counts": dict(counts)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=HERE.parent / "webpki_matched_independent")
    parser.add_argument("--archive-dir", type=Path)
    parser.add_argument("--output", type=Path, default=HERE / "pilot_coverage.json")
    args = parser.parse_args()

    source = args.source.resolve()
    sys.path.insert(0, str(source))
    import matched_replication as core

    warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
    warnings.filterwarnings("ignore", message="Attribute's length must be.*", category=UserWarning)
    archive_dir = args.archive_dir or source / "archives"
    secret = secrets.token_bytes(16)
    schemas = core.schema_info()
    report = {}
    for name in core.PERIODS.values():
        archive_rows = read_snapshot(
            archive_dir / name, schemas[name], core, selected=SELECTED_COLUMNS
        )
        with closing(archive_rows) as rows:
            report[name] = check_coverage(rows, core, secret)
        print(name, report[name], flush=True)
    core.write_json(args.output, report)


if __name__ == "__main__":
    main()
