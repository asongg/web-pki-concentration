"""Compare the HTTP Archive issuer-name aggregates in fixed cohorts"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from measure import summarize

HERE = Path(__file__).resolve().parent
PERIODS = ("may", "mar")


def matrix(path, width):
    rows = {}
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            label, raw = line.rstrip("\r\n").split("\t")
            counts = [int(value) for value in raw.split(",")]
            if len(counts) != width or label in rows:
                raise ValueError(f"Unexpected issuer counts in {path.name} at line {line_number}")
            rows[label] = counts
    return rows


def sample(rows, columns, include):
    counts, totals = [], []
    for period in PERIODS:
        indices = [
            index for index, column in enumerate(columns)
            if column["period"] == period and include(column)
        ]
        totals.append(sum(columns[index]["sites"] for index in indices))
        counts.append(Counter({
            label: sum(values[index] for index in indices) for label, values in rows.items()
        }))
    if totals[0] != totals[1]:
        raise ValueError("The selected cohorts have different endpoint sizes")
    return summarize(counts, totals[0])


def _verify_columns(rows, columns, omitted_field, checksum_field):
    for index, column in enumerate(columns):
        values = [counts[index] for counts in rows.values()]
        checksum = sum(ordinal * count for ordinal, count in enumerate(values, 1))
        if sum(values) + column[omitted_field] != column["sites"] or checksum != column[checksum_field]:
            raise ValueError(f"Issuer counts or checksum do not match the manifest for column {index}")


def _desktop_results(folder):
    metadata = json.loads((folder / "provenance.json").read_text(encoding="utf-8"))
    columns = metadata["columns"]
    counts = matrix(folder / "issuer_counts.tsv", len(columns))
    _verify_columns(counts, columns, "omitted_tail", "ordinal_checksum")
    return {
        "cloudflare": sample(counts, columns, lambda column: column["cohort"] == "pre_cloudflare"),
        "pooled": sample(counts, columns, lambda column: True),
    }


def _mobile_results(folder):
    metadata = json.loads((folder / "provenance.json").read_text(encoding="utf-8"))
    columns = metadata["columns"]
    tail_checksums = metadata["holdout_tail_checksums"]
    leading = matrix(folder / "mobile_issuer_counts.tsv", len(columns))
    tail = matrix(folder / "holdout_tail.tsv", len(tail_checksums))
    if leading.keys() & tail.keys():
        raise ValueError("Leading and holdout issuer rows overlap")
    _verify_columns(leading, columns, "omitted_top150", "ordinal_checksum_top150")

    # The tail file covers only the final holdout columns
    tail_offset = len(columns) - len(tail_checksums)
    for index, expected in enumerate(tail_checksums):
        values = [counts[index] for counts in tail.values()]
        checksum = sum(ordinal * count for ordinal, count in enumerate(values, 1))
        if checksum != expected or sum(values) != columns[index + tail_offset]["omitted_top150"]:
            raise ValueError(f"Holdout issuer counts do not match the manifest for column {index}")
    counts = {**leading, **{name: [0] * tail_offset + values for name, values in tail.items()}}

    cohorts = (
        ("HTTP Archive mobile", lambda column: True),
        ("Mobile desktop-disjoint", lambda column: column["membership"] != "desktop_in_original"),
        ("Mobile desktop-unseen", lambda column: column["membership"] == "desktop_unseen"),
    )
    return {
        label: {
            "cloudflare": sample(counts, columns, lambda column: include(column) and column["provider"] == "CF"),
            "pooled": sample(counts, columns, include),
        }
        for label, include in cohorts
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", type=Path, default=HERE.parent / "webpki_normalization_pilot")
    parser.add_argument("--mobile", type=Path, default=HERE.parent / "webpki_replication_pilot")
    parser.add_argument("--output", type=Path, default=HERE / "issuer_name_sensitivity.json")
    args = parser.parse_args()

    sys.path.insert(0, str(HERE.parent / "webpki_matched_independent"))
    from inspect_schema import write_json

    report = {"HTTP Archive desktop": _desktop_results(args.desktop), **_mobile_results(args.mobile)}
    write_json(args.output, report)
    for cohort, result in report.items():
        print(cohort, {label: metrics["changes"] for label, metrics in result.items()})


if __name__ == "__main__":
    main()
