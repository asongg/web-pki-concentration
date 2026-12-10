"""Compare concentration by CA owner, issuing key, and presented certificate"""

import argparse
import gzip
import hashlib
import json
import secrets
import sys
import warnings
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from cryptography.utils import CryptographyDeprecationWarning

from verify_chain import verify_record

HERE = Path(__file__).resolve().parent
STABLE_GROUPS = ("cloudflare", "other")
KEY_FIELDS = {"issuer_key": 0, "issuer_certificate": 1, "terminal_presented_key": 3}
SELECTED_COLUMNS = ("hostname", "server", "ca", "certs")
EXPECTED_ROWS = (419_751, 830_695)
EXPECTED_COHORTS = {"cloudflare": 66_530, "other": 109_059}


def intervals(counts, n):
    known = sorted((count for count in counts.values() if count > 0), reverse=True)
    unresolved = n - sum(known)
    if n <= 0 or unresolved < 0:
        raise ValueError("Resolved counts must fit a nonempty cohort")

    largest = known[0] if known else 0
    top_three = sum(known[:3])
    known_hhi = sum(count * count for count in known) / n**2
    # Assigning all unresolved sites to the largest known group maximizes HHI
    extra_hhi = (2 * largest * unresolved + unresolved**2) / n**2
    return {
        "HHI": [known_hhi, known_hhi + extra_hhi],
        "largest_share": [largest / n, (largest + unresolved) / n],
        "top3_share": [top_three / n, (top_three + unresolved) / n],
    }


def summarize(pair, n):
    before_counts, after_counts = pair
    before = intervals(before_counts, n)
    after = intervals(after_counts, n)
    return {
        "n": n,
        "known": [sum(before_counts.values()), sum(after_counts.values())],
        "endpoint_metrics": [before, after],
        "changes": {
            metric: [after[metric][0] - bounds[1], after[metric][1] - bounds[0]]
            for metric, bounds in before.items()
        },
    }


def undo_effect(pair, n, transfers):
    before, after = pair
    reassigned = after.copy()
    for (previous, current), count in transfers.items():
        reassigned[previous] += count
        reassigned[current] -= count
    if any(count < 0 for count in reassigned.values()) or reassigned.total() != after.total():
        raise ValueError("Transfers do not fit the endpoint counts")

    unresolved = n - after.total()
    base = sum(count**2 for count in after.values()) - sum(count**2 for count in reassigned.values())
    # The same unresolved assignments apply to both observed and reassigned counts
    count_deltas = [0] + [after[key] - reassigned[key] for key in after.keys() | reassigned.keys()]
    contribution = [
        (base + 2 * unresolved * extreme(count_deltas)) / n**2 for extreme in (min, max)
    ]
    before_low, before_high = intervals(before, n)["HHI"]
    after_low, after_high = intervals(reassigned, n)["HHI"]
    return {
        "verified_transfers": transfers.total(),
        "endpoint_HHI_contribution": contribution,
        "reassigned_change": [after_low - before_high, after_high - before_low],
    }


def read_snapshot(path, schema, core, *, selected):
    with zipfile.ZipFile(path) as archive:
        member = archive.getinfo(core.SQL_MEMBER_NAME)
        if member.file_size != schema["gzip_bytes"]:
            raise ValueError(f"Unexpected database member size in {path.name}")
        with archive.open(member) as compressed, gzip.GzipFile(fileobj=compressed) as sql:
            yield from core.iter_rows(sql, schema["columns"], selected=selected)


def _site_id(host, core, secret):
    host = host.strip().casefold().rstrip(".")
    if host in core.EMPTY:
        return None
    return hashlib.blake2b(host.encode(), key=secret, digest_size=16).digest()


def _index_baseline(rows, core, secret):
    baseline = {}
    row_number = 0
    for row_number, (host, server, raw_issuer, pem) in enumerate(rows, 1):
        if row_number % 100_000 == 0:
            print("May parsed", row_number, flush=True)
        group = core.provider_label(server)
        issuer = core.issuer_label(raw_issuer)
        if group not in STABLE_GROUPS or not issuer:
            continue
        site_id = _site_id(host, core, secret)
        if site_id is None:
            continue
        if site_id in baseline:
            raise ValueError("Duplicate eligible hostname in the baseline")
        chain, status = verify_record(pem, issuer, core, secret)
        baseline[site_id] = (group, issuer, chain, status)
    return baseline, row_number


def _transition(before, after, identity):
    if not before or not after:
        return f"unknown_{identity}"
    if before == after:
        return f"same_{identity}"
    return f"{identity}_changed"


def _measure_pairs(baseline, rows, core, secret, modes, exact_owner, mapping_status):
    dates = tuple(core.PERIODS)
    name_owner = core.make_mapper()
    counts = {group: defaultdict(lambda: [Counter(), Counter()]) for group in STABLE_GROUPS}
    quality = {group: [Counter(), Counter()] for group in STABLE_GROUPS}
    coverage = {group: defaultdict(Counter) for group in STABLE_GROUPS}
    transitions = {group: Counter() for group in STABLE_GROUPS}
    transfer_status = Counter()
    transfer_keys = Counter()
    transfer_certificates = Counter()
    totals = Counter()
    seen = set()
    row_number = 0

    for row_number, (host, server, raw_issuer, pem) in enumerate(rows, 1):
        if row_number % 100_000 == 0:
            print("March parsed", row_number, flush=True)
        site_id = _site_id(host, core, secret)
        prior = baseline.get(site_id)
        if prior is None:
            continue
        if site_id in seen:
            raise ValueError("Duplicate endpoint hostname in the matched population")
        seen.add(site_id)

        group, before_issuer, before_chain, before_status = prior
        after_issuer = core.issuer_label(raw_issuer)
        # Require the same recognized server-header category at both endpoints
        if not after_issuer or core.provider_label(server) != group:
            continue

        after_chain, after_status = verify_record(pem, after_issuer, core, secret)
        totals[group] += 1
        quality[group][0][before_status] += 1
        quality[group][1][after_status] += 1
        endpoints = ((before_issuer, before_chain), (after_issuer, after_chain))

        for endpoint, ((issuer, chain), date) in enumerate(zip(endpoints, dates)):
            if chain:
                for metric, index in KEY_FIELDS.items():
                    if chain[index]:
                        counts[group][metric][endpoint][chain[index]] += 1
                if chain[4] is not None:
                    coverage[group][f"terminal_link_count_{endpoint}"][str(chain[4])] += 1
            for mode in modes:
                by_name = name_owner(issuer, date, mode)
                by_fingerprint = exact_owner(chain[2], issuer, date, mode) if chain and chain[2] else ""
                if by_name:
                    counts[group][f"name_{mode}"][endpoint][by_name] += 1
                if by_fingerprint:
                    counts[group][f"exact_{mode}"][endpoint][by_fingerprint] += 1
                coverage[group][f"{mode}_{endpoint}"][mapping_status(by_name, by_fingerprint)] += 1

        owner_change = _transition(
            name_owner(before_issuer, dates[0], "operator_snapshot"),
            name_owner(after_issuer, dates[1], "operator_snapshot"),
            "owner",
        )
        key_change = _transition(
            before_chain[0] if before_chain else None,
            after_chain[0] if after_chain else None,
            "key",
        )
        transitions[group][owner_change, key_change] += 1
        if (
            group == "cloudflare"
            and core.reported_org(before_issuer) == "let's encrypt"
            and core.reported_org(after_issuer) == "google trust services"
        ):
            transfer_status[key_change] += 1
            if before_chain and after_chain:
                transfer_keys[before_chain[0], after_chain[0]] += 1
                if before_chain[1] and after_chain[1]:
                    transfer_certificates[before_chain[1], after_chain[1]] += 1

    if row_number != EXPECTED_ROWS[1] or dict(totals) != EXPECTED_COHORTS:
        raise ValueError("Endpoint rows or matched cohort sizes differ from the frozen analysis")
    if transfer_status.total() != 21_877:
        raise ValueError("Matched issuer transitions differ from the frozen analysis")
    return {
        "counts": counts,
        "totals": totals,
        "quality": quality,
        "coverage": coverage,
        "transitions": transitions,
        "transfer_status": transfer_status,
        "transfer_keys": transfer_keys,
        "transfer_certificates": transfer_certificates,
    }


def _check_owner_reference(metrics, reference, group, modes):
    for mode in modes:
        original = reference[mode][f"stable_{group}"]
        measured = metrics[f"name_{mode}"]
        for i, date in enumerate(("before", "after")):
            counts_agree = measured["known"][i] == original[date]["mapped"]
            bounds_agree = all(
                abs(actual - expected) < 1e-12 for actual, expected in zip(
                    measured["endpoint_metrics"][i]["HHI"], original[date]["hhi_bounds"]
                )
            )
            if not (counts_agree and bounds_agree):
                raise ValueError(f"Owner reference differs for {group}, {mode}, {date}")


def _group_results(pairs, modes, reference):
    counts, totals = pairs["counts"], pairs["totals"]
    owner_measures = [f"{kind}_{mode}" for kind in ("name", "exact") for mode in modes]
    measures = [*KEY_FIELDS, *owner_measures]
    groups = {}
    for group in (*STABLE_GROUPS, "pooled"):
        if group == "pooled":
            n = totals.total()
            vectors = {
                name: [counts["cloudflare"][name][i] + counts["other"][name][i] for i in range(2)]
                for name in measures
            }
        else:
            n = totals[group]
            vectors = {name: counts[group][name] for name in measures}

        metrics = {name: summarize(vector, n) for name, vector in vectors.items()}
        _check_owner_reference(metrics, reference, group, modes)
        if group in ("cloudflare", "pooled"):
            metrics["issuer_key_observed_transfer_attribution"] = undo_effect(
                vectors["issuer_key"], n, pairs["transfer_keys"]
            )
            metrics["issuer_certificate_observed_transfer_attribution"] = undo_effect(
                vectors["issuer_certificate"], n, pairs["transfer_certificates"]
            )
        groups[group] = metrics
        print(
            group, "key", metrics["issuer_key"]["changes"],
            "owner", metrics["name_operator_snapshot"]["changes"],
            "cert", metrics["issuer_certificate"]["changes"], flush=True,
        )
    return groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=HERE.parent / "webpki_matched_independent")
    parser.add_argument("--archive-dir", type=Path, help="Directory containing the two frozen ZIPs")
    parser.add_argument("--output", type=Path, default=HERE / "results.json")
    args = parser.parse_args()
    source = args.source.resolve()
    archive_dir = args.archive_dir or source / "archives"
    reference_path = source / "matched_results.json"
    if not reference_path.is_file():
        parser.error(f"Run matched_replication.py --mode full first to create {reference_path}")

    sys.path[:0] = [str(source), str(HERE.parent / "webpki_granularity_confirmation")]
    import matched_replication as core
    from confirm import exact_mapper, mapping_status

    warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
    warnings.filterwarnings("ignore", message="Attribute's length must be.*", category=UserWarning)
    secret = secrets.token_bytes(16)
    schemas = core.schema_info()
    before_name, after_name = core.PERIODS.values()
    modes = [mode for mode in core.MODES if mode != core.REPORTED_ORGANIZATION]
    exact_owner = exact_mapper(source, core)

    before_rows = read_snapshot(
        archive_dir / before_name, schemas[before_name], core, selected=SELECTED_COLUMNS
    )
    baseline, row_number = _index_baseline(before_rows, core, secret)
    if row_number != EXPECTED_ROWS[0]:
        raise ValueError("Baseline row count differs from the frozen analysis")
    print("Baseline eligible", len(baseline), flush=True)

    after_rows = read_snapshot(
        archive_dir / after_name, schemas[after_name], core, selected=SELECTED_COLUMNS
    )
    pairs = _measure_pairs(baseline, after_rows, core, secret, modes, exact_owner, mapping_status)
    reference = json.loads(reference_path.read_text(encoding="utf-8"))["strict_server_header"]["definitions"]
    groups = _group_results(pairs, modes, reference)
    pooled = groups["pooled"]
    primary_pass = pooled["issuer_key"]["changes"]["HHI"][0] > 0 and all(
        pooled[f"name_{mode}"]["changes"]["HHI"][1] < 0 for mode in modes
    )
    result = {
        "n": dict(pairs["totals"]),
        "quality": {
            group: [dict(endpoint) for endpoint in endpoints]
            for group, endpoints in pairs["quality"].items()
        },
        "mapping_checks": {
            group: {name: dict(counter) for name, counter in checks.items()}
            for group, checks in pairs["coverage"].items()
        },
        "paired_owner_key_changes": {
            group: [
                {"owner": owner, "key": key, "n": n} for (owner, key), n in sorted(counter.items())
            ]
            for group, counter in pairs["transitions"].items()
        },
        "observed_cf_LE_to_GTS_key_status": dict(pairs["transfer_status"]),
        "groups": groups,
        "primary_pass": primary_pass,
    }
    core.write_json(args.output, result)
    print("Primary pass", primary_pass, flush=True)


if __name__ == "__main__":
    main()
