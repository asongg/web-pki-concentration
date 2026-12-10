"""Compare provider-conditioned CA concentration across two historical crawls"""

import argparse
import csv
import functools
import gzip
import hashlib
import io
import json
import re
import secrets
import subprocess
import sys
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from inspect_archive import SQL_MEMBER_NAME, fetch_archive_links
from inspect_schema import CachedRemoteZip, write_json

HERE = Path(__file__).resolve().parent
PERIODS = {
    "2024-05-01": "01-05-2024.zip",
    "2025-03-01": "01-03-2025.zip",
}
BEFORE_DATE, AFTER_DATE = PERIODS
REPORTED_ORGANIZATION = "reported_issuer_organization"
MODES = (
    REPORTED_ORGANIZATION,
    "operator_snapshot",
    "root_snapshot",
    "operator_historical",
    "root_historical",
)
EMPTY = {"", "null", "none", "n/a", "unknown", "-"}
ORGANIZATION_ALIASES = {
    "google trust services llc": "google trust services",
    "digicert, inc.": "digicert inc",
}
BASELINE_COLUMNS = ("hostname", "server", "ca")
# Later analyses override SELECT when they request additional fields
SELECT = BASELINE_COLUMNS
MAX_LINE = 32 * 1024 * 1024
PILOT_BYTES = 8 * 1024 * 1024

# mysqldump escapes quotes and backslashes inside quoted fields
SQL_STRING = rb"'[^'\\]*(?:\\[\s\S][^'\\]*)*'"
SQL_VALUE = rb"(?:" + SQL_STRING + rb"|NULL|[-+]?[0-9]+(?:\.[0-9]+)?|0x[0-9A-Fa-f]+)"
RESULTS_INSERT_PREFIX = re.compile(rb"^INSERT INTO `results`", re.IGNORECASE)
RESULTS_INSERT = re.compile(
    rb"^INSERT INTO `results`(?:\s*\(([^)]*)\))?\s+VALUES\s*", re.IGNORECASE
)
ESCAPED_BYTE = re.compile(rb"\\([\s\S])")
ESCAPES = {
    b"0": b"\x00", b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"Z": b"\x1a"
}


def decode_value(value):
    if value == b"NULL":
        return ""
    if value.startswith(b"'"):
        value = ESCAPED_BYTE.sub(lambda match: ESCAPES.get(match[1], match[1]), value[1:-1])
    return value.decode("utf-8", errors="replace").strip()


def row_pattern(columns, *, selected=None):
    selected = tuple(SELECT if selected is None else selected)
    if any(name not in columns for name in selected):
        raise ValueError("The observed schema is missing a required column")
    if tuple(name for name in columns if name in selected) != selected:
        raise ValueError("Unexpected selected-column order")
    fields = [b"(" + SQL_VALUE + b")" if name in selected else SQL_VALUE for name in columns]
    return re.compile(rb"\(" + rb",\s*".join(fields) + rb"\)")


def iter_rows(stream, columns, *, selected=None):
    """Yield the selected fields from complete mysqldump INSERT lines"""
    columns = tuple(columns)
    pattern = row_pattern(columns, selected=selected)
    for line_number, line in enumerate(stream, 1):
        if len(line) > MAX_LINE:
            raise ValueError(f"SQL line {line_number} exceeds the supported statement size")
        prefix = RESULTS_INSERT.match(line)
        if not prefix:
            if RESULTS_INSERT_PREFIX.match(line):
                raise ValueError(f"Unsupported results INSERT syntax on line {line_number}")
            continue
        if prefix.group(1):
            explicit = tuple(
                item.strip().strip(b"`").decode("utf-8") for item in prefix[1].split(b",")
            )
            if explicit != columns:
                raise ValueError(f"Results column order differs from schema on line {line_number}")
        position = prefix.end()
        while True:
            match = pattern.match(line, position)
            if not match:
                raise ValueError(f"Unsupported field syntax at SQL line {line_number}")
            yield tuple(decode_value(value) for value in match.groups())
            position = match.end()
            if line[position:position + 1] == b",":
                position += 1
                while line[position:position + 1] in (b" ", b"\t"):
                    position += 1
                continue
            if line[position:].strip() != b";":
                raise ValueError(f"Unexpected results INSERT ending on line {line_number}")
            break


def issuer_label(value):
    value = value.strip()
    if value.casefold().startswith("issuer="):
        value = value[len("issuer="):].strip()
    return "" if value.casefold() in EMPTY else sys.intern(value)


def provider_label(server):
    key = server.strip().casefold()
    if key in EMPTY:
        return "unknown"
    if key == "cloudflare":
        return "cloudflare"
    if key == "cloudflare-nginx":
        return "legacy_cloudflare"
    return "other"


def collect(stream, columns, secret, progress=False):
    rows = {}
    stats = Counter()
    raw_counts = Counter()
    for row_number, (hostname, server, ca) in enumerate(
        iter_rows(stream, columns, selected=BASELINE_COLUMNS), 1
    ):
        stats["rows"] = row_number
        if progress and row_number % 100_000 == 0:
            print(f"  Parsed {row_number:,} rows", flush=True)
        issuer = issuer_label(ca)
        provider = provider_label(server)
        stats["provider_" + provider] += 1
        if issuer:
            raw_counts[issuer] += 1
            stats["issuer_present"] += 1
        hostname = hostname.strip().casefold().rstrip(".")
        if hostname in EMPTY:
            stats["missing_hostname"] += 1
            continue
        identity = hashlib.blake2b(hostname.encode("utf-8"), key=secret, digest_size=16).digest()
        if identity in rows:
            rows[identity] = None
            stats["duplicate_rows"] += 1
        else:
            rows[identity] = (provider, issuer)
    stats["unique_host_keys"] = len(rows)
    stats["ambiguous_host_keys"] = sum(row is None for row in rows.values())
    return rows, stats, raw_counts


def published_counts(filename):
    path = HERE / filename.replace(".zip", "_caList.txt")
    counter = Counter()
    for line in path.read_text(encoding="utf-8").splitlines()[1:]:
        match = re.fullmatch(r"(.*?)\s+([0-9,]+)\s*", line)
        if match:
            dn, value = match.groups()
            counter[issuer_label(dn)] += int(value.replace(",", ""))
        elif line.strip().replace(",", "").isdigit():
            counter[""] += int(line.replace(",", ""))
        elif line.strip():
            raise ValueError("Unexpected published aggregate format")
    return counter


def reconcile(raw, published):
    expected = sum(count for dn, count in published.items() if dn)
    observed = sum(raw.values())
    overlap = sum((raw & published).values())
    return {
        "published_named_issuer_count": expected,
        "parsed_named_issuer_count": observed,
        "exact_dn_count_overlap": overlap,
        "overlap_fraction_of_published": overlap / expected if expected else None,
        "overlap_fraction_of_parsed": overlap / observed if observed else None,
    }


def field(dn, name):
    match = re.search(r'(?:^|, )' + re.escape(name) + r' = ("(?:[^"\\]|\\.)*"|[^,]+)', dn)
    return match.group(1).strip('"') if match else None


def load_ccadb():
    records = defaultdict(list)
    with (HERE / "ccadb_matching_records.csv").open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            records[row["Certificate Name"]].append(row)
    return records


def reported_org(dn):
    label = field(dn, "O")
    if not label:
        return None
    label = label.casefold()
    return ORGANIZATION_ALIASES.get(label, label)


def make_mapper():
    records = load_ccadb()

    @functools.lru_cache(maxsize=None)
    def owner(dn, date, mode):
        if mode == REPORTED_ORGANIZATION:
            return reported_org(dn)
        cn = field(dn, "CN")
        if not cn:
            return None
        dot_date = date.replace("-", ".")
        candidates = {
            (row["CA Owner"] if mode.startswith("root") else
             row["Subordinate CA Owner"] or row["CA Owner"]).strip().casefold()
            for row in records.get(cn, [])
            if row["Valid From (GMT)"] and row["Valid To (GMT)"]
            and row["Valid From (GMT)"] <= dot_date <= row["Valid To (GMT)"]
        } - {""}
        # The historical sensitivity attributes transferred certificates to their earlier owner
        if (
            mode.endswith("historical")
            and date < "2025-01-29"
            and cn.startswith("Entrust ")
            and candidates == {"sectigo"}
        ):
            candidates = {"entrust"}
        return next(iter(candidates)) if len(candidates) == 1 else None
    return owner


def aggregate_owner(raw, date, mode, mapper):
    result = Counter()
    for dn, count in raw.items():
        owner = mapper(dn, date, mode)
        if owner:
            result[owner] += count
    return result


def concentration(raw, date, mode, mapper):
    total = sum(raw.values())
    if not total:
        return {"n": 0, "mapped": 0, "coverage": None, "hhi_bounds": None}
    counts = aggregate_owner(raw, date, mode, mapper)
    missing = total - sum(counts.values())
    low = sum((n / total) ** 2 for n in counts.values())
    high = low + (2 * max(counts.values(), default=0) * missing + missing ** 2) / total ** 2
    return {
        "n": total,
        "mapped": total - missing,
        "coverage": 1 - missing / total,
        "hhi_bounds": [low, high],
        "leading_owner_counts": {
            label: count for label, count in counts.most_common(10) if count >= 20
        },
    }


def analyze_pairs(before, after, mapper, include_legacy=False):
    pairs = Counter()
    cohort = {
        group: (Counter(), Counter())
        for group in ("all_paired_issuer", "stable_cloudflare", "stable_other", "stable_pooled")
    }
    flows = {"stable_cloudflare": Counter(), "stable_other": Counter()}

    def group(provider):
        if provider == "legacy_cloudflare":
            return "cloudflare" if include_legacy else "unknown"
        return provider

    for identity in before.keys() & after.keys():
        pairs["common_host_keys"] += 1
        left, right = before[identity], after[identity]
        if left is None or right is None:
            pairs["ambiguous_host_keys_excluded"] += 1
            continue
        pre_provider, pre = left
        post_provider, post = right
        if not pre or not post:
            pairs["missing_issuer_excluded"] += 1
            continue
        pairs["paired_issuer"] += 1
        pre_provider, post_provider = group(pre_provider), group(post_provider)
        pairs[f"{pre_provider}_to_{post_provider}"] += 1
        cohort["all_paired_issuer"][0][pre] += 1
        cohort["all_paired_issuer"][1][post] += 1
        if pre_provider != post_provider or pre_provider == "unknown":
            continue
        stable = "stable_" + pre_provider
        for label in (stable, "stable_pooled"):
            cohort[label][0][pre] += 1
            cohort[label][1][post] += 1
        if reported_org(pre) == "let's encrypt":
            post_org = reported_org(post)
            flows[stable]["pre_LE"] += 1
            flows[stable]["post_GTS"] += post_org == "google trust services"
            flows[stable]["post_LE"] += post_org == "let's encrypt"

    return {
        "pair_counts": dict(pairs),
        "LE_to_GTS_flows": {label: dict(counts) for label, counts in flows.items()},
        "definitions": {mode: _compare_concentration(cohort, mode, mapper) for mode in MODES},
    }


def _compare_concentration(cohorts, mode, mapper):
    comparison = {}
    for label, (pre_counts, post_counts) in cohorts.items():
        before = concentration(pre_counts, BEFORE_DATE, mode, mapper)
        after = concentration(post_counts, AFTER_DATE, mode, mapper)
        assert before["n"] == after["n"]
        change = None
        if before["n"]:
            before_low, before_high = before["hhi_bounds"]
            after_low, after_high = after["hhi_bounds"]
            change = [after_low - before_high, after_high - before_low]
        comparison[label] = {"before": before, "after": after, "change_bounds": change}

    cloudflare = comparison["stable_cloudflare"]
    other = comparison["stable_other"]
    pooled = comparison["stable_pooled"]
    cloudflare_n, pooled_n = cloudflare["before"]["n"], pooled["before"]["n"]
    assert cloudflare_n + other["before"]["n"] == pooled_n
    cloudflare_change, pooled_change = cloudflare["change_bounds"], pooled["change_bounds"]
    comparison["opposite_signs_confirmed"] = bool(
        cloudflare_change and pooled_change and cloudflare_change[0] > 0 and pooled_change[1] < 0
    )
    comparison["stable_cloudflare_weight"] = cloudflare_n / pooled_n if pooled_n else None
    return comparison


def schema_info():
    records = json.loads((HERE / "schema.json").read_text(encoding="utf-8"))
    result = {}
    for record in records:
        name = record["archive"]
        tables = [table for table in record["schema_tables"] if table["table"] == "results"]
        if len(tables) != 1 or name in result:
            raise ValueError(f"Expected one results schema for {name}")
        result[name] = {
            "columns": [column[0] for column in tables[0]["columns"]],
            "gzip_bytes": record["gzip_bytes"],
        }
    if set(result) != set(PERIODS.values()):
        raise ValueError("schema.json does not describe the expected historical snapshots")
    return result


def archive_links():
    links = fetch_archive_links()
    missing = set(PERIODS.values()) - links.keys()
    if missing:
        raise RuntimeError(f"Missing archive links: {', '.join(sorted(missing))}")
    return links


def _snapshot_member(archive, name, schema):
    info = archive.getinfo(SQL_MEMBER_NAME)
    if info.file_size != schema["gzip_bytes"]:
        raise ValueError(f"Unexpected database member size in {name}")
    return info


def local_archive(name, links, schemas):
    folder = HERE / "archives"
    folder.mkdir(exist_ok=True)
    target = folder / name
    partial = folder / (name + ".part")
    if target.exists():
        with zipfile.ZipFile(target) as archive:
            _snapshot_member(archive, name, schemas[name])
        return target

    size_gb = schemas[name]["gzip_bytes"] / 1e9
    print(f"Downloading {name} (resumable; approximately {size_gb:.2f} GB)", flush=True)
    subprocess.run(
        [
            "curl", "--fail", "--location", "--retry", "3", "--retry-delay", "2",
            "--continue-at", "-", "--output", str(partial), links[name],
        ],
        check=True,
    )
    # A partial download becomes reusable only after the expected ZIP member is present
    with zipfile.ZipFile(partial) as archive:
        _snapshot_member(archive, name, schemas[name])
    partial.replace(target)
    return target


def sample_snapshot(name, url, schema, secret):
    with CachedRemoteZip(url) as remote, zipfile.ZipFile(remote) as archive:
        info = _snapshot_member(archive, name, schema)
        with archive.open(info) as inner, gzip.GzipFile(fileobj=inner) as sql:
            prefix = sql.read(PILOT_BYTES)
    # The range can end partway through an INSERT statement
    prefix = prefix[:prefix.rfind(b"\n") + 1]
    result = collect(io.BytesIO(prefix), schema["columns"], secret)
    if not result[1]["rows"]:
        raise ValueError(f"The bounded SQL prefix of {name} contained no complete results rows")
    return result


def full_snapshot(name, source, schema, secret):
    with zipfile.ZipFile(source) as archive:
        info = _snapshot_member(archive, name, schema)
        with archive.open(info) as inner, gzip.GzipFile(fileobj=inner) as sql:
            result = collect(sql, schema["columns"], secret, progress=True)
    if not result[1]["rows"]:
        raise ValueError(f"No results rows read from {name}")
    return result


def run(mode):
    schemas = schema_info()
    secret = secrets.token_bytes(16)
    need_links = mode == "pilot" or any(
        not (HERE / "archives" / name).exists() for name in PERIODS.values()
    )
    links = archive_links() if need_links else {}
    datasets = {}
    quality = {}
    for date, name in PERIODS.items():
        print(f"Processing {name} ({mode})", flush=True)
        if mode == "pilot":
            rows, stats, raw = sample_snapshot(name, links[name], schemas[name], secret)
        else:
            source = local_archive(name, links, schemas)
            rows, stats, raw = full_snapshot(name, source, schemas[name], secret)
        datasets[date] = rows
        quality[date] = {"row_stats": dict(stats)}
        if mode == "full":
            quality[date]["published_CA_reconciliation"] = reconcile(raw, published_counts(name))
        print(
            f"  Rows {stats['rows']:,}; issuer present {stats['issuer_present']:,}; "
            f"exact Cloudflare {stats['provider_cloudflare']:,}",
            flush=True,
        )
    before, after = (datasets[date] for date in PERIODS)
    mapper = make_mapper()
    result = {
        "analysis_level": mode,
        "dates": list(PERIODS),
        "data_quality": quality,
        "strict_server_header": analyze_pairs(before, after, mapper),
        "legacy_header_sensitivity": analyze_pairs(before, after, mapper, include_legacy=True),
    }
    if mode == "full":
        result["source_reconciliation_passed"] = all(
            min(
                reconciliation["overlap_fraction_of_published"] or 0,
                reconciliation["overlap_fraction_of_parsed"] or 0,
            ) >= 0.95
            for reconciliation in (
                entry["published_CA_reconciliation"] for entry in quality.values()
            )
        )
        result["all_four_owner_definitions_confirm_opposite_signs"] = all(
            result["strict_server_header"]["definitions"][definition]["opposite_signs_confirmed"]
            for definition in MODES if definition != REPORTED_ORGANIZATION
        )
    destination = HERE / ("pilot_results.json" if mode == "pilot" else "matched_results.json")
    write_json(destination, result)
    print(f"Aggregate results written to {destination.name}", flush=True)
    for name, values in result["strict_server_header"]["definitions"].items():
        print(name, "Cloudflare", values["stable_cloudflare"]["change_bounds"],
              "pooled", values["stable_pooled"]["change_bounds"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("pilot", "full"), default="pilot")
    args = parser.parse_args()
    started = time.monotonic()
    run(args.mode)
    print(f"Elapsed: {time.monotonic() - started:.1f} seconds", flush=True)


if __name__ == "__main__":
    main()
