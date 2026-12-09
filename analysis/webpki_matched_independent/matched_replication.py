"""Offline independent replication of historical provider-conditioned CA concentration.

The public SQL dumps are read as data, never executed. Only hostname (converted
to an ephemeral keyed digest), Server header, and reported issuer are used.
No website-level records, raw headers, or digest lists are written to disk.
"""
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
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from inspect_archive import ArchiveLinks, INDEX
from inspect_schema import CachedRemoteZip

HERE = Path(__file__).resolve().parent
PERIODS = {
    "2024-05-01": "01-05-2024.zip",
    "2025-03-01": "01-03-2025.zip",
}
MODES = ("reported_issuer_organization", "operator_snapshot", "root_snapshot",
         "operator_historical", "root_historical")
EMPTY = {"", "null", "none", "n/a", "unknown", "-"}
SELECT = ("hostname", "server", "ca")
MAX_LINE = 32 * 1024 * 1024
PILOT_BYTES = 8 * 1024 * 1024

# mysqldump uses backslash-escaped single quoted text and NULL/integer tokens.
# The regex walks fields in C and captures only the three required columns.
VALUE = rb"(?:'(?:[^'\\]*(?:\\[\s\S][^'\\]*)*)'|NULL|[-+]?[0-9]+(?:\.[0-9]+)?|0x[0-9A-Fa-f]+)"
INSERT = re.compile(rb"^INSERT INTO `results`(?:\s*\(([^)]*)\))?\s+VALUES\s*", re.I)
ESCAPES = {b"0": b"\x00", b"n": b"\n", b"r": b"\r", b"t": b"\t",
           b"b": b"\b", b"Z": b"\x1a"}


def decode_value(value):
    if value == b"NULL":
        return ""
    if value.startswith(b"'"):
        value = re.sub(rb"\\([\s\S])", lambda m: ESCAPES.get(m.group(1), m.group(1)), value[1:-1])
    return value.decode("utf-8", errors="replace").strip()


def row_pattern(columns):
    if any(field not in columns for field in SELECT):
        raise ValueError("The observed schema is missing a required column")
    if [field for field in columns if field in SELECT] != list(SELECT):
        raise ValueError("Unexpected selected-column order")
    fields = [b"(" + VALUE + b")" if field in SELECT else VALUE for field in columns]
    return re.compile(rb"\(" + rb",\s*".join(fields) + rb"\)")


def iter_rows(stream, columns):
    """Yield only the selected fields from complete mysqldump INSERT lines."""
    pattern = row_pattern(columns)
    for line_number, line in enumerate(stream, 1):
        if len(line) > MAX_LINE:
            raise ValueError(f"SQL line {line_number} exceeds the supported statement size")
        prefix = INSERT.match(line)
        if not prefix:
            if line.startswith(b"INSERT INTO `results`"):
                raise ValueError(f"Unsupported results INSERT syntax on line {line_number}")
            continue
        if prefix.group(1):
            explicit = [item.strip().strip(b"`").decode("utf-8") for item in prefix.group(1).split(b",")]
            if explicit != columns:
                raise ValueError(f"Results column order differs from schema on line {line_number}")
        position = prefix.end()
        while True:
            match = pattern.match(line, position)
            if not match:
                raise ValueError(f"Unsupported field syntax at SQL line {line_number}; no row values printed")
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
    for hostname, server, ca in iter_rows(stream, columns):
        stats["rows"] += 1
        issuer = issuer_label(ca)
        provider = provider_label(server)
        stats["provider_" + provider] += 1
        if issuer:
            raw_counts[issuer] += 1
            stats["issuer_present"] += 1
        hostname = hostname.strip().casefold().rstrip(".")
        if hostname.casefold() in EMPTY:
            stats["missing_hostname"] += 1
            continue
        identity = hashlib.blake2b(hostname.encode("utf-8"), key=secret, digest_size=16).digest()
        if identity in rows:
            rows[identity] = None
            stats["duplicate_rows"] += 1
        else:
            rows[identity] = (provider, issuer)
        if progress and stats["rows"] % 100_000 == 0:
            print(f"  Parsed {stats['rows']:,} rows", flush=True)
    stats["unique_host_keys"] = len(rows)
    stats["ambiguous_host_keys"] = sum(row is None for row in rows.values())
    return rows, stats, raw_counts


def published_counts(filename):
    file = HERE / filename.replace(".zip", "_caList.txt")
    counter = Counter()
    for line in file.read_text().splitlines()[1:]:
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
    return {"published_named_issuer_count": expected, "parsed_named_issuer_count": observed,
            "exact_dn_count_overlap": overlap,
            "overlap_fraction_of_published": overlap / expected if expected else None,
            "overlap_fraction_of_parsed": overlap / observed if observed else None}


def field(dn, name):
    match = re.search(r'(?:^|, )' + name + r' = ("(?:[^"\\]|\\.)*"|[^,]+)', dn)
    return match.group(1).strip('"') if match else None


def load_ccadb():
    records = defaultdict(list)
    with (HERE / "ccadb_matching_records.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            records[row["Certificate Name"]].append(row)
    return records


def reported_org(dn):
    label = field(dn, "O")
    if not label:
        return None
    label = label.casefold()
    return {"google trust services llc": "google trust services",
            "digicert, inc.": "digicert inc"}.get(label, label)


def make_mapper():
    records = load_ccadb()

    @functools.lru_cache(maxsize=None)
    def owner(dn, date, mode):
        if mode == "reported_issuer_organization":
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
        if (mode.endswith("historical") and date < "2025-01-29"
                and cn.startswith("Entrust ") and candidates == {"sectigo"}):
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
    return {"n": total, "mapped": total - missing, "coverage": 1 - missing / total,
            "hhi_bounds": [low, high],
            "leading_owner_counts": {label: count for label, count in counts.most_common(10) if count >= 20}}


def analyze_pairs(before, after, mapper, include_legacy=False):
    pairs = Counter()
    cohort = {group: (Counter(), Counter()) for group in
              ("all_paired_issuer", "stable_cloudflare", "stable_other", "stable_pooled")}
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
            flows[stable]["pre_LE"] += 1
            flows[stable]["post_GTS"] += reported_org(post) == "google trust services"
            flows[stable]["post_LE"] += reported_org(post) == "let's encrypt"

    result = {"pair_counts": dict(pairs),
              "LE_to_GTS_flows": {label: dict(counts) for label, counts in flows.items()},
              "definitions": {}}
    for mode in MODES:
        definition = {}
        for label, (pre_counts, post_counts) in cohort.items():
            a = concentration(pre_counts, "2024-05-01", mode, mapper)
            b = concentration(post_counts, "2025-03-01", mode, mapper)
            assert a["n"] == b["n"]
            delta = None
            if a["n"]:
                delta = [b["hhi_bounds"][0] - a["hhi_bounds"][1],
                         b["hhi_bounds"][1] - a["hhi_bounds"][0]]
            definition[label] = {"before": a, "after": b, "change_bounds": delta}
        cf, other, pooled = (definition[label] for label in ("stable_cloudflare", "stable_other", "stable_pooled"))
        assert cf["before"]["n"] + other["before"]["n"] == pooled["before"]["n"]
        definition["opposite_signs_confirmed"] = bool(
            cf["change_bounds"] and pooled["change_bounds"]
            and cf["change_bounds"][0] > 0 and pooled["change_bounds"][1] < 0)
        definition["stable_cloudflare_weight"] = (
            cf["before"]["n"] / pooled["before"]["n"] if pooled["before"]["n"] else None)
        result["definitions"][mode] = definition
    return result


def schema_info():
    records = json.loads((HERE / "schema.json").read_text())
    result = {}
    for record in records:
        table = next(table for table in record["schema_tables"] if table["table"] == "results")
        result[record["archive"]] = {
            "columns": [column[0] for column in table["columns"]],
            "gzip_bytes": record["gzip_bytes"],
        }
    assert set(result) == set(PERIODS.values())
    return result


def archive_links():
    parser = ArchiveLinks()
    with urllib.request.urlopen(INDEX, timeout=30) as source:
        parser.feed(source.read().decode("utf-8", errors="replace"))
    if set(parser.links) != set(PERIODS.values()):
        raise RuntimeError("One or more historical archive links are missing")
    return parser.links


def local_archive(name, links, schemas):
    folder = HERE / "archives"
    folder.mkdir(exist_ok=True)
    target = folder / name
    partial = folder / (name + ".part")
    if not target.exists():
        print(f"Downloading {name} (resumable; approximately {schemas[name]['gzip_bytes']/1e9:.2f} GB)", flush=True)
        subprocess.run([
            "curl", "--fail", "--location", "--retry", "3", "--retry-delay", "2",
            "--continue-at", "-", "--output", str(partial), links[name]
        ], check=True)
        # Verify the expected ZIP directory and member before committing the file.
        with zipfile.ZipFile(partial) as archive:
            info = archive.getinfo("crawler.sql.gz")
            if info.file_size != schemas[name]["gzip_bytes"]:
                raise ValueError(f"Unexpected database member size in {name}")
        partial.rename(target)
    with zipfile.ZipFile(target) as archive:
        info = archive.getinfo("crawler.sql.gz")
        if info.file_size != schemas[name]["gzip_bytes"]:
            raise ValueError(f"Unexpected database member size in {name}")
    return target


def sample_snapshot(name, url, schema, secret):
    with CachedRemoteZip(url) as remote, zipfile.ZipFile(remote) as archive:
        info = archive.getinfo("crawler.sql.gz")
        if info.file_size != schema["gzip_bytes"]:
            raise ValueError(f"Unexpected database member size in {name}")
        with archive.open(info) as inner, gzip.GzipFile(fileobj=inner) as sql:
            prefix = sql.read(PILOT_BYTES)
    prefix = prefix[:prefix.rfind(b"\n") + 1]
    result = collect(io.BytesIO(prefix), schema["columns"], secret)
    if not result[1]["rows"]:
        raise ValueError(f"The bounded SQL prefix of {name} contained no complete results rows")
    return result


def full_snapshot(name, source, schema, secret):
    with zipfile.ZipFile(source) as archive:
        info = archive.getinfo("crawler.sql.gz")
        with archive.open(info) as inner, gzip.GzipFile(fileobj=inner) as sql:
            result = collect(sql, schema["columns"], secret, progress=True)
    if not result[1]["rows"]:
        raise ValueError(f"No results rows read from {name}")
    return result


def run(mode):
    schemas = schema_info()
    secret = secrets.token_bytes(16)
    # A previously downloaded full pair can be reanalyzed offline.
    need_links = mode == "pilot" or any(not (HERE / "archives" / name).exists() for name in PERIODS.values())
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
        print(f"  Rows {stats['rows']:,}; issuer present {stats['issuer_present']:,}; "
              f"exact Cloudflare {stats['provider_cloudflare']:,}", flush=True)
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
            min(entry["published_CA_reconciliation"]["overlap_fraction_of_published"] or 0,
                entry["published_CA_reconciliation"]["overlap_fraction_of_parsed"] or 0) >= 0.95
            for entry in quality.values())
        result["all_four_owner_definitions_confirm_opposite_signs"] = all(
            result["strict_server_header"]["definitions"][definition]["opposite_signs_confirmed"]
            for definition in MODES if definition != "reported_issuer_organization")
    destination = HERE / ("pilot_results.json" if mode == "pilot" else "matched_results.json")
    temporary = destination.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(result, indent=2) + "\n")
    temporary.replace(destination)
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
