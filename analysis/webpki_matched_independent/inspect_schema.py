"""Inspect the SQL schema from a bounded prefix of each historical archive"""

import gzip
import json
import re
import time
import zipfile
from pathlib import Path
from tempfile import NamedTemporaryFile

from inspect_archive import DATES, SQL_MEMBER_NAME, RemoteZipFile, fetch_archive_links

HERE = Path(__file__).resolve().parent
PREFETCH_BYTES = 1024 * 1024
SCHEMA_PREFIX_BYTES = 2 * 1024 * 1024
TABLE_PATTERN = re.compile(
    r"CREATE TABLE\s+`([^`]+)`\s*\((.*?)\)\s*(?:ENGINE|DEFAULT CHARSET)",
    re.DOTALL | re.IGNORECASE,
)
COLUMN_PATTERN = re.compile(r"^\s*`([^`]+)`\s+([^,\n]+)", re.MULTILINE)
INSERT_TABLE_PATTERN = re.compile(r"^INSERT INTO\s+`([^`]+)`", re.MULTILINE)


class CachedRemoteZip(RemoteZipFile):
    def __init__(self, url):
        super().__init__(url)
        self._cache_start = 0
        self._cache = b""

    def _read_range(self, start, size):
        offset = start - self._cache_start
        if 0 <= offset and offset + size <= len(self._cache):
            return self._cache[offset:offset + size]

        prefetch_size = min(self.length - start, max(size, PREFETCH_BYTES))
        data = super()._read_range(start, prefetch_size)
        self._cache_start = start
        self._cache = data
        return data[:size]


def summarize_schema(prefix):
    tables = [
        {"table": name, "columns": COLUMN_PATTERN.findall(body)}
        for name, body in TABLE_PATTERN.findall(prefix)
    ]
    inserts = sorted(set(INSERT_TABLE_PATTERN.findall(prefix)))
    return {"schema_tables": tables, "insert_tables_in_prefix": inserts}


def inspect(name, url):
    with CachedRemoteZip(url) as remote, zipfile.ZipFile(remote) as archive:
        info = archive.getinfo(SQL_MEMBER_NAME)
        with archive.open(info) as compressed, gzip.GzipFile(fileobj=compressed) as sql:
            prefix = sql.read(SCHEMA_PREFIX_BYTES).decode("utf-8", errors="replace")
    return {
        "archive": name,
        "zip_member_compressed_bytes": info.compress_size,
        "gzip_bytes": info.file_size,
        **summarize_schema(prefix),
    }


def write_json(destination, result):
    """Replace a JSON report only after the complete result is written"""
    stream = NamedTemporaryFile(
        mode="w", dir=destination.parent, encoding="utf-8", delete=False
    )
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    try:
        links = fetch_archive_links()
    except OSError as error:
        raise SystemExit(f"Archive index unavailable: {error}") from error

    results = []
    for name in DATES:
        if name not in links:
            print(f"{name}: link missing from archive index", flush=True)
            continue
        print(f"Inspecting {name} ...", flush=True)
        for attempt in range(2):
            try:
                result = inspect(name, links[name])
            except (OSError, KeyError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
                print(f"{name} schema inspection failed: {error}", flush=True)
                if attempt == 0:
                    time.sleep(2)
            else:
                results.append(result)
                print(json.dumps(result, indent=2), flush=True)
                break
    if len(results) != len(DATES):
        raise SystemExit("One or more snapshots could not be inspected")
    write_json(HERE / "schema.json", results)


if __name__ == "__main__":
    main()
