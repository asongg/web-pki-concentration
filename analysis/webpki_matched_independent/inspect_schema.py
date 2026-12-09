"""Inspect only public historical SQL schema, with bounded archive reads."""
import gzip
import json
import time
import re
import urllib.request
import zipfile
from pathlib import Path
from inspect_archive import ArchiveLinks, RemoteZipFile, INDEX, DATES

HERE = Path(__file__).resolve().parent


class CachedRemoteZip(RemoteZipFile):
    def __init__(self, url):
        super().__init__(url)
        self.cache_start = 0
        self.cache = b""

    def read(self, size=-1):
        remaining = max(0, self.length - self.position)
        size = remaining if size < 0 else min(size, remaining)
        if size == 0:
            return b""
        offset = self.position - self.cache_start
        if 0 <= offset and offset + size <= len(self.cache):
            self.position += size
            return self.cache[offset:offset + size]
        self.cache_start = self.position
        self.cache = super().read(min(remaining, max(size, 1024 * 1024)))
        self.position = self.cache_start + size
        return self.cache[:size]


def summarize_schema(prefix):
    tables = []
    for match in re.finditer(r"CREATE TABLE\s+`([^`]+)`\s*\((.*?)\)\s*(?:ENGINE|DEFAULT CHARSET)", prefix, re.DOTALL | re.I):
        columns = re.findall(r"^\s*`([^`]+)`\s+([^,\n]+)", match.group(2), re.MULTILINE)
        tables.append({"table": match.group(1), "columns": columns})
    inserts = sorted(set(re.findall(r"^INSERT INTO\s+`([^`]+)`", prefix, re.MULTILINE)))
    return {"schema_tables": tables, "insert_tables_in_prefix": inserts}


def inspect(name, url):
    with CachedRemoteZip(url) as remote, zipfile.ZipFile(remote) as archive:
        info = archive.getinfo("crawler.sql.gz")
        with archive.open(info) as compressed, gzip.GzipFile(fileobj=compressed) as sql:
            prefix = sql.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
    return {"archive": name, "zip_member_compressed_bytes": info.compress_size,
            "gzip_bytes": info.file_size, **summarize_schema(prefix)}


def main():
    parser = ArchiveLinks()
    try:
        with urllib.request.urlopen(INDEX, timeout=30) as response:
            parser.feed(response.read().decode("utf-8", errors="replace"))
    except OSError as error:
        raise SystemExit(f"Archive index unavailable: {error}") from error
    results = []
    for name in DATES:
        print(f"Inspecting {name} ...", flush=True)
        for attempt in range(2):
            try:
                result = inspect(name, parser.links[name])
                results.append(result)
                print(json.dumps(result, indent=2), flush=True)
                break
            except (OSError, KeyError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
                print(name, "schema inspection failed:", str(error), flush=True)
                if not attempt:
                    time.sleep(2)
    (HERE / "schema.json").write_text(json.dumps(results, indent=2) + "\n")
    if len(results) != len(DATES):
        raise SystemExit("One or more snapshots could not be inspected.")


if __name__ == "__main__":
    main()
