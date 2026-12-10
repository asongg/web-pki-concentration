"""List members of the historical ZIP archives using HTTP byte ranges"""

import io
import urllib.parse
import urllib.request
import zipfile
from html.parser import HTMLParser
from operator import index

INDEX = "https://scans.io/data/crawler.ninja/index.html"
DATES = ("01-05-2024.zip", "01-03-2025.zip")
SQL_MEMBER_NAME = "crawler.sql.gz"
MAX_RANGE_BYTES = 64 * 1024 * 1024


class ArchiveLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = {}

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href")
        if not href:
            return
        url = urllib.parse.urljoin(INDEX, href)
        path = urllib.parse.urlparse(url).path
        name = urllib.parse.unquote(path.rsplit("/", 1)[-1])
        if name in DATES:
            self.links[name] = url


def fetch_archive_links():
    parser = ArchiveLinks()
    with urllib.request.urlopen(INDEX, timeout=30) as response:
        parser.feed(response.read().decode("utf-8", errors="replace"))
    return parser.links


class RemoteZipFile(io.RawIOBase):
    def __init__(self, url):
        super().__init__()
        self.url = url
        self.position = 0
        with self._open_range(0, 0, timeout=30) as response:
            if response.status != 206:
                raise RuntimeError("Archive server did not accept a byte range")
            content_range = response.headers.get("Content-Range", "")
            prefix = "bytes 0-0/"
            length = content_range.removeprefix(prefix)
            if not content_range.startswith(prefix) or not length.isdecimal() or int(length) < 1:
                raise RuntimeError("Archive server returned an invalid archive length")
            if len(response.read(1)) != 1:
                raise RuntimeError("Archive server returned an empty byte range")
            self.length = int(length)

    def _open_range(self, start, end, *, timeout):
        request = urllib.request.Request(self.url, headers={"Range": f"bytes={start}-{end}"})
        return urllib.request.urlopen(request, timeout=timeout)

    def _check_open(self):
        if self.closed:
            raise ValueError("I/O operation on a closed archive")

    def readable(self):
        self._check_open()
        return True

    def seekable(self):
        self._check_open()
        return True

    def tell(self):
        self._check_open()
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        self._check_open()
        bases = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: self.length}
        try:
            base = bases[whence]
        except KeyError:
            raise ValueError(f"Invalid seek whence: {whence}") from None
        position = base + index(offset)
        if position < 0:
            raise ValueError("Negative seek")
        self.position = position
        return position

    def read(self, size=-1):
        self._check_open()
        size = -1 if size is None else index(size)
        remaining = max(0, self.length - self.position)
        size = remaining if size < 0 else min(size, remaining)
        if not size:
            return b""
        if size > MAX_RANGE_BYTES:
            raise RuntimeError("Requested ZIP range exceeds the 64 MiB inspection limit")
        data = self._read_range(self.position, size)
        self.position += len(data)
        return data

    def _read_range(self, start, size):
        end = start + size - 1
        expected = f"bytes {start}-{end}/{self.length}"
        with self._open_range(start, end, timeout=60) as response:
            if response.status != 206:
                raise RuntimeError("Archive server stopped honoring byte ranges")
            if response.headers.get("Content-Range") != expected:
                raise RuntimeError("Unexpected byte range returned by archive server")
            data = response.read(size)
        if len(data) != size:
            raise RuntimeError("Incomplete ZIP range read")
        return data


def main():
    links = fetch_archive_links()
    for name in DATES:
        url = links.get(name)
        if url is None:
            print(f"{name}: link missing from archive index")
            continue
        print(f"\n{name}", flush=True)
        try:
            with RemoteZipFile(url) as remote, zipfile.ZipFile(remote) as archive:
                for info in archive.infolist():
                    print(
                        f"{info.compress_size:,} compressed bytes\t"
                        f"{info.file_size:,} bytes\t{info.filename}"
                    )
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
            print(f"Inspection unavailable: {error}")


if __name__ == "__main__":
    main()
