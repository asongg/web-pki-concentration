"""Print only the ZIP member names and sizes for the two historical dates.

Uses HTTP byte ranges to read ZIP directory records from the public archive.
If the server does not support range requests, exits instead of downloading
the archive. No member is extracted or executed.
"""
import io
import urllib.parse
import urllib.request
import zipfile
from html.parser import HTMLParser

INDEX = "https://scans.io/data/crawler.ninja/index.html"
DATES = ("01-05-2024.zip", "01-03-2025.zip")


class ArchiveLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = {}

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href", "")
        url = urllib.parse.urljoin(INDEX, href)
        name = urllib.parse.unquote(urllib.parse.urlparse(url).path.rsplit("/", 1)[-1])
        if name in DATES:
            self.links[name] = url


class RemoteZipFile(io.RawIOBase):
    def __init__(self, url):
        super().__init__()
        self.url = url
        self.position = 0
        request = urllib.request.Request(url, headers={"Range": "bytes=0-0"})
        with urllib.request.urlopen(request, timeout=30) as response:
            if response.status != 206:
                raise RuntimeError("Archive server did not accept a byte range.")
            self.length = int(response.headers["Content-Range"].rsplit("/", 1)[1])
            response.read(1)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        bases = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: self.length}
        position = bases[whence] + offset
        if position < 0:
            raise ValueError("Negative seek")
        self.position = position
        return position

    def read(self, size=-1):
        remaining = max(0, self.length - self.position)
        size = remaining if size < 0 else min(size, remaining)
        if size == 0:
            return b""
        if size > 64 * 1024 * 1024:
            raise RuntimeError("Requested ZIP directory exceeds the 64 MiB inspection limit.")
        end = self.position + size - 1
        request = urllib.request.Request(
            self.url, headers={"Range": f"bytes={self.position}-{end}"}
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            if response.status != 206:
                raise RuntimeError("Archive server stopped honoring byte ranges.")
            expected = f"bytes {self.position}-{end}/{self.length}"
            if response.headers.get("Content-Range") != expected:
                raise RuntimeError("Unexpected byte range returned by archive server.")
            data = response.read(size)
        if len(data) != size:
            raise RuntimeError("Incomplete ZIP directory read.")
        self.position += len(data)
        return data


def main():
    parser = ArchiveLinks()
    with urllib.request.urlopen(INDEX, timeout=30) as response:
        parser.feed(response.read().decode("utf-8", errors="replace"))
    for name in DATES:
        url = parser.links.get(name)
        if url is None:
            print(f"{name}: link missing from archive index")
            continue
        print(f"\n{name}", flush=True)
        try:
            with RemoteZipFile(url) as remote, zipfile.ZipFile(remote) as archive:
                for info in archive.infolist():
                    print(f"{info.compress_size:,} compressed bytes\t"
                          f"{info.file_size:,} bytes\t{info.filename}")
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
            print(f"Inspection unavailable: {error}")


if __name__ == "__main__":
    main()
