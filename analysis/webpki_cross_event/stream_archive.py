"""Read an archived SQL member while the ZIP is still downloading"""
import gzip
import struct
import time
import zipfile
from contextlib import contextmanager

MEMBER = 'crawler.sql.gz'
LOCAL_HEADER = struct.Struct('<IHHHHHIIIHH')
LOCAL_HEADER_SIGNATURE = 0x04034B50
ENCRYPTED_OR_DATA_DESCRIPTOR = (1 << 0) | (1 << 3)
ZIP64_SIZE_MARKER = 0xFFFFFFFF
DOWNLOAD_STALL_SECONDS = 600
MAX_LOCAL_HEADERS = 100
SCHEMA_PREFIX_BYTES = 2 * 1024 * 1024


class GrowingFile:
    def __init__(self, path):
        self.stream = path.open('rb')

    def seekable(self):
        return False

    def read(self, size):
        if size < 0:
            raise ValueError('Unbounded read of growing file')
        chunks = []
        remaining = size
        deadline = time.monotonic() + DOWNLOAD_STALL_SECONDS
        while remaining:
            chunk = self.stream.read(remaining)
            if chunk:
                chunks.append(chunk)
                remaining -= len(chunk)
                deadline = time.monotonic() + DOWNLOAD_STALL_SECONDS
            elif time.monotonic() >= deadline:
                raise TimeoutError('Local archive download stopped progressing')
            else:
                time.sleep(1)
        return b''.join(chunks)

    def seek(self, offset, whence=0):
        return self.stream.seek(offset, whence)

    def close(self):
        self.stream.close()


def partial_path(path):
    copies = list(path.parent.glob(path.stem + '*.zip.part'))
    if not copies:
        raise FileNotFoundError(f'No partial download for {path.name}')
    if len(copies) > 1:
        raise ValueError(f'Expected one partial download for {path.name}')
    return copies[0]


def local_member(reader):
    for _ in range(MAX_LOCAL_HEADERS):
        header = reader.read(LOCAL_HEADER.size)
        (signature, _, flags, method, _, _, crc, compressed_size,
         uncompressed_size, name_size, extra_size) = LOCAL_HEADER.unpack(header)
        if (
            signature != LOCAL_HEADER_SIGNATURE
            or flags & ENCRYPTED_OR_DATA_DESCRIPTOR
            or ZIP64_SIZE_MARKER in (compressed_size, uncompressed_size)
        ):
            raise ValueError('Unsupported partial ZIP local-header layout; wait for completed archive')
        name = reader.read(name_size).decode('utf-8')
        reader.read(extra_size)
        if name == MEMBER:
            info = zipfile.ZipInfo(name)
            info.compress_type = method
            info.compress_size = compressed_size
            info.file_size = uncompressed_size
            info.CRC = crc
            info.flag_bits = flags
            return info
        reader.seek(compressed_size, 1)
    raise ValueError('SQL member not found within the bounded local-header search')


@contextmanager
def open_member(path):
    if not zipfile.is_zipfile(path):
        try:
            reader = GrowingFile(partial_path(path))
        except FileNotFoundError:
            # The downloader may have renamed the partial file
            if not zipfile.is_zipfile(path):
                raise
        else:
            try:
                info = local_member(reader)
                with zipfile.ZipExtFile(reader, 'r', info) as member:
                    yield member, info
            finally:
                reader.close()
            return

    with zipfile.ZipFile(path) as archive:
        info = archive.getinfo(MEMBER)
        with archive.open(info) as member:
            yield member, info


def wait_for_directory(path, observed):
    deadline = time.monotonic() + DOWNLOAD_STALL_SECONDS
    while not zipfile.is_zipfile(path):
        if time.monotonic() >= deadline:
            raise TimeoutError('Complete ZIP central directory unavailable')
        time.sleep(1)
    with zipfile.ZipFile(path) as archive:
        expected = archive.getinfo(MEMBER)
        for field in ('compress_type', 'compress_size', 'file_size', 'CRC'):
            if getattr(expected, field) != getattr(observed, field):
                raise ValueError('Completed ZIP central-directory metadata differs from streamed member')


def read_rows_streaming(path, core, schema_parser, *, selected=None):
    with open_member(path) as (member, _), gzip.GzipFile(fileobj=member) as sql:
        prefix = sql.read(SCHEMA_PREFIX_BYTES).decode('utf-8', errors='replace')
    schema = schema_parser.summarize_schema(prefix)
    tables = [table for table in schema['schema_tables'] if table['table'] == 'results']
    if len(tables) != 1:
        raise ValueError('Expected a unique results table')
    columns = [column for column, _ in tables[0]['columns']]
    with open_member(path) as (member, observed), gzip.GzipFile(fileobj=member) as sql:
        yield from core.iter_rows(sql, columns, selected=selected)
        if member.read(1):
            raise ValueError('Unexpected trailing bytes after the SQL gzip stream')
    wait_for_directory(path, observed)
