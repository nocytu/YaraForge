"""Compile generated output with libyara and scan held-out data in CI."""

from pathlib import Path
from tempfile import TemporaryDirectory

import yara
from yaraforge import build

with TemporaryDirectory() as folder:
    paths = [Path(folder) / n for n in ("one", "two")]
    marker = b"sample_marker\x00\x93\x04\xfe\x21\xa0\x77\x89\xff"
    for i, path in enumerate(paths):
        path.write_bytes(marker + bytes([i]))
    rules = yara.compile(source=build(paths))
    assert rules.match(data=marker + b"\x07")
    assert not rules.match(data=b"unrelated data")
