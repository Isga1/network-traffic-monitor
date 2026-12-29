"""Validate and atomically install a local DB-IP Lite MMDB download."""

import argparse
import gzip
import hashlib
import os
import sys
import tempfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from backend.geo.geoip import MAX_DATASET_BYTES, PRODUCTS, LocalDataset


def install(kind, source, target, checksum=None):
    opener = gzip.open if source.suffix.lower() == ".gz" else open
    with opener(source, "rb") as input_file:
        data = input_file.read(MAX_DATASET_BYTES + 1)
    if not 0 < len(data) <= MAX_DATASET_BYTES:
        raise ValueError("MMDB must be between 1 byte and 64 MiB after decompression")
    if checksum and hashlib.sha1(data, usedforsecurity=False).hexdigest() != checksum.lower():
        raise ValueError("SHA-1 of the unpacked MMDB differs from the published checksum")
    target.parent.mkdir(parents=True, exist_ok=True)
    candidate = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".geoip-", delete=False) as output:
            candidate = Path(output.name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        dataset = LocalDataset(candidate, PRODUCTS[kind])
        if not dataset.refresh():
            raise ValueError(f"Expected a valid {PRODUCTS[kind]} database")
        dataset.reader.close()
        os.replace(candidate, target)
        return dataset.version, len(data)
    finally:
        if candidate is not None:
            candidate.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=PRODUCTS)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("--sha1", help="Publisher checksum of the unpacked MMDB")
    args = parser.parse_args()
    try:
        version, size = install(args.kind, args.source, args.target, args.sha1)
    except (OSError, ValueError, EOFError, zlib.error) as error:
        parser.exit(1, f"{error}\n")
    print(f"{PRODUCTS[args.kind]} {version} ({size:,} bytes)")
