"""Bounded download and atomic replacement of optional DB-IP Lite datasets."""

import gzip
import hashlib
import html
import io
import os
import re
import tempfile
import time
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, HTTPSHandler, Request

from ..auth.client import tls_context, user_agent
from .geoip import LocalDataset, MAX_DATASET_BYTES, PRODUCTS


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def download(url, limit):
    deadline = time.monotonic() + 25
    opener = build_opener(NoRedirect(), HTTPSHandler(context=tls_context()))
    with opener.open(Request(url, headers={"User-Agent": user_agent("GeoIP")}), timeout=8) as resp:
        data = bytearray()
        while time.monotonic() < deadline:
            chunk = resp.read(min(64 * 1024, limit + 1 - len(data)))
            if not chunk:
                return bytes(data)
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError("Download exceeds size limit")
    raise TimeoutError("Download exceeded time limit")


def official_metadata(kind, page):
    path = rf"https://download\.db-ip\.com/free/dbip-{kind}-lite-(\d{{4}}-\d{{2}})\.mmdb\.gz"
    # Match the checksum of the MMDB section, not the preceding CSV download.
    matches = list(re.finditer(path, html.unescape(page)))
    if len(matches) != 1:
        raise ValueError("Cannot verify the published DB-IP MMDB link")
    match = matches[0]
    preceding = page[max(0, match.start() - 1000):match.start()]
    hashes = re.findall(r">\s*([0-9a-f]{40})\s*<", preceding, flags=re.I)
    if not hashes:
        raise ValueError("DB-IP MMDB checksum is missing")
    return match.group(), match.group(1), hashes[-1].lower()


def install(kind, target, data, *, sha256=None, sha1=None):
    if data.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as source:
            data = source.read(MAX_DATASET_BYTES + 1)
    if not 0 < len(data) <= MAX_DATASET_BYTES:
        raise ValueError("Expanded MMDB exceeds the size limit")
    digest = hashlib.sha256(data).hexdigest()
    if sha256 is not None and digest != sha256.lower():
        raise ValueError("Unpacked MMDB SHA-256 mismatch")
    if sha1 is not None and hashlib.sha1(data, usedforsecurity=False).hexdigest() != sha1:
        raise ValueError("Unpacked MMDB differs from the checksum published by DB-IP")
    target = Path(target)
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
            raise ValueError("Invalid or incorrect MMDB product")
        dataset.reader.close()
        os.replace(candidate, target)
        if os.name == "posix":
            directory = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return {"version": dataset.version, "sha256": digest, "bytes": len(data)}
    finally:
        if candidate:
            candidate.unlink(missing_ok=True)


def update(kind, target):
    page = download(f"https://db-ip.com/db/download/ip-to-{kind}-lite", 512 * 1024).decode("utf-8")
    url, month, sha1 = official_metadata(kind, page)
    return {**install(kind, target, download(url, MAX_DATASET_BYTES), sha1=sha1), "month": month}
