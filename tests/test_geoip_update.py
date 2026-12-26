import gzip

import pytest

from backend.geo import update as geoip_update


def test_official_metadata_uses_mmdb_checksum():
    url = "https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz"
    snippet = "<dd>" + ("a" * 40) + "</dd><a href='file.csv.gz'>CSV</a><dd>" + ("b" * 40) + "</dd>"
    assert geoip_update.official_metadata("asn", snippet + f"<a href='{url}'>MMDB</a>") == (
        url, "2026-12", "b" * 40
    )
    with pytest.raises(ValueError):
        geoip_update.official_metadata("asn", snippet + "<a href='https://elsewhere.invalid/test.mmdb.gz'>MMDB</a>")


@pytest.mark.parametrize("digest", [None, "a" * 64])
def test_bad_update_preserves_previous_file(tmp_path, digest):
    target = tmp_path / "country.mmdb"
    target.write_bytes(b"previous")
    with pytest.raises(ValueError):
        geoip_update.install("country", target, gzip.compress(b"invalid mmdb"), sha256=digest)
    assert list(tmp_path.iterdir()) == [target] and target.read_bytes() == b"previous"
