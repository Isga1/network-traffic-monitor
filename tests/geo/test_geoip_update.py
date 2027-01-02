import gzip
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.geo.geoip import create_geoip_router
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


def test_geoip_import_endpoint_calls_installer(monkeypatch, tmp_path):
    calls = {}

    def install(kind, target, data, *, sha256=None):
        calls.update(kind=kind, target=target, data=data, sha256=sha256)
        return {"version": "2026-12", "sha256": "a" * 64, "bytes": len(data)}

    monkeypatch.setattr(geoip_update, "install", install)
    enricher = SimpleNamespace(
        country=SimpleNamespace(path=tmp_path / "country.mmdb"),
        asn=SimpleNamespace(path=tmp_path / "asn.mmdb"),
        batch=lambda: ({}, {"country": {"state": "ready"}, "asn": {"state": "unavailable"}}),
    )
    app = FastAPI()
    app.include_router(create_geoip_router(enricher))

    with TestClient(app) as client:
        response = client.post("/api/v1/geoip/country/import", content=b"mmdb")

    assert response.status_code == 200
    assert calls == {
        "kind": "country",
        "target": tmp_path / "country.mmdb",
        "data": b"mmdb",
        "sha256": None,
    }
