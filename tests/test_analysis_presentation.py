import ipaddress
import time
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from backend.geo.geoip import IPEnricher, PRODUCTS
from backend.nodes.link import allowed
from backend.main import create_app
from conftest import frame, import_file, write_pcap


def encode_mmdb(value):
    # Small synthetic fixture encoder for the types used by these tests.
    if isinstance(value, dict):
        return bytes([0xE0 + len(value)]) + b"".join(encode_mmdb(k) + encode_mmdb(v) for k, v in value.items())
    if isinstance(value, list):
        return bytes([len(value), 4]) + b"".join(map(encode_mmdb, value))
    if isinstance(value, int):
        return b"\xC4" + value.to_bytes(4, "big")
    data = value.encode()
    if len(data) < 29:
        return bytes([0x40 + len(data)]) + data
    return bytes([0x5D, len(data) - 29]) + data


def write_mmdb(path, product, networks, built_at=1700000000):
    nodes = [[None, None]]
    data = bytearray()
    for cidr, record in networks.items():
        network = ipaddress.ip_network(cidr)
        node, bits = 0, network.prefixlen + (96 if network.version == 4 else 0)
        address = int(network.network_address)
        for index in range(bits):
            side = (address >> (127 - index)) & 1
            if index == bits - 1:
                nodes[node][side] = -len(data) - 1
                data.extend(encode_mmdb(record))
                break
            if nodes[node][side] is None:
                nodes[node][side] = len(nodes)
                nodes.append([None, None])
            node = nodes[node][side]
    count = len(nodes)
    tree = bytearray()
    for node in nodes:
        for pointer in node:
            if pointer is None:
                pointer = count
            elif pointer < 0:
                pointer = count + 15 - pointer
            tree.extend(pointer.to_bytes(3, "big"))
    metadata = {
        "node_count": count, "record_size": 24, "ip_version": 6, "database_type": product,
        "languages": ["en"], "binary_format_major_version": 2, "binary_format_minor_version": 0,
        "build_epoch": built_at, "description": {"en": "Synthetic test fixture"},
    }
    path.write_bytes(tree + bytes(16) + data + b"\xAB\xCD\xEFMaxMind.com" + encode_mmdb(metadata))
    return path


def country_data(code, name):
    return {"country": {"iso_code": code, "names": {"en": name}}}


def asn_data(number, organization):
    return {"autonomous_system_number": number, "autonomous_system_organization": organization}


def test_local_geoip_replacement_cache_and_address_classes(tmp_path):
    country_path = write_mmdb(tmp_path / "country.mmdb", PRODUCTS["country"], {
        "8.8.8.0/24": country_data("US", "Country fixture"),
        "2606:4700::/32": country_data("DE", "IPv6 fixture"),
        "10.0.0.0/8": country_data("GB", "private addresses are categorized locally"),
    })
    asn_path = write_mmdb(tmp_path / "asn.mmdb", PRODUCTS["asn"], {
        "8.8.8.0/24": asn_data(100, "v4 test organization"),
        "2606:4700::/32": asn_data(200, "v6 test organization"),
    })
    lookup = IPEnricher(country_path, asn_path)
    values, status = lookup.batch(["8.8.8.8", "8.8.8.8", "::ffff:8.8.8.8", "2606:4700::1", "10.0.0.1",
                                   "::1", "fe80::1", "224.0.0.2", "192.0.2.1", "100.64.0.1", "9.9.9.9"])
    assert values["8.8.8.8"] == values["::ffff:8.8.8.8"] == {
        "kind": "public", "country_code": "US", "country_name": "Country fixture", "asn": 100,
        "organization": "v4 test organization",
    }
    assert values["2606:4700::1"]["asn"] == 200 and values["2606:4700::1"]["country_code"] == "DE"
    assert {key: values[key] for key in ("10.0.0.1", "::1", "fe80::1", "224.0.0.2", "192.0.2.1", "100.64.0.1", "9.9.9.9")} == {
        "10.0.0.1": {"kind": "private"}, "::1": {"kind": "loopback"}, "fe80::1": {"kind": "link_local"},
        "224.0.0.2": {"kind": "multicast"}, "192.0.2.1": {"kind": "reserved"}, "100.64.0.1": {"kind": "shared"},
        "9.9.9.9": {"kind": "unknown"},
    }
    assert status["country"]["version"] == "2023-11" and status["asn"]["state"] == "ready"
    assert lookup.cached.cache_info().hits >= 1
    replacement = write_mmdb(tmp_path / "replacement.mmdb", PRODUCTS["country"], {
        "8.8.8.0/24": country_data("CA", "Replacement fixture"),
        "9.9.9.0/24": country_data("JP", "Previously unmatched fixture"),
    }, built_at=1703000000)
    replacement.replace(country_path)
    values, status = lookup.batch(["8.8.8.8", "9.9.9.9"])
    assert values["8.8.8.8"]["country_code"] == "CA" and values["8.8.8.8"]["asn"] == 100
    assert values["9.9.9.9"]["country_code"] == "JP" and status["country"]["version"] == "2023-12"
    country_path.write_bytes(b"invalid replacement")
    values, status = lookup.batch(["8.8.8.8"])
    assert values["8.8.8.8"]["country_code"] == "CA" and status["country"]["state"] == "stale"
    offline = IPEnricher(tmp_path / "missing.mmdb")
    assert offline.batch(["8.8.8.8"])[0]["8.8.8.8"] == {"kind": "unknown"}


def test_panel_adds_geoip_to_local_and_relayed_pages(settings, tmp_path, monkeypatch):
    settings.geoip_country_db = str(write_mmdb(tmp_path / "country.mmdb", PRODUCTS["country"], {
        "8.8.8.0/24": country_data("GB", "Fixture"),
    }))
    capture_file = write_pcap(tmp_path / "packets.pcap", [(1001, frame(destination="8.8.8.8"), None)])
    with TestClient(create_app(settings)) as client:
        database = client.app.state.database
        capture = import_file(client, capture_file, ("10.0.0.1",))["capture_id"]
        root = f"/api/v1/captures/{capture}"
        for page in (client.get(root + "/packets").json(), client.get(root + "/flows").json(),
                     client.post(root + "/ips/query", json={"view": "remote"}).json()):
            assert page["items"][0]["address_geo"]["8.8.8.8"]["country_code"] == "GB"
            assert page["geoip_status"]["country"]["state"] == "ready"
            assert page["geoip_status"]["asn"]["state"] == "disabled"

        node_id = str(uuid4())
        with database.connect() as connection:
            connection.execute("INSERT INTO nodes(id,name,base_url,token,created_at,health_json) VALUES (?,?,?,?,?,?)",
                               (node_id, "fixture", "https://example.com", "test-token-with-sufficient-length", time.time(), '{"mode":"agent"}'))

        async def remote(_node, method, path, **_unused):
            assert method == "GET" and path == f"/captures/{capture}/packets"
            return httpx.Response(200, json={"items": [{"source_ip": "10.0.0.1", "destination_ip": "8.8.8.8",
                                                       "address_geo": {"8.8.8.8": {"country_code": "XX"}}}], "total": 1})

        monkeypatch.setattr(client.app.state.gateway, "request", remote)
        page = client.get(f"/api/v1/nodes/{node_id}/captures/{capture}/packets").json()
        assert page["items"][0]["address_geo"]["8.8.8.8"]["country_code"] == "GB"
        assert page["items"][0]["address_geo"]["10.0.0.1"] == {"kind": "private"}
        assert client.get("/api/v1/geoip/status").json() == page["geoip_status"]
    settings.geoip_country_db = None
    with TestClient(create_app(settings)) as client:
        before = client.get(root + "/packets").json()
        assert before["total"] == 1 and "geoip_status" not in before and "address_geo" not in before["items"][0]


def test_coloring_validation_versioning_and_restart(settings):
    route = "/api/v1/packet-coloring"
    assert not allowed("GET", "/packet-coloring") and not allowed("GET", "/geoip/status")
    with TestClient(create_app(settings)) as client:
        assert client.get(route).json() == {"revision": 0, "enabled": True, "rules": []}
        def rule(conditions, color="#DE7842"):
            return {"name": "Test condition", "color": color, "conditions": conditions}

        for invalid in (rule({}), rule({"source_ip": "192.0.2.0/24"}), rule({"destination_port": 65536}),
                        rule({"protocol": "tcp; invalid"}), rule({"min_length": 80, "max_length": 60}),
                        rule({"tcp_flags": ["INVALID"]}), rule({"protocol": "tcp"}, "red!important")):
            assert client.put(route, json={"revision": 0, "rules": [invalid]}).status_code == 422
        rules = [rule({"protocol": "HTTP", "source_ip": "2001:0DB8:0::1", "source_port": 0,
                       "direction": "outbound", "min_length": 0, "max_length": 500, "tcp_flags": ["SYN", "SYN"]}),
                 {**rule({"protocol": "tcp"}), "name": "TCP fallback", "enabled": False}]
        result = client.put(route, json={"revision": 0, "enabled": True, "rules": rules})
        assert result.status_code == 200, result.text
        saved = result.json()
        assert saved["revision"] == 1 and [entry["name"] for entry in saved["rules"]] == ["Test condition", "TCP fallback"]
        assert saved["rules"][0]["conditions"]["source_ip"] == "2001:db8::1"
        assert saved["rules"][0]["conditions"]["tcp_flags"] == ["SYN"]
        assert client.put(route, json={"revision": 0, "rules": []}).status_code == 409
    with TestClient(create_app(settings)) as restarted:
        assert restarted.get(route).json() == saved
        off = restarted.put(route, json={**saved, "enabled": False}).json()
        assert off["revision"] == 2 and not off["enabled"] and len(off["rules"]) == 2
        reset = restarted.put(route, json={"revision": 2, "rules": []}).json()
        assert reset == {"revision": 3, "enabled": True, "rules": []}
