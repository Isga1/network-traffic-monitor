from pathlib import Path

from backend.core.dissection import PacketDissector


def test_dissection_cache_is_bounded_and_uses_file_identity(tmp_path, monkeypatch):
    from types import SimpleNamespace

    path = tmp_path / "versioned.pcap"
    path.write_bytes(b"first")
    attempts = []

    def run(_command, stdout, **_):
        attempts.append(path.read_bytes())
        stdout.write(attempts[-1])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("backend.core.dissection.subprocess.run", run)
    queries = PacketDissector("tshark", 1)
    queries.CACHE_ENTRIES = 1
    assert queries._query(path, 1, "pdml") == b"first"
    assert queries._query(path, 1, "pdml") == b"first" and len(attempts) == 1
    path.write_bytes(b"replacement")
    assert queries._query(path, 1, "pdml") == b"replacement" and len(attempts) == 2
    assert len(queries.cache) == 1 and queries.cache_bytes == len(b"replacement")
from conftest import import_file


def walk(nodes):
    for node in nodes:
        yield node
        yield from walk(node['children'])


def test_real_field_bit_and_derived_mappings(client, baseline):
    job = import_file(client, baseline)
    detail = client.get(f"/api/v1/captures/{job['capture_id']}/packets/1").json()
    nodes = list(walk(detail['protocol_tree']))
    source = next(n for n in nodes if n['name'] == 'ip.src')
    assert source['position'] == 26 and source['length'] == 4 and source['byte_mapping']['available']
    bit = next(n for n in nodes if n['name'] == 'ip.flags.df')
    assert bit['position'] == 20 and bit['length'] == 1 and bit['byte_mapping']['bit_positions'] == [1]
    syn = next(n for n in nodes if n['name'] == 'tcp.flags.syn')
    assert syn['position'] == 47 and syn['byte_mapping']['bit_positions'] == [6]
    derived = next(n for n in nodes if n['name'] == 'tcp.stream')
    assert not derived['byte_mapping']['available'] and derived['byte_mapping']['reason']


def test_reassembled_generated_and_truncated_offsets_never_fabricated(monkeypatch):
    pdml = b'''<pdml><packet><proto name="geninfo"><field name="caplen" show="4"/></proto>
    <proto name="test" pos="0" size="4">
    <field name="ok" pos="0" size="2" value="1234"/>
    <field name="generated" pos="0" size="2" value="1234" generated="true"/>
    <field name="outside" pos="3" size="4" value="12345678"/>
    <field name="other_buffer" pos="0" size="2" value="1234" datasource="1"><field name="other_child" pos="0" size="1" value="12"/></field>
    <field name="tcp.reassembled.data" pos="0" size="2" value="1234"><field name="child" pos="0" size="1" value="12"/></field>
    </proto></packet></pdml>'''
    dissector = PacketDissector('unused', 30)
    monkeypatch.setattr(dissector, '_query', lambda *_: pdml)
    nodes = list(walk(dissector.protocol_tree(Path('unused'), 1)))
    assert next(n for n in nodes if n['name'] == 'ok')['byte_mapping']['available']
    for name in ('generated', 'outside', 'other_buffer', 'other_child', 'tcp.reassembled.data', 'child'):
        assert not next(n for n in nodes if n['name'] == name)['byte_mapping']['available'], name
