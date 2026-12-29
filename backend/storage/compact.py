"""Read and write the compact packet schema at runtime."""

from .compact_codec import FIELDS, TERMS, add_codes, decode, encode
from .migrations.schema import COMPACT_VERSION as VERSION
from .migrations.v15 import DDL, create, migrate_copy

# Retain the original imports for offline tools using this module.
__all__ = [
    "VERSION", "TERMS", "FIELDS", "DDL", "compact", "decode", "encode",
    "create", "add_codes", "publish", "delete_packets", "migrate_copy",
]


def compact(c):
    return c.execute("PRAGMA main.user_version").fetchone()[0] == VERSION


def publish(c, cid):
    quota = c.execute("SELECT json_extract(configuration,'$.metadata_quota_bytes') FROM storage_policy WHERE id=1").fetchone()
    add_codes(c, "packet_stage.packets", quota[0] if quota else 0)
    c.execute("UPDATE packet_keys SET high_water=high_water+1 WHERE kid=0")
    c.execute("INSERT INTO packet_keys(kid,uuid) SELECT high_water,? FROM packet_keys WHERE kid=0", (cid,))
    values = ",".join("m.flow_id" if name == "flow_id" else encode(name) for name in FIELDS)
    c.execute(f"""INSERT INTO packet_data SELECT (SELECT kid FROM packet_keys WHERE uuid=?),{values}
        FROM packet_stage.packets p LEFT JOIN packet_flow_map m ON p.flow_index=m.flow_index""", (cid,))


def delete_packets(c, cid):
    if compact(c):
        c.execute("DELETE FROM packet_keys WHERE uuid=?", (cid,))
    else:
        c.execute("DELETE FROM packets WHERE capture_id=?", (cid,))
