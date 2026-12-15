"""Opt-in schema 15. The public packets relation retains schema 14 values and names."""
VERSION = 15
TERMS = ("protocol", "protocols", "transport_protocol", "direction", "source_ip", "destination_ip")
FIELDS = ("packet_id", "time_seconds", "time_nanoseconds", "frame_length", "captured_length",
          "source", "destination", "protocol", "protocols", "info", "source_ip", "destination_ip",
          "source_port", "destination_port", "transport_protocol", "direction", "flow_id", "tcp_flags")

# Untyped code columns preserve literal TEXT (even "001") and distinguish it
# from an INTEGER dictionary key. NULL is never a coded value.
DDL = (
    """CREATE TABLE packet_keys(
        kid INTEGER PRIMARY KEY, uuid TEXT UNIQUE REFERENCES captures(id) ON DELETE CASCADE,
        high_water INTEGER, CHECK((kid=0 AND high_water IS NOT NULL AND uuid IS NULL)
            OR (kid>0 AND high_water IS NULL AND uuid IS NOT NULL)))""",
    "INSERT INTO packet_keys VALUES(0,NULL,0)",
    "CREATE TABLE packet_codes(id INTEGER PRIMARY KEY, term TEXT NOT NULL UNIQUE)",
    """CREATE TABLE packet_data(
        kid INTEGER NOT NULL REFERENCES packet_keys(kid) ON DELETE CASCADE,
        packet_id INTEGER NOT NULL, time_seconds INTEGER NOT NULL, time_nanoseconds INTEGER NOT NULL,
        frame_length INTEGER NOT NULL, captured_length INTEGER NOT NULL,
        source TEXT, destination TEXT, protocol NOT NULL, protocols NOT NULL, info TEXT NOT NULL,
        source_ip, destination_ip, source_port INTEGER, destination_port INTEGER, transport_protocol,
        direction NOT NULL, flow_id INTEGER REFERENCES flows(id) ON DELETE CASCADE, tcp_flags INTEGER,
        PRIMARY KEY(kid,packet_id)) WITHOUT ROWID""",
    "CREATE INDEX packets_capture_time ON packet_data(kid,time_seconds,time_nanoseconds)",
    "CREATE INDEX packets_flow_capture ON packet_data(flow_id,kid,packet_id)",
)


def compact(c):
    return c.execute("PRAGMA main.user_version").fetchone()[0] == VERSION


def decode(name):
    value = f"p.{name}"
    if name in TERMS:
        return f"CASE typeof({value}) WHEN 'integer' THEN (SELECT term FROM packet_codes WHERE id={value}) ELSE {value} END"
    if name in ("source", "destination"):
        return f"coalesce({value},{decode(name+'_ip')})"
    return value


def encode(name):
    value = f"p.{name}"
    if name in TERMS:
        return f"coalesce((SELECT id FROM packet_codes WHERE term={value}),{value})"
    if name in ("source", "destination"):
        return f"nullif({value},p.{name}_ip)"
    return value


def create(c):
    for stmt in DDL:
        c.execute(stmt)
    decoded = ",".join(f"{decode(name)} AS {name}" for name in FIELDS)
    c.execute(f"""CREATE VIEW packets AS SELECT k.uuid AS capture_id,{decoded}
                  FROM packet_keys k JOIN packet_data p ON p.kid=k.kid""")


def add_codes(c, source, quota):
    # Fixed cardinality and byte ceiling; excess or long tokens stay inline.
    # Never recycle a code, never need to search packet_data for references.
    cap = min(16384, quota // 2048)
    for name in TERMS:
        available = cap - c.execute("SELECT coalesce(max(id),0) FROM packet_codes").fetchone()[0]
        if available <= 0:
            break
        c.execute(f"""INSERT OR IGNORE INTO packet_codes(term)
            SELECT DISTINCT {name} FROM {source} WHERE {name} IS NOT NULL
              AND length(CAST({name} AS BLOB))<=128 AND {name} NOT IN (SELECT term FROM packet_codes)
            LIMIT ?""", (available,))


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


def migrate_copy(c, *, change_counter=None):
    """Caller must own an isolated, unpublished copy. Never run at app startup."""
    import time
    from .storage_capacity import install_accounting, set_balance, table_bytes

    if c.execute("PRAGMA user_version").fetchone()[0] != 14:
        raise ValueError("expected schema 14")
    c.execute("SELECT COUNT(*) FROM dbstat('main',1) WHERE name='sqlite_schema'")
    quota = c.execute("SELECT json_extract(configuration,'$.metadata_quota_bytes') FROM storage_policy WHERE id=1").fetchone()[0]
    with c:
        c.execute("BEGIN EXCLUSIVE")
        c.execute("ALTER TABLE packets RENAME TO old_packets")
        c.execute("DROP INDEX packets_capture_time")
        c.execute("DROP INDEX packets_flow_capture")
        create(c)
        c.execute("INSERT INTO packet_keys(uuid) SELECT DISTINCT capture_id FROM old_packets ORDER BY capture_id")
        c.execute("UPDATE packet_keys SET high_water=(SELECT coalesce(max(kid),0) FROM packet_keys) WHERE kid=0")
        add_codes(c, "old_packets", quota)
        values = ",".join(map(encode, FIELDS))
        c.execute(f"""INSERT INTO packet_data SELECT k.kid,{values} FROM old_packets p NOT INDEXED
                   CROSS JOIN packet_keys k ON k.uuid=p.capture_id""")
        cols = ("capture_id", *FIELDS)
        predicate = " AND ".join(f"p.{name} IS d.{name}" for name in cols)
        rows = c.execute("SELECT COUNT(*) FROM old_packets").fetchone()[0]
        matched = c.execute(f"""SELECT COUNT(*) FROM packets d CROSS JOIN old_packets p
            ON p.capture_id=d.capture_id AND p.packet_id=d.packet_id WHERE {predicate}""").fetchone()[0]
        if rows != matched or rows != c.execute("SELECT COUNT(*) FROM packet_data").fetchone()[0]:
            raise ValueError("packet round-trip failed")
        c.execute("DROP TABLE old_packets")
        install_accounting(c)
        if c.execute("PRAGMA foreign_key_check").fetchone() or c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("inconsistent database")
        # The offline tool knows the original rollback-journal file counter.
        # Only its next committed database image may receive this baseline.
        if change_counter is not None:
            c.execute("CREATE TABLE storage_l2_handoff (expected INTEGER NOT NULL)")
            c.execute("INSERT INTO storage_l2_handoff VALUES (?)", (change_counter + 1,))
        used = table_bytes(c)
        if used > quota:
            raise ValueError("compact copy exceeds L2 quota")
        set_balance(c, used, True, time.time())
        c.execute(f"PRAGMA user_version={VERSION}")
    return {"rows": rows, "used": used, "quota": quota}
