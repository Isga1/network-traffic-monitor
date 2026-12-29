"""Run on an immutable offline backup. Emit only masked packet/flow rows to gzip stdout."""
import functools
import gzip
import hashlib
import ipaddress
import json
import os
import sqlite3
import sys
import uuid
from pathlib import Path


secret = os.urandom(32)


@functools.lru_cache(65536)
def token(value):
    return hashlib.blake2b(value.encode(), key=secret, digest_size=16).digest()


@functools.lru_cache(65536)
def address(value):
    if not value:
        return value
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return mask(value)
    return str(type(ip)(token(value)[:len(ip.packed)]))


def mask(value):
    if not value:
        return value
    n = len(value.encode())
    return (token(value).hex() * ((n + 31) // 32))[:n]


def sample(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    db.row_factory = sqlite3.Row
    with gzip.open(sys.stdout.buffer, "wt", compresslevel=1, encoding="utf8") as out:
        for table in ("packets", "flows"):
            rows = db.execute(f"SELECT * FROM {table}")
            names = [field[0] for field in rows.description]
            totals = dict.fromkeys(names, 0)
            equal = mismatched = 0
            print(json.dumps([table, names]), file=out)
            for row in rows:
                fields = dict(row)
                for name, value in fields.items():
                    if not isinstance(value, str):
                        continue
                    totals[name] += len(value.encode())
                    if name == "capture_id":
                        fields[name] = str(uuid.UUID(bytes=token(value)))
                    elif name in ("source", "destination", "source_ip", "destination_ip", "a_ip", "b_ip"):
                        fields[name] = address(value)
                    elif name == "info":
                        fields[name] = mask(value)
                    elif name not in ("direction", "protocol", "protocols", "transport_protocol"):
                        raise ValueError(name)
                if table == "packets":
                    for side in ("source", "destination"):
                        if row[side] == row[side + "_ip"]:
                            equal += 1
                        else:
                            mismatched += 1
                print(json.dumps(list(fields.values()), separators=(",", ":")), file=out)
            print(json.dumps(["end", totals, equal, mismatched]), file=out)


if __name__ == "__main__":
    sample(Path(sys.argv[1]))
