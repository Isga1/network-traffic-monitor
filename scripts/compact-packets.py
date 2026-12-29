"""Build a NEW compact database from a stopped service's consistent SQLite backup."""
import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.storage.migrations import migrate_copy
from backend.storage.capacity import offline_counter


def build(source, output):
    source = source.resolve(strict=True)
    if output.exists() or any(Path(str(output)+suffix).exists() for suffix in ("-journal","-wal","-shm")):
        raise FileExistsError(output)
    if source.name == "monitor.sqlite3" or Path(str(source)+"-wal").exists():
        raise ValueError("use a separate, consistent offline SQLite backup without WAL")
    disk = shutil.disk_usage(output.parent)
    if disk.free < 4 * source.stat().st_size + max(1024**3, disk.total * .15):
        raise OSError("insufficient space for isolated migration and rollback")
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        tmp = Path(directory)/"candidate.sqlite3"
        with closing(sqlite3.connect(tmp)) as c:
            with closing(sqlite3.connect(source.as_uri()+"?mode=ro",uri=True)) as db:
                db.backup(c)
            c.execute("PRAGMA journal_mode=DELETE")
            c.execute("PRAGMA foreign_keys=ON")
            # Private, single-connection copy. No WAL or concurrent writer.
            with tmp.open("rb") as db_file:
                counter = offline_counter(db_file)
                result = migrate_copy(c, change_counter=counter)
        # Same filesystem and no overwrite, even if a competing process created the target.
        os.link(tmp,output)
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup",type=Path)
    parser.add_argument("output",type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.backup,args.output)))
