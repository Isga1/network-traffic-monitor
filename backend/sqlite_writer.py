"""Keep one SQLite writer so that data_version detects out-of-band commits.

Independent read transactions, including analysis temp tables, stay on their
own connections. The writer is borrowed lazily and only through transaction
end. Unrecognised statements still work on the private connection and cause
conservative invalidation on the next writer checkout if they commit to main.
"""

import sqlite3
import threading
import time


def busy(error):
    code = getattr(error, "sqlite_errorcode", 0) & 255
    return code in (getattr(sqlite3, 'SQLITE_BUSY', 5), getattr(sqlite3, 'SQLITE_LOCKED', 6)) or str(error) == "database is locked"


class Writer:
    def __init__(self, connection):
        self.connection = connection
        self.lock = threading.Lock()
        self.version = self.data_version()
        self.invalidations = 0

    def data_version(self):
        return self.connection.execute("PRAGMA main.data_version").fetchone()[0]

    def changed(self):
        # Advisory check only. Publication always checks inside BEGIN IMMEDIATE.
        if not self.lock.acquire(blocking=False):
            return False
        try:
            return self.data_version() != self.version
        finally:
            self.lock.release()

    def acquire(self, timeout=None):
        deadline = time.monotonic() + timeout if timeout is not None else None
        if not self.lock.acquire(timeout=30 if timeout is None else timeout):
            raise sqlite3.OperationalError("database is locked")
        c = self.connection
        try:
            for _ in range(2):
                if deadline is None:
                    c.execute("BEGIN IMMEDIATE")
                else:
                    remaining = max(0, int(1000 * (deadline - time.monotonic())))
                    previous = c.execute("PRAGMA busy_timeout").fetchone()[0]
                    c.execute(f"PRAGMA busy_timeout={remaining}")
                    try:
                        c.execute("BEGIN IMMEDIATE")
                    finally:
                        c.execute(f"PRAGMA busy_timeout={previous}")
                current = self.data_version()
                if current == self.version:
                    return c
                # Persist invalidation independently of a failed publication.
                # Check again with the writer reserved after this commit.
                c.execute("""UPDATE storage_l2_ledger SET used_bytes=NULL,
                    revision=revision+1, aggregate_revision=aggregate_revision+1 WHERE id=1""")
                c.commit()
                self.version = current
                self.invalidations += 1
            raise sqlite3.OperationalError("database changed repeatedly outside the Agent")
        except BaseException:
            self.release(commit=False)
            raise

    def release(self, *, commit):
        c = self.connection
        try:
            if commit:
                c.commit()
        finally:
            try:
                c.rollback()
                if any(row[1] == "packet_stage" for row in c.execute("PRAGMA database_list")):
                    c.execute("DROP TABLE IF EXISTS temp.packet_flow_map")
                    c.execute("DETACH DATABASE packet_stage")
            finally:
                self.lock.release()

    def close(self):
        with self.lock:
            self.connection.close()


class Session:
    def __init__(self, private, writer, write_timeout=None):
        self.private = private
        self.writer = writer
        self.connection = private
        self.write_timeout = write_timeout

    @property
    def transaction(self):
        return self.connection is not self.private

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def _start(self, sql):
        if self.transaction or self.private.in_transaction:
            return False
        words = sql.lstrip()[:40].upper().split(None, 2)
        explicit = words[:2] == ["BEGIN", "IMMEDIATE"]
        if explicit or (words and words[0] in ("INSERT", "UPDATE", "REPLACE", "DELETE")):
            self.connection = self.writer.acquire(self.write_timeout)
        return explicit

    def execute(self, sql, parameters=()):
        if self._start(sql):
            return self.connection.cursor()
        if self.transaction and sql.lstrip()[:7].upper() == "REINDEX":
            self.connection.execute("UPDATE storage_l2_ledger SET used_bytes=NULL,revision=revision+1,"
                                    "aggregate_revision=aggregate_revision+1 WHERE id=1")
        return self.connection.execute(sql, parameters)

    def executemany(self, sql, parameters):
        self._start(sql)
        return self.connection.executemany(sql, parameters)

    def commit(self):
        if self.transaction:
            self.connection = self.private
            self.writer.release(commit=True)
        else:
            self.private.commit()

    def rollback(self):
        if self.transaction:
            self.connection = self.private
            self.writer.release(commit=False)
        else:
            self.private.rollback()
