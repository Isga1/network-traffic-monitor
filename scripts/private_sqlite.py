"""Build SQLite for an isolated RPM-hosted release when the OS library is too old."""
import hashlib
import io
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

work, venv = map(Path, sys.argv[1:])
url = "https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip"
digest = "d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214"
with urllib.request.urlopen(url, timeout=60) as response:
    archive = response.read(8 << 20)
if hashlib.sha3_256(archive).hexdigest() != digest:
    raise SystemExit("SQLite source checksum mismatch")
with zipfile.ZipFile(io.BytesIO(archive)) as source:
    (work / "sqlite3.c").write_bytes(source.read("sqlite-amalgamation-3550000/sqlite3.c"))
site = Path(subprocess.check_output([venv / "bin/python", "-c",
                                     "import sysconfig;print(sysconfig.get_path('purelib'))"], text=True).strip())
subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-Wl,-soname,libsqlite3.so.0",
                "-DSQLITE_ENABLE_DBSTAT_VTAB", "-DSQLITE_ENABLE_FTS5", "-DSQLITE_ENABLE_RTREE",
                "-DSQLITE_ENABLE_COLUMN_METADATA", "-DSQLITE_ENABLE_MATH_FUNCTIONS",
                work / "sqlite3.c", "-lpthread", "-ldl", "-lm", "-o", venv / "libsqlite3.so.0"], check=True)
# Resolve from the current environment even after a version switch.
(site / "monitor_sqlite.pth").write_text(
    'import ctypes,os,sys; ctypes.CDLL(os.path.join(sys.prefix,"libsqlite3.so.0"),mode=ctypes.RTLD_GLOBAL)\n'
)
