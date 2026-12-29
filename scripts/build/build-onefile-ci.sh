#!/usr/bin/env bash
# Build on a native Ubuntu runner using a glibc baseline shared by supported hosts.
set -Eeuo pipefail
role=$1
case "$role" in agent|panel) ;; *) exit 2 ;; esac
arch=$(uname -m)
case "$arch" in
  x86_64) digest=482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad ;;
  aarch64) digest=377068f63325422b75679c9c1b3f9a73d5630ea545b289cfe4bc6b969dfd1c20 ;;
  *) exit 2 ;;
esac
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
version_id=${GITHUB_SHA:-$(git -C "$repo" rev-parse HEAD)}
runtime="https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.12.16%2B20261215-$arch-unknown-linux-gnu-install_only_stripped.tar.gz"

# PyInstaller needs a shared libpython and the release needs modern SQLite with dbstat.
docker run --rm --user "$(id -u):$(id -g)" --env MONITOR_BUILD_ID="$version_id" \
  -v "$repo:/source" -w /source "quay.io/pypa/manylinux_2_28_$arch" bash -euc '
    env_dir=$(mktemp -d)
    export PYINSTALLER_CONFIG_DIR="$env_dir/cache"
    curl --fail --silent --show-error --location --proto "=https" --proto-redir "=https" \
      --retry 3 --output "$env_dir/runtime.tar.gz" "$2"
    printf "%s  %s\n" "$3" "$env_dir/runtime.tar.gz" | sha256sum -c -
    tar -xzf "$env_dir/runtime.tar.gz" -C "$env_dir"
    test -f "$env_dir/python/lib/libpython3.12.so.1.0"
    "$env_dir/python/bin/python3.12" -c "import sqlite3; assert sqlite3.sqlite_version_info >= (3, 35, 0); sqlite3.connect(\":memory:\").execute(\"SELECT COUNT(*) FROM dbstat\").fetchone()"
    "$env_dir/python/bin/python3.12" -m venv "$env_dir/venv"
    "$env_dir/venv/bin/python" -m pip install --no-cache-dir -r requirements.txt pyinstaller==6.19.0
    "$env_dir/venv/bin/python" scripts/build/build-onefile.py "$1"
  ' _ "$role" "$runtime" "$digest"
