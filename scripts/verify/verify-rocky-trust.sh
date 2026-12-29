#!/usr/bin/env bash
# Run inside a disposable Rocky container with the Ubuntu-built Agent.
set -Eeuo pipefail
agent=$1
version=$2
work=$(mktemp -d)
server=
trap 'if [[ $server ]]; then kill "$server" || true; fi; rm -rf -- "$work"' EXIT
cd "$work"

echo 'Locate the Rocky system trust bundle'
if [[ ! -s /etc/pki/tls/certs/ca-bundle.crt && ! -s /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem ]]; then
  ls -l /etc/pki/tls/certs /etc/pki/ca-trust/extracted/pem
  exit 1
fi
echo 'Start the local TLS fixture'
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout key.pem -out ca.pem >keygen.log 2>&1 || { cat keygen.log; exit 1; }
python3 - "$version" <<'PY' &
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
import sys

class Enrollment(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/api/v1/enrollments/exchange"
        assert self.headers["User-Agent"] == "NetworkTrafficMonitor/" + sys.argv[1] + " (Agent)"
        assert self.rfile.read(int(self.headers["Content-Length"])) == b"{}"
        if Path("challenge").exists():
            self.send_response(403)
            self.send_header("CF-Mitigated", "challenge")
            self.send_header("CF-Ray", "aabbccddeeff1234-SJC")
            self.send_header("Content-Type", "text/html")
        else:
            self.send_response(422)
            self.send_header("Content-Type", "application/json")
        self.end_headers()

with HTTPServer(("127.0.0.1", 18443), Enrollment) as server:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("ca.pem", "key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    Path("ready").touch()
    server.serve_forever()
PY
server=$!
for _ in {1..50}; do
  [[ ! -f ready ]] || break
  kill -0 "$server"
  sleep .1
done
test -f ready
preflight=("$agent" --manage preflight --panel https://127.0.0.1:18443)
expect_failure() {
  local diagnostic=$1
  if "${preflight[@]}" >log 2>&1; then
    echo "Unexpected preflight success. Expected $diagnostic." >&2
    return 1
  fi
  grep -F "$diagnostic" log || { cat log >&2; return 1; }
}
echo 'Verify the Agent rejects an untrusted issuer'
expect_failure 'TLS validation failed'
echo 'Verify explicit trust'
"${preflight[@]}" --ca-file "$work/ca.pem"
echo 'Verify Rocky system trust'
cp ca.pem /etc/pki/ca-trust/source/anchors/monitor-ci.pem
update-ca-trust extract
"${preflight[@]}"
echo 'Verify challenge diagnostics over trusted TLS'
touch challenge
expect_failure 'Cloudflare challenge (CF-Ray aabbccddeeff1234-SJC)'
