#!/usr/bin/env bash
# Run inside a disposable Rocky container with the Ubuntu-built Agent.
set -Eeuo pipefail
agent=$1
version=$2
work=$(mktemp -d)
server=
trap 'if [[ $server ]]; then kill "$server" || true; fi; rm -rf -- "$work"' EXIT
cd "$work"

test -s /etc/pki/tls/certs/ca-bundle.crt
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout key.pem -out ca.pem 2>/dev/null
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
if "${preflight[@]}" >log 2>&1; then exit 1; fi
grep -F 'TLS validation failed' log
"${preflight[@]}" --ca-file "$work/ca.pem"
cp ca.pem /etc/pki/ca-trust/source/anchors/monitor-ci.pem
update-ca-trust extract
"${preflight[@]}"
touch challenge
if "${preflight[@]}" >log 2>&1; then exit 1; fi
grep -F 'Cloudflare challenge (CF-Ray aabbccddeeff1234-SJC)' log
