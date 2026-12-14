#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && ${1:-} == --disposable-host ]] || exit 2
for name in monitor-agent monitor-panel; do
  for prefix in /opt /usr/local/bin /etc /var/lib; do test ! -e "$prefix/$name"; done
  test ! -e "/etc/systemd/system/$name.service"
done
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
case $(uname -m) in x86_64) arch=amd64;; aarch64) arch=arm64;; *) exit 2;; esac
file=dist/monitor-panel-linux-$arch
version=$(cat VERSION)
url=http://127.0.0.1:8765
openssl rand -hex 24 > "$work/password"
deploy=(bash scripts/install-panel.sh --package "$file" --sha256 "$(cut -d' ' -f1 "$file.sha256")" --yes --skip-deps)
start=$(date +%s%3N)
"${deploy[@]}" --version "$version" --password-file "$work/password" --panel "$url"
echo "Panel installation including readiness $(( $(date +%s%3N) - start )) ms"
systemctl show monitor-panel -p MemoryCurrent -p MemoryPeak -p ActiveEnterTimestamp
curl -fsS "$url/" | grep -q '<div id="app"'
python3 - "$work" "$url" <<'PY'
import http.cookiejar,json,sys,urllib.request
from pathlib import Path
work=Path(sys.argv[1])
client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def api(route,body=None):
    req=urllib.request.Request(sys.argv[2]+"/api/v1/"+route,data=json.dumps(body).encode() if body else None,headers={"Content-Type":"application/json"})
    return json.load(client.open(req,timeout=12))
api("auth/login",{"password":(work/"password").read_text().strip()})
assert not api("runtime")["tshark"]["available"]
info=api("agent-release")
assert info["format"]=="onefile" and len(info["architectures"])==2
data=api("enrollments",{"name":"binary-test","transport":"wss"})
(work/"token").write_text(data["enrollment_token"])
(work/"sha").write_text(info["bootstrap_sha256"])
PY
curl -fsS "$url/api/v1/releases/$version/bootstrap-agent.sh" -o "$work/agent"
echo "$(cat "$work/sha")  $work/agent" | sha256sum -c -
agent=(bash "$work/agent" --panel "$url" "--$arch-sha256" "$(cut -d' ' -f1 agents/monitor-agent-linux-$arch.sha256)")
if "${agent[@]}" --skip-deps --enrollment-file "$work/token"; then exit 1; fi
test ! -e /usr/local/bin/monitor-agent
"${agent[@]}" --yes --enrollment-file "$work/token"
cat >>/etc/monitor-agent/agent.env <<'ENV'
CAPTURE_INTERFACES='["lo"]'
CAPTURE_PROFILES='{"compat":"udp and dst port 38917"}'
ENV
systemctl restart monitor-agent
wait_node() {
  for _ in {1..45}; do
    if python3 scripts/verify-upgrade.py "$work" "$1" 2>"$work/errors"; then return; fi
    if [[ $1 == capture ]] && ! grep -Eq 'HTTP Error (503|502|504)' "$work/errors"; then break; fi
    sleep 1
  done
  cat "$work/errors"
  exit 1
}
sleep 4
wait_node capture
"${agent[@]}" --upgrade --skip-deps
"${deploy[@]}" --repair
wait_node verify
"${deploy[@]}" --configure --port 18766
curl -fsS http://127.0.0.1:18766/api/v1/auth/status
"${deploy[@]}" --configure --port 8765
wait_node verify
for name in monitor-panel monitor-agent; do systemctl is-enabled "$name"; done
bash "$work/agent" --uninstall
test -s /var/lib/monitor-agent/monitor.sqlite3
"${agent[@]}" --skip-deps
wait_node verify
bash "$work/agent" --uninstall --purge-data
bash scripts/install-panel.sh --uninstall --purge-data
echo "Binary deployment verified"
