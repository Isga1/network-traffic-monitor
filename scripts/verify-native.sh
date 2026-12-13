#!/usr/bin/env bash
# Disposable systemd test machines only. Never adopt existing installations.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && ${1:-} == --disposable-host ]] || exit 2
for role in panel agent; do
  for path in /opt/monitor-$role /etc/monitor-$role /var/lib/monitor-$role /etc/systemd/system/monitor-$role.service; do
    [[ ! -e $path && ! -L $path ]] || { echo 'Refusing to touch existing installation'; exit 1; }
  done
done
W=$(mktemp -d)
trap 'rm -rf -- "$W"' EXIT
case $(uname -m) in x86_64) ARCH=amd64;; aarch64) ARCH=arm64;; *) exit 2;; esac
checker=$(realpath "$(dirname "$0")/verify-upgrade.py")
cd "${2:?expected release directory}"
sha256sum -c SHA256SUMS
panel=(monitor-panel-*.tar.gz)
agent=(monitor-agent-*-linux-"$ARCH".tar.gz)
[[ ${#agent[@]} == 1 && ${#panel[@]} == 1 ]]
origin=http://127.0.0.1:8765
deploy() {
  local role=$1 file=$2
  shift 2
  bash install.sh --role "$role" --package "$file" --sha256 "$(cut -d' ' -f1 "$file.sha256")" --panel "$origin" "$@"
}
python3 -c 'import secrets;print(secrets.token_urlsafe(32))' > "$W/password"
deploy panel "$panel" --password-file "$W/password"
python3 - "$W" "$origin" <<'PY'
import http.cookiejar, json, sys, urllib.request
from pathlib import Path
root=Path(sys.argv[1])
client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def post(path, data):
    with client.open(urllib.request.Request(sys.argv[2]+"/api/v1/"+path, data=json.dumps(data).encode(), headers={"Content-Type":"application/json"}),timeout=10) as reply:
        return json.load(reply)
post("auth/login", {"password":(root/"password").read_text().strip()})
token=post("enrollments", {"name":"native-test", "transport":"wss"})["enrollment_token"]
(root/"token").write_text(token)
PY
if [[ -n ${3:-} ]]; then
  previous=$(realpath "$3")
  (cd "$previous" && sha256sum -c monitor-agent-0.7.10.tar.gz.sha256)
  legacy=$previous/monitor-agent-0.7.10.tar.gz
  tar xzf "$legacy" -C "$W" scripts/install-agent.sh
  bash "$W/scripts/install-agent.sh" --package "$legacy" --sha256 "$(cut -d' ' -f1 "$legacy.sha256")" --panel "$origin" --enrollment-file "$W/token"
  test "$(cat /opt/monitor-agent/current/VERSION)" = 0.7.10
else
  deploy agent "$agent" --enrollment-file "$W/token"
fi
cat >> /etc/monitor-agent/agent.env <<'PROFILE'
CAPTURE_INTERFACES='["lo"]'
CAPTURE_PROFILES='{"compat":"udp and dst port 38917"}'
PROFILE
systemctl restart monitor-agent
verify_connection() {
  python3 - "$W" "$origin" <<'PY'
import http.cookiejar,json,sys,time,urllib.request
from pathlib import Path
base=sys.argv[2]+"/api/v1/"
client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
client.open(urllib.request.Request(base+"auth/login", data=json.dumps({"password":(Path(sys.argv[1])/"password").read_text().strip()}).encode(),headers={"Content-Type":"application/json"}),timeout=10).close()
for _ in range(20):
    with client.open(base+"nodes",timeout=10) as r:
        nodes=json.load(r)["items"]
    if len(nodes)==1 and nodes[0]["reachability"]=="online":
        print("Agent connected")
        break
    time.sleep(1)
else:
    raise SystemExit("Agent failed to connect")
PY
}
verify_connection
python3 "$checker" "$W" capture
deploy agent "$agent" --upgrade
verify_connection
python3 "$checker" "$W" verify

# Exercise the production switch with synthetic version IDs on this throwaway
# runner. Do not label these fixtures as actual historical releases.
app=/opt/monitor-agent
old=$(readlink -f "$app/current")
unit=/etc/systemd/system/monitor-agent.service
data=/var/lib/monitor-agent
printf 'keep' > "$data/captures/.rollback-probe"
snapshot=$(sha256sum /etc/monitor-agent/agent.env)
for version in 9000.0.1 9000.0.2; do
  cp -a "$old" "$app/releases/$version"
  printf '%s\n' "$version" > "$app/releases/$version/VERSION"
done
sed '/^ExecStart=/i ExecStartPre=/usr/bin/false' "$unit" > "$W/broken.service"
if python3 "$app/deployment.py" agent upgrade "$app/releases/9000.0.1" "$W/broken.service" 2>"$W/rejected"; then
  echo 'Broken service unexpectedly accepted' >&2
  exit 1
fi
grep -q 'CalledProcessError' "$W/rejected"
test "$(readlink -f "$app/current")" = "$old"
test ! -e "$app/pending.json"
python3 "$app/deployment.py" agent health "$old"
test "$(cat "$data/captures/.rollback-probe")" = keep
cp "$unit" "$W/healthy.service"
python3 "$app/deployment.py" agent upgrade "$app/releases/9000.0.2" "$W/healthy.service"
test "$(readlink -f "$app/current")" = "$app/releases/9000.0.2"
test "$snapshot" = "$(sha256sum /etc/monitor-agent/agent.env)"
test "$(cat "$data/captures/.rollback-probe")" = keep
verify_connection
python3 "$checker" "$W" verify
echo 'Rollback and synthetic version switch passed'
bash install.sh --role agent --uninstall
test -s /var/lib/monitor-agent/monitor.sqlite3
deploy agent "$agent"
verify_connection
python3 "$checker" "$W" verify
for role in agent panel; do
  bash install.sh --role "$role" --uninstall --purge-data
  test ! -e "/var/lib/monitor-$role"
  test ! -e "/etc/monitor-$role"
  test ! -e "/opt/monitor-$role"
done
echo 'Native installation, connection, reinstall and removal passed'
