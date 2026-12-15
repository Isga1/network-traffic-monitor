#!/usr/bin/env bash
# Disposable systemd test machines only. Never adopt existing installations.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && ${1:-} == --disposable-host ]] || exit 2
for role in panel agent; do
  for path in /opt/monitor-$role /etc/monitor-$role /var/lib/monitor-$role /etc/systemd/system/monitor-$role.service /etc/init.d/monitor-$role; do
    [[ ! -e $path && ! -L $path ]] || { echo 'Refusing to touch existing installation'; exit 1; }
  done
done
W=$(mktemp -d)
cleanup() {
  if [[ -n ${proxy:-} ]]; then kill "$proxy" 2>/dev/null || true; fi
  rm -rf -- "$W"
}
trap cleanup EXIT
case $(uname -m) in x86_64) ARCH=amd64;; aarch64) ARCH=arm64;; *) exit 2;; esac
checker=$(realpath "$(dirname "$0")/verify-upgrade.py")
cd "${2:?expected release directory}"
sha256sum -c SHA256SUMS
panel=(monitor-panel-*.tar.gz)
agent=(monitor-agent-*-linux-"$ARCH".tar.gz)
[[ ${#agent[@]} == 1 && ${#panel[@]} == 1 ]]
origin=http://127.0.0.1:8765
external=https://127.0.0.1:18765
deploy() {
  local role=$1 file=$2
  shift 2
  bash install.sh --role "$role" --package "$file" --sha256 "$(cut -d' ' -f1 "$file.sha256")" --panel "$external" "$@"
}
if command -v dnf >/dev/null; then
  dnf -qy install openssl socat procps-ng
  openssl rand -hex 32 > "$W/password"
else
  python3 -c 'import secrets;print(secrets.token_urlsafe(32))' > "$W/password"
fi
deploy panel "$panel" --password-file "$W/password"
# Loopback-only TLS terminator. Only the test Agent trusts this temporary certificate.
if command -v dnf >/dev/null; then
  python3() { /opt/monitor-panel/current/.venv/bin/python "$@"; }
else
  if [[ -f /etc/alpine-release ]]; then apk add --no-cache socat openssl procps-ng; else
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq socat openssl >/dev/null
  fi
fi
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout "$W/key.pem" -out "$W/ca.pem" 2>/dev/null
# A forked WSS connection can outlive the listener until the guest reboots.
# Do not let any proxy process hold open the SSH session's output pipes.
socat "OPENSSL-LISTEN:18765,bind=127.0.0.1,reuseaddr,fork,cert=$W/ca.pem,key=$W/key.pem,verify=0" TCP:127.0.0.1:8765 </dev/null >"$W/proxy.log" 2>&1 &
proxy=$!
for _ in {1..20}; do
  kill -0 "$proxy"
  openssl s_client -connect 127.0.0.1:18765 -verify_ip 127.0.0.1 -verify_return_error -CAfile "$W/ca.pem" </dev/null >/dev/null 2>&1 && break
  sleep .2
done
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
  bash "$W/scripts/install-agent.sh" --package "$legacy" --sha256 "$(cut -d' ' -f1 "$legacy.sha256")" --panel "$external" --ca-file "$W/ca.pem" --enrollment-file "$W/token"
  test "$(cat /opt/monitor-agent/current/VERSION)" = 0.7.10
else
  deploy agent "$agent" --ca-file "$W/ca.pem" --enrollment-file "$W/token"
fi
grep -Fxq 'AGENT_PANEL_URL=wss://127.0.0.1:18765' /etc/monitor-agent/agent.env
cat >> /etc/monitor-agent/agent.env <<'PROFILE'
CAPTURE_INTERFACES='["lo"]'
CAPTURE_PROFILES='{"compat":"udp and dst port 38917"}'
PROFILE
restart_service() {
  if [[ -f /etc/alpine-release ]]; then rc-service "$1" restart; else systemctl restart "$1"; fi
}
restart_service monitor-agent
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
if [[ ${4:-} == --onefile ]]; then
  root=$(dirname "$(dirname "$checker")")
  cd "$root"
  panel=dist/monitor-panel-linux-$ARCH
  agent=agents/monitor-agent-linux-$ARCH
  (cd dist && sha256sum -c *.sha256)
  (cd agents && sha256sum -c *.sha256)
  snapshot=$(sha256sum /etc/monitor-agent/credentials/token.env /etc/monitor-panel/credentials/admin-password)
  bash scripts/install-panel.sh --upgrade --yes --skip-deps --package "$panel" --sha256 "$(cut -d' ' -f1 "$panel.sha256")"
  curl -fsS "$origin/api/v1/releases/$(cat VERSION)/bootstrap-agent.sh" -o "$W/bootstrap"
  printf '\nMONITOR_SEGMENT_SECONDS=1\n' >>/etc/monitor-agent/agent.env
  bash "$W/bootstrap" --upgrade --panel "$external" --ca-file "$W/ca.pem" "--$ARCH-sha256" "$(cut -d' ' -f1 "$agent.sha256")" --skip-deps
  test "$snapshot" = "$(sha256sum /etc/monitor-agent/credentials/token.env /etc/monitor-panel/credentials/admin-password)"
  verify_connection
  python3 "$checker" "$W" verify
  python3 "$checker" "$W" rotate
  # Verify the legacy upgrade and the separate opt-in SQLite conversion.
  sqlite_schema() {
    python3 -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("PRAGMA user_version").fetchone()[0])' /var/lib/monitor-agent/monitor.sqlite3
  }
  test "$(sqlite_schema)" = 14
  /usr/local/bin/monitor-agent --manage migrate --confirm | tee "$W/migration"
  test "$(sqlite_schema)" = 15
  verify_connection
  python3 "$checker" "$W" verify
  migration_backup=$(awk '/^Backup / {print $2}' "$W/migration")
  /usr/local/bin/monitor-agent --manage restore --backup-id "${migration_backup##*/}" --confirm
  test "$(sqlite_schema)" = 14
  verify_connection
  python3 "$checker" "$W" verify
  echo 'Explicit v14-to-v15 migration and matched backup restore passed'
  # Kill the transaction manager after switching to a deliberately blocked unit.
  unit=/etc/systemd/system/monitor-agent.service
  sed '/^ExecStart=/i ExecStartPre=/bin/sleep 50' "$unit" > "$W/blocked"
  /usr/local/bin/monitor-agent --manage install --unit "$W/blocked" &
  parent=$!
  for _ in {1..80}; do
    if grep -q '^ExecStartPre=/bin/sleep' "$unit" && [[ $(systemctl show monitor-agent -p SubState --value) == start-pre ]]; then break; fi
    sleep .5
  done
  test "$(systemctl show monitor-agent -p SubState --value)" = start-pre
  child=$(pgrep -P "$parent" -x monitor-agent)
  kill -KILL "$child"
  wait "$parent" || true
  test -f /var/lib/monitor-agent-backups/binary-pending.json
  bash "$W/bootstrap" --recover
  test ! -f /var/lib/monitor-agent-backups/binary-pending.json
  verify_connection
  python3 "$checker" "$W" verify
  echo 'Source migration, rotation and interrupted upgrade recovery passed'
  exit 0
fi
deploy agent "$agent" --upgrade
verify_connection
pid=$(cut -d" " -f1 /run/monitor-agent/ready)
grep -Eq '^CapEff:[[:space:]]+0+$' "/proc/$pid/status"
test "$(ps -p "$pid" -o user:32= | xargs)" = monitor-agent
python3 "$checker" "$W" verify
restart_service monitor-panel
python3 /opt/monitor-panel/deployment.py panel health "$(readlink -f /opt/monitor-panel/current)"
verify_connection
python3 "$checker" "$W" verify
echo 'Verified WSS reconnection after Panel restart'
python3 "$checker" "$W" capture candidate

# Exercise the production switch with synthetic version IDs on this throwaway
# runner. Do not label these fixtures as actual historical releases.
app=/opt/monitor-agent
old=$(readlink -f "$app/current")
unit=/etc/systemd/system/monitor-agent.service
if [[ -f /etc/alpine-release ]]; then unit=/etc/init.d/monitor-agent; fi
data=/var/lib/monitor-agent
printf 'keep' > "$data/captures/.rollback-probe"
snapshot=$(sha256sum /etc/monitor-agent/agent.env)
for version in 9000.0.1 9000.0.2; do
  cp -a "$old" "$app/releases/$version"
  printf '%s\n' "$version" > "$app/releases/$version/VERSION"
done
if [[ -f /etc/alpine-release ]]; then
  sed '/^start_pre() {/a\    return 1' "$unit" > "$W/broken.service"
else
  sed '/^ExecStart=/i ExecStartPre=/usr/bin/false' "$unit" > "$W/broken.service"
fi
if python3 "$app/deployment.py" agent upgrade "$app/releases/9000.0.1" "$W/broken.service" 2>"$W/rejected"; then
  echo 'Broken service unexpectedly accepted' >&2
  exit 1
fi
grep -q 'CalledProcessError' "$W/rejected"
test "$(readlink -f "$app/current")" = "$old"
test ! -e "$app/pending.json"
python3 "$app/deployment.py" agent health "$old"
test "$(cat "$data/captures/.rollback-probe")" = keep
verify_connection
python3 "$checker" "$W" verify
python3 "$checker" "$W" verify candidate
cp "$unit" "$W/healthy.service"
python3 "$app/deployment.py" agent upgrade "$app/releases/9000.0.2" "$W/healthy.service"
test "$(readlink -f "$app/current")" = "$app/releases/9000.0.2"
test "$snapshot" = "$(sha256sum /etc/monitor-agent/agent.env)"
test "$(cat "$data/captures/.rollback-probe")" = keep
verify_connection
python3 "$checker" "$W" verify
python3 "$checker" "$W" verify candidate
echo 'Rollback and synthetic version switch passed'
bash install.sh --role agent --uninstall
test -s /var/lib/monitor-agent/monitor.sqlite3
deploy agent "$agent"
verify_connection
python3 "$checker" "$W" verify
python3 "$checker" "$W" verify candidate
# The KVM harness performs the final checks and purge after a real guest reboot.
if [[ ${4:-} == --guest-reboot ]]; then
  test "$(systemd-detect-virt --vm)" = kvm
  mkdir -m 700 /root/monitor-reboot-test
  cp "$W"/{password,ca.pem,key.pem,capture.json,candidate.json} /root/monitor-reboot-test/
  echo 'Guest prepared for reboot'
  exit 0
fi
for role in agent panel; do
  bash install.sh --role "$role" --uninstall --purge-data
  test ! -e "/var/lib/monitor-$role"
  test ! -e "/etc/monitor-$role"
  test ! -e "/opt/monitor-$role"
done
echo 'Native installation, connection, reinstall and removal passed'
