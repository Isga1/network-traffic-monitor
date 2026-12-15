#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && ${1:-} == --disposable-host ]] || exit 2
for name in monitor-agent monitor-panel; do
  for prefix in /opt /usr/local/bin /etc /var/lib; do test ! -e "$prefix/$name"; done
  test ! -e "/etc/systemd/system/$name.service"
done
work=$(mktemp -d)
trap 'if [[ -n ${proxy:-} ]]; then kill "$proxy" || true; fi; rm -rf -- "$work"' EXIT
case $(uname -m) in x86_64) arch=amd64;; aarch64) arch=arm64;; *) exit 2;; esac
file=dist/monitor-panel-linux-$arch
version=$(cat VERSION)
url=http://127.0.0.1:8765
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssl curl socat ca-certificates python3-pexpect >/dev/null
external=https://127.0.0.1:18765
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout "$work/key.pem" -out "$work/ca.pem" 2>/dev/null
# A forked WSS connection can outlive the listener until the guest reboots.
# Do not let any proxy process hold open the SSH session's output pipes.
socat "OPENSSL-LISTEN:18765,bind=127.0.0.1,reuseaddr,fork,cert=$work/ca.pem,key=$work/key.pem,verify=0" TCP:127.0.0.1:8765 </dev/null >"$work/proxy.log" 2>&1 &
proxy=$!
for _ in {1..20}; do
  kill -0 "$proxy"
  openssl s_client -connect 127.0.0.1:18765 -verify_ip 127.0.0.1 -verify_return_error -CAfile "$work/ca.pem" </dev/null >/dev/null 2>&1 && break
  sleep .2
done
openssl rand -hex 24 > "$work/password"
deploy=(bash scripts/install-panel.sh --package "$file" --sha256 "$(cut -d' ' -f1 "$file.sha256")" --yes --skip-deps)
start=$(date +%s%3N)
# The private repository has no public candidate release. Mirror only GitHub
# release requests in the test subprocess, with the actual candidate files.
(
  curl() {
    case "$*" in
      *"/releases/latest") echo "https://github.com/Isga1/network-traffic-monitor/releases/tag/v$(cat VERSION)" ;;
      *"/releases/download/v$(cat VERSION)/"*) local src=${@: -3:1}; cp "dist/${src##*/}" "${@: -1}" ;;
      *) command curl "$@" ;;
    esac
  }
  export -f curl
  /usr/bin/python3 - "$work/password" "$external" <<'PY'
import pexpect,sys
password=open(sys.argv[1]).read().strip()
c=pexpect.spawn('/bin/bash',['scripts/install-panel.sh'], encoding="utf8", timeout=90)
for prompt,value in [('Listen address',''),('Listen port',''),('Public HTTPS',''),
                     ('Administrator password',password),('Confirm password',password),('Install Wireshark','n'),('Download optional DB-IP','n')]:
    c.expect_exact(prompt)
    c.sendline(value)
c.expect(pexpect.EOF)
c.close()
assert c.exitstatus==0
PY
  bash scripts/install-panel.sh --yes --skip-deps --version "$version"
)
echo "Panel installation including readiness $(( $(date +%s%3N) - start )) ms"
measure_restart() {
  local start pid
  start=$(date +%s%3N)
  systemctl restart "$1"
  pid=$(systemctl show "$1" -p MainPID --value)
  for _ in {1..300}; do
    if grep -qsFx "$pid $version" "/run/$1/ready"; then
      echo "$1 restart to ready $(( $(date +%s%3N) - start )) ms"
      systemctl show "$1" -p MemoryCurrent -p MemoryPeak
      return
    fi
    sleep .1
  done
  return 1
}
measure_restart monitor-panel
sleep 1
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
assert info["local_available"] and not info["remote_available"]
data=api("enrollments",{"name":"binary-test","transport":"wss","local":True})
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
measure_restart monitor-agent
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
sqlite_schema() {
  python3 -c 'import sqlite3,sys; print(sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute("PRAGMA user_version").fetchone()[0])' "$1"
}
test "$(sqlite_schema /var/lib/monitor-agent/monitor.sqlite3)" = 15
test "$(sqlite_schema /var/lib/monitor-panel/monitor.sqlite3)" = 15
"${deploy[@]}" --configure --panel "$external"
"${agent[@]}" --configure --panel "$external" --ca-file "$work/ca.pem" --yes
grep -Fxq "AGENT_PANEL_URL=wss://127.0.0.1:18765" /etc/monitor-agent/agent.env
wait_node verify
agent+=(--ca-file "$work/ca.pem")
"${agent[@]}" --upgrade --skip-deps
"${deploy[@]}" --repair
openssl rand -hex 24 > "$work/password"
"${deploy[@]}" --password --password-file "$work/password"
wait_node verify
# Port conflict forces rollback after the snapshot, before the switch.
if "${deploy[@]}" --configure --port 18765; then exit 1; fi
test ! -e /var/lib/monitor-panel-backups/binary-pending.json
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
if [[ ${2:-} == --guest-reboot ]]; then
  python3 scripts/verify-upgrade.py "$work" capture candidate
  mkdir -m 700 /root/monitor-reboot-test
  cp "$work"/{password,ca.pem,key.pem,capture.json,candidate.json,agent} /root/monitor-reboot-test/
  exit 0
fi
bash "$work/agent" --uninstall --purge-data
bash scripts/install-panel.sh --uninstall --purge-data
echo "Binary deployment verified"
