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
panelctl=(monitorctl --role panel)
agentctl=(monitorctl --role agent)
agent_file=agents/monitor-agent-linux-$arch
agent_install=(bash scripts/install.sh --role agent --package "$agent_file" --sha256 "$(cut -d' ' -f1 "$agent_file.sha256")")
start=$(date +%s%3N)
# Mirror tagged GitHub requests with the checkout and actual native executables.
curl() {
  local url path
  for url in "$@"; do
    case "$url" in
      https://github.com/Isga1/network-traffic-monitor/releases/latest)
        echo "https://github.com/Isga1/network-traffic-monitor/releases/tag/v$(cat VERSION)"; return ;;
      https://github.com/Isga1/network-traffic-monitor/releases/download/v"$(cat VERSION)"/*)
        path=${url##*/}
        if [[ $path == monitor-panel-* ]]; then cp "dist/$path" "${@: -1}"; else cp "agents/$path" "${@: -1}"; fi
        return ;;
      https://raw.githubusercontent.com/Isga1/network-traffic-monitor/v"$(cat VERSION)"/scripts/*)
        cp "scripts/${url#*/scripts/}" "${@: -1}"; return ;;
    esac
  done
  command curl "$@"
}
export -f curl
/usr/bin/python3 - "$work/password" <<'PYTEST'
import os,pexpect,sys
password=open(sys.argv[1]).read().strip()
c=pexpect.spawn('/bin/bash',['scripts/install.sh', '--lang', 'en'], encoding="utf8", timeout=90)
for prompt,value in [('Listen address','dual'),('Listen port',''),('Public HTTPS',''),
                     ('Administrator password',password),('Confirm password',password),('Install Wireshark','n'),('Download optional DB-IP','n')]:
    c.expect_exact(prompt)
    c.sendline(value)
c.expect(pexpect.EOF)
c.close()
assert c.exitstatus==0
env=dict(os.environ, TERM="xterm-256color")
env.pop("NO_COLOR", None)
menu=pexpect.spawn('/usr/local/bin/monitorctl',['--role', 'panel', '--lang', 'en'], env=env, encoding="utf8", timeout=15)
menu.expect_exact('\x1b[1;36m')
menu.expect_exact('Choose:')
menu.sendline('11')
menu.expect_exact('[en/zh]')
menu.sendline('zh')
menu.expect_exact('请选择')
menu.sendline('0')
menu.expect(pexpect.EOF)
menu.close()
assert menu.exitstatus==0 and open('/etc/monitorctl.lang').read().strip()=='zh'
PYTEST
test -x /usr/local/bin/monitorctl
"${panelctl[@]}" status
"${panelctl[@]}" language en
if bash scripts/install.sh --yes --skip-deps --version "$version"; then exit 1; fi
curl -g -fsS --noproxy '*' 'http://[::1]:8765/api/v1/auth/status'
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
assert info["source"]=="github" and "bootstrap_sha256" not in info
# Run the actual generated command as root in this disposable environment.
(work/"command").write_text(data["install_command"].replace(" | sudo bash -c ", " | bash -c ", 1))
PY
test "$(curl -s -o /dev/null -w '%{http_code}' "$url/api/v1/releases/$version/monitor-agent-linux-$arch")" = 404
if "${agent_install[@]}" --panel "$url" --skip-deps --enrollment-file "$work/token"; then exit 1; fi
test ! -e /usr/local/bin/monitor-agent
bash "$work/command"
rm -f -- "$work/command" "$work/token"
cat >>/etc/monitor-agent/agent.env <<'ENV'
CAPTURE_INTERFACES='["lo"]'
CAPTURE_PROFILES='{"compat":"udp and dst port 38917"}'
ENV
measure_restart monitor-agent
wait_node() {
  for _ in {1..45}; do
    if python3 scripts/verify/verify-upgrade.py "$work" "$1" 2>"$work/errors"; then return; fi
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
"${panelctl[@]}" configure --panel "$external"
"${agentctl[@]}" configure --panel "$external" --ca-file "$work/ca.pem" --yes
grep -Fxq "AGENT_PANEL_URL=wss://127.0.0.1:18765" /etc/monitor-agent/agent.env
wait_node verify
"${agentctl[@]}" update --skip-deps --yes --package "$agent_file"
if [[ ${2:-} != --guest-reboot ]]; then
  # The standalone updater reads source from the same tag as its executable.
  cp scripts/update.sh "$work/update.sh"
  bash "$work/update.sh" --version "$version" --role panel --yes --skip-deps
fi
"${panelctl[@]}" repair --yes --skip-deps --package "$file"
openssl rand -hex 24 > "$work/password"
"${panelctl[@]}" password --password-file "$work/password"
wait_node verify
# Port conflict forces rollback after the snapshot, before the switch.
if "${panelctl[@]}" configure --port 18765; then exit 1; fi
test ! -e /var/lib/monitor-panel-backups/binary-pending.json
wait_node verify
"${panelctl[@]}" configure --port 81
test "$(systemctl show monitor-panel -p User --value)" = monitor-panel
test "$(systemctl show monitor-panel -p AmbientCapabilities --value)" = cap_net_bind_service
curl -fsS http://127.0.0.1:81/api/v1/auth/status
curl -g -fsS --noproxy '*' 'http://[::1]:81/api/v1/auth/status'
"${panelctl[@]}" configure --port 8765
wait_node verify
for name in monitor-panel monitor-agent; do systemctl is-enabled "$name"; done
"${agentctl[@]}" uninstall
test -s /var/lib/monitor-agent/monitor.sqlite3
"${agent_install[@]}" --yes --skip-deps
wait_node verify
if [[ ${2:-} == --guest-reboot ]]; then
  python3 scripts/verify/verify-upgrade.py "$work" capture candidate
  mkdir -m 700 /root/monitor-reboot-test
  cp "$work"/{password,ca.pem,key.pem,capture.json,candidate.json} /root/monitor-reboot-test/
  exit 0
fi
"${agentctl[@]}" uninstall --purge-data --confirm
"${panelctl[@]}" uninstall --purge-data --confirm
test -x /usr/local/bin/monitorctl
echo "Binary deployment verified"
