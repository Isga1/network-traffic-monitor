#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
PACKAGE= SHA= PANEL= ADVERTISE= TOKEN_FILE= CA_FILE= UPGRADE=
while (($#)); do
  case "$1" in
    --package) PACKAGE=$2; shift 2;;
    --sha256) SHA=$2; shift 2;;
    --panel) PANEL=$2; shift 2;;
    --advertise) ADVERTISE=$2; shift 2;;
    --enrollment-file) TOKEN_FILE=$2; shift 2;;
    --ca-file) CA_FILE=$2; shift 2;;
    --upgrade) UPGRADE=1; shift;;
    *) echo "Unknown option: $1" >&2; exit 2;;
  esac
done
fail() { echo "Installation failed: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail 'Run with sudo or as root.'
[[ -f $PACKAGE && $SHA =~ ^[a-fA-F0-9]{64}$ && -n $PANEL ]] || fail 'Required: --package FILE --sha256 DIGEST --panel URL'
. /etc/os-release
[[ $ID == ubuntu && ($VERSION_ID == 24.04 || $VERSION_ID == 26.04) && $(uname -m) == x86_64 ]] || fail 'Supported: Ubuntu 24.04 / 26.04 LTS x86_64, apt, systemd.'
[[ $(ps -p 1 -o comm=) == systemd ]] || fail 'systemd must run as PID 1.'
if [[ -n $UPGRADE ]]; then
  [[ -f /etc/monitor-agent/agent.env ]] || fail 'No existing installation. Generate a new enrollment command in Panel.'
else
  [[ ! -e /etc/monitor-agent/agent.env ]] || fail 'Existing installation detected. Use the Panel update command, or uninstall while keeping data before enrolling again.'
fi
[[ $(sha256sum "$PACKAGE" | cut -d' ' -f1) == ${SHA,,} ]] || fail 'Package SHA-256 mismatch. Obtain the expected digest through a trusted channel.'
command -v apt-get >/dev/null || fail 'apt-get is missing.'
WORK=$(mktemp -d /var/tmp/monitor-agent-install.XXXXXX)
trap 'rm -rf -- "$WORK"' EXIT
echo 'wireshark-common wireshark-common/install-setuid boolean true' | debconf-set-selections
apt-get update -qq
if [[ -f /etc/apt/sources.list.d/monitor-agent-universe.list ]] || ! apt-cache show tshark >/dev/null 2>&1; then
  # Minimal Ubuntu images may omit universe, which contains Wireshark.
  printf 'deb https://archive.ubuntu.com/ubuntu %s main universe\ndeb https://archive.ubuntu.com/ubuntu %s-updates main universe\ndeb https://security.ubuntu.com/ubuntu %s-security main universe\n' "$VERSION_CODENAME" "$VERSION_CODENAME" "$VERSION_CODENAME" >/etc/apt/sources.list.d/monitor-agent-universe.list
  apt-get update -qq
fi
apt-get install -y -qq python3 python3-venv python3-pip tshark iproute2 libcap2-bin ca-certificates >/dev/null
python3 - "$PACKAGE" "$WORK" <<'PY'
import hashlib,json,sys,tarfile
from pathlib import Path
target=Path(sys.argv[2])
with tarfile.open(sys.argv[1]) as archive:
    for member in archive.getmembers():
        if not member.isfile() or not (target/member.name).resolve().is_relative_to(target):raise SystemExit('Unsafe package member')
    archive.extractall(target,filter='data')
manifest=json.loads((target/'MANIFEST.json').read_text())
if manifest['version']!='@VERSION@':raise SystemExit('Unsupported package version')
for name,digest in manifest['sha256'].items():
    if not (target/name).resolve().is_relative_to(target) or hashlib.sha256((target/name).read_bytes()).hexdigest()!=digest:raise SystemExit('Manifest mismatch')
PY
getent group wireshark >/dev/null || groupadd --system wireshark
id monitor-agent >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/monitor-agent --shell /usr/sbin/nologin monitor-agent
usermod -a -G wireshark monitor-agent
chown root:wireshark /usr/bin/dumpcap
chmod 0750 /usr/bin/dumpcap
setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap
install -d -m 0755 /opt/monitor-agent /opt/monitor-agent/releases
install -m 0755 "$WORK/scripts/uninstall-agent.sh" /opt/monitor-agent/uninstall-agent.sh
install -d -o monitor-agent -g monitor-agent -m 0700 /var/lib/monitor-agent
install -d -o root -g monitor-agent -m 0750 /etc/monitor-agent
install -d -o root -g root -m 0700 /etc/monitor-agent/credentials
install -d -o monitor-agent -g monitor-agent -m 0700 /var/lib/monitor-agent/captures
# Ubuntu may confine TShark with AppArmor. Extend its site-local include only
# for service-owned capture files; keep the distribution profile enforcing.
for PROFILE in /etc/apparmor.d/tshark /etc/apparmor.d/usr.bin.tshark; do
  [[ -f $PROFILE ]] || continue
  command -v apparmor_parser >/dev/null || fail 'AppArmor profile found but apparmor_parser is unavailable.'
  LOCAL_NAME=$(basename "$PROFILE")
  grep -q "<local/$LOCAL_NAME>" "$PROFILE" || fail "Review $PROFILE: expected a site-local include."
  printf 'owner /var/lib/monitor-agent/captures/** r,\n' > /etc/apparmor.d/local/monitor-agent-tshark
  chmod 0644 /etc/apparmor.d/local/monitor-agent-tshark
  touch "/etc/apparmor.d/local/$LOCAL_NAME"
  grep -q '^include if exists <local/monitor-agent-tshark>$' "/etc/apparmor.d/local/$LOCAL_NAME" || printf '\ninclude if exists <local/monitor-agent-tshark>\n' >> "/etc/apparmor.d/local/$LOCAL_NAME"
  apparmor_parser -r "$PROFILE"
done
RELEASE=/opt/monitor-agent/releases/@VERSION@
if [[ -e $RELEASE ]]; then
  if [[ -n $UPGRADE ]] && cmp -s "$WORK/MANIFEST.json" "$RELEASE/MANIFEST.json" && [[ $(readlink -f /opt/monitor-agent/current) == "$RELEASE" ]]; then
    echo 'Agent @VERSION@ is already installed. Local credentials and data are preserved.'; exit 0
  fi
  cmp -s "$WORK/MANIFEST.json" "$RELEASE/MANIFEST.json" || fail 'Release directory already exists with different content; do not overwrite an immutable release.'
fi
install -d -m 0755 "$RELEASE"
cp -a "$WORK/backend" "$WORK/requirements.txt" "$WORK/VERSION" "$WORK/MANIFEST.json" "$RELEASE/"
chmod -R a+rX "$RELEASE"
python3 -m venv "$RELEASE/.venv"
"$RELEASE/.venv/bin/pip" install --disable-pip-version-check --no-cache-dir -q -r "$RELEASE/requirements.txt"
chmod -R a+rX "$RELEASE"
"$RELEASE/.venv/bin/python" -c 'import fastapi,uvicorn,zstandard,multipart,httpx'
runuser -u monitor-agent -- /usr/bin/dumpcap -D >/dev/null || fail 'dumpcap cannot enumerate interfaces. Check file capabilities, wireshark group and host capture restrictions.'
runuser -u monitor-agent -- /usr/bin/tshark -v >/dev/null
PROBE=/var/lib/monitor-agent/captures/.install-probe.pcapng
runuser -u monitor-agent -- /usr/bin/dumpcap -q -i lo -f 'udp and port 9' -a duration:1 -w "$PROBE" >/dev/null 2>&1 || fail 'Low-privilege capture failed; check capabilities and host capture policy.'
if ! runuser -u monitor-agent -- /usr/bin/tshark -n -r "$PROBE" -T fields -e frame.number >/dev/null; then
  rm -f -- "$PROBE"
  fail 'TShark cannot read service-owned PCAPNG. Review the AppArmor local include and file permissions.'
fi
rm -f -- "$PROBE"
if [[ -z $UPGRADE ]]; then
if [[ -z $TOKEN_FILE ]]; then
  read -r -s -p 'One-time enrollment token (valid 10 minutes): ' ENROLLMENT </dev/tty; echo
  printf '%s' "$ENROLLMENT" > "$WORK/enrollment"
  unset ENROLLMENT
  TOKEN_FILE=$WORK/enrollment
else
  [[ -f $TOKEN_FILE && $(stat -c %a "$TOKEN_FILE") == 600 && $(stat -c %u "$TOKEN_FILE") == 0 ]] || fail 'Enrollment file must be root-owned, mode 0600.'
fi
# The bootstrap response is consumed in memory and written only to the restricted
# environment file. Neither permanent nor enrollment credentials are printed.
python3 - "$PANEL" "$ADVERTISE" "$TOKEN_FILE" "$CA_FILE" <<'PY'
import json,os,sqlite3,ssl,sys,time,urllib.error,urllib.parse,urllib.request
panel,advertise,file,ca=sys.argv[1:]
parts=urllib.parse.urlsplit(panel)
if parts.scheme!='https' and not (parts.scheme=='http' and parts.hostname in ('127.0.0.1','localhost','::1')):raise SystemExit('Panel needs HTTPS or an SSH loopback tunnel')
body={'enrollment_token':open(file).read().strip()}
if advertise:body['base_url']=advertise
body=json.dumps(body).encode()
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca or None)))
try:
    with opener.open(urllib.request.Request(panel.rstrip('/')+'/api/v1/enrollments/exchange',data=body,headers={'Content-Type':'application/json'}),timeout=30) as response:result=json.load(response)
except urllib.error.HTTPError as error:raise SystemExit('Enrollment refused (HTTP %s); create a fresh one-time credential and verify the advertised URL'%error.code)
with open('/etc/monitor-agent/credentials/token.env','w',encoding='ascii') as secret:
    secret.write('AGENT_TOKEN='+result['agent_token']+'\n')
fd=os.open('/etc/monitor-agent/agent.env',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o640)
with os.fdopen(fd,'w') as output:
    output.write('MONITOR_MODE=agent\nMONITOR_DATA_DIR=/var/lib/monitor-agent\nMONITOR_NO_WEB=1\n')
    if result['transport']=='wss':
        output.write('AGENT_PANEL_URL='+('wss' if parts.scheme=='https' else 'ws')+'://'+parts.netloc+'\nAGENT_NODE_ID='+result['node_id']+'\n')
    if ca:output.write('NODE_CA_BUNDLE=/etc/monitor-agent/panel-ca.pem\n')
database='/var/lib/monitor-agent/monitor.sqlite3'
if os.path.exists(database):
    with sqlite3.connect(database) as connection:
        if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_credentials'").fetchone():
            connection.execute('INSERT OR REPLACE INTO agent_credentials VALUES (1,?,?)',(result['agent_token'],time.time()))
print('Enrolled node '+result['node_id'])
PY
chown root:monitor-agent /etc/monitor-agent/agent.env
if [[ -n $CA_FILE ]]; then install -o root -g monitor-agent -m 0640 "$CA_FILE" /etc/monitor-agent/panel-ca.pem; fi
else
  # Finish preparing the new environment before interrupting the old service.
  systemctl stop monitor-agent.service
  python3 - <<'PY'
import sqlite3,time
from pathlib import Path
path=Path('/var/lib/monitor-agent/monitor.sqlite3')
if path.exists():
    with sqlite3.connect(path) as source,sqlite3.connect(str(path)+'.pre-@VERSION@-'+str(int(time.time()))+'.bak') as target:source.backup(target)
PY
  chown monitor-agent:monitor-agent /var/lib/monitor-agent/*.bak 2>/dev/null || true
fi
ln -s "$RELEASE" /opt/monitor-agent/current.new
mv -Tf /opt/monitor-agent/current.new /opt/monitor-agent/current
install -m 0644 "$WORK/scripts/monitor-agent.service" /etc/systemd/system/monitor-agent.service
systemctl daemon-reload
systemctl enable monitor-agent.service
systemctl restart monitor-agent.service
sleep 2
systemctl is-active --quiet monitor-agent.service || fail 'Service failed. Inspect: journalctl -u monitor-agent -n 50 (credentials are never logged).'
echo 'Agent installed: @VERSION@. WSS enrollments open no Agent listening port. Check the online state and version in Panel.'
echo 'Update: copy the versioned update command from Panel. Uninstall (keep data): sudo /opt/monitor-agent/uninstall-agent.sh'
