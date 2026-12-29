#!/usr/bin/env bash
# Run only on a disposable GitHub runner. The installer runs inside the guest.
set -Eeuo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $(uname -m) == x86_64 ]] || exit 2
case ${1:-} in
  12) suite=bookworm ;;
  13) suite=trixie ;;
  *) exit 2 ;;
esac
test -c /dev/kvm
work=$(mktemp -d)
cleanup() {
  if [[ -n ${vm:-} ]]; then
    kill "$vm" 2>/dev/null || true
    wait "$vm" || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
files=(dist scripts/verify/verify-native.sh scripts/verify/verify-upgrade.py)
if [[ ${2:-} == --binary ]]; then files+=(VERSION agents scripts/install.sh scripts/update.sh scripts/lib scripts/monitorctl scripts/verify/verify-binary.sh); fi
tar -czf "$work/test.tar.gz" "${files[@]}"
cd "$work"
image="debian-$1-genericcloud-amd64.qcow2"
base="https://cloud.debian.org/images/cloud/$suite/latest"
curl -fsSL --retry 3 "$base/SHA512SUMS" -o sums
awk -v file="$image" '$2==file {print $1 "  " file}' sums > selected
curl -fsSL --retry 3 "$base/$image" -o "$image"
sha512sum -c selected
qemu-img resize -f qcow2 "$image" 20G
for key in client host; do ssh-keygen -q -t ed25519 -N '' -f "$key"; done
printf '[127.0.0.1]:2222 %s\n' "$(cat host.pub)" > known
cat > user-data <<EOF
#cloud-config
users:
  - name: tester
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat client.pub)
ssh_pwauth: false
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' host)
  ed25519_public: $(cat host.pub)
EOF
echo 'instance-id: compat-guest' > meta-data
cloud-localds seed.img user-data meta-data
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 \
  -display none -monitor none -serial file:console.log \
  -drive "if=virtio,file=$image,format=qcow2" -drive if=virtio,file=seed.img,format=raw \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 &
vm=$!
guest() {
  ssh -i client -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o BatchMode=yes -o ConnectTimeout=4 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile=known -p 2222 tester@127.0.0.1 "$@"
}
for _ in {1..40}; do
  kill -0 "$vm"
  if guest true 2>/dev/null; then break; fi
  sleep 2
done
guest "cloud-init status --wait && . /etc/os-release && test \"\$VERSION_ID\" = '$1' && uname -m && df -h /"
guest 'tar xzf -' < test.tar.gz
if [[ ${2:-} == --binary ]]; then
  guest 'sudo bash scripts/verify/verify-binary.sh --disposable-host --guest-reboot'
else
  guest 'sudo bash scripts/verify/verify-native.sh --disposable-host "$PWD/dist" "" --guest-reboot'
fi
before=$(guest 'cat /proc/sys/kernel/random/boot_id')
# Only reboot the ephemeral guest authenticated by the generated host key.
guest 'sudo systemd-run --on-active=2s /usr/bin/systemctl reboot'
for _ in {1..45}; do
  kill -0 "$vm"
  if after=$(guest 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) && [[ -n $after && $after != "$before" ]]; then break; fi
  sleep 2
done
[[ -n $after && $before != "$after" ]]
echo 'New guest boot ID confirmed'
guest 'sudo bash -se' <<'CHECK'
set -Euo pipefail
cloud-init status --wait
work=/root/monitor-reboot-test
for role in panel agent; do
  systemctl is-enabled "monitor-$role"
  if command -v monitorctl >/dev/null; then
    monitorctl --role "$role" status
    systemctl is-active "monitor-$role"
    continue
  fi
  python3 "/opt/monitor-$role/deployment.py" "$role" health "$(readlink -f "/opt/monitor-$role/current")"
done
socat "OPENSSL-LISTEN:18765,bind=127.0.0.1,reuseaddr,fork,cert=$work/ca.pem,key=$work/key.pem,verify=0" TCP:127.0.0.1:8765 </dev/null >"$work/proxy.log" 2>&1 &
proxy=$!
trap 'kill "$proxy" 2>/dev/null || true' EXIT
for _ in {1..30}; do
  kill -0 "$proxy"
  if python3 scripts/verify/verify-upgrade.py "$work" verify 2>"$work/query.err"; then break; fi
  sleep 2
done
python3 scripts/verify/verify-upgrade.py "$work" verify
python3 scripts/verify/verify-upgrade.py "$work" verify candidate
python3 scripts/verify/verify-upgrade.py "$work" capture
if command -v monitorctl >/dev/null; then
  curl -g -fsS --noproxy '*' 'http://[::1]:8765/api/v1/auth/status'
fi
echo 'Guest reboot, automatic startup, both retained batches and new capture passed'
for role in agent panel; do
  if command -v monitorctl >/dev/null; then
    monitorctl --role "$role" uninstall --purge-data --confirm
  else
    bash dist/install.sh --role "$role" --uninstall --purge-data
  fi
  test ! -e "/var/lib/monitor-$role"
  test ! -e "/etc/monitor-$role"
  test ! -e "/opt/monitor-$role"
done
echo 'Guest cleanup passed'
CHECK
