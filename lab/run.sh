#!/usr/bin/env bash
# Run with sudo on a disposable Ubuntu runner.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d "${PWD}/evidence.XXXXXX")
chmod 755 "$out"
keys=$(mktemp -d)
ns="ssh-course-$$"
cleanup() {
  for pid in $(ip netns pids "$ns"); do kill "$pid" 2>/dev/null || true; done
  ip netns del "$ns"
  rm -rf -- "$keys"
}
ip netns add "$ns"
trap cleanup EXIT
inside() { ip netns exec "$ns" "$@"; }
inside ip link set lo up
for name in host accepted rejected; do
  ssh-keygen -q -t ed25519 -N '' -f "$keys/$name"
done
mkdir -p /run/sshd
cat > "$keys/config" <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $keys/host
PidFile $keys/pid
AuthorizedKeysFile $keys/accepted.pub
StrictModes no
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
LogLevel VERBOSE
EOF
printf '[127.0.0.1]:2222 %s\n' "$(cat "$keys/host.pub")" > "$keys/known_hosts"
inside /usr/sbin/sshd -t -f "$keys/config"
inside /usr/sbin/sshd -D -e -f "$keys/config" 2> >(
  while IFS= read -r line; do
    printf '%s lab sshd: %s\n' "$(date -u +%FT%T.%NZ)" "$line"
  done > "$out/auth.log"
) &
login() {
  inside ssh -F /dev/null -p 2222 -b "$1" -i "$keys/$2" \
    -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=2 \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$keys/known_hosts" root@127.0.0.1 true
}
record() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$out/checks.txt"; }
for attempt in {1..50}; do
  if inside ss -ltnH 'sport = :2222' | grep -q LISTEN; then break; fi
  sleep .1
done
login 127.0.0.2 accepted
login 127.0.0.3 accepted
record 'Baseline passed from both test clients.'
for attempt in {1..5}; do
  if login 127.0.0.2 rejected; then exit 1; fi
done
for attempt in {1..50}; do
  python3 analyze_ssh.py "$out/auth.log" > "$out/timeline.txt"
  if grep -q 'ALERT: 127.0.0.2 reached 5' "$out/timeline.txt"; then break; fi
  sleep .1
done
grep 'ALERT: 127.0.0.2 reached 5' "$out/timeline.txt"
inside iptables -I INPUT -s 127.0.0.2 -d 127.0.0.1 -p tcp --dport 2222 -j REJECT --reject-with tcp-reset
record 'Applied SSH source restriction to 127.0.0.2.'
if login 127.0.0.2 accepted; then exit 1; fi
login 127.0.0.3 accepted
inside iptables -nvxL INPUT > "$out/firewall.txt"
awk '$3 == "REJECT" && $1 > 0 {hit=1} END {exit !hit}' "$out/firewall.txt"
record 'Verified firewall hit, restricted test source, and successful independent login.'
