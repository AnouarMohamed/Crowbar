#!/usr/bin/env bash
set -euo pipefail

probe="$1"
sshd_bin="$2"
ssh_keygen="$3"
python3="$4"
crowbar_bin="${5:-}"
tmp_dir="$(mktemp -d)"
sshd_pid=''
cleanup() {
    if [ -n "$sshd_pid" ]; then
        kill "$sshd_pid" 2>/dev/null || true
        wait "$sshd_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp_dir"
}
trap cleanup EXIT

port="$($python3 - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
)"
user="$(id -un)"
"$ssh_keygen" -q -t ed25519 -N '' -f "$tmp_dir/host-key"
"$ssh_keygen" -q -t ed25519 -N '' -f "$tmp_dir/accepted-key"
"$ssh_keygen" -q -t ed25519 -N '' -f "$tmp_dir/rejected-key"
cat "$tmp_dir/accepted-key.pub" > "$tmp_dir/authorized_keys"
chmod 600 "$tmp_dir/host-key" "$tmp_dir/accepted-key" "$tmp_dir/rejected-key" \
  "$tmp_dir/authorized_keys"

cat > "$tmp_dir/sshd.conf" <<EOF
AddressFamily inet
ListenAddress 127.0.0.1
Port $port
HostKey $tmp_dir/host-key
PidFile $tmp_dir/sshd.pid
AuthorizedKeysFile $tmp_dir/authorized_keys
AllowUsers $user
StrictModes no
UsePAM no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
AllowTcpForwarding no
X11Forwarding no
PermitTTY no
PrintMotd no
LogLevel ERROR
EOF

"$sshd_bin" -D -f "$tmp_dir/sshd.conf" -E "$tmp_dir/sshd.log" &
sshd_pid=$!
ready=0
for _ in {1..80}; do
    if $python3 - "$port" <<'PY' 2>/dev/null
import socket
import sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.1):
    pass
PY
    then
        ready=1
        break
    fi
    if ! kill -0 "$sshd_pid" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
if [ "$ready" -ne 1 ]; then
    cat "$tmp_dir/sshd.log" >&2
    echo 'temporary sshd did not start' >&2
    exit 1
fi

expect_outcome() {
    local expected="$1"
    shift
    local actual
    actual="$("$probe" "$@")"
    if [ "$actual" != "$expected" ]; then
        echo "expected $expected, got $actual" >&2
        return 1
    fi
}

known_hosts="$tmp_dir/known-hosts"
expect_outcome authenticated 127.0.0.1 "$port" "$user" "$known_hosts" accept-new \
  key "$tmp_dir/accepted-key"
expect_outcome authenticated 127.0.0.1 "$port" "$user" "$known_hosts" strict \
  key "$tmp_dir/accepted-key"
expect_outcome authentication_rejected 127.0.0.1 "$port" "$user" "$known_hosts" strict \
  key "$tmp_dir/rejected-key"
expect_outcome authentication_rejected 127.0.0.1 "$port" "$user" "$known_hosts" strict \
  password synthetic-not-a-real-password

: > "$tmp_dir/empty-known-hosts"
expect_outcome host_key_rejected 127.0.0.1 "$port" "$user" \
  "$tmp_dir/empty-known-hosts" strict key "$tmp_dir/accepted-key"

if [ -n "$crowbar_bin" ]; then
    "$crowbar_bin" -b sshkey --backend native --strict-host-keys --known-hosts "$known_hosts" \
      -s 127.0.0.1/32 -p "$port" -u "$user" -k "$tmp_dir/accepted-key" \
      -l "$tmp_dir/native-cli-key.log" -o "$tmp_dir/native-cli-key.out" -n 1 -t 4
    grep -Fq "SUCCESS SSH 127.0.0.1 user=$user key=$tmp_dir/accepted-key" \
      "$tmp_dir/native-cli-key.out"

    "$crowbar_bin" -b ssh --backend native --strict-host-keys --known-hosts "$known_hosts" \
      -s 127.0.0.1/32 -p "$port" -u "$user" -c synthetic-not-a-real-password \
      -l "$tmp_dir/native-cli-password.log" -o "$tmp_dir/native-cli-password.out" \
      -n 1 -t 4 -v
    grep -Fq "AUTHENTICATION_REJECTED SSH 127.0.0.1 user=$user candidate=password#1" \
      "$tmp_dir/native-cli-password.out"
fi

echo 'Native SSH smoke tests passed'
