#!/usr/bin/env bash
set -euo pipefail

crowbar_bin="$1"
tmp_dir="$(mktemp -d)"
cancel_parent_pid=''
cancel_client_pid=''
cleanup() {
    if [ -n "$cancel_parent_pid" ]; then
        kill -KILL "$cancel_parent_pid" 2>/dev/null || true
    fi
    if [ -n "$cancel_client_pid" ]; then
        kill -KILL -- "-$cancel_client_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp_dir"
}
trap cleanup EXIT

cat > "$tmp_dir/rdp-ok" <<'CLIENT'
#!/bin/sh
if [ "$(readlink "/proc/$$/fd/0")" != '/dev/null' ]; then
    echo 'client stdin was not redirected to /dev/null' >&2
    exit 64
fi
printf '%s\n' "$@" > "$CROWBAR_CAPTURE_ARGS"
printf 'Authentication only, exit status 0\n'
CLIENT
chmod 700 "$tmp_dir/rdp-ok"

cat > "$tmp_dir/nmap-fake" <<'CLIENT'
#!/bin/sh
printf 'Host: 127.0.0.1 () Status: Up\n'
printf 'Host: 127.0.0.1 () Ports: 3389/open/tcp//ms-wbt-server///\n'
CLIENT
chmod 700 "$tmp_dir/nmap-fake"

export CROWBAR_CAPTURE_ARGS="$tmp_dir/client-args"
"$crowbar_bin" -b rdp -s 127.0.0.1/32 -u test-user -c private-test-secret -d \
  --nmap "$tmp_dir/nmap-fake" \
  --rdp-client "$tmp_dir/rdp-ok" -l "$tmp_dir/attempts.log" \
  -o "$tmp_dir/results.out" -n 2 -t 2

grep -q ' SUCCESS RDP 127\.0\.0\.1 user=test-user candidate=password#1$' "$tmp_dir/results.out"
grep -q '^/p:private-test-secret$' "$tmp_dir/client-args"
grep -q '^/sec:nla$' "$tmp_dir/client-args"
grep -q '^/cert:deny$' "$tmp_dir/client-args"
if grep -Fq 'private-test-secret' "$tmp_dir/attempts.log" "$tmp_dir/results.out"; then
    echo "password leaked into Crowbar output" >&2
    exit 1
fi
if [ "$(stat -c '%a' "$tmp_dir/attempts.log")" != '600' ] || \
   [ "$(stat -c '%a' "$tmp_dir/results.out")" != '600' ]; then
    echo 'Crowbar output files are not owner-only' >&2
    exit 1
fi

cat > "$tmp_dir/rdp-internal-error" <<'CLIENT'
#!/bin/sh
printf 'tlsv1 alert internal error\n'
printf 'Authentication failure, check credentials.\n'
exit 1
CLIENT
chmod 700 "$tmp_dir/rdp-internal-error"
"$crowbar_bin" -b rdp -s 127.0.0.1/32 -u test-user -c wrong-password \
  --rdp-client "$tmp_dir/rdp-internal-error" -l "$tmp_dir/rdp-error-attempts.log" \
  -o "$tmp_dir/rdp-error-results.out" -n 1 -t 2
if grep -q ' SUCCESS RDP ' "$tmp_dir/rdp-error-results.out"; then
    echo 'RDP internal error was misclassified as authentication success' >&2
    exit 1
fi

grep -q 'Complete: 1 attempts, 0 successes, 0 execution errors' \
  "$tmp_dir/rdp-error-results.out"

cat > "$tmp_dir/ssh-ok" <<'CLIENT'
#!/bin/sh
printf 'Authenticated to 127.0.0.1 ([127.0.0.1]:22) using "publickey".\n' >&2
exit 255
CLIENT
chmod 700 "$tmp_dir/ssh-ok"
: > "$tmp_dir/test-key"
"$crowbar_bin" -b sshkey -s 127.0.0.1/32 -u test-user -k "$tmp_dir/test-key" \
  --ssh-client "$tmp_dir/ssh-ok" -l "$tmp_dir/ssh-attempts.log" \
  -o "$tmp_dir/ssh-results.out" -n 1 -t 2
grep -q ' SUCCESS SSH 127\.0\.0\.1 user=test-user' "$tmp_dir/ssh-results.out"

cat > "$tmp_dir/vnc-ok" <<'CLIENT'
#!/bin/sh
printf '%s\n' "$@" > "$CROWBAR_CAPTURE_ARGS_VNC"
printf 'Authentication successful\n'
sleep 5
CLIENT
chmod 700 "$tmp_dir/vnc-ok"
: > "$tmp_dir/vnc-password-file"
export CROWBAR_CAPTURE_ARGS_VNC="$tmp_dir/vnc-client-args"
"$crowbar_bin" -b vnckey -s 127.0.0.1/32 -k "$tmp_dir/vnc-password-file" \
  --vnc-client "$tmp_dir/vnc-ok" -l "$tmp_dir/vnc-attempts.log" \
  -o "$tmp_dir/vnc-results.out" -n 1 -t 2
grep -q ' SUCCESS VNC 127\.0\.0\.1' "$tmp_dir/vnc-results.out"
grep -q '^127\.0\.0\.1::5901$' "$tmp_dir/vnc-client-args"

cat > "$tmp_dir/rdp-slow" <<'CLIENT'
#!/bin/sh
sleep 5
CLIENT
chmod 700 "$tmp_dir/rdp-slow"

"$crowbar_bin" -b rdp -s 127.0.0.1/32 -u test-user -c test-password \
  --rdp-client "$tmp_dir/rdp-slow" -l "$tmp_dir/slow-attempts.log" \
  -o "$tmp_dir/slow-results.out" -n 1 -t 1 -v
grep -q ' TIMEOUT RDP 127\.0\.0\.1 user=test-user candidate=password#1$' "$tmp_dir/slow-results.out"

if "$crowbar_bin" -b rdp -s 127.0.0.1/32 -u test-user -c test-password \
  --rdp-client "$tmp_dir/does-not-exist" -l "$tmp_dir/missing-attempts.log" \
  -o "$tmp_dir/missing-results.out" -n 1 -t 1; then
    echo 'client launch failure returned a zero exit status' >&2
    exit 1
fi
grep -q ' ERROR RDP 127\.0\.0\.1 user=test-user candidate=password#1: could not start ' \
  "$tmp_dir/missing-results.out"
grep -q 'Complete: 1 attempts, 0 successes, 1 execution errors' \
  "$tmp_dir/missing-results.out"

: > "$tmp_dir/symlink-target"
ln -s "$tmp_dir/symlink-target" "$tmp_dir/symlink.log"
symlink_status=0
"$crowbar_bin" -b rdp -s 127.0.0.1/32 -u test-user -c test-password \
  --rdp-client "$tmp_dir/rdp-ok" -l "$tmp_dir/symlink.log" \
  -o "$tmp_dir/symlink-results.out" -n 1 -t 1 || symlink_status=$?
if [ "$symlink_status" -ne 2 ]; then
    echo 'Crowbar did not reject a symbolic-link output path' >&2
    exit 1
fi

cat > "$tmp_dir/rdp-cancel" <<'CLIENT'
#!/bin/sh
printf '%s\n' "$$" > "$CROWBAR_CANCEL_PID_FILE"
exec sleep 30
CLIENT
chmod 700 "$tmp_dir/rdp-cancel"
export CROWBAR_CANCEL_PID_FILE="$tmp_dir/cancel-client.pid"
"$crowbar_bin" -b rdp -s 127.0.0.1/32 -u test-user -c test-password \
  --rdp-client "$tmp_dir/rdp-cancel" -l "$tmp_dir/cancel-attempts.log" \
  -o "$tmp_dir/cancel-results.out" -n 1 -t 30 -q &
cancel_parent_pid=$!
for _ in {1..100}; do
    if [ -s "$CROWBAR_CANCEL_PID_FILE" ]; then
        break
    fi
    if ! kill -0 "$cancel_parent_pid" 2>/dev/null; then
        break
    fi
    sleep 0.02
done
if [ ! -s "$CROWBAR_CANCEL_PID_FILE" ]; then
    echo 'cancellation test client did not start' >&2
    exit 1
fi
cancel_client_pid="$(cat "$CROWBAR_CANCEL_PID_FILE")"
kill -INT "$cancel_parent_pid"
cancel_status=0
wait "$cancel_parent_pid" || cancel_status=$?
cancel_parent_pid=''
if [ "$cancel_status" -ne 130 ]; then
    echo "SIGINT returned $cancel_status instead of 130" >&2
    exit 1
fi
if kill -0 "$cancel_client_pid" 2>/dev/null; then
    echo 'client survived Crowbar cancellation' >&2
    exit 1
fi
cancel_client_pid=''
grep -q ' CANCELLED RDP 127\.0\.0\.1 user=test-user candidate=password#1$' "$tmp_dir/cancel-results.out"
grep -q '1 execution errors' "$tmp_dir/cancel-results.out" && {
    echo 'cancellation was counted as an execution error' >&2
    exit 1
}
grep -q '1 cancelled$' "$tmp_dir/cancel-results.out"

echo "CLI smoke tests passed"
