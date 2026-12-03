#!/bin/sh
# End-to-end demo: a fake GitHub, laissez in front of it, and curl as an
# agent identified by an X509-SVID or a JWT-SVID. Needs go and a curl with
# HTTPS-proxy support (curl 7.52+). Nothing leaves loopback.
set -eu

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
proxy=127.0.0.1:18443
trap 'kill $fake_pid $laissez_pid 2>/dev/null || true; rm -rf "$work"' EXIT

go build -o "$work/laissez" .
go build -o "$work/demo" ./examples/demo
"$work/demo" --dir "$work" --proxy "$proxy" 2>"$work/fake.log" &
fake_pid=$!
until [ -f "$work/laissez.toml" ]; do sleep 0.1; done
"$work/laissez" run --config "$work/laissez.toml" 2>"$work/laissez.log" &
laissez_pid=$!
until [ -f "$work/laissez-ca.pem" ] && grep -q listening "$work/laissez.log"; do sleep 0.1; done

agent() {
  curl --silent --show-error --max-time 10 \
    --proxy "https://$proxy" --proxy-cacert "$work/upstream-ca.pem" \
    --cacert "$work/laissez-ca.pem" "$@"
}

echo "== allowed: X509-SVID agent, its own Authorization header is replaced"
agent --proxy-cert "$work/agent.pem" --proxy-key "$work/agent-key.pem" \
  --header "Authorization: token agent-should-not-have-this" \
  https://api.github.com/repos/dyokto/laissez
echo

echo "== allowed: JWT-SVID agent, git smart HTTP"
agent --proxy-header "Proxy-Authorization: Bearer $(cat "$work/agent.jwt")" \
  "https://github.com/dyokto/laissez.git/info/refs?service=git-upload-pack"
echo

echo "== denied: host not in policy (expect 403 at CONNECT)"
agent --proxy-cert "$work/agent.pem" --proxy-key "$work/agent-key.pem" \
  --write-out "%{http_connect}\n" --output /dev/null https://example.com/ || true

echo "== denied: SPIFFE ID not in policy (expect 403 at CONNECT)"
agent --proxy-cert "$work/stranger.pem" --proxy-key "$work/stranger-key.pem" \
  --write-out "%{http_connect}\n" --output /dev/null https://api.github.com/ || true

echo "== denied: no identity (expect 407 at CONNECT)"
agent --write-out "%{http_connect}\n" --output /dev/null https://api.github.com/ || true

echo "== audit log"
cat "$work/audit.jsonl"
