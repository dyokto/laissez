# shellcheck shell=bash
# Sourced, hidden, at the start of demo/demo.tape. Builds laissez and the
# fake GitHub from examples/demo, starts both on loopback, and leaves the
# shell in their throwaway directory. A .curlrc there points curl at laissez
# and trusts the demo CAs, so the tape only types what differs per agent.
# The servers stay jobs of this shell, so they get SIGHUP if the recording
# ends before demo_cleanup runs.
# Build output goes to build.log: on a cold module cache "go: downloading"
# lines would scroll the SETUP_OK marker out of what the tape waits on.
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/laissez-demo.XXXXXX")
demo_proxy=127.0.0.1:18443
demo_pids=()
demo_cleanup() {
  kill "${demo_pids[@]}" 2>/dev/null
  cd "$OLDPWD" 2>/dev/null || :
  rm -rf "$demo_dir"
}
demo_fail() { cat "$demo_dir"/*.log >&2; demo_cleanup; return 1; }
go build -o "$demo_dir/laissez" . >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; demo_cleanup; return 1; }
go build -o "$demo_dir/fake-github" ./examples/demo >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; demo_cleanup; return 1; }
"$demo_dir/fake-github" --dir "$demo_dir" --proxy "$demo_proxy" 2>"$demo_dir/fake.log" &
demo_pids+=($!)
for _ in $(seq 100); do [ -f "$demo_dir/laissez.toml" ] && break; sleep 0.1; done
[ -f "$demo_dir/laissez.toml" ] || { demo_fail; return 1; }
"$demo_dir/laissez" run --config "$demo_dir/laissez.toml" 2>"$demo_dir/laissez.log" &
demo_pids+=($!)
for _ in $(seq 100); do grep -q listening "$demo_dir/laissez.log" && break; sleep 0.1; done
grep -q listening "$demo_dir/laissez.log" || { demo_fail; return 1; }
# curl takes the key from the --proxy-cert file when it holds both.
cat "$demo_dir/agent.pem" "$demo_dir/agent-key.pem" >"$demo_dir/coder.pem"
cat >"$demo_dir/.curlrc" <<CURLRC
silent
show-error
max-time = 10
proxy = "https://$demo_proxy"
proxy-cacert = "upstream-ca.pem"
cacert = "laissez-ca.pem"
CURLRC
export CURL_HOME="$demo_dir"
cd "$demo_dir" || { demo_cleanup; return 1; }
export PS1='\[\e[38;2;255;91;20m\]$\[\e[0m\] '
