#!/bin/sh
# Runs inside the container: SPIRE issues X509-SVIDs and JWT-SVIDs to two
# workloads, and curl takes them through laissez. Exits non-zero when a status
# differs from what laissez documents.
set -eu

td=spiffe://example.org
fail=0
logs() {
  code=$?
  [ "$code" = 0 ] || tail -n 20 /work/*.log
  exit "$code"
}
trap logs EXIT
server() { spire-server "$@" -socketPath /run/spire-server.sock; }
as() { user=$1; shift; su "$user" -s /bin/sh -c "$*"; }

# Bundles are replaced by rename, as laissez asks.
write_bundles() {
  server bundle show > /work/bundle.pem.tmp
  server bundle show -format spiffe > /work/bundle.json.tmp
  chmod 644 /work/bundle.*.tmp
  mv /work/bundle.pem.tmp /work/bundle.pem
  mv /work/bundle.json.tmp /work/bundle.json
}

retry() {
  for _ in $(seq 60); do "$@" >/tmp/retry.log 2>&1 && return; sleep 0.5; done
  echo "gave up: $*"; cat /tmp/retry.log; exit 1
}

reloaded() { [ "$(grep -c "bundle reloaded.*bundle.json" /work/laissez.log)" -ge "$1" ]; }
fetch_x509() { as "$1" "spire-agent api fetch x509 -socketPath /run/spire/agent.sock -write /work/$1"; }
fetch_jwt() { as "$1" "spire-agent api fetch jwt -timeout 30s -audience $2 -socketPath /run/spire/agent.sock -output json" | jq -er '.[0].svids[0].svid'; }

# Prints the status of the CONNECT, then of the request inside the tunnel
# (000 when there is no tunnel).
through() {
  curl -s -o /dev/null --max-time 10 --proxytunnel \
    --proxy https://laissez.test:8443 --proxy-cacert /work/bundle.pem \
    -w '%{http_connect} %{http_code}' "$@" || true
}

expect() {
  want=$1 desc=$2; shift 2
  got=$(through "$@")
  if [ "$got" = "$want" ]; then echo "ok   $want  $desc"; else echo "FAIL $desc: want $want, got $got"; fail=1; fi
}

mkdir -p /work /run/spire /var/lib/spire/server /var/lib/spire/agent /srv/www
echo "127.0.0.1 laissez.test upstream.test other.test" >> /etc/hosts
echo hello > /srv/www/index.html
busybox-extras httpd -p 127.0.0.1:8080 -h /srv/www

spire-server run -config /etc/lab/server.conf > /work/server.log 2>&1 &
retry server healthcheck
write_bundles
token=$(server token generate -spiffeID $td/node -output json | jq -er .value)
for w in coder stranger laissez; do
  mkdir -p /work/$w && chown $w /work/$w && chmod 700 /work/$w
  server entry create -parentID $td/node -spiffeID $td/agent/$w -selector "unix:uid:$(id -u $w)" \
    -dns "$w.test" > /dev/null
done
spire-agent run -config /etc/lab/agent.conf -joinToken "$token" > /work/agent.log 2>&1 &
for w in coder stranger laissez; do retry fetch_x509 $w; done

as laissez "laissez check --config /etc/lab/laissez.toml"
su laissez -s /bin/sh -c "exec laissez run --config /etc/lab/laissez.toml" > /work/laissez.log 2>&1 &
retry grep -q listening /work/laissez.log

echo "X509-SVID: $(openssl x509 -in /work/coder/svid.0.pem -noout -text | grep -m1 -o 'NIST CURVE: .*\|RSA.*bit' || echo ?)"
jwt=$(fetch_jwt coder laissez)
echo "JWT-SVID: $(echo "$jwt" | cut -d. -f1 | tr -d "\n" | sed "s/$/==/" | base64 -d 2>/dev/null)"

url=http://upstream.test:8080/
x509() { expect "$1" "$2" --proxy-cert "/work/$3/svid.0.pem" --proxy-key "/work/$3/svid.0.key" "$4"; }
bearer() { expect "$1" "$2" --proxy-header "Proxy-Authorization: Bearer $3" "$4"; }

x509   "200 200" "X509-SVID, host in policy" coder $url
bearer "200 200" "JWT-SVID, host in policy" "$jwt" $url
x509   "403 000" "X509-SVID, host not in policy" coder http://other.test:8080/
x509   "403 000" "X509-SVID of a workload with no policy" stranger $url
bearer "403 000" "JWT-SVID of a workload with no policy" "$(fetch_jwt stranger laissez)" $url
bearer "407 000" "JWT-SVID for another audience" "$(fetch_jwt coder other)" $url
expect "407 000" "no identity" $url
bearer "407 000" "JWT-SVID with a changed signature" "${jwt%??????}AAAAAA" $url

echo "== JWT authority rotated in SPIRE"
id=$(server localauthority jwt prepare -output json | jq -er .prepared_authority.authority_id)
server localauthority jwt activate -authorityID "$id" > /dev/null
# The agent caches JWT-SVIDs; a second audience gets a fresh one from the new key.
new_jwt=$(as coder "spire-agent api fetch jwt -timeout 30s -audience laissez,rotated -socketPath /run/spire/agent.sock -output json" | jq -er '.[0].svids[0].svid')
[ "$(echo "$new_jwt" | cut -d. -f1)" != "$(echo "$jwt" | cut -d. -f1)" ] || { echo "FAIL the JWT key did not change"; fail=1; }
bearer "407 000" "new key, bundle not re-read yet" "$new_jwt" $url
write_bundles
pkill -HUP -x laissez
retry reloaded 1
bearer "200 200" "new key, after SIGHUP" "$new_jwt" $url
bearer "200 200" "old key, still in the bundle" "$jwt" $url

echo "== old JWT authority revoked in SPIRE"
old=$(server localauthority jwt show -output json | jq -er .old.authority_id)
server localauthority jwt taint -authorityID "$old" > /dev/null
server localauthority jwt revoke -authorityID "$old" > /dev/null
write_bundles
pkill -HUP -x laissez
retry reloaded 2
bearer "407 000" "old key, removed from the bundle" "$jwt" $url
bearer "200 200" "new key" "$new_jwt" $url

echo "audit records: $(jq -r .decision /work/laissez/audit.jsonl | sort | uniq -c | tr -s ' \n' ' ')"
exit "$fail"
