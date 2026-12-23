#!/bin/sh
# laissez against a real SPIRE 1.17 server and agent. Needs Docker and Go.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d "${TMPDIR:-/tmp}/laissez-spire.XXXXXX")
trap 'rm -rf "$work"' EXIT
arch=$(docker version --format '{{.Server.Arch}}')
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$work/laissez-linux" .
mkdir -p "$work/test" && cp -R test/spire "$work/test/"
docker build -q -t laissez-spire-test -f test/spire/Dockerfile "$work" > /dev/null
docker run --rm laissez-spire-test
