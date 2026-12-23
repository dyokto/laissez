# laissez with a real SPIRE server and agent in one container. Built from the
# repository root; see run.sh.
FROM ghcr.io/spiffe/spire-server:1.17.0@sha256:1bce841998c45ed3a826056f4d388aa3efa51bd199a5ccf783d337c75ffa2778 AS server
FROM ghcr.io/spiffe/spire-agent:1.17.0@sha256:c4d41fa99d607d9dfc9c176fc461bbdf4afc980252a15958bb666ba477ac5221 AS agent

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache busybox-extras curl jq openssl \
 && adduser -D -u 1001 coder \
 && adduser -D -u 1002 stranger \
 && adduser -D -u 1003 laissez
COPY --from=server /opt/spire/bin/spire-server /usr/local/bin/spire-server
COPY --from=agent /opt/spire/bin/spire-agent /usr/local/bin/spire-agent
COPY test/spire/server.conf test/spire/agent.conf test/spire/laissez.toml /etc/lab/
COPY test/spire/lab.sh /usr/local/bin/lab.sh
COPY laissez-linux /usr/local/bin/laissez
CMD ["lab.sh"]
