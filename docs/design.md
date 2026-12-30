# How laissez works

## Pieces

### Forward proxy

Agents reach laissez through `HTTPS_PROXY` and open tunnels with CONNECT. A host:port the agent's policy does not name gets 403 before anything is dialed. Allowed hosts without credential brokering are tunnelled as is, until one side closes or no byte has moved in either direction for five minutes.

### AuthZEN PDP (optional)

With a `[pdp]` table, laissez asks an OpenID AuthZEN 1.0 PDP about every authenticated CONNECT before it looks at the agent's policy: subject `{"type": "Spiffe", "id": "<SPIFFE ID>"}`, action `{"name": "CONNECT"}`, resource `{"type": "destination", "id": "<host>:<port>"}`. The CONNECT goes on only if the PDP answers `{"decision": true}` and the agent's policy names the destination, so the PDP's audit log sees every egress request and the `[[agent]]` table still decides which credential is minted. A deny is 403. No decision (PDP down, timeout, error status, a body that is not a Decision with a boolean `decision`) is 503. The audit record carries the `X-Request-ID` laissez sent, as `pdp_request_id`.

### Credential injection

For hosts where laissez injects a credential (GitHub today), it terminates the agent's TLS with an in-memory CA generated at start. The CA's key never touches disk, and its certificate carries critical name constraints (RFC 5280 §4.2.1.10) for exactly the intercepted host names and no IP addresses. laissez replaces any `Authorization` header the agent sent, never reads or changes bodies, and forwards over a new TLS connection with Go's certificate verification on.

### Agent identity

An agent identifies itself in one of three ways:

- an X509-SVID as the TLS client certificate to the proxy, verified against the trust bundle of the trust domain the SVID names
- a JWT-SVID as `Proxy-Authorization: Bearer`, verified against a JWKS / SPIFFE bundle
- on a Unix socket, the peer's uid (and optionally executable path) from the kernel, mapped to a SPIFFE ID

If two are presented they must name the same SPIFFE ID.

### Trust bundle refresh

The bundle files are re-read every five minutes, sooner if a SPIFFE bundle's `spiffe_refresh_hint` asks for it, and on SIGHUP. A file that cannot be read or parsed, or a SPIFFE bundle whose `spiffe_sequence` is missing or has not gone up, leaves the bundle in use in place and is logged (a deliberate reset of the sequence needs a restart). A SPIFFE bundle with an empty `keys` array is taken as the trust domain revoking its keys: its JWT-SVIDs are refused from then on.

### GitHub

laissez mints installation access tokens limited to the repositories and permissions in the agent's policy, signs the App JWT itself (RS256), caches each token until five minutes before it expires, and refuses a token if GitHub grants more than was asked. It injects `Bearer` for `api.github.com` and `Basic x-access-token:<token>` for git smart HTTP on `github.com`; other paths on `github.com` are refused.

### AWS

laissez serves the container credentials endpoint the AWS SDKs read (`AWS_CONTAINER_CREDENTIALS_FULL_URI`). Each request is authenticated by the value of `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`: a JWT-SVID, or a per-agent random token laissez writes at start. It calls STS `AssumeRole` with the agent's inline session policy, `DurationSeconds=900`, and `SourceIdentity` / `RoleSessionName` derived from the SPIFFE ID, signed with a built-in SigV4 signer.

### Audit

laissez writes one JSON line per decision: time, agent SPIFFE ID, identity method, destination, method, path, credential kind, scope, the first 16 hex characters of SHA-256 of the minted token, decision, reason. If the audit record cannot be written, the request is refused.

### Configuration

The configuration is one TOML file. Unknown keys, missing references, non-loopback plain-text listeners and unscoped GitHub grants are errors, and `laissez check` reports them without starting anything.

## Running it

```sh
laissez check --config laissez.toml
AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... laissez run --config laissez.toml
```

[examples/laissez.toml](../examples/laissez.toml) documents every key. The agent's environment then needs:

```sh
HTTPS_PROXY=https://127.0.0.1:8443        # or http:// for a loopback listener without TLS
SSL_CERT_FILE=/path/to/bundle-with-laissez-ca.pem
AWS_CONTAINER_CREDENTIALS_FULL_URI=http://127.0.0.1:8091/v1/credentials
AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE=/path/to/agent-jwt-svid
```

The AWS variables are needed only when the agent has an `[agent.aws]` policy. The AWS credentials in laissez's own environment sign `AssumeRole` calls and are never handed to agents.

## What it does not do

- It does not stop an agent from misusing a credential within its scope. A token that can write to one repository can still push a bad commit to it. See [THREAT-MODEL.md](../THREAT-MODEL.md).
- It does not inspect or filter bodies. There is no DLP.
- It does not forward plain `http://` requests. Only CONNECT is served.
- It has no wildcard host rules. Each host:port is listed.
- v0 does not do GCP credentials, generic RFC 8693 token exchange, DPoP, or WIMSE workload identity tokens. RFC 8693 exchange against [dyokto/omega](https://github.com/dyokto/omega) is not scheduled.
- It does not fetch trust bundles from a SPIFFE Workload API or federation endpoint. Bundles are files, written by something else (spiffe-helper, a job that fetches a bundle endpoint) and re-read by laissez.
- It is not a sandbox. An agent that can reach the network without the proxy is not covered; enforce that with the platform (network policy, firewall, container egress rules).
