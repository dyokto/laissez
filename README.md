# laissez

laissez is an egress credential broker for AI agents, shipped as one Go binary. The agent process holds no long-lived secret: it sends its HTTPS traffic through laissez, proves who it is with its SPIFFE workload identity, and laissez attaches a credential it mints for that one request, scoped to what the agent's policy allows and expiring within the hour. Destinations the policy does not name are refused at CONNECT. Every decision is written to a JSON Lines audit log with the agent, destination, scope and a hash of the minted token.

The name comes from the laissez-passer, a travel document issued for one passage, which is what laissez hands out instead of a master key.

Status: **pre-alpha**. v0 runs end to end against fakes; it has not been run against real GitHub or AWS accounts, and the configuration format may change before 0.1.

## What it does

- **Forward proxy (`HTTPS_PROXY`)**. Agents open tunnels with CONNECT. A host:port the agent's policy does not name gets 403 before anything is dialed. Allowed hosts without credential brokering are tunnelled as is.
- **Credential injection with TLS interception, only where needed**. For hosts where laissez injects a credential (GitHub today), it terminates the agent's TLS with an in-memory CA generated at start. The CA's key never touches disk, and its certificate carries critical name constraints (RFC 5280 §4.2.1.10) for exactly the intercepted host names and no IP addresses. laissez replaces any `Authorization` header the agent sent, never reads or changes bodies, and forwards over a new TLS connection with Go's certificate verification on.
- **Identity in**. An X509-SVID as the TLS client certificate to the proxy, verified against the trust bundle of the trust domain the SVID names; a JWT-SVID as `Proxy-Authorization: Bearer`, verified against a JWKS / SPIFFE bundle; or, on a Unix socket, the peer's uid (and optionally executable path) from the kernel, mapped to a SPIFFE ID. If two are presented they must name the same SPIFFE ID.
- **GitHub**. Mints installation access tokens limited to the repositories and permissions in the agent's policy, signs the App JWT itself (RS256), caches each token until five minutes before it expires, and refuses a token if GitHub grants more than was asked. Injects `Bearer` for `api.github.com` and `Basic x-access-token:<token>` for git smart HTTP on `github.com`; other paths on `github.com` are refused.
- **AWS**. Serves the container credentials endpoint the AWS SDKs read (`AWS_CONTAINER_CREDENTIALS_FULL_URI`). Each request is authenticated by the value of `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`: a JWT-SVID, or a per-agent random token laissez writes at start. laissez calls STS `AssumeRole` with the agent's inline session policy, `DurationSeconds=900`, and `SourceIdentity` / `RoleSessionName` derived from the SPIFFE ID, signed with a built-in SigV4 signer.
- **Audit**. One JSON line per decision: time, agent SPIFFE ID, identity method, destination, method, path, credential kind, scope, the first 16 hex characters of SHA-256 of the minted token, decision, reason. If the audit record cannot be written, the request is refused.
- **Strict configuration**. One TOML file. Unknown keys, missing references, non-loopback plain-text listeners and unscoped GitHub grants are errors, and `laissez check` reports them without starting anything.

## What it does not do

- It does not stop an agent from misusing a credential within its scope. A token that can write to one repository can still push a bad commit to it. See [THREAT-MODEL.md](THREAT-MODEL.md).
- It does not inspect or filter bodies. There is no DLP.
- It does not forward plain `http://` requests. Only CONNECT is served.
- It has no wildcard host rules. Each host:port is listed.
- v0 does not do GCP credentials, generic RFC 8693 token exchange, DPoP, or WIMSE workload identity tokens. RFC 8693 exchange is planned for v0.2, against [dyokto/omega](https://github.com/dyokto/omega).
- It does not fetch trust bundles from a SPIFFE Workload API or federation endpoint. Bundles are files, read at start.
- It is not a sandbox. An agent that can reach the network without the proxy is not covered; enforce that with the platform (network policy, firewall, container egress rules).

## Quickstart with a fake upstream

Needs Go and a curl with HTTPS-proxy support. Nothing leaves loopback.

```sh
make demo
```

The script builds laissez and `examples/demo`, which writes a throwaway trust domain, SVIDs, a GitHub App key and a `laissez.toml`, and serves a fake GitHub that echoes the `Authorization` header it receives. It then runs curl as an agent:

```sh
curl --proxy https://127.0.0.1:18443 --proxy-cacert upstream-ca.pem \
  --proxy-cert agent.pem --proxy-key agent-key.pem \
  --cacert laissez-ca.pem \
  --header "Authorization: token agent-should-not-have-this" \
  https://api.github.com/repos/dyokto/laissez
```

Output of `make demo` (audit log omitted):

```text
== allowed: X509-SVID agent, its own Authorization header is replaced
{"authorization_seen_by_gh":"Bearer ghs_demo_minted_token","host":"api.github.com","path":"/repos/dyokto/laissez"}

== allowed: JWT-SVID agent, git smart HTTP
{"authorization_seen_by_gh":"Basic eC1hY2Nlc3MtdG9rZW46Z2hzX2RlbW9fbWludGVkX3Rva2Vu","host":"github.com","path":"/dyokto/laissez.git/info/refs?service=git-upload-pack"}

== denied: host not in policy (expect 403 at CONNECT)
curl: (56) CONNECT tunnel failed, response 403
== denied: SPIFFE ID not in policy (expect 403 at CONNECT)
curl: (56) CONNECT tunnel failed, response 403
== denied: no identity (expect 407 at CONNECT)
curl: (56) CONNECT tunnel failed, response 407
```

## Running it

```sh
laissez check --config laissez.toml
AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... laissez run --config laissez.toml
```

[examples/laissez.toml](examples/laissez.toml) documents every key. The agent's environment then needs:

```sh
HTTPS_PROXY=https://127.0.0.1:8443        # or http:// for a loopback listener without TLS
SSL_CERT_FILE=/path/to/bundle-with-laissez-ca.pem
AWS_CONTAINER_CREDENTIALS_FULL_URI=http://127.0.0.1:8091/v1/credentials
AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE=/path/to/agent-jwt-svid
```

The AWS variables are needed only when the agent has an `[agent.aws]` policy. The AWS credentials in laissez's own environment sign `AssumeRole` calls and are never handed to agents.

## Install

There is no release yet. Build from source:

```sh
CGO_ENABLED=0 go build -o laissez .
```

Releases will be built in CI with GoReleaser, signed with cosign (keyless) and published with an SBOM and SLSA build provenance. Once one exists, verify it with:

```sh
cosign verify-blob \
  --bundle laissez-<version>-checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/dyokto/laissez/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  laissez-<version>-checksums.txt
gh attestation verify laissez-<version>-linux-amd64.tar.gz -R dyokto/laissez
```

## Specifications

| Area | Specification |
| --- | --- |
| SPIFFE ID | [SPIFFE-ID](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) §2 |
| X509-SVID | [X509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) §2, §4, §5 |
| JWT-SVID | [JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) §2, §3, §4 |
| Trust bundles | [SPIFFE Trust Domain and Bundle](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md) §3, §4 |
| Certificates, name constraints | [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) §4.2.1.10, §6 |
| JWT, JWS, JWK, JWA | [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517), [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) |
| CONNECT, Host, 421 | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) §7.2, §9.3.6, §15.5.20; [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) §3.2.3 |
| Bearer and Basic | [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) §2.1, [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617) §2 |
| GitHub App JWT | [Generating a JWT for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app) |
| Installation tokens | [Create an installation access token for an app](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app), [Authenticating as a GitHub App installation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation) |
| git smart HTTP | [git http-protocol](https://git-scm.com/docs/http-protocol) |
| STS AssumeRole | [AWS STS API Reference: AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) |
| SigV4 | [Create a signed AWS API request](https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html) |
| Container credentials | [Container credential provider](https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html) |
| Configuration | [TOML v1.0.0](https://toml.io/en/v1.0.0) |
| Roadmap (v0.2) | [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) OAuth 2.0 Token Exchange |

## Deviations

- **JWT-SVID `kid` is required.** JWT-SVID §2.2 makes it optional; laissez rejects a token without one so exactly one key is tried.
- **JWT-SVID `nbf` is checked when present** and `exp` has no leeway: a token is rejected from its `exp` second on.
- **CONNECT targets must be DNS names.** RFC 9110 §9.3.6 allows any `uri-host`; laissez rejects IP literals, percent-encoding and trailing dots, because policy is written in names.
- **Name constraints cover subdomains.** RFC 5280 §4.2.1.10 makes a `dNSName` constraint for `github.com` also permit `x.github.com`. laissez only issues for the exact names, but a leaked CA key could sign for their subdomains until the process exits.
- **Keys with no `use` in a JWKS are treated as JWT-SVID keys** so a plain JWKS file works; the SPIFFE bundle format requires `use`.
- **AWS `SourceIdentity`** is the SPIFFE ID without `spiffe://` and with `/` replaced by `@`, truncated with a hash suffix past 64 characters (STS allows `[\w+=,.@-]{2,64}`).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) (DCO sign-off required) and [SECURITY.md](SECURITY.md). Report vulnerabilities privately, not in issues.

## License

Apache-2.0. See [LICENSE](LICENSE).
