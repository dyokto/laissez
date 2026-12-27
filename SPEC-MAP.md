# Specifications and deviations

## Specifications

| Area | Specification |
| --- | --- |
| SPIFFE ID | [SPIFFE-ID](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) §2 |
| X509-SVID | [X509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) §2, §4, §5 |
| JWT-SVID | [JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) §2, §3, §4, §6 |
| Trust bundles | [SPIFFE Trust Domain and Bundle](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md) §3, §4 (`spiffe_sequence` §4.1.1, `spiffe_refresh_hint` §4.1.2, `keys` §4.1.3, key type and use §4.2.1, §4.2.2), §6.1 |
| Certificates, name constraints | [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) §4.2.1.10, §6 |
| JWT, JWS, JWK, JWA | [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517), [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) |
| CONNECT, Host, 421 | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) §7.2, §9.3.6, §15.5.20; [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) §3.2.3 |
| Bearer and Basic | [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) §2.1, [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617) §2 |
| GitHub App JWT | [Generating a JWT for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app) |
| Installation tokens | [Create an installation access token for an app](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app), [Authenticating as a GitHub App installation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation). A token granted more than was requested is refused and revoked, except that `metadata=read` is accepted: GitHub adds it to every token |
| Installation lookup, token revocation | [Get a repository installation for the authenticated app](https://docs.github.com/en/rest/apps/apps#get-a-repository-installation-for-the-authenticated-app), [Revoke an installation access token](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token) |
| `exec` run token | [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617) Basic credentials in `Proxy-Authorization` ([RFC 9110 §11.7.2](https://www.rfc-editor.org/rfc/rfc9110#section-11.7.2)); 407 without them ([§15.5.8](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.8)) |
| `exec` environment | [git-config](https://git-scm.com/docs/git-config) `GIT_CONFIG_COUNT`, `http.<url>.proxy` and `url.<base>.insteadOf`; [gh config](https://cli.github.com/manual/gh_config) `http_unix_socket`; [ssh(1)](https://man.openbsd.org/ssh.1) `-G`; [XDG Base Directory](https://specifications.freedesktop.org/basedir-spec/latest/) for the audit log |
| git smart HTTP | [git http-protocol](https://git-scm.com/docs/http-protocol) |
| STS AssumeRole | [AWS STS API Reference: AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) |
| SigV4 | [Create a signed AWS API request](https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html) |
| Container credentials | [Container credential provider](https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html) |
| Access decisions | [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html) §5.1 to §5.5, §6.1, §6.2, §10.1, §10.1.1, §10.1.3, §11.5 |
| Configuration | [TOML v1.0.0](https://toml.io/en/v1.0.0) |
| Not implemented | [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) OAuth 2.0 Token Exchange |

## Deviations

- **JWT-SVID `kid` is required.** JWT-SVID §2.2 makes it optional; laissez rejects a token without one so exactly one key is tried.
- **JWT-SVID `nbf` is checked when present** and `exp` has no leeway: a token is rejected from its `exp` second on.
- **CONNECT targets must be DNS names.** RFC 9110 §9.3.6 allows any `uri-host`; laissez rejects IP literals, percent-encoding and trailing dots, because policy is written in names.
- **Name constraints cover subdomains.** RFC 5280 §4.2.1.10 makes a `dNSName` constraint for `github.com` also permit `x.github.com`. laissez only issues for the exact names, but a leaked CA key could sign for their subdomains until the process exits.
- **Keys with no `use` in a JWKS are treated as JWT-SVID keys** so a plain JWKS file works; the SPIFFE bundle format requires `use`.
- **A JWT bundle with no JWT-SVID key is refused at startup.** §4.1.3 reads it as the trust domain having revoked its keys. laissez takes it that way when it re-reads a bundle, but at startup it is more likely a wrong file, so `laissez run` stops.
- **A changed SPIFFE bundle whose `spiffe_sequence` is missing or not above the one in use is refused** and the bundle in use is kept. §4.1.1 requires the sequence to go up with every change; laissez uses that to ignore a stale copy written over a newer one. Resetting a trust domain's sequence therefore needs a restart. The X.509 bundle file is PEM, which has no sequence, so an older copy of it written over a newer one is installed.
- **AuthZEN responses are read strictly.** A Decision counts only in a `200` response with `Content-Type: application/json` that echoes laissez's `X-Request-ID` (§10.1, §10.1.3). A member name that appears twice is refused rather than resolved (§11.5 says SHOULD follow I-JSON), and a `context` that is not an object is refused (§5.5). Any of these is no decision, and the CONNECT is refused.
- **AWS `SourceIdentity`** is the SPIFFE ID without `spiffe://` and with `/` replaced by `@`, truncated with a hash suffix past 64 characters (STS allows `[\w+=,.@-]{2,64}`).
