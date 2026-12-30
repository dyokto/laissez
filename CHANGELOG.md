# Changelog

All notable changes are listed here. Before 1.0, breaking changes bump the minor version and are listed first.

## v0.4.0 (2026-12-31)

- `laissez exec --repo owner/name -- <command>` runs a command whose `git` and `gh` can write to, and read private data from, only the named repositories. It needs a GitHub App but no server, configuration file or SPIFFE identity. See [docs/exec.md](docs/exec.md).
- `/installation/token` on the GitHub API is now denied. Before this, an agent could revoke the token that its other requests, and other agents with the same scope, were using.
- A token that GitHub grants more broadly than asked is now revoked as well as refused.

## v0.3.3 (2026-12-30)

- A request to an intercepted host whose target has no path, such as `x:https://api.github.com/user`, now gets 400. Before this, laissez forwarded it with the agent's token and left the path out of the audit log. The token's own limits still applied.

## v0.3.2 (2026-12-28)

- `metadata = "read"` in the token response is accepted even if the policy does not ask for it. GitHub adds it to every installation token, and laissez refused such a token as broader than requested.

## v0.3.1 (2026-12-23)

- A CONNECT tunnel, including one laissez intercepts for GitHub, now closes when the earliest of the agent's presented identities expires, even while traffic is flowing. Before this, a tunnel opened with a short-lived SVID stayed open after it expired until it went idle or a side closed it. An identity that expires before the tunnel is allowed gets 403, not 502. Identities without an expiry still close on the idle timeout.

## v0.3.0 (2026-12-18)

- An optional `[pdp]` table makes laissez ask an OpenID AuthZEN 1.0 PDP (Access Evaluation API, §6) about every authenticated CONNECT, before its own policy: subject `Spiffe` / SPIFFE ID, action `CONNECT`, resource `destination` / `host:port`. A deny is 403; no decision (PDP down, timeout, a response that is not a Decision with a boolean `decision`) is 503. The local `[[agent]]` table still has to allow the destination and still decides the credential. Audit records of the CONNECT carry the evaluation's `X-Request-ID` as `pdp_request_id`.
- Trust bundle files are re-read every five minutes, sooner if a SPIFFE bundle's `spiffe_refresh_hint` asks for it, and on SIGHUP. Before this they were read once at startup, and a rotated CA or JWT key was refused with 407 until laissez restarted. A file that does not parse, or a SPIFFE bundle whose `spiffe_sequence` is missing or has not gone up, keeps the bundle in use. A SPIFFE bundle with an empty `keys` array revokes the trust domain's JWT-SVID keys.
- Keys with an unknown `kty` or a `use` other than `jwt-svid` are now skipped in a JWT bundle (SPIFFE bundle §4.2.1, §4.2.2). Before, one such key made laissez refuse the whole file.

## v0.2.0 (2026-12-05)

- A tunnel with no traffic in either direction for five minutes, or with a side that has stopped reading for that long, is now closed. Before this, an idle tunnel stayed open until one side closed it.

## v0.1.0 (2026-12-04)

- First version: CONNECT forward proxy with per-agent host policy, X509-SVID / JWT-SVID / Unix peer credential identity, GitHub installation tokens, AWS container credentials via STS AssumeRole, JSON Lines audit log, strict TOML configuration.
