<!-- site:skip -->
<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/laissez.png" alt="" width="150" align="right">
<!-- /site:skip -->

# laissez

[![CI](https://github.com/dyokto/laissez/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/laissez/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/dyokto/laissez/badge)](https://scorecard.dev/viewer/?uri=github.com/dyokto/laissez)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

An egress credential broker for AI agents. The agent holds no long-lived secret: it sends its HTTPS traffic through laissez and proves who it is with its SPIFFE workload identity. laissez then attaches a GitHub or AWS credential that it mints for that agent, scoped to the agent's policy and valid for under an hour. Destinations the policy does not name are refused at CONNECT, and every decision goes to a JSON Lines audit log.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="curl as an agent through laissez to a fake GitHub on loopback: the agent sends its own Authorization header (token agent-own) and GitHub receives laissez's minted installation token instead; example.com is refused with 403 at CONNECT, a request with no SPIFFE identity gets 407, and the audit log lists each allow and deny with its reason" src="demo/demo-light.gif" width="800">
</picture>

> [!IMPORTANT]
> laissez is pre-alpha. CI runs it against a real SPIRE 1.17 server and agent. GitHub and AWS are still fakes in the tests, and the configuration format may change.

## Install

The [quick start](docs/quickstart.md) goes from install to one request refused at CONNECT and one allowed with a minted GitHub token, on loopback. Docs site: <https://dyokto.github.io/laissez/>.

```bash
# Homebrew (macOS and Linux)
brew install kanywst/tap/laissez

# Go 1.27.0 or later
go install github.com/dyokto/laissez@latest
```

Binaries for Linux and macOS, plus deb and rpm packages, are on the [releases page](https://github.com/dyokto/laissez/releases). Each comes with an SBOM, a cosign signature and build provenance (`gh attestation verify <file> -R dyokto/laissez`).

## Try it

```bash
git clone https://github.com/dyokto/laissez
cd laissez
make demo
```

The demo stays on loopback. It runs curl as an agent against a fake GitHub that echoes back the `Authorization` header it received:

```text
== allowed: X509-SVID agent, its own Authorization header is replaced
{"authorization_seen_by_gh":"Bearer ghs_demo_minted_token","host":"api.github.com","path":"/repos/dyokto/laissez"}
== denied: host not in policy (expect 403 at CONNECT)
curl: (56) CONNECT tunnel failed, response 403
```

To run it for real, start from [examples/laissez.toml](examples/laissez.toml), which documents every key, and use `laissez check` to validate the file.

## Limit a coding agent to one repository

```bash
laissez exec --repo owner/app --allow contents=write -- claude
```

`git` and `gh` inside the command use a token for that repository only, which the command never sees and which is revoked when it ends. Public repositories stay readable. This needs a GitHub App. It is not a sandbox: [docs/exec.md](docs/exec.md) says what it does not stop.

## Documentation

- [docs/exec.md](docs/exec.md): run one command with access to the repositories you name
- [docs/quickstart.md](docs/quickstart.md): install, then refused and allowed requests through laissez against a fake GitHub
- [docs/design.md](docs/design.md): identities, GitHub and AWS brokering, audit, and what laissez does not do
- [SPEC-MAP.md](SPEC-MAP.md): the specifications it implements and where it departs from them
- [THREAT-MODEL.md](THREAT-MODEL.md): what it protects against and its known gaps

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Commits need a DCO sign-off.

## Security

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
