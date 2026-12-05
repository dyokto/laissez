# Changelog

All notable changes are listed here. Before 1.0, breaking changes bump the minor version and are listed first.

## v0.2.0 (2026-12-05)

- A tunnel with no traffic in either direction for five minutes, or with a side that has stopped reading for that long, is now closed. Before this, an idle tunnel stayed open until one side closed it.

## v0.1.0 (2026-12-04)

- First version: CONNECT forward proxy with per-agent host policy, X509-SVID / JWT-SVID / Unix peer credential identity, GitHub installation tokens, AWS container credentials via STS AssumeRole, JSON Lines audit log, strict TOML configuration.
