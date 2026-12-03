# Notes for the pull request

## New dependencies

- `github.com/BurntSushi/toml` v1.6.0: parses the configuration file; the standard library has no TOML parser, and this one reports undecoded keys (`MetaData.Undecoded`), which is how unknown keys become errors. It has no dependencies of its own.
- `golang.org/x/sys` v0.50.0: reads Unix socket peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` and `LOCAL_PEERPID` on macOS) and the `kern.procargs2` sysctl; `syscall` exposes `SO_PEERCRED` on Linux only and nothing for macOS, and `x/sys` is maintained by the Go team.

## Not taken

- AWS SDK for Go: replaced by a SigV4 signer of under 140 lines (`internal/aws/sigv4.go`), tested against the signing-key and request examples in the AWS documentation.
- A JOSE library: JWT-SVID and JWKS verification is about 420 lines on `crypto/*` with a closed algorithm list.
- YAML: TOML has no implicit typing (`no` stays a string), which matters for a policy file.
