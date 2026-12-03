# Contributing

Bug reports and patches are welcome. For a suspected vulnerability in laissez, use the [security policy](SECURITY.md), not a public issue.

## Getting set up

Go 1.27 is the only prerequisite for the build and tests. `make demo` also needs a curl with HTTPS-proxy support.

```bash
git clone https://github.com/dyokto/laissez
cd laissez
make test
```

## Before you open a pull request

```bash
make lint   # gofmt, go vet, golangci-lint: must report 0 issues
make test   # go test -race ./...: must pass
make vuln   # govulncheck: must be clean
make fuzz   # each fuzz target for 20s
make demo   # fake GitHub end to end
```

CI runs the same, plus a GoReleaser snapshot build.

## Sign-off (DCO)

Every commit is signed off under the [Developer Certificate of Origin](https://developercertificate.org/). Use `git commit -s`, which adds a `Signed-off-by:` line with your name and email. CI rejects commits without it.

## What gets merged

- One commit per logical change. Commit messages in English, Conventional Commits (`feat(proxy): ...`, `fix(github): ...`, `docs: ...`), subject under 72 characters.
- Behaviour changes come with tests, including at least one negative case: the request that must be denied. A deny path whose check can be deleted without a test failing is not tested.
- Anything that cannot be parsed, verified or resolved is a deny. No fallback, no default allow, no "skip verification" option.
- Every wire format, claim and endpoint cites the spec section it implements in a doc comment. Where laissez departs from a spec, the README's deviations list says so.
- A new parser of bytes from outside the process gets a fuzz target, added to the CI fuzz matrix and to `make fuzz`.
- A new dependency needs a sentence in the pull request saying what it replaces and why the standard library is not enough.
- No credential, token, key or JWT appears in a log line, audit record or error message.
