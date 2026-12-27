# laissez exec

Runs one command, such as a coding agent, whose `git` and `gh` can use only the repositories you name.

```sh
export LAISSEZ_GITHUB_APP_ID=123456
export LAISSEZ_GITHUB_APP_KEY_FILE=~/.config/laissez/app.pem
laissez exec --repo owner/app --allow contents=write --allow pull_requests=write -- claude
```

There is no server to run, no configuration file and no SPIFFE identity. You need a [GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) that is installed on the repository and has at least the permissions you pass to `--allow`.

| Flag | Meaning |
| --- | --- |
| `--repo owner/name` | A repository the command may use. Repeatable; all must have the same owner |
| `--allow name=level` | A GitHub App permission, `read` or `write`. Repeatable. `contents=read` is always included unless you raise it |
| `--app-id`, `--app-key` | The App, instead of the environment variables |
| `--audit file` | JSON Lines log of every request. Default `~/.local/state/laissez/exec.jsonl` |

The exit code is the command's own. It is 127 if the command did not start, for example because the App is not installed on the repository.

## What the command gets

laissez mints an installation token for those repositories and permissions, keeps it to itself, and revokes it when the command ends.

- `git` reaches `github.com` through a proxy on loopback. `git@github.com:` and `ssh://git@github.com/` remotes are rewritten to HTTPS, and saved git credentials for `github.com` are not used.
- `gh` reaches `api.github.com` through a Unix socket, using its `http_unix_socket` setting in a temporary configuration directory.
- Both need a random token that is worthless outside this run.
- `GH_TOKEN`, `GITHUB_TOKEN`, `SSH_AUTH_SOCK` and the App settings are removed from the environment.

All other traffic, such as the agent's own API calls, goes out as usual.

## What it does not do

- **It is not a sandbox.** The command runs as you. It can still read the files you can read, including the App's private key, `~/.ssh`, and a `gh` login in `~/.config/gh` or the keychain. This stops an agent from using your GitHub access by default, not one that goes looking for it. Run the command in a container or as another user if you need that.
- Commits and pull requests are made as the App, not as you.
- `gh release upload` does not work, because `uploads.github.com` is not brokered.
- GitHub Enterprise Server is not supported.
- An installation token can read any public repository, whatever `--repo` says.
