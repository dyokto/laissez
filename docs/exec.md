# laissez exec

Runs one command, such as a coding agent, whose `git` and `gh` can write to, and read private data from, only the repositories you name.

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

Ctrl-C goes to the command. To stop laissez from a script, send SIGTERM, which it passes on; a SIGINT sent to laissez alone is not passed on. A hangup (SIGHUP) is passed on too, unless laissez was started with it ignored, as `nohup` does. The exit code is the command's own. It is 127 if the command did not start, for example because the App is not installed on the repository.

## What the command gets

laissez mints an installation token for those repositories and permissions, keeps it to itself, and revokes it when the command ends. In runs of about an hour or more the token is renewed, and the renewed token is revoked too, also if the command ends during the renewal. The `--repo` and `--allow` limits are enforced by GitHub, through what that token can do. laissez logs every request but does not compare its path with `--repo`.

- `git` reaches `github.com` through a proxy on loopback. `git@github.com:`, `ssh://git@github.com/`, `http://github.com/` and `www.github.com` remotes are rewritten to `https://github.com/`. Remotes on other `github.com` hosts, such as `https://gist.github.com/`, are refused, and so are `http://` ones that the rewrite does not match, such as `http://user@github.com/` or `http://GitHub.com/`. Any other remote that `ssh` would connect to `github.com`, such as a host alias, is refused, because it would use your own key. This check is by host name, so a remote or `HostName` setting with one of GitHub's IP addresses is not caught. Saved git credentials for `github.com` and the hosts below it are not used. The command does not start if git is missing or older than 2.33, which does not pass laissez's settings on to submodules, if its version cannot be read, or if an `http.<url>.proxy` setting for the repository would win over laissez.
- `gh` reaches `api.github.com` through a Unix socket, using its `http_unix_socket` setting in a temporary configuration directory.
- Both need a random token that is worthless outside this run.
- `GH_TOKEN`, `GITHUB_TOKEN`, `COPILOT_GITHUB_TOKEN`, `GITHUB_PERSONAL_ACCESS_TOKEN`, `HOMEBREW_GITHUB_API_TOKEN`, `SSH_AUTH_SOCK` and the App settings are removed from the environment. A GitHub token in a variable with another name is not.

All other traffic, such as the agent's own API calls, goes out as usual.

## What it does not do

- **It is not a sandbox.** The command runs as you. It can still read the files you can read, including the App's private key, `~/.ssh`, and a `gh` login in `~/.config/gh` or the keychain. This stops an agent from using your GitHub access by default, not one that goes looking for it. Run the command in a container or as another user if you need that.
- The audit log is a file you own, so the command can change or delete it.
- If laissez is killed with SIGKILL, or cannot reach GitHub when the command ends, the token is not revoked. It expires within the hour.
- Commits and pull requests are made as the App, not as you.
- `gh release upload`, `gh release download`, `gh run download` and Git LFS do not work, because they need hosts or paths that are not brokered.
- Gists do not work with `git`, because `gist.github.com` is refused.
- A `remote.<name>.proxy` setting in a repository still sends that remote's git traffic around laissez, unlogged and without its token.
- The check before the start covers the named repositories only. A git setting for another repository, such as `http.https://github.com/other/.proxy`, or for another host, such as `http.https://gist.github.com.proxy`, can send that traffic around laissez with your own credentials.
- GitHub Enterprise Server is not supported.
- An installation token can read any public repository, whatever `--repo` says.
- `--repo` limits repository permissions only. An organization permission in `--allow`, such as `members=read`, covers the whole organization.
