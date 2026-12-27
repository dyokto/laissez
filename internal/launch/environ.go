package launch

import (
	"slices"
	"strconv"
	"strings"

	"github.com/dyokto/laissez/internal/proxy"
)

// child is what the command needs to find the broker.
type child struct {
	runToken     string
	proxyAddr    string
	caFile       string
	ghConfigDir  string
	repositories []string
}

// removed are variables that hold a GitHub credential or lead to one. The
// GH_ and GITHUB_ names are gh's (gh help environment). An ssh-agent would
// let git skip the broker.
var removed = []string{
	"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
	"GH_HOST", "GH_CONFIG_DIR", "GH_REPO", "SSH_AUTH_SOCK",
	"GIT_ASKPASS", "SSH_ASKPASS", "GIT_TERMINAL_PROMPT", "GIT_CONFIG_COUNT",
}

// childEnviron is environ without GitHub credentials and with git and gh
// pointed at the broker. Nothing else in the environment changes, so other
// programs keep their own network access.
func childEnviron(environ []string, c child) []string {
	out := make([]string, 0, len(environ)+24)
	configured := 0
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		if name == "GIT_CONFIG_COUNT" {
			// Keep the settings the caller passes this way; ours follow.
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				configured = n
			}
		}
		if slices.Contains(removed, name) || strings.HasPrefix(name, "LAISSEZ_") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out,
		"GH_TOKEN="+c.runToken,
		"GH_CONFIG_DIR="+c.ghConfigDir,
		"GIT_TERMINAL_PROMPT=0",
	)
	if len(c.repositories) == 1 {
		out = append(out, "GH_REPO="+c.repositories[0])
	}
	// git-config(1), "GIT_CONFIG_COUNT": the last value of a key wins, and
	// an empty credential.helper clears the ones before it.
	for _, kv := range c.gitConfig() {
		n := strconv.Itoa(configured)
		out = append(out, "GIT_CONFIG_KEY_"+n+"="+kv[0], "GIT_CONFIG_VALUE_"+n+"="+kv[1])
		configured++
	}
	return append(out, "GIT_CONFIG_COUNT="+strconv.Itoa(configured))
}

func (c child) gitConfig() [][2]string {
	const site = "https://" + gitHost
	return [][2]string{
		{"http." + site + ".proxy", "http://" + proxy.RunUser + ":" + c.runToken + "@" + c.proxyAddr},
		{"http." + site + ".proxyAuthMethod", "basic"},
		{"http." + site + ".sslCAInfo", c.caFile},
		{"http." + site + ".sslVerify", "true"},
		{"credential." + site + ".helper", ""},
		{"url." + site + "/.insteadOf", "git@" + gitHost + ":"},
		{"url." + site + "/.insteadOf", "ssh://git@" + gitHost + "/"},
	}
}
