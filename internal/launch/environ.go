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
	// sshCommand is what git runs in place of ssh.
	sshCommand string
}

func (c child) proxyURL() string {
	return "http://" + proxy.RunUser + ":" + c.runToken + "@" + c.proxyAddr
}

// removed are variables that hold a GitHub credential or lead to one. The
// GH_ and GITHUB_ names are gh's (gh help environment). An ssh-agent would
// let git skip the broker, and so would the settings of an outer "git -c"
// (GIT_CONFIG_PARAMETERS), which override GIT_CONFIG_COUNT.
var removed = []string{
	"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
	"GH_HOST", "GH_CONFIG_DIR", "GH_REPO", "SSH_AUTH_SOCK",
	"GIT_ASKPASS", "SSH_ASKPASS", "GIT_TERMINAL_PROMPT", "GIT_CONFIG_COUNT",
	"GIT_CONFIG_PARAMETERS", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT",
	// Read by Copilot CLI, the GitHub MCP server and Homebrew.
	"COPILOT_GITHUB_TOKEN", "GITHUB_PERSONAL_ACCESS_TOKEN", "HOMEBREW_GITHUB_API_TOKEN",
	// It overrides http.sslCAInfo, so git would not trust the broker.
	"GIT_SSL_CAINFO",
}

// childEnviron is environ without GitHub credentials and with git and gh
// pointed at the broker. Nothing else in the environment changes, so other
// programs keep their own network access.
func childEnviron(environ []string, c child) []string {
	out := make([]string, 0, len(environ)+24)
	configured := 0
	sshCommand := ""
	for _, kv := range proxyEverythingToGitHub(environ) {
		name, value, _ := strings.Cut(kv, "=")
		if name == "GIT_CONFIG_COUNT" {
			// Keep the settings the caller passes this way; ours follow.
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				configured = n
			}
		}
		if name == "GIT_SSH_COMMAND" {
			sshCommand = value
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
		"GIT_SSH_COMMAND="+c.sshCommand,
		"GIT_SSH_VARIANT=ssh",
	)
	if sshCommand != "" {
		out = append(out, envSSHCommand+"="+sshCommand)
	}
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
	var out [][2]string
	// The broker refuses plain HTTP and every host but gitHost. They are sent
	// there because git would otherwise use the user's own credential for
	// gist.github.com, or for a remote that no insteadOf below matches, such
	// as http://user@github.com/. "*" stands for one label (git-config(1),
	// "http.<url>.*").
	for _, url := range []string{
		site, "https://*." + gitHost, "http://" + gitHost, "http://*." + gitHost,
	} {
		out = append(out,
			[2]string{"http." + url + ".proxy", c.proxyURL()},
			[2]string{"http." + url + ".proxyAuthMethod", "basic"},
			[2]string{"http." + url + ".sslCAInfo", c.caFile},
			[2]string{"http." + url + ".sslVerify", "true"},
			[2]string{"credential." + url + ".helper", ""})
	}
	out = append(out, [][2]string{
		// git offers the proxy password to the credential helpers too.
		{"credential.http://" + c.proxyAddr + ".helper", ""},
		{"url." + site + "/.insteadOf", "git@" + gitHost + ":"},
		{"url." + site + "/.insteadOf", "ssh://git@" + gitHost + "/"},
		// These only redirect to site, but git would fetch the redirect
		// without the broker and could log in from ~/.netrc.
		{"url." + site + "/.insteadOf", "http://" + gitHost + "/"},
		{"url." + site + "/.insteadOf", "https://www." + gitHost + "/"},
		{"url." + site + "/.insteadOf", "http://www." + gitHost + "/"},
	}...)
	// The longest match wins, so naming the repository beats a user's rule
	// that sends all of github.com to SSH.
	for _, repo := range c.repositories {
		base := site + "/" + repo
		for _, from := range []string{
			base, "git@" + gitHost + ":" + repo, "ssh://git@" + gitHost + "/" + repo,
			"http://" + gitHost + "/" + repo, "https://www." + gitHost + "/" + repo,
			"http://www." + gitHost + "/" + repo,
		} {
			out = append(out, [2]string{"url." + base + ".insteadOf", from},
				[2]string{"url." + base + ".pushInsteadOf", from})
		}
	}
	return out
}

// proxyEverythingToGitHub drops NO_PROXY entries that cover github.com or a
// host below it; git would obey them over its own proxy setting. "*" means that no proxy is
// used at all, so the proxy variables go with it.
func proxyEverythingToGitHub(environ []string) []string {
	out := make([]string, 0, len(environ))
	noProxies := false
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		if !strings.EqualFold(name, "NO_PROXY") {
			out = append(out, kv)
			continue
		}
		var kept []string
		for _, entry := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			domain, _, _ := strings.Cut(strings.ToLower(entry), ":")
			domain = strings.Trim(strings.TrimPrefix(domain, "*."), ".")
			switch {
			case entry == "*":
				noProxies = true
			case strings.HasSuffix("."+gitHost, "."+domain),
				strings.HasSuffix(domain, "."+gitHost):
			default:
				kept = append(kept, entry)
			}
		}
		if len(kept) > 0 {
			out = append(out, name+"="+strings.Join(kept, ","))
		}
	}
	if !noProxies {
		return out
	}
	return slices.DeleteFunc(out, func(kv string) bool {
		name, _, _ := strings.Cut(strings.ToUpper(kv), "=")
		return name == "HTTP_PROXY" || name == "HTTPS_PROXY" || name == "ALL_PROXY"
	})
}
