package launch

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// gitVersionPattern allows what vendors put after the number, such as
// "2.50.1 (Apple Git-155)" and "2.47.0.windows.1".
var gitVersionPattern = regexp.MustCompile(`^git version ([0-9]{1,6})\.([0-9]{1,6})(?:[.\s]|$)`)

// checkGit refuses a git that is too old, and asks git, in the child's
// environment, which proxy it would use for each repository. A different
// answer means that a more specific user setting wins, and git would go
// around the broker.
func checkGit(ctx context.Context, environ []string, c child) error {
	git, err := exec.LookPath("git")
	if err != nil {
		// The command may still find a git that this check has not seen.
		return fmt.Errorf("git is needed, to check that it would use laissez: %w", err)
	}
	//nolint:gosec // git from PATH, as below
	version := exec.CommandContext(ctx, git, "version")
	version.Env = environ
	out, err := version.Output()
	if err != nil {
		return fmt.Errorf("git 2.33 or later is needed, but \"git version\" failed: %w", err)
	}
	if err := checkGitVersion(out); err != nil {
		return err
	}
	want := c.proxyURL()
	// git matches the URL path by whole segments, so a setting for "app" does
	// not apply to "app.git"; a remote can use either.
	urls := make([]string, 0, 2*len(c.repositories))
	for _, repo := range c.repositories {
		urls = append(urls, "https://"+gitHost+"/"+repo, "https://"+gitHost+"/"+repo+".git")
	}
	for _, url := range urls {
		//nolint:gosec // NewScope checked the repository name
		cmd := exec.CommandContext(ctx, git, "config", "--get-urlmatch", "http.proxy", url)
		cmd.Env = environ
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			return fmt.Errorf("git would not use laissez for %s: "+
				"remove the http.<url>.proxy setting that applies to it", url)
		}
	}
	return nil
}

// checkGitVersion reads the output of "git version". git reads
// GIT_CONFIG_COUNT since 2.31, but until 2.33 it removed it from the
// environment of the git it runs in a submodule, which then went around the
// broker.
func checkGitVersion(out []byte) error {
	m := gitVersionPattern.FindSubmatch(out)
	if m == nil {
		return fmt.Errorf("git 2.33 or later is needed, but \"git version\" answered %q", out)
	}
	major, majorErr := strconv.Atoi(string(m[1]))
	minor, minorErr := strconv.Atoi(string(m[2]))
	if majorErr != nil || minorErr != nil || major < 2 || (major == 2 && minor < 33) {
		return fmt.Errorf("git 2.33 or later is needed, not %s.%s", m[1], m[2])
	}
	return nil
}
