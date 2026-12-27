package launch

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// checkGit asks git, in the child's environment, which proxy it would use
// for each repository. A different answer means that a more specific user
// setting wins, or that git is older than 2.31 and ignores GIT_CONFIG_COUNT;
// either way git would go around the broker.
func checkGit(ctx context.Context, environ []string, c child) error {
	git, err := exec.LookPath("git")
	if err != nil {
		// The command may still find a git that this check has not seen.
		return fmt.Errorf("git is needed, to check that it would use laissez: %w", err)
	}
	want := c.proxyURL()
	for _, repo := range c.repositories {
		//nolint:gosec // NewScope checked the repository name
		cmd := exec.CommandContext(ctx, git, "config", "--get-urlmatch", "http.proxy",
			"https://"+gitHost+"/"+repo+".git")
		cmd.Env = environ
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			return fmt.Errorf("git would not use laissez for %s: "+
				"git 2.31 or later is needed, and no http.<url>.proxy setting for it", repo)
		}
	}
	return nil
}
