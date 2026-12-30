package launch

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
)

const (
	// GitSSHArg is the hidden laissez subcommand that git in the child runs
	// in place of ssh.
	GitSSHArg = "git-ssh"
	// envSSHCommand carries the user's own GIT_SSH_COMMAND to it.
	envSSHCommand = "LAISSEZ_SSH_COMMAND"
)

// GitSSH runs the user's ssh command with args, unless ssh would connect to
// GitHub: that would use the user's own key and skip the broker. ssh itself
// resolves the host (ssh(1), -G), so aliases in ssh_config are seen through.
// The check is by name: an IP address of GitHub is not recognised.
// It returns only on failure.
func GitSSH(ctx context.Context, args []string) error {
	command := sshCommand(ctx)
	if err := os.Unsetenv(envSSHCommand); err != nil {
		return err
	}
	// git appends the arguments to GIT_SSH_COMMAND the same way.
	argv := []string{"sh", "-c", command + ` "$@"`, command}
	ask := slices.Concat(argv[1:], []string{"-G"}, args)
	//nolint:gosec // the user's own ssh command
	out, err := exec.CommandContext(ctx, argv[0], ask...).Output()
	if err != nil {
		return fmt.Errorf("cannot tell where ssh would connect: %w", err)
	}
	host := sshHostname(out)
	if host == "" {
		return errors.New("cannot tell where ssh would connect: no hostname in ssh -G")
	}
	if host == gitHost || strings.HasSuffix(host, "."+gitHost) {
		return fmt.Errorf("refusing SSH to %s, which would use your own key; "+
			"use an https://%s/ remote", host, gitHost)
	}
	sh, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(sh, append(argv, args...), os.Environ()) //nolint:gosec // as above
}

// sshCommand follows git(1): GIT_SSH_COMMAND, core.sshCommand, GIT_SSH, ssh.
func sshCommand(ctx context.Context) string {
	if c := os.Getenv(envSSHCommand); c != "" {
		return c
	}
	out, err := exec.CommandContext(ctx, "git", "config", "--get", "core.sshCommand").Output()
	if err == nil {
		if c := strings.TrimSpace(string(out)); c != "" {
			return c
		}
	}
	if program := os.Getenv("GIT_SSH"); program != "" {
		return shellQuote(program)
	}
	return "ssh"
}

// sshHostname finds the "hostname" line in the output of ssh -G.
func sshHostname(out []byte) string {
	lines := bufio.NewScanner(bytes.NewReader(out))
	for lines.Scan() {
		if name, ok := strings.CutPrefix(lines.Text(), "hostname "); ok {
			return strings.ToLower(strings.TrimRight(strings.TrimSpace(name), "."))
		}
	}
	return ""
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
