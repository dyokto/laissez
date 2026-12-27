package launch

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/dyokto/laissez/internal/github"
	"github.com/dyokto/laissez/internal/policy"
)

var (
	// GitHub logins are letters, digits and hyphens; repository names also
	// allow dots and underscores.
	ownerPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	repoPattern       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	permissionPattern = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)
)

// Scope is what the command may do on GitHub.
type Scope struct {
	Owner        string
	Repositories []string
	Permissions  map[string]string
}

// NewScope reads "owner/name" repositories and "name=read" or "name=write"
// permissions. contents=read is always included; contents=write raises it.
// One installation token covers one owner, so all repositories must share it.
func NewScope(repositories, permissions []string) (Scope, error) {
	s := Scope{Permissions: map[string]string{"contents": "read"}}
	if len(repositories) == 0 {
		return Scope{}, errors.New("at least one --repo owner/name is required")
	}
	for _, r := range repositories {
		owner, name, ok := strings.Cut(r, "/")
		if !ok || !ownerPattern.MatchString(owner) || !repoPattern.MatchString(name) ||
			name == "." || name == ".." {
			return Scope{}, fmt.Errorf("--repo %q is not owner/name", r)
		}
		if s.Owner != "" && !strings.EqualFold(s.Owner, owner) {
			return Scope{}, fmt.Errorf("--repo %q: all repositories must belong to %s", r, s.Owner)
		}
		s.Owner = owner
		s.Repositories = append(s.Repositories, name)
	}
	for _, p := range permissions {
		name, level, _ := strings.Cut(p, "=")
		if !permissionPattern.MatchString(name) || (level != "read" && level != "write") {
			return Scope{}, fmt.Errorf("--allow %q is not <permission>=read or =write", p)
		}
		s.Permissions[name] = level
	}
	return s, nil
}

// PermissionList is "contents=read,issues=write", sorted.
func (s Scope) PermissionList() string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(s.Permissions)) {
		out = append(out, name+"="+s.Permissions[name])
	}
	return strings.Join(out, ",")
}

func (s Scope) fullNames() []string {
	out := make([]string, 0, len(s.Repositories))
	for _, r := range s.Repositories {
		out = append(out, s.Owner+"/"+r)
	}
	return out
}

func resolveScope(ctx context.Context, client *github.Client, s Scope) (
	*policy.GitHubScope, error) {
	out := &policy.GitHubScope{
		Repositories: slices.Sorted(slices.Values(s.Repositories)), Permissions: s.Permissions,
	}
	for _, name := range s.Repositories {
		id, err := client.Installation(ctx, s.Owner, name)
		if err != nil {
			return nil, err
		}
		if out.InstallationID != 0 && out.InstallationID != id {
			return nil, errors.New("the repositories are in different installations of the App")
		}
		out.InstallationID = id
	}
	return out, nil
}

func readKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the operator names the key file
	if err != nil {
		return nil, fmt.Errorf("GitHub App private key: %w", err)
	}
	return github.ParsePrivateKey(data)
}
