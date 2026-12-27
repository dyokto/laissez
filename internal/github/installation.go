package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// ErrInstallation is wrapped by every failed installation lookup.
var ErrInstallation = errors.New("github: find App installation")

// Installation returns the id of the App's installation that covers
// owner/repo ("Get a repository installation for the authenticated app",
// https://docs.github.com/en/rest/apps/apps#get-a-repository-installation-for-the-authenticated-app).
func (c *Client) Installation(ctx context.Context, owner, repo string) (int64, error) {
	appJWT, err := AppJWT(c.appID, c.key, c.now())
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInstallation, err)
	}
	target := c.baseURL + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) +
		"/installation"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInstallation, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+appJWT)
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInstallation, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		// GitHub answers the same for an unknown App ID.
		return 0, fmt.Errorf("%w: App %s is not installed on %s/%s, or the App ID is wrong",
			ErrInstallation, c.appID, owner, repo)
	default:
		return 0, fmt.Errorf("%w: status %d", ErrInstallation, resp.StatusCode)
	}
	var parsed struct {
		ID int64 `json:"id"`
	}
	limited := io.LimitReader(resp.Body, responseSizeMax)
	if err := json.NewDecoder(limited).Decode(&parsed); err != nil {
		return 0, fmt.Errorf("%w: response: %w", ErrInstallation, err)
	}
	if parsed.ID <= 0 {
		return 0, fmt.Errorf("%w: response has no id", ErrInstallation)
	}
	return parsed.ID, nil
}

// Revoke ends an installation token before it expires ("Revoke an
// installation access token",
// https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token).
func (c *Client) Revoke(ctx context.Context, token Token) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		c.baseURL+"/installation/token", nil)
	if err != nil {
		return fmt.Errorf("github: revoke token: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", APIAuthorization(token.Value))
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("github: revoke token: %w", err)
	}
	defer resp.Body.Close()
	// 401 means that the token no longer works, which is what was wanted.
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("github: revoke token: status %d", resp.StatusCode)
	}
	return nil
}
