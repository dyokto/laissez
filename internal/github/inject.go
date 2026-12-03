package github

import (
	"encoding/base64"
	"strings"
)

// APIAuthorization is the Authorization header value for the REST API:
// "Authorization: Bearer TOKEN" ("Authenticating as a GitHub App
// installation", "Using an installation access token to authenticate").
func APIAuthorization(token string) string {
	return "Bearer " + token
}

// GitAuthorization is the Authorization header value for git over HTTPS.
// GitHub documents the token as the password of user "x-access-token"
// ("Authenticating as a GitHub App installation", git clone example), which
// git sends as HTTP Basic credentials (RFC 7617 §2).
func GitAuthorization(token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
}

// IsGitSmartHTTPPath reports whether a request path and query belong to the
// git smart HTTP protocol (git-scm "http-protocol" documentation, "Smart
// Clients"): GET .../info/refs?service=git-upload-pack|git-receive-pack, or
// POST .../git-upload-pack or .../git-receive-pack, under /OWNER/REPO.
func IsGitSmartHTTPPath(method, path, rawQuery string) bool {
	segments := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(segments) < 3 || segments[0] == "" || segments[1] == "" {
		return false
	}
	tail := strings.Join(segments[2:], "/")
	switch method {
	case "GET":
		if tail != "info/refs" {
			return false
		}
		return rawQuery == "service=git-upload-pack" || rawQuery == "service=git-receive-pack"
	case "POST":
		return tail == "git-upload-pack" || tail == "git-receive-pack"
	default:
		return false
	}
}
