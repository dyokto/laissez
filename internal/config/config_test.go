package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validConfig = `
[proxy]
listen = "127.0.0.1:8080"
unix_socket = "proxy.sock"

[ca]
cert_file = "ca.pem"

[audit]
file = "-"

[jwt_svid]
audience = "laissez"

[[trust_domain]]
name = "example.org"
x509_bundle_file = "bundle.pem"
jwt_bundle_file = "bundle.jwks"

[[local_identity]]
uid = 501
spiffe_id = "spiffe://example.org/agent/coder"

[github]
app_id = "12345"
private_key_file = "app.pem"

[aws]
region = "us-east-1"
credentials_listen = "127.0.0.1:8091"

[pdp]
endpoint = "https://pdp.example/access/v1/evaluation"
ca_file = "pdp-ca.pem"
client_cert_file = "laissez.pem"
client_key_file = "laissez-key.pem"

[[agent]]
spiffe_id = "spiffe://example.org/agent/coder"
allow_hosts = ["pypi.org", "files.pythonhosted.org:443"]

  [agent.github]
  installation_id = 42
  repositories = ["laissez"]
  permissions = { contents = "read", pull_requests = "write" }

  [agent.aws]
  role_arn = "arn:aws:iam::123456789012:role/agent"
  session_policy = '{"Version":"2012-10-17","Statement":[]}'
`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GitHub.APIHost != "api.github.com" || cfg.GitHub.GitHost != "github.com" {
		t.Fatalf("github host defaults not applied: %+v", cfg.GitHub)
	}
	if cfg.AWS.STSEndpoint != "https://sts.us-east-1.amazonaws.com" {
		t.Fatalf("sts endpoint default: %q", cfg.AWS.STSEndpoint)
	}
	if cfg.Agents[0].AWS.Auth != "jwt-svid" {
		t.Fatalf("aws auth default: %q", cfg.Agents[0].AWS.Auth)
	}
	if cfg.PDP.TimeoutMS != 1000 {
		t.Fatalf("pdp timeout default: %d", cfg.PDP.TimeoutMS)
	}
}

const coderAgent = `spiffe_id = "spiffe://example.org/agent/coder"` + "\nallow"

func TestParseRejects(t *testing.T) {
	cases := map[string][2]string{
		"unknown key":      {`[ca]`, "[ca]\nkey_file = \"x\""},
		"unknown table":    {`[audit]`, "[surprise]\n[audit]"},
		"public listen":    {`listen = "127.0.0.1:8080"`, `listen = "0.0.0.0:8080"`},
		"localhost listen": {`listen = "127.0.0.1:8080"`, `listen = "localhost:8080"`},
		"bad spiffe id":    {coderAgent, `spiffe_id = "spiffe://example.org/agent/"` + "\nallow"},
		"unknown td": {coderAgent,
			`spiffe_id = "spiffe://other.org/agent/coder"` + "\nallow"},
		"github in allow":    {`"pypi.org"`, `"api.github.com"`},
		"bad host":           {`"pypi.org"`, `"pypi.org."`},
		"empty repositories": {`repositories = ["laissez"]`, `repositories = []`},
		"bad permission":     {`contents = "read"`, `contents = "owner"`},
		"zero installation":  {`installation_id = 42`, `installation_id = 0`},
		"bad role": {`arn:aws:iam::123456789012:role/agent`,
			`arn:aws:iam::12:role/agent`},
		"policy not json":    {`'{"Version":"2012-10-17","Statement":[]}'`, `'nope'`},
		"bad aws auth":       {"session_policy = '", "auth = \"none\"\n  session_policy = '"},
		"token file missing": {"session_policy = '", "auth = \"token-file\"\n  session_policy = '"},
		"http sts":           {`region = "us-east-1"`, "region = \"us-east-1\"\nsts_endpoint = \"http://sts\""},
		"no audience":        {`audience = "laissez"`, `audience = ""`},
		"local unknown": {"uid = 501\nspiffe_id = \"spiffe://example.org/agent/coder\"",
			"uid = 501\nspiffe_id = \"spiffe://example.org/agent/x\""},
		"local no uid": {"uid = 501\n", ""},
		"wrong type":   {`installation_id = 42`, `installation_id = "42"`},
		"http pdp": {`"https://pdp.example/access/v1/evaluation"`,
			`"http://pdp.example/access/v1/evaluation"`},
		"pdp query": {`"https://pdp.example/access/v1/evaluation"`,
			`"https://pdp.example/access/v1/evaluation?x=1"`},
		"pdp no endpoint":      {`endpoint = "https://pdp.example/access/v1/evaluation"`, ""},
		"pdp cert without key": {`client_key_file = "laissez-key.pem"`, ""},
		"pdp key without cert": {`client_cert_file = "laissez.pem"`, ""},
		"pdp timeout negative": {`ca_file = "pdp-ca.pem"`,
			"ca_file = \"pdp-ca.pem\"\ntimeout_ms = -1"},
		"pdp timeout too long": {`ca_file = "pdp-ca.pem"`,
			"ca_file = \"pdp-ca.pem\"\ntimeout_ms = 30001"},
		"pdp unknown key": {`ca_file = "pdp-ca.pem"`,
			"ca_file = \"pdp-ca.pem\"\non_error = \"allow\""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(validConfig, c[0]) {
				t.Fatalf("fixture does not contain %q", c[0])
			}
			mutated := strings.Replace(validConfig, c[0], c[1], 1)
			if _, err := Parse([]byte(mutated)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestLoadResolvesPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "laissez.toml")
	if err := os.WriteFile(path, []byte(validConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CA.CertFile != filepath.Join(dir, "ca.pem") {
		t.Fatalf("ca.cert_file = %q", cfg.CA.CertFile)
	}
	if cfg.Audit.File != "-" {
		t.Fatalf("audit.file = %q", cfg.Audit.File)
	}
	if cfg.PDP.CAFile != filepath.Join(dir, "pdp-ca.pem") ||
		cfg.PDP.ClientKeyFile != filepath.Join(dir, "laissez-key.pem") {
		t.Fatalf("pdp files = %+v", cfg.PDP)
	}
}

func TestParseTooLarge(t *testing.T) {
	big := make([]byte, fileSizeMax+1)
	if _, err := Parse(big); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Parse = %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(validConfig))
	f.Add([]byte("[proxy]\nlisten = 1"))
	f.Add([]byte("[[agent]]\n[[agent]]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error does not wrap ErrInvalid: %v", err)
			}
			if cfg != nil {
				t.Fatal("config returned with an error")
			}
			return
		}
		if len(cfg.Agents) == 0 {
			t.Fatal("accepted a config without agents")
		}
		if cfg.CA.CertFile == "" {
			t.Fatal("accepted a config without ca.cert_file")
		}
	})
}
