package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, &stdout, &stderr,
		func(string) string { return "" }, "test")
	return code, stdout.String(), stderr.String()
}

func TestVersion(t *testing.T) {
	if code, out, _ := run("version"); code != 0 || !strings.Contains(out, "test") {
		t.Fatalf("version: %d %q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"check"}, {"run"}, {"check", "--config"},
		{"exec"}, {"exec", "--repo", "a/b"}, {"exec", "--repo", "a/b", "--", "true"}} {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestCheckExample(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "laissez.toml")
	if _, err := os.Stat(path); err != nil {
		t.Skip("example config not present")
	}
	if code, out, errOut := run("check", "--config", path); code != 0 {
		t.Fatalf("check example: %d %s %s", code, out, errOut)
	}
}

func TestCheckRejects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(path, []byte("[proxy]\nlisten = \"0.0.0.0:1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run("check", "--config", path); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

func TestRunRequiresAWSCredentials(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "laissez.toml")
	if _, err := os.Stat(path); err != nil {
		t.Skip("example config not present")
	}
	if code, _, errOut := run("run", "--config", path); code != 1 ||
		!strings.Contains(errOut, "AWS_ACCESS_KEY_ID") {
		t.Fatalf("run without AWS credentials: %d %s", code, errOut)
	}
}
