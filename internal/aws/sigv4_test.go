package aws

import (
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Example values from the AWS General Reference SigV4 documentation
// ("Examples of how to derive a signing key for Signature Version 4" and
// the IAM ListUsers walk-through).
const exampleSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

func TestSigningKeyExample(t *testing.T) {
	got := hex.EncodeToString(SigningKey(exampleSecret, "20120215", "us-east-1", "iam"))
	want := "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
	if got != want {
		t.Fatalf("signing key = %s, want %s", got, want)
	}
}

func TestSignV4Example(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet,
		"https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	SignV4(req, nil, Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: exampleSecret},
		"us-east-1", "iam", now)
	auth := req.Header.Get("Authorization")
	want := "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if !strings.HasSuffix(auth, want) {
		t.Fatalf("Authorization = %s", auth)
	}
	if !strings.Contains(auth, "SignedHeaders=content-type;host;x-amz-date,") {
		t.Fatalf("signed headers: %s", auth)
	}
}
