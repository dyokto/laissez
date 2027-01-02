package main

import (
	"runtime/debug"
	"testing"
)

func TestBuildVersion(t *testing.T) {
	mod := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: v}}
	}
	cases := []struct {
		name, linked string
		info         *debug.BuildInfo
		want         string
	}{
		{"release binary", "0.4.0", mod("(devel)"), "0.4.0"},
		{"go install at a version", "dev", mod("v0.4.0"), "0.4.0"},
		{"checkout without VCS stamping", "dev", mod("(devel)"), "dev"},
		{"no module version", "dev", mod(""), "dev"},
		{"no build info", "dev", nil, "dev"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := buildVersion(tc.linked, tc.info); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
