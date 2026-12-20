package main

import (
	"testing"
	"time"
)

func TestParseDurationEx(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"0", 0},
		{"72h", 72 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"0.5d", 12 * time.Hour},
		{"30m", 30 * time.Minute},
	}
	for _, tc := range cases {
		got, err := parseDurationEx(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("parseDurationEx(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := parseDurationEx("bad"); err == nil {
		t.Errorf("expected error for invalid duration")
	}
}

func TestCLIBasicExitCodes(t *testing.T) {
	if code := run([]string{"version"}); code != 0 {
		t.Errorf("version exit = %d, want 0", code)
	}
	if code := run([]string{"--help"}); code != 0 {
		t.Errorf("--help exit = %d, want 0", code)
	}
	if code := run(nil); code != 1 {
		t.Errorf("empty args exit = %d, want 1", code)
	}
	if code := run([]string{"unknown"}); code != 1 {
		t.Errorf("unknown subcommand exit = %d, want 1", code)
	}
	if code := run([]string{"deep", "/"}); code != 1 {
		t.Errorf("deep / exit = %d, want 1", code)
	}
}
