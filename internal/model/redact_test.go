package model_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"redprobe/internal/model"
)

func TestRedactSecretsAndIdempotency(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		mustHide []string
		mustKeep []string
	}{
		{
			name:     "urls_any_scheme_and_empty_user",
			input:    "curl -x socks5://proxy:SocksSec99@10.0.0.1:1080 redis://:RedisPass123@10.0.0.2:6379 jdbc:postgresql://db:PgSec@10.0.0.3:5432/app",
			mustHide: []string{"SocksSec99", "RedisPass123", "PgSec"},
			mustKeep: []string{"socks5://proxy:[REDACTED]@10.0.0.1:1080", "redis://:[REDACTED]@10.0.0.2:6379", "jdbc:postgresql://db:[REDACTED]@10.0.0.3:5432/app"},
		},
		{
			name:     "cli_and_kv_secrets",
			input:    "sshpass -p SshSecret1 ssh root@10.0.0.4; mysql -u root -pMysqlSec2; curl -u api:CurlSec3 https://10.0.0.5; token=TokSec4; Authorization: Bearer BearSec5",
			mustHide: []string{"SshSecret1", "MysqlSec2", "CurlSec3", "TokSec4", "BearSec5"},
			mustKeep: []string{"10.0.0.4", "10.0.0.5", "root"},
		},
		{
			name:     "pem_and_cloud_tokens",
			input:    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecret\n-----END RSA PRIVATE KEY-----\nAKIA1234567890ABCDEF",
			mustHide: []string{"MIIEowIBAAKCAQEAsecret", "AKIA1234567890ABCDEF"},
			mustKeep: []string{"[REDACTED_PRIVATE_KEY]", "[REDACTED_TOKEN]"},
		},
		{
			name:     "ssh_pubkey_fingerprinted",
			input:    `command="/tmp/evil.sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@host`,
			mustHide: []string{"AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"},
			mustKeep: []string{`command="/tmp/evil.sh"`, "ssh-ed25519 SHA256:", "ops@host"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := model.RedactSecrets(tc.input)
			for _, h := range tc.mustHide {
				if strings.Contains(got, h) {
					t.Errorf("leaked secret %q in %q", h, got)
				}
			}
			for _, k := range tc.mustKeep {
				if !strings.Contains(got, k) {
					t.Errorf("missing preserved token %q in %q", k, got)
				}
			}
			if again := model.RedactSecrets(got); again != got {
				t.Errorf("redaction not idempotent:\n1: %q\n2: %q", got, again)
			}
		})
	}
}

func TestJSONLWriterRedactsAndCapsUTF8(t *testing.T) {
	overUTF8 := strings.Repeat("密", model.MaxStringBytes/3+50)
	var buf bytes.Buffer
	jw := model.NewJSONLWriter(&buf, model.ModeTriage, "web-prod-01")

	if err := jw.Write("meta", model.MetaData{
		Tool: model.ToolMeta{Name: model.ToolName, Version: "1.0.0-test", ReadOnly: true},
		Host: model.HostInfo{
			Hostname:  "web-prod-01",
			OSPretty:  "AlmaLinux 9 socks5://u:MetaSecret@10.0.0.1:1080 " + overUTF8,
			OSVersion: strings.Repeat("9", model.MaxStringBytes+10),
		},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := jw.Write("alert", model.Alert{
		ID:       "A-0001",
		Level:    model.LevelHigh,
		Category: "proc",
		Rule:     "proc.test",
		Summary:  "cmd redis://:AlertSecret@10.0.0.2:6379",
		Evidence: map[string]any{
			"sha256":  strings.Repeat("a", 64),
			"cmdline": overUTF8,
		},
	}, true); err != nil {
		t.Fatal(err)
	}

	raw := buf.String()
	for _, s := range []string{"MetaSecret", "AlertSecret"} {
		if strings.Contains(raw, s) {
			t.Fatalf("leaked %q in JSONL", s)
		}
	}
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		var rec model.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSONL: %v", err)
		}
		if rec.SchemaVersion != model.SchemaVersion {
			t.Errorf("got schema_version %q, want %q", rec.SchemaVersion, model.SchemaVersion)
		}
		if !utf8.ValidString(line) {
			t.Errorf("invalid UTF-8 in JSONL line")
		}
	}
	if got := model.TruncateString(strings.Repeat("x", model.MaxStringBytes), model.MaxStringBytes); len(got) != model.MaxStringBytes {
		t.Errorf("exact 8192B string should not be truncated")
	}
	if got := model.TruncateString(overUTF8, model.MaxStringBytes); len(got) > model.MaxStringBytes || !utf8.ValidString(got) {
		t.Errorf("UTF-8 truncation failed: len=%d valid=%t", len(got), utf8.ValidString(got))
	}
}
