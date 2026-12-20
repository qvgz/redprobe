package osfs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"redprobe/internal/osfs"
)

func TestSafeRootRefusesSymlinkAndTraversal(t *testing.T) {
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(secretFile, []byte("OUTSIDE_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, "ok.txt"), []byte("line1\n-----BEGIN PRIVATE KEY-----\nKEYBODY\n-----END PRIVATE KEY-----\nline5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(rootDir, "escape_link")); err != nil {
		t.Fatal(err)
	}

	sr, err := osfs.OpenSafeRoot(rootDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sr.Close() }()

	// Symlink pointing outside root must be refused.
	if _, _, err := sr.ReadFileLimited("/escape_link", 4096); err == nil {
		t.Fatalf("expected symlink read to be refused")
	}
	// Traversal outside root must not read outside secret.
	if b, _, err := sr.ReadFileLimited("/../outside.txt", 4096); err == nil && strings.Contains(string(b), "OUTSIDE_SECRET") {
		t.Fatalf("traversal leaked outside secret")
	}
	// Normal file read preserves line count while redacting multi-line PEM block.
	lines, trunc, err := sr.ReadLinesLimited("/ok.txt", 100, 4096)
	if err != nil || trunc {
		t.Fatalf("ReadLinesLimited ok.txt failed: err=%v trunc=%t", err, trunc)
	}
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "KEYBODY") || !strings.Contains(joined, "[REDACTED_PRIVATE_KEY]") {
		t.Fatalf("PEM block not redacted before line split: %q", joined)
	}
	if len(lines) != 5 {
		t.Fatalf("expected 5 lines preserved after PEM masking, got %d (%v)", len(lines), lines)
	}

	// ReadTailLines returns tail lines and drops partial first line when seeking mid-file.
	var big strings.Builder
	for i := range 200 {
		big.WriteString("Dec 19 01:00:00 host sshd[1]: Accepted publickey for root from 10.0.0.1 port ")
		big.WriteString(strings.Repeat("9", 40))
		big.WriteString("\n")
		_ = i
	}
	big.WriteString("Dec 19 02:00:00 host sshd[9]: Accepted password for ops from 198.51.100.9 port 22\n")
	if err := os.WriteFile(filepath.Join(rootDir, "secure.log"), []byte(big.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	tailLines, seeked, err := sr.ReadTailLines("/secure.log", 512)
	if err != nil || !seeked || len(tailLines) == 0 {
		t.Fatalf("ReadTailLines failed: err=%v seeked=%t len=%d", err, seeked, len(tailLines))
	}
	if !strings.Contains(tailLines[len(tailLines)-1], "198.51.100.9") {
		t.Errorf("ReadTailLines missed last line: %v", tailLines)
	}
}

func TestOpenSafeOutputFileHardening(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	scanRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Refuse output inside scanned snapshot root.
	if f, err := osfs.OpenSafeOutputFile(filepath.Join(scanRoot, "out.jsonl"), []string{scanRoot}); err == nil {
		_ = f.Close()
		t.Fatalf("expected refusal when output path is inside scanRoot")
	}

	// 2. Refuse symlinked parent directory.
	subDir := filepath.Join(dir, "realdir")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(subDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if f, err := osfs.OpenSafeOutputFile(filepath.Join(linkDir, "out.jsonl"), nil); err == nil {
		_ = f.Close()
		t.Fatalf("expected refusal on symlinked parent directory")
	}

	// 3. Refuse symlink target.
	realFile := filepath.Join(dir, "real.jsonl")
	if err := os.WriteFile(realFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	if f, err := osfs.OpenSafeOutputFile(linkFile, nil); err == nil {
		_ = f.Close()
		t.Fatalf("expected refusal on symlink output file")
	}

	// 3. Refuse hardlinked target.
	hardLink := filepath.Join(dir, "hard.jsonl")
	if err := os.Link(realFile, hardLink); err != nil {
		t.Fatal(err)
	}
	if f, err := osfs.OpenSafeOutputFile(hardLink, nil); err == nil {
		_ = f.Close()
		t.Fatalf("expected refusal on hardlinked output file")
	}

	// 4. Normal file created with 0600 permissions.
	good := filepath.Join(dir, "report.jsonl")
	f, err := osfs.OpenSafeOutputFile(good, []string{scanRoot})
	if err != nil {
		t.Fatalf("OpenSafeOutputFile failed: %v", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("expected mode 0600, got %o", fi.Mode().Perm())
	}
}
