package deep_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redprobe/internal/deep"
	"redprobe/internal/model"
)

func writeSnapFile(t *testing.T, root, rel string, data []byte, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, mode); err != nil {
		t.Fatal(err)
	}
}

func TestDeepRefusesLiveRoot(t *testing.T) {
	var out bytes.Buffer
	if _, err := deep.Run(t.Context(), &out, deep.Options{Mounts: []string{"/"}}); err == nil {
		t.Fatalf("expected deep.Run to refuse live root '/'")
	}
}

func TestDeepMultiMountSymlinkConfinementAndTimeline(t *testing.T) {
	outside := t.TempDir()
	outsideSecret := filepath.Join(outside, "outside.php")
	if err := os.WriteFile(outsideSecret, []byte("<?php eval($_POST['x']); // OUTSIDE_LEAK ?>"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Mount 1: OS snapshot root with webshell, temp executable, and escaping symlink.
	osMount := t.TempDir()
	writeSnapFile(t, osMount, "etc/hostname", []byte("web-compromised-01\n"), 0o644)
	writeSnapFile(t, osMount, "etc/passwd", []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644)
	writeSnapFile(t, osMount, "usr/lib/os-release", []byte("ID=almalinux\nVERSION_ID=9.4\nPRETTY_NAME=\"AlmaLinux 9.4 (Seafoam Ocelot)\"\n"), 0o644)
	writeSnapFile(t, osMount, "var/www/html/shell.php", []byte("<?php\n// hidden\neval($_POST['cmd']);\n?>\n"), 0o644)
	writeSnapFile(t, osMount, "tmp/payload", []byte("#!/bin/sh\nid\n"), 0o755)
	if err := os.Symlink(outsideSecret, filepath.Join(osMount, "var/www/html/escape.php")); err != nil {
		t.Fatal(err)
	}

	// Mount 2: Data disk with recent script + obfuscated PHP webshell (no plaintext keyword hit, but caught by RecentWebScripts preview!).
	dataMount := t.TempDir()
	writeSnapFile(t, dataMount, "app/backdoor.py", []byte("import pty; pty.spawn('/bin/sh')\n"), 0o644)
	writeSnapFile(t, dataMount, "web/obf.php", []byte("<?php $f='ev'.'al'; @$f($_REQUEST['x']); /* token=WebSec99 */ ?>\n"), 0o644)

	var out bytes.Buffer
	sum, err := deep.Run(t.Context(), &out, deep.Options{
		Version: "1.0.0-test",
		Mounts:  []string{dataMount, osMount},
		Since:   24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("deep.Run failed: %v", err)
	}
	raw := out.String()
	if strings.Contains(raw, "OUTSIDE_LEAK") {
		t.Fatalf("deep followed symlink outside snapshot root")
	}
	if sum.DeepStats == nil || len(sum.DeepStats.Targets) != 2 {
		t.Fatalf("expected 2 deep targets, got %+v", sum.DeepStats)
	}
	if sum.DeepStats.TimelineTotal == 0 {
		t.Errorf("expected timeline events within --since 24h")
	}

	var gotOS, gotSymlinkSkip bool
	for _, tgt := range sum.DeepStats.Targets {
		if tgt.IsOSRoot {
			gotOS = true
		}
		if tgt.SymlinksSkipped > 0 {
			gotSymlinkSkip = true
		}
	}
	if !gotOS || !gotSymlinkSkip {
		t.Errorf("expected OS root detected (%t) and symlink skipped (%t)", gotOS, gotSymlinkSkip)
	}

	seenRules := map[string]int{}
	ruleLevels := map[string]model.AlertLevel{}
	var osInv model.Inventory
	var webPreviews []model.ScriptPreview
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		var rec struct {
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		switch rec.Type {
		case "inventory":
			var inv model.Inventory
			if err := json.Unmarshal(rec.Data, &inv); err != nil {
				t.Fatal(err)
			}
			if inv.TargetHostname != "" {
				osInv = inv
			}
			webPreviews = append(webPreviews, inv.RecentWebScripts...)
		case "alert":
			var a model.Alert
			if err := json.Unmarshal(rec.Data, &a); err == nil {
				seenRules[a.Rule]++
				ruleLevels[a.Rule] = a.Level
			}
		}
	}
	if osInv.TargetHostname != "web-compromised-01" || osInv.TargetOS != "AlmaLinux 9.4 (Seafoam Ocelot)" {
		t.Errorf("expected target OS identity from snapshot disk, got host=%q os=%q", osInv.TargetHostname, osInv.TargetOS)
	}
	if strings.Contains(raw, "WebSec99") {
		t.Errorf("recent_web_scripts preview leaked secret WebSec99")
	}
	foundObfPHP := false
	for _, wp := range webPreviews {
		if wp.Path == "/web/obf.php" && strings.Contains(wp.Preview, "$f='ev'.'al'") && len(wp.SHA256) == 64 {
			foundObfPHP = true
		}
	}
	if !foundObfPHP {
		t.Errorf("expected obfuscated /web/obf.php in recent_web_scripts preview, got %+v", webPreviews)
	}
	if seenRules["deep.suspicious_script"] < 2 {
		t.Errorf("expected >=2 suspicious script alerts across both mounts, got %v", seenRules)
	}
	if seenRules["deep.temp_executable"] != 1 || ruleLevels["deep.temp_executable"] != model.LevelMedium {
		t.Errorf("expected 1 medium deep.temp_executable alert, got count=%d level=%s", seenRules["deep.temp_executable"], ruleLevels["deep.temp_executable"])
	}

	// Verify --since 0 disables timeline collection.
	var outNoTL bytes.Buffer
	sumNoTL, err := deep.Run(t.Context(), &outNoTL, deep.Options{
		Version: "1.0.0-test",
		Mounts:  []string{dataMount},
		Since:   0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sumNoTL.DeepStats.TimelineTotal != 0 || strings.Contains(outNoTL.String(), `"type":"timeline"`) || strings.Contains(outNoTL.String(), `"recent_web_scripts"`) {
		t.Errorf("--since 0 must disable timeline and recent_web_scripts output")
	}
}

func TestDeepWebPreviewCapWarning(t *testing.T) {
	mnt := t.TempDir()
	for i := range 35 {
		writeSnapFile(t, mnt, fmt.Sprintf("web/page_%02d.php", i), []byte("<?php echo 'ok'; ?>\n"), 0o644)
	}
	var out bytes.Buffer
	sum, err := deep.Run(t.Context(), &out, deep.Options{
		Version: "1.0.0-test",
		Mounts:  []string{mnt},
		Since:   24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	foundWarn := false
	for _, w := range sum.Warnings {
		if strings.Contains(w, "recent_web_scripts capped at 30 (omitted 5 of 35") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Errorf("expected recent_web_scripts cap warning (5 of 35 omitted), got %v", sum.Warnings)
	}
}
