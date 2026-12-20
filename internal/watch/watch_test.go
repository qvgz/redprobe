package watch_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"redprobe/internal/model"
	"redprobe/internal/watch"
)

func writeFakeFile(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWatchSpikeScopedFDsAndTransientExec(t *testing.T) {
	root := t.TempDir()
	writeFakeFile(t, root, "proc/stat", []byte("cpu  1000 0 200 100 0 0 0 0\n"))
	writeFakeFile(t, root, "proc/loadavg", []byte("15.00 8.00 4.00 4/100 100\n"))
	writeFakeFile(t, root, "proc/meminfo", []byte("MemTotal: 4096000 kB\nMemAvailable: 2048000 kB\n"))

	// Selected top process (high RSS) with socket 55001.
	writeFakeFile(t, root, "proc/1001/comm", []byte("busyapp\n"))
	writeFakeFile(t, root, "proc/1001/stat", []byte("1001 (busyapp) R 1 1001 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 10 0 0\n"))
	writeFakeFile(t, root, "proc/1001/status", []byte("PPid:\t1\nUid:\t0\nVmRSS:\t262144 kB\n"))
	if err := os.MkdirAll(filepath.Join(root, "proc/1001/fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("socket:[55001]", filepath.Join(root, "proc/1001/fd/3"))

	// Idle process (0 RSS, 0 CPU, 0 IO) with socket 55002 -> must NOT be swept globally.
	writeFakeFile(t, root, "proc/2002/comm", []byte("idleproc\n"))
	writeFakeFile(t, root, "proc/2002/stat", []byte("2002 (idleproc) S 1 2002 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 10 0 0\n"))
	writeFakeFile(t, root, "proc/2002/status", []byte("PPid:\t1\nUid:\t0\nVmRSS:\t0 kB\n"))
	if err := os.MkdirAll(filepath.Join(root, "proc/2002/fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("socket:[55002]", filepath.Join(root, "proc/2002/fd/3"))

	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:01BB 0200000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 55001 1 0\n" +
		"   1: 0100007F:01BB 0300000A:C351 01 00000000:00000000 00:00000000 00000000     0        0 55002 1 0\n"
	writeFakeFile(t, root, "proc/net/tcp", []byte(tcp))

	// Spawn transient malicious PID shortly after watch starts.
	go func() {
		time.Sleep(60 * time.Millisecond)
		writeFakeFile(t, root, "proc/7777/comm", []byte("xmrig\n"))
		writeFakeFile(t, root, "proc/7777/cmdline", []byte("/tmp/.xmrig\x00-o\x00stratum+tcp://pool.evil:14444\x00"))
		writeFakeFile(t, root, "proc/7777/stat", []byte("7777 (xmrig) R 1 7777 1 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 200 0 0\n"))
		writeFakeFile(t, root, "proc/7777/status", []byte("PPid:\t1\nUid:\t0\nVmRSS:\t4096 kB\n"))
		_ = os.Symlink("/tmp/.xmrig", filepath.Join(root, "proc/7777/exe"))
	}()

	var out bytes.Buffer
	sum, err := watch.Run(t.Context(), &out, watch.Options{
		Version:        "1.0.0-test",
		RootDir:        root,
		Duration:       600 * time.Millisecond,
		SampleInterval: 50 * time.Millisecond,
		LoadThreshold:  2.0,
		Cooldown:       2 * time.Second,
		MaxCaptures:    2,
	})
	if err != nil {
		t.Fatalf("watch.Run failed: %v", err)
	}
	if sum.WatchStats == nil || sum.WatchStats.SnapshotsCaptured < 1 || sum.WatchStats.AlertsCaptured < 1 {
		t.Fatalf("expected >=1 snapshot and >=1 exec alert, got %+v", sum.WatchStats)
	}

	var checkedScope bool
	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		var rec struct {
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Type == "snapshot" {
			var snap model.HostSnapshot
			if err := json.Unmarshal(rec.Data, &snap); err != nil {
				t.Fatal(err)
			}
			if snap.SocketOwnerScope != "selected_top_pids_only" {
				t.Errorf("expected selected_top_pids_only, got %q", snap.SocketOwnerScope)
			}
			for _, sk := range snap.ActiveSockets {
				if sk.Inode == 55001 && sk.PID != 1001 {
					t.Errorf("top PID 1001 socket should be attributed, got %+v", sk)
				}
				if sk.Inode == 55002 && sk.PID != 0 {
					t.Errorf("non-top idle PID 2002 socket must NOT be globally swept, got %+v", sk)
				}
			}
			checkedScope = true
		}
	}
	if !checkedScope {
		t.Errorf("did not observe spike snapshot record")
	}
}

func TestWatchTransientProcFailurePreservesBaseline(t *testing.T) {
	root := t.TempDir()
	writeFakeFile(t, root, "proc/stat", []byte("cpu  1000 0 200 100 0 0 0 0\n"))
	writeFakeFile(t, root, "proc/loadavg", []byte("0.10 0.10 0.10 1/50 100\n"))
	writeFakeFile(t, root, "proc/100/comm", []byte("existing\n"))
	writeFakeFile(t, root, "proc/100/cmdline", []byte("/tmp/.already_running\x00"))
	writeFakeFile(t, root, "proc/100/stat", []byte("100 (existing) S 1 100 1 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 10 0 0\n"))
	_ = os.Symlink("/tmp/.already_running", filepath.Join(root, "proc/100/exe"))
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:0050 0200000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 11111 1 0\n" +
		"   1: 0100007F:0050 0300000A:C351 01 00000000:00000000 00:00000000 00000000     0        0 11112 1 0\n" +
		"   2: 0100007F:0050 0400000A:C352 01 00000000:00000000 00:00000000 00:00000000     0        0 11113 1 0\n"
	writeFakeFile(t, root, "proc/net/tcp", []byte(tcp))

	procPath := filepath.Join(root, "proc")
	awayPath := filepath.Join(root, "proc.away")
	go func() {
		time.Sleep(55 * time.Millisecond)
		_ = os.Rename(procPath, awayPath)
		time.Sleep(80 * time.Millisecond)
		_ = os.Rename(awayPath, procPath)
	}()

	var out bytes.Buffer
	sum, err := watch.Run(t.Context(), &out, watch.Options{
		Version:           "1.0.0-test",
		RootDir:           root,
		Duration:          260 * time.Millisecond,
		SampleInterval:    30 * time.Millisecond,
		NetDeltaThreshold: 2,
	})
	if err != nil {
		t.Fatalf("watch.Run failed: %v", err)
	}
	if sum.WatchStats == nil || sum.WatchStats.PollErrors == 0 {
		t.Fatalf("expected poll_errors > 0, got %+v", sum.WatchStats)
	}
	if sum.AlertCount != 0 || sum.WatchStats.SnapshotsCaptured != 0 {
		t.Fatalf("recovery must NOT emit false exec flood or false net_delta spike: %+v", sum)
	}
	if len(sum.Warnings) == 0 {
		t.Errorf("expected warning recorded for /proc read failure")
	}
}
