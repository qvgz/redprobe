package watch

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"redprobe/internal/collect"
	"redprobe/internal/model"
	"redprobe/internal/osfs"
	"redprobe/internal/procfs"
)

const (
	DefaultDuration          = 2 * time.Hour
	DefaultSampleInterval    = 1 * time.Second
	DefaultCPUThresholdPct   = 70.0
	DefaultPSIThresholdPct   = 20.0
	DefaultNetDeltaThreshold = 50
	DefaultCooldown          = 30 * time.Second
	DefaultMaxCaptures       = 200
)

type Options struct {
	Version           string
	RootDir           string
	Duration          time.Duration
	SampleInterval    time.Duration
	CPUThresholdPct   float64
	LoadThreshold     float64
	PSIThresholdPct   float64
	NetDeltaThreshold int
	Cooldown          time.Duration
	MaxCaptures       int
}

// Run monitors /proc at low overhead (zero netlink, zero host-wide FD sweeps) and streams
// snapshots and suspicious new-process alerts immediately as redprobe.v1 JSONL.
func Run(parentCtx context.Context, out io.Writer, opts Options) (model.Summary, error) {
	start := time.Now().UTC()
	if opts.RootDir == "" {
		opts.RootDir = "/"
	}
	if opts.Duration <= 0 {
		opts.Duration = DefaultDuration
	}
	if opts.SampleInterval <= 0 {
		opts.SampleInterval = DefaultSampleInterval
	}
	if opts.CPUThresholdPct <= 0 {
		opts.CPUThresholdPct = DefaultCPUThresholdPct
	}
	if opts.LoadThreshold <= 0 {
		opts.LoadThreshold = float64(max(runtime.NumCPU(), 1)) * 1.5
	}
	if opts.PSIThresholdPct <= 0 {
		opts.PSIThresholdPct = DefaultPSIThresholdPct
	}
	if opts.NetDeltaThreshold <= 0 {
		opts.NetDeltaThreshold = DefaultNetDeltaThreshold
	}
	if opts.Cooldown <= 0 {
		opts.Cooldown = DefaultCooldown
	}
	if opts.MaxCaptures <= 0 {
		opts.MaxCaptures = DefaultMaxCaptures
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}

	ctx, cancel := context.WithTimeout(parentCtx, opts.Duration)
	defer cancel()

	sr, err := osfs.OpenSafeRoot(opts.RootDir, opts.RootDir != "/")
	if err != nil {
		return model.Summary{}, fmt.Errorf("open root %s: %w", opts.RootDir, err)
	}
	defer func() { _ = sr.Close() }()

	procDir := "/proc"
	if opts.RootDir != "/" {
		procDir = filepath.Join(sr.Base(), "proc")
	}

	host := collect.CollectHostInfo(sr, procDir, start)
	jw := model.NewJSONLWriter(out, model.ModeWatch, host.Hostname)
	if err := jw.Write("meta", model.MetaData{
		Tool: model.ToolMeta{Name: model.ToolName, Version: opts.Version, ReadOnly: true},
		Host: host,
	}, true); err != nil {
		return model.Summary{}, err
	}

	var (
		warnings      []string
		pollErrors    int64
		alertsCount   int
		highAlerts    int
		snapshots     int
		totalCaptures int
		stopReason    = "timeout"
		lastSpike     time.Time
		selfPID       = os.Getpid()
		recentAlerts  = make(map[string]time.Time)
	)

	seenPIDs, pidErr := snapshotPIDs(procDir)
	if pidErr != nil {
		pollErrors++
		seenPIDs = nil
	}
	prevCPU, errPrevCPU := procfs.ReadCPUJiffies(procDir)
	prevNet, hasPrevNet := countActiveNet(procDir)

	ticker := time.NewTicker(opts.SampleInterval)
	defer ticker.Stop()

loop:
	for {
		select {
		case <-ctx.Done():
			if parentCtx.Err() != nil {
				stopReason = "signal"
			}
			break loop
		case <-ticker.C:
			// 1. Check newly spawned suspicious processes (preserving last valid PID baseline on transient errors).
			if curPIDs, err := snapshotPIDs(procDir); err != nil {
				pollErrors++
			} else if seenPIDs == nil {
				seenPIDs = curPIDs
			} else {
				for pid := range curPIDs {
					if seenPIDs[pid] || pid == selfPID {
						continue
					}
					if alert, ok := inspectNewPID(procDir, pid); ok {
						key := fmt.Sprintf("%s|%s", alert.Rule, alert.Summary)
						now := time.Now()
						if prev, dup := recentAlerts[key]; !dup || now.Sub(prev) >= 30*time.Second {
							recentAlerts[key] = now
							alertsCount++
							if alert.Level == model.LevelHigh {
								highAlerts++
							}
							alert.ID = fmt.Sprintf("A-%04d", alertsCount)
							nowUTC := now.UTC()
							alert.ObservedAt = &nowUTC
							if err := jw.Write("alert", alert, true); err != nil {
								return model.Summary{}, err
							}
							totalCaptures++
							if totalCaptures >= opts.MaxCaptures {
								stopReason = "max_captures"
								break loop
							}
						}
					}
				}
				seenPIDs = curPIDs
			}

			// 2. Sample CPU / Load / PSI / active network delta.
			curCPU, errCurCPU := procfs.ReadCPUJiffies(procDir)
			load, loadErr := procfs.ReadLoadAvg(procDir)
			psi := procfs.ReadPSI(procDir)
			curNet, hasCurNet := countActiveNet(procDir)

			var cpuPct float64
			if errPrevCPU == nil && errCurCPU == nil && curCPU.Total > prevCPU.Total {
				dt := curCPU.Total - prevCPU.Total
				di := (curCPU.Idle - prevCPU.Idle) + (curCPU.IOWait - prevCPU.IOWait)
				if dt > di {
					cpuPct = float64(dt-di) / float64(dt) * 100.0
				}
			}
			if errCurCPU == nil {
				prevCPU = curCPU
				errPrevCPU = nil
			}

			netDelta := 0
			if hasCurNet {
				if hasPrevNet && curNet > prevNet {
					netDelta = curNet - prevNet
				}
				prevNet = curNet
				hasPrevNet = true
			}

			var reasons []string
			if cpuPct >= opts.CPUThresholdPct {
				reasons = append(reasons, fmt.Sprintf("cpu_pct=%.1f>=%.1f", cpuPct, opts.CPUThresholdPct))
			}
			if loadErr == nil && load.Load1 >= opts.LoadThreshold {
				reasons = append(reasons, fmt.Sprintf("load1=%.2f>=%.2f", load.Load1, opts.LoadThreshold))
			}
			if psi != nil {
				if psi.CPUSomeAvg10 >= opts.PSIThresholdPct {
					reasons = append(reasons, fmt.Sprintf("psi_cpu_some10=%.1f>=%.1f", psi.CPUSomeAvg10, opts.PSIThresholdPct))
				}
				if psi.IOSomeAvg10 >= opts.PSIThresholdPct {
					reasons = append(reasons, fmt.Sprintf("psi_io_some10=%.1f>=%.1f", psi.IOSomeAvg10, opts.PSIThresholdPct))
				}
			}
			if hasCurNet && netDelta >= opts.NetDeltaThreshold {
				reasons = append(reasons, fmt.Sprintf("net_delta=+%d>=%d", netDelta, opts.NetDeltaThreshold))
			}

			if len(reasons) == 0 || (!lastSpike.IsZero() && time.Since(lastSpike) < opts.Cooldown) {
				continue
			}
			lastSpike = time.Now()

			// Capture spike snapshot scanning /proc/<pid>/fd ONLY for selected top PIDs.
			snap, _, _ := procfs.SampleSnapshot(ctx, procDir, 300*time.Millisecond, 20, false)
			if snap != nil {
				snap.TriggerReasons = reasons
				if err := jw.Write("snapshot", snap, true); err != nil {
					return model.Summary{}, err
				}
				snapshots++
				totalCaptures++
				if totalCaptures >= opts.MaxCaptures {
					stopReason = "max_captures"
					break loop
				}
			}
		}
	}

	if pollErrors > 0 {
		warnings = append(warnings, fmt.Sprintf("/proc read failed %d time(s) during watch window", pollErrors))
	}
	if stopReason == "signal" {
		warnings = append(warnings, "watch stopped early by signal")
	}

	summary := model.Summary{
		DurationMS:     time.Since(start).Milliseconds(),
		AlertCount:     alertsCount,
		HighAlertCount: highAlerts,
		Warnings:       warnings,
		WatchStats: &model.WatchStats{
			DurationMS:        time.Since(start).Milliseconds(),
			SampleIntervalMS:  opts.SampleInterval.Milliseconds(),
			SnapshotsCaptured: snapshots,
			AlertsCaptured:    alertsCount,
			PollErrors:        pollErrors,
			StopReason:        stopReason,
		},
	}
	if err := jw.Write("summary", summary, true); err != nil {
		return summary, err
	}
	return summary, nil
}

func snapshotPIDs(procDir string) (map[int]bool, error) {
	pids, err := procfs.ListPIDs(procDir)
	if err != nil {
		return nil, err
	}
	m := make(map[int]bool, len(pids))
	for _, p := range pids {
		m[p] = true
	}
	return m, nil
}

func countActiveNet(procDir string) (int, bool) {
	socks, _ := procfs.ReadAllProcNet(procDir)
	if len(socks) == 0 {
		if _, err := os.Stat(filepath.Join(procDir, "net", "tcp")); err != nil {
			return 0, false
		}
	}
	n := 0
	for _, s := range socks {
		if s.State == procfs.TCPStateEstablished || s.State == procfs.TCPStateSynSent {
			n++
		}
	}
	return n, true
}

func inspectNewPID(procDir string, pid int) (model.Alert, bool) {
	ps, ok := procfs.ReadProcSample(procDir, pid)
	if !ok {
		return model.Alert{}, false
	}
	var reasons []string
	level := model.LevelMedium
	if collect.IsMemfdPath(ps.Exe) {
		reasons = append(reasons, "memfd_exec")
		level = model.LevelHigh
	} else if collect.IsTempExecPath(ps.Exe) {
		reasons = append(reasons, "temp_dir_exec")
		level = model.LevelHigh
	} else if strings.HasSuffix(ps.Exe, " (deleted)") {
		reasons = append(reasons, "deleted_exe")
	}
	if tags := collect.MatchSuspiciousCommand(ps.Cmdline); len(tags) > 0 {
		reasons = append(reasons, tags...)
		level = model.LevelHigh
	}
	if len(reasons) == 0 {
		return model.Alert{}, false
	}

	ev := map[string]any{
		"pid":       ps.PID,
		"ppid":      ps.PPID,
		"uid":       ps.UID,
		"comm":      ps.Comm,
		"exe":       ps.Exe,
		"cwd":       ps.Cwd,
		"cmdline":   ps.Cmdline,
		"reasons":   reasons,
		"ancestors": procfs.BuildAncestors(procDir, ps.PPID, 8),
		"open_fds":  procfs.ReadPIDOpenFDs(procDir, pid, 32),
	}
	if maps := procfs.InspectSuspiciousMaps(procDir, pid); len(maps) > 0 {
		ev["suspicious_maps"] = maps
	}
	if inodes := procfs.ReadPIDSocketInodes(procDir, pid); len(inodes) > 0 {
		socks, _ := procfs.ReadAllProcNet(procDir)
		var pidSocks []model.SocketInfo
		for _, s := range socks {
			if !inodes[s.Inode] {
				continue
			}
			pidSocks = append(pidSocks, model.SocketInfo{
				Proto:      s.Proto,
				State:      procfs.SocketStateName(s.Proto, s.State),
				LocalIP:    s.LocalIP,
				LocalPort:  s.LocalPort,
				RemoteIP:   s.RemoteIP,
				RemotePort: s.RemotePort,
				UID:        s.UID,
				Inode:      s.Inode,
				PID:        ps.PID,
				Comm:       ps.Comm,
			})
		}
		if len(pidSocks) > 0 {
			ev["sockets"] = pidSocks
		}
	}

	return model.Alert{
		Level:    level,
		Category: "watch",
		Rule:     "watch.suspicious_exec",
		Summary:  fmt.Sprintf("Captured transient suspicious process pid=%d comm=%s exe=%s reasons=%v", ps.PID, ps.Comm, ps.Exe, reasons),
		Evidence: ev,
	}, true
}
