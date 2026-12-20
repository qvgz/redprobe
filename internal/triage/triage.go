package triage

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"redprobe/internal/collect"
	"redprobe/internal/model"
	"redprobe/internal/osfs"
	"redprobe/internal/procfs"
)

const (
	DefaultTimeout      = 60 * time.Second
	DefaultSampleWindow = 1 * time.Second
	DefaultTopN         = 25
	DefaultRecentWindow = 7 * 24 * time.Hour
)

type Options struct {
	Version      string
	RootDir      string
	Timeout      time.Duration
	SampleWindow time.Duration
	TopN         int
	RecentWindow time.Duration
}

// Run performs a fast, read-only online host triage and streams redprobe.v1 JSONL to out.
func Run(parentCtx context.Context, out io.Writer, opts Options) (model.Summary, error) {
	start := time.Now().UTC()
	if opts.RootDir == "" {
		opts.RootDir = "/"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.SampleWindow <= 0 {
		opts.SampleWindow = DefaultSampleWindow
	}
	if opts.TopN <= 0 {
		opts.TopN = DefaultTopN
	}
	if opts.RecentWindow <= 0 {
		opts.RecentWindow = DefaultRecentWindow
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}

	ctx, cancel := context.WithTimeout(parentCtx, opts.Timeout)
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
	jw := model.NewJSONLWriter(out, model.ModeTriage, host.Hostname)

	if err := jw.Write("meta", model.MetaData{
		Tool: model.ToolMeta{Name: model.ToolName, Version: opts.Version, ReadOnly: true},
		Host: host,
	}, false); err != nil {
		return model.Summary{}, err
	}

	var (
		snap       *model.HostSnapshot
		allSamples []procfs.ProcSample
		procWarns  []string
		inv        model.Inventory
		invAlerts  []model.Alert
		invWarns   []string
		wg         sync.WaitGroup
	)

	wg.Go(func() {
		snap, allSamples, procWarns = procfs.SampleSnapshot(ctx, procDir, opts.SampleWindow, opts.TopN, true)
	})
	wg.Go(func() {
		inv, invAlerts, invWarns = collect.CollectStaticRoot(ctx, sr, "", opts.RecentWindow)
	})
	wg.Wait()

	var warnings []string
	if host.UID != 0 && opts.RootDir == "/" {
		warnings = append(warnings, "non-root execution: some /proc/<pid> and /etc files may be unreadable")
	}
	warnings = append(warnings, procWarns...)
	warnings = append(warnings, invWarns...)
	if ctx.Err() != nil {
		warnings = append(warnings, "triage interrupted or timed out: "+ctx.Err().Error())
	}

	var alerts []model.Alert
	if snap != nil {
		if binWarn := enrichNonStdProcessBins(sr, snap.Processes); binWarn != "" {
			warnings = append(warnings, binWarn)
		}
		if err := jw.Write("snapshot", snap, false); err != nil {
			return model.Summary{}, err
		}
		alerts = append(alerts, detectLiveAlerts(procDir, allSamples, snap.ActiveSockets)...)
	}

	if err := jw.Write("inventory", inv, false); err != nil {
		return model.Summary{}, err
	}

	alerts = append(alerts, invAlerts...)
	highCount := 0
	for i := range alerts {
		alerts[i].ID = fmt.Sprintf("A-%04d", i+1)
		if alerts[i].Level == model.LevelHigh {
			highCount++
		}
		if err := jw.Write("alert", alerts[i], false); err != nil {
			return model.Summary{}, err
		}
	}

	summary := model.Summary{
		DurationMS:     time.Since(start).Milliseconds(),
		AlertCount:     len(alerts),
		HighAlertCount: highCount,
		Warnings:       warnings,
	}
	if err := jw.Write("summary", summary, true); err != nil {
		return summary, err
	}
	return summary, nil
}

func detectLiveAlerts(procDir string, samples []procfs.ProcSample, sockets []model.SocketInfo) []model.Alert {
	var alerts []model.Alert
	for _, ps := range samples {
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
			continue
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
		}
		if maps := procfs.InspectSuspiciousMaps(procDir, ps.PID); len(maps) > 0 {
			ev["suspicious_maps"] = maps
		}
		if fds := procfs.ReadPIDOpenFDs(procDir, ps.PID, 32); len(fds) > 0 {
			ev["open_fds"] = fds
		}
		alerts = append(alerts, model.Alert{
			Level:    level,
			Category: "proc",
			Rule:     "proc.suspicious_process",
			Summary:  fmt.Sprintf("Suspicious process pid=%d comm=%s exe=%s reasons=%v", ps.PID, ps.Comm, ps.Exe, reasons),
			Evidence: ev,
		})
	}

	byPID := make(map[int]procfs.ProcSample, len(samples))
	for _, ps := range samples {
		byPID[ps.PID] = ps
	}

	for _, sk := range sockets {
		if sk.RemotePort == 0 {
			continue
		}
		if tag, ok := collect.HighRiskPorts[sk.RemotePort]; ok {
			exe, cmdline := sk.Exe, sk.Cmdline
			if exe == "" && cmdline == "" && sk.PID > 0 {
				if ps, ok := byPID[sk.PID]; ok {
					exe, cmdline = ps.Exe, ps.Cmdline
				}
			}
			alerts = append(alerts, model.Alert{
				Level:    model.LevelMedium,
				Category: "net",
				Rule:     "net.high_risk_port",
				Summary:  fmt.Sprintf("Connection to notable port %s:%d (%s) pid=%d comm=%s", sk.RemoteIP, sk.RemotePort, tag, sk.PID, sk.Comm),
				Evidence: map[string]any{
					"proto":    sk.Proto,
					"state":    sk.State,
					"local":    fmt.Sprintf("%s:%d", sk.LocalIP, sk.LocalPort),
					"remote":   fmt.Sprintf("%s:%d", sk.RemoteIP, sk.RemotePort),
					"port_tag": tag,
					"pid":      sk.PID,
					"comm":     sk.Comm,
					"exe":      exe,
					"cmdline":  cmdline,
				},
			})
		}
	}
	return alerts
}

// enrichNonStdProcessBins hashes and timestamps running host processes whose executable lives outside
// standard OS binary directories (deduplicated, capped at 64 binaries) so AI can spot dropped payloads directly.
func enrichNonStdProcessBins(sr *osfs.SafeRoot, procs []model.ProcessBrief) string {
	if sr == nil || len(procs) == 0 {
		return ""
	}
	type binInfo struct {
		size   int64
		mtime  string
		ctime  string
		kind   string
		sha256 string
		ok     bool
	}
	cache := make(map[string]binInfo)
	skipped := make(map[string]bool)
	const maxBins = 64

	for i := range procs {
		p := &procs[i]
		if p.InContainer || p.Exe == "" || !strings.HasPrefix(p.Exe, "/") ||
			strings.HasSuffix(p.Exe, " (deleted)") || collect.IsMemfdPath(p.Exe) || isStdExecPath(p.Exe) {
			continue
		}
		bi, cached := cache[p.Exe]
		if !cached {
			if len(cache) >= maxBins {
				skipped[p.Exe] = true
				continue
			}
			meta, err := sr.Lstat(p.Exe)
			if err == nil && meta.Mode.IsRegular() {
				kind, sum, _, _ := sr.InspectRegular(p.Exe, 64*1024*1024)
				bi = binInfo{
					size:   meta.Size,
					mtime:  meta.Mtime.UTC().Format(time.RFC3339),
					ctime:  meta.Ctime.UTC().Format(time.RFC3339),
					kind:   kind,
					sha256: sum,
					ok:     true,
				}
			}
			cache[p.Exe] = bi
		}
		if bi.ok {
			p.ExeSize = bi.size
			p.ExeMtime = bi.mtime
			p.ExeCtime = bi.ctime
			p.ExeKind = bi.kind
			p.ExeSHA256 = bi.sha256
		}
	}
	if len(skipped) > 0 {
		return fmt.Sprintf("non-std process binary digest capped at %d (omitted %d additional unique executables)", maxBins, len(skipped))
	}
	return ""
}

func isStdExecPath(p string) bool {
	for _, pfx := range []string{"/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/usr/lib64/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(p, pfx) {
			return true
		}
	}
	return false
}
