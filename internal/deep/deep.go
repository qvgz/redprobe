package deep

import (
	"cmp"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"redprobe/internal/collect"
	"redprobe/internal/model"
	"redprobe/internal/osfs"
)

const (
	DefaultSince       = 7 * 24 * time.Hour
	MaxTimelineEvents  = 5000
	MaxScriptScanBytes = 1024 * 1024
	MaxHashBytes       = 64 * 1024 * 1024
	MaxWebPreviewBytes = 8 * 1024
	MaxWebPreviewFiles = 30
	MaxWebPreviewLines = 30
	MaxWebPreviewChars = 2048
)

type Options struct {
	Version string
	Mounts  []string
	Since   time.Duration // 0 disables timeline collection
	Workers int
}

var skipRootDirs = map[string]bool{
	"/proc": true, "/sys": true, "/dev": true, "/run": true,
}

var scriptExts = map[string]bool{
	".php": true, ".phtml": true, ".jsp": true, ".jspx": true,
	".asp": true, ".aspx": true, ".sh": true, ".py": true,
	".pl": true, ".rb": true, ".cgi": true,
}

var webPreviewExts = map[string]bool{
	".php": true, ".phtml": true, ".jsp": true, ".jspx": true,
	".asp": true, ".aspx": true, ".cgi": true,
}

type webPreviewCandidate struct {
	ts   time.Time
	item model.ScriptPreview
}

type fileTask struct {
	sr        *osfs.SafeRoot
	mountRoot string
	relPath   string
	meta      osfs.FileMeta
}

type targetCounters struct {
	dirsVisited     atomic.Int64
	filesVisited    atomic.Int64
	symlinksSkipped atomic.Int64
	crossDevSkipped atomic.Int64
	errorsSkipped   atomic.Int64
}

// Run scans 1..N mounted snapshot disks concurrently inside strict os.Root + st_dev boundaries.
func Run(ctx context.Context, out io.Writer, opts Options) (model.Summary, error) {
	start := time.Now().UTC()
	if len(opts.Mounts) == 0 {
		return model.Summary{}, errors.New("deep requires at least one mounted snapshot directory")
	}
	if opts.Workers <= 0 {
		opts.Workers = max(runtime.NumCPU(), 2)
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}

	// Validate & deduplicate mount paths; refuse live "/" root.
	var mounts []string
	seenMount := make(map[string]bool)
	for _, m := range opts.Mounts {
		abs, err := filepath.Abs(m)
		if err != nil {
			return model.Summary{}, fmt.Errorf("invalid mount %q: %w", m, err)
		}
		if res, err := filepath.EvalSymlinks(abs); err == nil {
			abs = res
		}
		if abs == "/" {
			return model.Summary{}, errors.New("refusing deep scan on live root '/'; mount a snapshot disk or use 'triage'")
		}
		if !seenMount[abs] {
			seenMount[abs] = true
			mounts = append(mounts, abs)
		}
	}
	slices.Sort(mounts)

	host := collect.CollectHostInfo(nil, "/proc", start)
	jw := model.NewJSONLWriter(out, model.ModeDeep, host.Hostname)
	if err := jw.Write("meta", model.MetaData{
		Tool: model.ToolMeta{Name: model.ToolName, Version: opts.Version, ReadOnly: true},
		Host: host,
	}, false); err != nil {
		return model.Summary{}, err
	}

	var (
		warnings     []string
		alerts       []model.Alert
		inventories  []model.Inventory
		targetStats  = make([]model.DeepTargetStats, len(mounts))
		mu           sync.Mutex
		tlHeap       = &timelineMinHeap{}
		webHeap      = &webPreviewMinHeap{}
		tlTotal      int64
		webEligible  int64
		sinceCutoff  time.Time
		sinceEnabled = opts.Since > 0
	)
	if sinceEnabled {
		sinceCutoff = start.Add(-opts.Since)
	}
	heap.Init(tlHeap)
	heap.Init(webHeap)

	taskCh := make(chan fileTask, opts.Workers*64)
	var workerWG sync.WaitGroup
	for range opts.Workers {
		workerWG.Go(func() {
			for task := range taskCh {
				if ctx.Err() != nil {
					continue
				}
				fileAlerts, tlEv, webPrev := analyzeSnapshotFile(task, sinceEnabled, sinceCutoff)
				if len(fileAlerts) > 0 || tlEv != nil || webPrev != nil {
					mu.Lock()
					alerts = append(alerts, fileAlerts...)
					if tlEv != nil {
						tlTotal++
						if tlHeap.Len() < MaxTimelineEvents {
							heap.Push(tlHeap, *tlEv)
						} else if tlEv.Timestamp.After((*tlHeap)[0].Timestamp) {
							(*tlHeap)[0] = *tlEv
							heap.Fix(tlHeap, 0)
						}
					}
					if webPrev != nil {
						webEligible++
						if webHeap.Len() < MaxWebPreviewFiles {
							heap.Push(webHeap, *webPrev)
						} else if webPrev.ts.After((*webHeap)[0].ts) {
							(*webHeap)[0] = *webPrev
							heap.Fix(webHeap, 0)
						}
					}
					mu.Unlock()
				}
			}
		})
	}

	var roots []*osfs.SafeRoot
	defer func() {
		for _, r := range roots {
			_ = r.Close()
		}
	}()

	for idx, m := range mounts {
		tStart := time.Now()
		sr, err := osfs.OpenSafeRoot(m, true)
		if err != nil {
			mu.Lock()
			warnings = append(warnings, fmt.Sprintf("open mount %s failed: %v", m, err))
			mu.Unlock()
			targetStats[idx] = model.DeepTargetStats{MountRoot: m, ErrorsSkipped: 1, DurationMS: time.Since(tStart).Milliseconds()}
			continue
		}
		roots = append(roots, sr)

		isOS := isOSRoot(sr)
		if isOS {
			recentWin := opts.Since
			if recentWin <= 0 {
				recentWin = DefaultSince
			}
			inv, invAlerts, invWarns := collect.CollectStaticRoot(ctx, sr, sr.Base(), recentWin)
			mu.Lock()
			inventories = append(inventories, inv)
			alerts = append(alerts, invAlerts...)
			warnings = append(warnings, invWarns...)
			mu.Unlock()
		}

		var cnt targetCounters
		walkSafeRoot(ctx, sr, sr.Base(), &cnt, taskCh)

		targetStats[idx] = model.DeepTargetStats{
			MountRoot:       sr.Base(),
			IsOSRoot:        isOS,
			DirsVisited:     cnt.dirsVisited.Load(),
			FilesVisited:    cnt.filesVisited.Load(),
			SymlinksSkipped: cnt.symlinksSkipped.Load(),
			CrossDevSkipped: cnt.crossDevSkipped.Load(),
			ErrorsSkipped:   cnt.errorsSkipped.Load(),
			DurationMS:      time.Since(tStart).Milliseconds(),
		}
	}

	close(taskCh)
	workerWG.Wait()

	if ctx.Err() != nil {
		warnings = append(warnings, "deep scan interrupted or timed out: "+ctx.Err().Error())
	}
	if webEligible > int64(webHeap.Len()) {
		warnings = append(warnings, fmt.Sprintf("recent_web_scripts capped at %d (omitted %d of %d eligible files across mounts)",
			MaxWebPreviewFiles, webEligible-int64(webHeap.Len()), webEligible))
	}

	// Attach newest small web script previews (up to MaxWebPreviewFiles) to each mount's Inventory record.
	if webHeap.Len() > 0 {
		ordered := make([]webPreviewCandidate, webHeap.Len())
		for i := len(ordered) - 1; i >= 0; i-- {
			ordered[i] = heap.Pop(webHeap).(webPreviewCandidate)
		}
		invIdx := make(map[string]int, len(inventories))
		for i := range inventories {
			invIdx[inventories[i].MountRoot] = i
		}
		for _, c := range ordered {
			if idx, ok := invIdx[c.item.MountRoot]; ok {
				inventories[idx].RecentWebScripts = append(inventories[idx].RecentWebScripts, c.item)
			} else {
				invIdx[c.item.MountRoot] = len(inventories)
				inventories = append(inventories, model.Inventory{
					MountRoot:        c.item.MountRoot,
					RecentWebScripts: []model.ScriptPreview{c.item},
				})
			}
		}
	}

	for _, inv := range inventories {
		if err := jw.Write("inventory", inv, false); err != nil {
			return model.Summary{}, err
		}
	}

	timeline := make([]model.TimelineEvent, tlHeap.Len())
	for i := len(timeline) - 1; i >= 0; i-- {
		timeline[i] = heap.Pop(tlHeap).(model.TimelineEvent)
	}
	if len(timeline) > 0 {
		if err := jw.Write("timeline", timeline, false); err != nil {
			return model.Summary{}, err
		}
	}

	slices.SortStableFunc(alerts, func(a, b model.Alert) int {
		if c := cmp.Compare(alertRank(b.Level), alertRank(a.Level)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Rule, b.Rule); c != 0 {
			return c
		}
		return cmp.Compare(a.Summary, b.Summary)
	})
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

	sinceStr := ""
	if sinceEnabled {
		sinceStr = opts.Since.String()
	}
	omitted := max(tlTotal-int64(len(timeline)), 0)
	summary := model.Summary{
		DurationMS:     time.Since(start).Milliseconds(),
		AlertCount:     len(alerts),
		HighAlertCount: highCount,
		Warnings:       warnings,
		DeepStats: &model.DeepStats{
			Workers:         opts.Workers,
			Since:           sinceStr,
			TimelineTotal:   tlTotal,
			TimelineOmitted: omitted,
			Targets:         targetStats,
		},
	}
	if err := jw.Write("summary", summary, true); err != nil {
		return summary, err
	}
	return summary, nil
}

func isOSRoot(sr *osfs.SafeRoot) bool {
	if _, err := sr.Lstat("/etc/passwd"); err != nil {
		return false
	}
	for _, probe := range []string{"/usr/lib/os-release", "/etc/os-release", "/usr/bin", "/etc/systemd"} {
		if _, err := sr.Lstat(probe); err == nil {
			return true
		}
	}
	return false
}

func walkSafeRoot(ctx context.Context, sr *osfs.SafeRoot, mountRoot string, cnt *targetCounters, out chan<- fileTask) {
	stack := []string{"/"}
	for len(stack) > 0 {
		if ctx.Err() != nil {
			return
		}
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		cnt.dirsVisited.Add(1)

		entries, err := sr.ReadDirEntries(cur)
		if err != nil {
			if errors.Is(err, osfs.ErrCrossDevice) {
				cnt.crossDevSkipped.Add(1)
			} else if errors.Is(err, osfs.ErrSymlink) {
				cnt.symlinksSkipped.Add(1)
			} else {
				cnt.errorsSkipped.Add(1)
			}
			continue
		}

		for _, e := range entries {
			if ctx.Err() != nil {
				return
			}
			if e.Type()&os.ModeSymlink != 0 {
				cnt.symlinksSkipped.Add(1)
				continue
			}
			child := path.Join(cur, e.Name())
			if skipRootDirs[child] {
				continue
			}
			meta, err := sr.Lstat(child)
			if err != nil {
				if errors.Is(err, osfs.ErrCrossDevice) {
					cnt.crossDevSkipped.Add(1)
				} else if errors.Is(err, osfs.ErrSymlink) {
					cnt.symlinksSkipped.Add(1)
				} else {
					cnt.errorsSkipped.Add(1)
				}
				continue
			}
			if meta.Mode&os.ModeSymlink != 0 {
				cnt.symlinksSkipped.Add(1)
				continue
			}
			if meta.Mode.IsDir() {
				stack = append(stack, child)
				continue
			}
			if !meta.Mode.IsRegular() {
				continue
			}
			cnt.filesVisited.Add(1)
			select {
			case out <- fileTask{sr: sr, mountRoot: mountRoot, relPath: child, meta: meta}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func analyzeSnapshotFile(task fileTask, sinceEnabled bool, sinceCutoff time.Time) ([]model.Alert, *model.TimelineEvent, *webPreviewCandidate) {
	var alerts []model.Alert
	rel := task.relPath
	meta := task.meta
	ext := strings.ToLower(filepath.Ext(rel))
	isExec := meta.Mode&0o111 != 0
	isScript := scriptExts[ext]

	var cachedHash string
	getHash := func() string {
		if cachedHash != "" {
			return cachedHash
		}
		h, _, _ := task.sr.SHA256File(rel, MaxHashBytes)
		cachedHash = h
		return h
	}

	// 1. Non-standard SUID/SGID regular file.
	if (meta.Mode&os.ModeSetuid != 0 || meta.Mode&os.ModeSetgid != 0) && !isStandardBinDir(rel) {
		alerts = append(alerts, model.Alert{
			Level:    model.LevelHigh,
			Category: "fs",
			Rule:     "deep.nonstandard_suid",
			Summary:  fmt.Sprintf("SUID/SGID file outside standard system dirs: %s (%s)", rel, meta.Mode),
			Evidence: map[string]any{
				"mount_root": task.mountRoot,
				"path":       rel,
				"mode":       meta.Mode.String(),
				"size":       meta.Size,
				"mtime":      meta.Mtime.UTC().Format(time.RFC3339),
				"sha256":     getHash(),
			},
		})
	}

	// 2. Executable file in temp staging dirs (non-OS or data roots also covered).
	if isExec && collect.IsTempExecPath(rel) {
		alerts = append(alerts, model.Alert{
			Level:    model.LevelMedium,
			Category: "fs",
			Rule:     "deep.temp_executable",
			Summary:  fmt.Sprintf("Executable file in temp directory: %s", rel),
			Evidence: map[string]any{
				"mount_root": task.mountRoot,
				"path":       rel,
				"mode":       meta.Mode.String(),
				"size":       meta.Size,
				"mtime":      meta.Mtime.UTC().Format(time.RFC3339),
				"sha256":     getHash(),
			},
		})
	}

	// 3. Script webshell / backdoor signature scan with context snippet for AI.
	if isScript && meta.Size > 0 && meta.Size <= MaxScriptScanBytes {
		if lines, _, err := task.sr.ReadLinesLimited(rel, 2000, MaxScriptScanBytes); err == nil {
			for idx, line := range lines {
				if tags := collect.MatchSuspiciousScriptLine(line); len(tags) > 0 {
					alerts = append(alerts, model.Alert{
						Level:    model.LevelHigh,
						Category: "fs",
						Rule:     "deep.suspicious_script",
						Summary:  fmt.Sprintf("Suspicious script pattern %v in %s:%d", tags, rel, idx+1),
						Evidence: map[string]any{
							"mount_root": task.mountRoot,
							"path":       rel,
							"line_no":    idx + 1,
							"tags":       tags,
							"snippet":    extractSnippet(lines, idx, 2),
							"mtime":      meta.Mtime.UTC().Format(time.RFC3339),
							"sha256":     getHash(),
						},
					})
					break
				}
			}
		}
	}

	// 4. Timeline event & recent small web-script preview within --since window (catches obfuscated webshells).
	var tlEv *model.TimelineEvent
	var webPrev *webPreviewCandidate
	if sinceEnabled {
		var ts time.Time
		var evName string
		if !meta.Mtime.Before(sinceCutoff) {
			ts = meta.Mtime
			evName = "mtime"
		}
		if !meta.Ctime.Before(sinceCutoff) && meta.Ctime.After(ts) {
			ts = meta.Ctime
			evName = "ctime"
		}
		if evName != "" {
			hash := ""
			if isExec || isScript {
				hash = getHash()
			}
			tlEv = &model.TimelineEvent{
				Timestamp: ts.UTC(),
				MountRoot: task.mountRoot,
				Path:      rel,
				Event:     evName,
				Mode:      meta.Mode.String(),
				Size:      meta.Size,
				SHA256:    hash,
			}
			if webPreviewExts[ext] && meta.Size > 0 && meta.Size <= MaxWebPreviewBytes {
				if lines, _, err := task.sr.ReadLinesLimited(rel, MaxWebPreviewLines, MaxWebPreviewBytes); err == nil && len(lines) > 0 {
					preview := model.TruncateString(strings.Join(lines, "\n"), MaxWebPreviewChars)
					webPrev = &webPreviewCandidate{
						ts: ts.UTC(),
						item: model.ScriptPreview{
							MountRoot: task.mountRoot,
							Path:      rel,
							Size:      meta.Size,
							Mode:      meta.Mode.String(),
							Mtime:     meta.Mtime.UTC().Format(time.RFC3339),
							Ctime:     meta.Ctime.UTC().Format(time.RFC3339),
							SHA256:    getHash(),
							Preview:   preview,
						},
					}
				}
			}
		}
	}
	return alerts, tlEv, webPrev
}

func isStandardBinDir(rel string) bool {
	for _, pfx := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/libexec/", "/usr/lib64/"} {
		if strings.HasPrefix(rel, pfx) {
			return true
		}
	}
	return false
}

func extractSnippet(lines []string, idx, radius int) string {
	lo := max(idx-radius, 0)
	hi := min(idx+radius+1, len(lines))
	return strings.Join(lines[lo:hi], "\n")
}

func alertRank(lvl model.AlertLevel) int {
	switch lvl {
	case model.LevelHigh:
		return 3
	case model.LevelMedium:
		return 2
	default:
		return 1
	}
}

type timelineMinHeap []model.TimelineEvent

func (h timelineMinHeap) Len() int           { return len(h) }
func (h timelineMinHeap) Less(i, j int) bool { return h[i].Timestamp.Before(h[j].Timestamp) }
func (h timelineMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *timelineMinHeap) Push(x any)        { *h = append(*h, x.(model.TimelineEvent)) }
func (h *timelineMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

type webPreviewMinHeap []webPreviewCandidate

func (h webPreviewMinHeap) Len() int           { return len(h) }
func (h webPreviewMinHeap) Less(i, j int) bool { return h[i].ts.Before(h[j].ts) }
func (h webPreviewMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *webPreviewMinHeap) Push(x any)        { *h = append(*h, x.(webPreviewCandidate)) }
func (h *webPreviewMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}
