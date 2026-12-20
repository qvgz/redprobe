package collect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"redprobe/internal/model"
	"redprobe/internal/osfs"
	"redprobe/internal/procfs"
)

var coreSecurityBins = []string{
	"/usr/sbin/sshd",
	"/usr/bin/ssh",
	"/usr/bin/sudo",
	"/usr/bin/su",
	"/usr/bin/login",
	"/usr/bin/passwd",
	"/usr/bin/ps",
	"/usr/bin/top",
	"/usr/sbin/ss",
	"/usr/bin/netstat",
	"/usr/bin/ls",
	"/usr/bin/find",
	"/usr/bin/bash",
	"/usr/sbin/crond",
	"/usr/lib/systemd/systemd",
}

// CollectHostInfo gathers basic host metadata from SafeRoot and procDir.
func CollectHostInfo(sr *osfs.SafeRoot, procDir string, startedAt time.Time) model.HostInfo {
	hn, _ := os.Hostname()
	uid := os.Geteuid()
	info := model.HostInfo{
		Hostname:   hn,
		Arch:       runtime.GOARCH,
		NumCPU:     runtime.NumCPU(),
		UID:        uid,
		Privileged: uid == 0,
		StartedAt:  startedAt,
	}

	if sr != nil {
		for _, p := range []string{"/usr/lib/os-release", "/etc/os-release"} {
			lines, _, err := sr.ReadLinesLimited(p, 100, 16*1024)
			if err != nil || len(lines) == 0 {
				continue
			}
			for _, raw := range lines {
				k, v, ok := strings.Cut(strings.TrimSpace(raw), "=")
				if !ok {
					continue
				}
				v = strings.Trim(v, `"'`)
				switch k {
				case "ID":
					info.OSID = v
				case "VERSION_ID":
					info.OSVersion = v
				case "PRETTY_NAME":
					info.OSPretty = v
				}
			}
			break
		}
		if info.OSPretty == "" {
			for _, p := range []string{"/etc/redhat-release", "/etc/system-release"} {
				if b, _, err := sr.ReadFileLimited(p, 1024); err == nil && len(b) > 0 {
					info.OSPretty = strings.TrimSpace(string(b))
					break
				}
			}
		}
	}

	if procDir != "" {
		if b, err := os.ReadFile(filepath.Join(procDir, "sys/kernel/osrelease")); err == nil {
			info.Kernel = strings.TrimSpace(string(b))
		}
		if bootTime, upSec := procfs.ReadBootTimeAndUptime(procDir); !bootTime.IsZero() || upSec > 0 {
			if !bootTime.IsZero() {
				info.BootTime = bootTime.UTC().Format(time.RFC3339)
			}
			info.UptimeSec = upSec
		}
	}
	return info
}

// CollectStaticRoot reads the 10 core persistence/auth/config surfaces ONCE per root,
// returning raw AI-ready inventory, high-signal alerts, and non-fatal warnings.
func CollectStaticRoot(ctx context.Context, sr *osfs.SafeRoot, mountLabel string, recentWindow time.Duration) (model.Inventory, []model.Alert, []string) {
	inv := model.Inventory{MountRoot: mountLabel}
	if mountLabel != "" && sr != nil {
		if b, _, err := sr.ReadFileLimited("/etc/hostname", 256); err == nil {
			inv.TargetHostname = strings.TrimSpace(string(b))
		}
		targetInfo := CollectHostInfo(sr, "", time.Time{})
		if targetInfo.OSPretty != "" {
			inv.TargetOS = targetInfo.OSPretty
		} else if targetInfo.OSID != "" {
			inv.TargetOS = strings.TrimSpace(targetInfo.OSID + " " + targetInfo.OSVersion)
		}
	}
	var alerts []model.Alert
	var warnings []string

	warnTrunc := func(rel string, trunc bool) {
		if trunc {
			warnings = append(warnings, fmt.Sprintf("truncated: %s", sr.DisplayPath(rel)))
		}
	}
	seenFT := make(map[string]bool)
	recordFileTime := func(rel string) {
		disp := sr.DisplayPath(rel)
		if seenFT[disp] {
			return
		}
		if meta, err := sr.Lstat(rel); err == nil {
			seenFT[disp] = true
			inv.FileTimes = append(inv.FileTimes, model.FileTimeRecord{
				MountRoot: mountLabel,
				Path:      disp,
				Mtime:     meta.Mtime.UTC().Format(time.RFC3339),
				Ctime:     meta.Ctime.UTC().Format(time.RFC3339),
			})
		}
	}

	// 1. /etc/passwd -> accounts + user home discovery
	userHomes := map[string]string{"root": "/root"}
	if lines, trunc, err := sr.ReadLinesLimited("/etc/passwd", 4000, 512*1024); err == nil {
		warnTrunc("/etc/passwd", trunc)
		recordFileTime("/etc/passwd")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 7 {
				continue
			}
			uid, _ := strconv.Atoi(parts[2])
			gid, _ := strconv.Atoi(parts[3])
			user, home, shell := parts[0], parts[5], parts[6]
			if strings.HasPrefix(home, "/") && home != "/" && home != "/nonexistent" {
				userHomes[user] = home
			}
			isInteractive := shell != "" && !strings.HasSuffix(shell, "nologin") && !strings.HasSuffix(shell, "/false") && !strings.HasSuffix(shell, "/sync")
			if uid == 0 || isInteractive {
				inv.Accounts = append(inv.Accounts, model.AccountRecord{
					MountRoot: mountLabel,
					User:      user,
					UID:       uid,
					GID:       gid,
					Home:      home,
					Shell:     shell,
				})
			}
			if uid == 0 && user != "root" {
				alerts = append(alerts, model.Alert{
					Level:    model.LevelHigh,
					Category: "auth",
					Rule:     "auth.uid0_non_root",
					Summary:  fmt.Sprintf("Non-root account %q has UID 0 in %s", user, sr.DisplayPath("/etc/passwd")),
					Evidence: map[string]any{"mount_root": mountLabel, "user": user, "shell": shell, "home": home},
				})
			}
		}
	} else if !os.IsNotExist(err) {
		warnings = append(warnings, fmt.Sprintf("read %s failed: %v", sr.DisplayPath("/etc/passwd"), err))
	}

	// 2. /etc/sudoers + /etc/sudoers.d/* (raw non-comment rules for AI; no brittle local sudoers parser)
	sudoFiles := []string{"/etc/sudoers"}
	if extra, trunc := sr.ListRegularFiles("/etc/sudoers.d", 1, 100); true {
		warnTrunc("/etc/sudoers.d", trunc)
		sudoFiles = append(sudoFiles, extra...)
	}
	for _, rf := range sudoFiles {
		if ctx.Err() != nil {
			break
		}
		lines, trunc, err := sr.ReadLinesLimited(rf, 500, 64*1024)
		if err != nil {
			continue
		}
		warnTrunc(rf, trunc)
		recordFileTime(rf)
		disp := sr.DisplayPath(rf)
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			inv.Sudoers = append(inv.Sudoers, model.FileLine{
				MountRoot: mountLabel, Path: disp, LineNo: i + 1, Line: t,
			})
		}
	}

	// 3. SSH authorized_keys across all discovered user homes
	users := make([]string, 0, len(userHomes))
	for u := range userHomes {
		users = append(users, u)
	}
	sort.Strings(users)
	seenAK := make(map[string]bool)
	for _, user := range users {
		if ctx.Err() != nil {
			break
		}
		akRel := filepath.ToSlash(filepath.Join(userHomes[user], ".ssh", "authorized_keys"))
		if seenAK[akRel] {
			continue
		}
		seenAK[akRel] = true
		lines, trunc, err := sr.ReadLinesLimited(akRel, 300, 128*1024)
		if err != nil {
			continue
		}
		warnTrunc(akRel, trunc)
		meta, _ := sr.Lstat(akRel)
		disp := sr.DisplayPath(akRel)
		var keys []string
		for _, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			redacted := model.RedactSSHAuthorizedKeyLine(t)
			keys = append(keys, redacted)
			low := strings.ToLower(t)
			if strings.Contains(low, "command=") || strings.Contains(low, "environment=") {
				alerts = append(alerts, model.Alert{
					Level:    model.LevelMedium,
					Category: "auth",
					Rule:     "auth.ssh_key_options",
					Summary:  fmt.Sprintf("SSH authorized_keys entry with command/environment option for %s in %s", user, disp),
					Evidence: map[string]any{"mount_root": mountLabel, "user": user, "path": disp, "line": redacted},
				})
			}
		}
		if len(keys) > 0 {
			inv.AuthorizedKeys = append(inv.AuthorizedKeys, model.SSHKeyRecord{
				MountRoot: mountLabel,
				User:      user,
				Path:      disp,
				Mtime:     meta.Mtime.UTC().Format(time.RFC3339),
				Keys:      keys,
			})
		}
	}

	// 4. sshd_config + sshd_config.d/*
	sshdFiles := []string{"/etc/ssh/sshd_config"}
	if extra, trunc := sr.ListRegularFiles("/etc/ssh/sshd_config.d", 1, 50); true {
		warnTrunc("/etc/ssh/sshd_config.d", trunc)
		sshdFiles = append(sshdFiles, extra...)
	}
	for _, rf := range sshdFiles {
		lines, trunc, err := sr.ReadLinesLimited(rf, 500, 64*1024)
		if err != nil {
			continue
		}
		warnTrunc(rf, trunc)
		recordFileTime(rf)
		disp := sr.DisplayPath(rf)
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			inv.SSHDConfig = append(inv.SSHDConfig, model.FileLine{
				MountRoot: mountLabel, Path: disp, LineNo: i + 1, Line: t,
			})
			low := strings.ToLower(t)
			if strings.HasPrefix(low, "authorizedkeyscommand ") ||
				(strings.HasPrefix(low, "forcecommand ") && !strings.Contains(low, "internal-sftp")) {
				alerts = append(alerts, model.Alert{
					Level:    model.LevelMedium,
					Category: "auth",
					Rule:     "auth.sshd_command_hook",
					Summary:  fmt.Sprintf("sshd_config hook directive in %s:%d", disp, i+1),
					Evidence: map[string]any{"mount_root": mountLabel, "path": disp, "line": t},
				})
			}
		}
	}

	// 5. Cron / Anacron
	cronFiles := []string{"/etc/crontab", "/etc/anacrontab"}
	for _, d := range []string{"/etc/cron.d", "/var/spool/cron", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"} {
		files, trunc := sr.ListRegularFiles(d, 2, 200)
		warnTrunc(d, trunc)
		cronFiles = append(cronFiles, files...)
	}
	for _, rf := range cronFiles {
		if ctx.Err() != nil {
			break
		}
		lines, trunc, err := sr.ReadLinesLimited(rf, 500, 64*1024)
		if err != nil {
			continue
		}
		warnTrunc(rf, trunc)
		recordFileTime(rf)
		disp := sr.DisplayPath(rf)
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			inv.Cron = append(inv.Cron, model.FileLine{
				MountRoot: mountLabel, Path: disp, LineNo: i + 1, Line: t,
			})
			if tags := MatchSuspiciousCommand(t); len(tags) > 0 {
				alerts = append(alerts, model.Alert{
					Level:    model.LevelHigh,
					Category: "persist",
					Rule:     "persist.cron_suspicious",
					Summary:  fmt.Sprintf("Suspicious cron command %v in %s:%d", tags, disp, i+1),
					Evidence: map[string]any{"mount_root": mountLabel, "path": disp, "line_no": i + 1, "line": t, "tags": tags},
				})
			}
		}
	}

	// 6. Systemd units (system, runtime, user homes) — single pass
	type sdDir struct{ rel, scope string }
	sdDirs := []sdDir{{"/etc/systemd/system", "system"}, {"/run/systemd/system", "runtime"}}
	seenHome := make(map[string]bool)
	for _, u := range users {
		h := userHomes[u]
		if !seenHome[h] {
			seenHome[h] = true
			sdDirs = append(sdDirs, sdDir{filepath.ToSlash(filepath.Join(h, ".config/systemd/user")), "user"})
		}
	}
	for _, sp := range sdDirs {
		if ctx.Err() != nil {
			break
		}
		files, trunc := sr.ListRegularFiles(sp.rel, 2, 300)
		warnTrunc(sp.rel, trunc)
		for _, rf := range files {
			ext := filepath.Ext(rf)
			if ext != ".service" && ext != ".timer" && ext != ".conf" {
				continue
			}
			lines, fTrunc, err := sr.ReadLinesLimited(rf, 300, 64*1024)
			if err != nil {
				continue
			}
			warnTrunc(rf, fTrunc)
			disp := sr.DisplayPath(rf)
			hasRec := false
			for _, line := range lines {
				t := strings.TrimSpace(line)
				if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
					continue
				}
				k, v, ok := strings.Cut(t, "=")
				if !ok {
					continue
				}
				k, v = strings.TrimSpace(k), strings.TrimSpace(v)
				switch k {
				case "ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "OnCalendar", "OnBootSec", "Unit":
					hasRec = true
					inv.Systemd = append(inv.Systemd, model.SystemdEntry{
						MountRoot: mountLabel, Path: disp, Scope: sp.scope, Directive: k, Value: v,
					})
					if strings.HasPrefix(k, "Exec") {
						cleanVal := strings.TrimLeft(v, "-@+:!")
						fields := strings.Fields(cleanVal)
						tags := MatchSuspiciousCommand(cleanVal)
						isTmp := len(fields) > 0 && IsTempExecPath(fields[0])
						if len(tags) > 0 || isTmp {
							alerts = append(alerts, model.Alert{
								Level:    model.LevelHigh,
								Category: "persist",
								Rule:     "persist.systemd_suspicious",
								Summary:  fmt.Sprintf("Suspicious systemd %s in %s", k, disp),
								Evidence: map[string]any{"mount_root": mountLabel, "path": disp, "scope": sp.scope, "directive": k, "value": v, "tags": tags},
							})
						}
					}
				}
			}
			if hasRec {
				recordFileTime(rf)
			}
		}
	}

	// 7. /etc/rc.local & /etc/rc.d/rc.local
	for _, rf := range []string{"/etc/rc.local", "/etc/rc.d/rc.local"} {
		lines, trunc, err := sr.ReadLinesLimited(rf, 200, 32*1024)
		if err != nil {
			continue
		}
		warnTrunc(rf, trunc)
		recordFileTime(rf)
		disp := sr.DisplayPath(rf)
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			inv.RCLocal = append(inv.RCLocal, model.FileLine{
				MountRoot: mountLabel, Path: disp, LineNo: i + 1, Line: t,
			})
		}
	}

	// 8. /etc/ld.so.preload
	if lines, trunc, err := sr.ReadLinesLimited("/etc/ld.so.preload", 100, 16*1024); err == nil {
		warnTrunc("/etc/ld.so.preload", trunc)
		recordFileTime("/etc/ld.so.preload")
		disp := sr.DisplayPath("/etc/ld.so.preload")
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			inv.LDPreload = append(inv.LDPreload, model.FileLine{
				MountRoot: mountLabel, Path: disp, LineNo: i + 1, Line: t,
			})
			alerts = append(alerts, model.Alert{
				Level:    model.LevelHigh,
				Category: "persist",
				Rule:     "persist.ld_so_preload",
				Summary:  fmt.Sprintf("Non-empty /etc/ld.so.preload entry: %s", t),
				Evidence: map[string]any{"mount_root": mountLabel, "path": disp, "line": t},
			})
		}
	}

	// 9. Shell startup files (emit raw non-comment lines for AI so subtle aliases/backdoors are not pre-filtered out)
	shellFiles := []string{"/root/.bashrc", "/root/.bash_profile", "/root/.profile", "/etc/profile", "/etc/bashrc"}
	if extra, trunc := sr.ListRegularFiles("/etc/profile.d", 1, 50); true {
		warnTrunc("/etc/profile.d", trunc)
		shellFiles = append(shellFiles, extra...)
	}
	for _, rf := range shellFiles {
		lines, trunc, err := sr.ReadLinesLimited(rf, 300, 64*1024)
		if err != nil {
			continue
		}
		warnTrunc(rf, trunc)
		disp := sr.DisplayPath(rf)
		hasLine := false
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			hasLine = true
			inv.ShellStartup = append(inv.ShellStartup, model.FileLine{
				MountRoot: mountLabel, Path: disp, LineNo: i + 1, Line: t,
			})
			if tags := MatchSuspiciousCommand(t); len(tags) > 0 {
				alerts = append(alerts, model.Alert{
					Level:    model.LevelHigh,
					Category: "persist",
					Rule:     "persist.shell_startup_suspicious",
					Summary:  fmt.Sprintf("Suspicious shell startup command %v in %s:%d", tags, disp, i+1),
					Evidence: map[string]any{"mount_root": mountLabel, "path": disp, "line_no": i + 1, "line": t, "tags": tags},
				})
			}
		}
		if hasLine {
			recordFileTime(rf)
		}
	}

	// 10. /etc/hosts
	if lines, trunc, err := sr.ReadLinesLimited("/etc/hosts", 200, 32*1024); err == nil {
		warnTrunc("/etc/hosts", trunc)
		recordFileTime("/etc/hosts")
		disp := sr.DisplayPath("/etc/hosts")
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			inv.Hosts = append(inv.Hosts, model.FileLine{
				MountRoot: mountLabel, Path: disp, LineNo: i + 1, Line: t,
			})
		}
	}

	// 10b. Tail of authentication & privilege escalation logs (/var/log/secure, /var/log/auth.log)
	const maxAuthLogLines = 150
	for _, lf := range []string{"/var/log/secure", "/var/log/auth.log"} {
		lines, seeked, err := sr.ReadTailLines(lf, 256*1024)
		if err != nil {
			if !os.IsNotExist(err) {
				warnings = append(warnings, fmt.Sprintf("read auth_log %s failed: %v", sr.DisplayPath(lf), err))
			}
			continue
		}
		disp := sr.DisplayPath(lf)
		if seeked {
			warnings = append(warnings, fmt.Sprintf("auth_log %s read tail 256KiB only (earlier entries omitted)", disp))
		}
		var matched []model.FileLine
		for _, line := range lines {
			t := strings.TrimSpace(line)
			if t == "" {
				continue
			}
			if isInterestingAuthLogLine(t) {
				matched = append(matched, model.FileLine{MountRoot: mountLabel, Path: disp, Line: t})
			}
		}
		if len(matched) > maxAuthLogLines {
			omitted := len(matched) - maxAuthLogLines
			warnings = append(warnings, fmt.Sprintf("auth_log %s capped at last %d matching lines (omitted %d earlier matches)", disp, maxAuthLogLines, omitted))
			matched = matched[len(matched)-maxAuthLogLines:]
		}
		inv.AuthLog = append(inv.AuthLog, matched...)
	}

	// 11. Basic log anti-forensics (symlink to /dev/null or truncated to 0 bytes)
	for _, lf := range []string{"/var/log/messages", "/var/log/secure", "/var/log/audit/audit.log", "/root/.bash_history"} {
		meta, err := sr.Lstat(lf)
		if err != nil {
			continue
		}
		disp := sr.DisplayPath(lf)
		if meta.Mode&os.ModeSymlink != 0 {
			if target, err := os.Readlink(disp); err == nil && target == "/dev/null" {
				alerts = append(alerts, model.Alert{
					Level:    model.LevelHigh,
					Category: "antiforensics",
					Rule:     "antiforensics.log_dev_null",
					Summary:  fmt.Sprintf("Log/history file symlinked to /dev/null: %s", disp),
					Evidence: map[string]any{"mount_root": mountLabel, "path": disp, "target": target},
				})
			}
		} else if meta.Mode.IsRegular() && meta.Size == 0 && strings.HasSuffix(lf, "secure") {
			alerts = append(alerts, model.Alert{
				Level:    model.LevelMedium,
				Category: "antiforensics",
				Rule:     "antiforensics.log_empty",
				Summary:  fmt.Sprintf("Security log file is 0 bytes: %s", disp),
				Evidence: map[string]any{"mount_root": mountLabel, "path": disp},
			})
		}
	}

	// 12. Unconditional full baseline of core security binaries & PAM modules (size/mode/kind/mtime/ctime/sha256)
	// so AI can perform cross-file outlier clustering regardless of lookback window.
	{
		var cutoff time.Time
		if recentWindow > 0 {
			cutoff = time.Now().Add(-recentWindow)
		}
		binTargets := append([]string(nil), coreSecurityBins...)
		if pamFiles, trunc := sr.ListRegularFiles("/usr/lib64/security", 1, 200); true {
			warnTrunc("/usr/lib64/security", trunc)
			for _, pf := range pamFiles {
				if strings.HasSuffix(pf, ".so") {
					binTargets = append(binTargets, pf)
				}
			}
		}
		seenBin := make(map[string]bool)
		for _, rf := range binTargets {
			if ctx.Err() != nil {
				break
			}
			if seenBin[rf] {
				continue
			}
			seenBin[rf] = true
			meta, err := sr.Lstat(rf)
			if err != nil || !meta.Mode.IsRegular() {
				continue
			}
			kind, hash, _, _ := sr.InspectRegular(rf, 64*1024*1024)
			disp := sr.DisplayPath(rf)
			digest := model.FileDigest{
				MountRoot: mountLabel,
				Path:      disp,
				Size:      meta.Size,
				Mode:      meta.Mode.String(),
				Kind:      kind,
				Mtime:     meta.Mtime.UTC().Format(time.RFC3339),
				Ctime:     meta.Ctime.UTC().Format(time.RFC3339),
				SHA256:    hash,
			}
			inv.CoreBinaries = append(inv.CoreBinaries, digest)

			if kind == "script" {
				// Official RHEL/AlmaLinux minimal images use coreutils-single shebang wrappers
				// ("#!/usr/bin/coreutils --coreutils-prog-shebang=..."); only highlight other script wrappers.
				head, _, _ := sr.ReadFileLimited(rf, 64)
				if !strings.HasPrefix(string(head), "#!/usr/bin/coreutils") {
					alerts = append(alerts, model.Alert{
						Level:    model.LevelHigh,
						Category: "fs",
						Rule:     "fs.core_binary_is_script",
						Summary:  fmt.Sprintf("Core system binary has script header (#!) instead of ELF: %s", disp),
						Evidence: map[string]any{
							"mount_root": mountLabel, "path": disp, "size": meta.Size, "kind": kind,
							"mtime": digest.Mtime, "ctime": digest.Ctime, "sha256": hash,
						},
					})
				}
			}
			if !cutoff.IsZero() && (meta.Mtime.After(cutoff) || meta.Ctime.After(cutoff)) {
				alerts = append(alerts, model.Alert{
					Level:    model.LevelMedium,
					Category: "fs",
					Rule:     "fs.core_binary_recent_change",
					Summary:  fmt.Sprintf("Core binary/PAM modified recently: %s", disp),
					Evidence: map[string]any{
						"mount_root": mountLabel, "path": disp, "size": meta.Size, "mode": meta.Mode.String(),
						"kind": kind, "mtime": digest.Mtime, "ctime": digest.Ctime, "sha256": hash,
					},
				})
			}
		}
	}

	// 13. Executable files in temp staging directories (online triage only; deep walks the whole disk).
	if mountLabel == "" {
		for _, td := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
			files, trunc := sr.ListRegularFiles(td, 2, 200)
			warnTrunc(td, trunc)
			for _, rf := range files {
				if ctx.Err() != nil {
					break
				}
				meta, err := sr.Lstat(rf)
				if err != nil || !meta.Mode.IsRegular() || meta.Mode&0o111 == 0 {
					continue
				}
				hash, _, _ := sr.SHA256File(rf, 32*1024*1024)
				disp := sr.DisplayPath(rf)
				alerts = append(alerts, model.Alert{
					Level:    model.LevelMedium,
					Category: "fs",
					Rule:     "fs.temp_executable",
					Summary:  fmt.Sprintf("Executable regular file in temp directory: %s", disp),
					Evidence: map[string]any{
						"mount_root": mountLabel,
						"path":       disp,
						"size":       meta.Size,
						"mode":       meta.Mode.String(),
						"mtime":      meta.Mtime.UTC().Format(time.RFC3339),
						"sha256":     hash,
					},
				})
			}
		}
	}

	return inv, alerts, warnings
}

var authLogKeywords = []string{
	"accepted ",
	"session opened for user root",
	"sudo:",
	"sudo[",
	"useradd[",
	"useradd:",
	"usermod[",
	"usermod:",
	"userdel[",
	"userdel:",
	"groupadd[",
	"groupadd:",
	"passwd:",
	"passwd[",
	"chpasswd",
	"authorized_keys",
}

func isInterestingAuthLogLine(line string) bool {
	low := strings.ToLower(line)
	for _, kw := range authLogKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}
