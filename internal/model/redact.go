package model

import (
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"
)

const secretVal = `("(?:\\.|[^"\\])*(?:"|$)|'[^']*(?:'|$)|(?:\\.|[^\s"';|&)}\]])+)`

var (
	rePEMComplete  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMTruncated = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*`)

	// Any RFC-like URL scheme (including jdbc:<subprotocol>:// and empty-username URLs like redis://:pass@host).
	reURLCreds = regexp.MustCompile(`(?i)((?:jdbc:[a-z0-9:]+|[a-z][a-z0-9+.-]*)://[^/\s:@"'` + "`" + `]*:)([^/\s@"'` + "`" + `]+)(@)`)

	// HTTP Authorization headers.
	reAuthHeader = regexp.MustCompile(`(?i)((?:Proxy-)?Authorization\s*[:=]\s*(?:Bearer|Basic|Digest|Token|ApiKey)\s+)` + secretVal)

	// Common CLI secret flags and KV assignments (case-insensitive key/flag names; preserves short non-secret flags).
	reSecretFlag = regexp.MustCompile(`(?i)((?:^|\s)(?:--(?:password|passwd|pass|pwd|secret|token|api[-_]?key|access[-_]?key|secret[-_]?key|auth[-_]?token|private[-_]?key)(?:=|\s+))|(?:^|\s)(?:mysql(?:dump|admin)?|sshpass)\s+.*?-p\s*|(?:^|\s)redis-cli\s+.*?-a\s+)`)
	reCLIFlagVal = regexp.MustCompile(`(?i)((?:^|\s)--(?:password|passwd|pass|pwd|secret|token|api[-_]?key|access[-_]?key|secret[-_]?key|auth[-_]?token|private[-_]?key)(?:=|\s+))` + secretVal)
	reMySQLPass  = regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin)\b[^\n;|&]*?\s-p)` + secretVal)
	reSSHPass    = regexp.MustCompile(`(\bsshpass\b[^\n;|&]*?\s-p\s*)` + secretVal)
	reRedisPass  = regexp.MustCompile(`(\bredis-cli\b[^\n;|&]*?\s-a(?:\s+|=))` + secretVal)
	reCurlUser   = regexp.MustCompile(`(\bcurl\b[^\n;|&]*?\s(?:-[uU]|--(?:proxy-)?user)(?:=|\s+)['"]?[^:\s'"]+:)([^'"\s;|&]+)`)
	reSecretKV   = regexp.MustCompile(`(?i)((?:^|[\s,;{("'&])(?:[a-z0-9_.-]*(?:password|passwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?token)["']?\s*[:=]\s*))` + secretVal)

	// High-confidence cloud keys & JWT tokens.
	reCloudToken = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{35}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`)

	// Inline SSH public key bodies (replaced with SHA256 fingerprint while preserving type, options, and comment).
	reSSHPubKey = regexp.MustCompile(`\b((?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+)([A-Za-z0-9+/]{32,}={0,2})`)
)

// RedactPEMPreserveLines masks multi-line PEM private keys BEFORE splitting lines so body lines cannot leak.
func RedactPEMPreserveLines(s string) string {
	if !strings.Contains(s, "PRIVATE KEY-----") {
		return s
	}
	mask := func(m string) string {
		return "[REDACTED_PRIVATE_KEY]" + strings.Repeat("\n", strings.Count(m, "\n"))
	}
	out := rePEMComplete.ReplaceAllStringFunc(s, mask)
	return rePEMTruncated.ReplaceAllStringFunc(out, mask)
}

// RedactSecrets masks high-sensitivity credentials while preserving IPs, ports, hostnames, usernames, paths, and hashes.
func RedactSecrets(s string) string {
	if s == "" {
		return s
	}
	out := s
	if strings.Contains(out, "PRIVATE KEY-----") {
		out = rePEMComplete.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
		out = rePEMTruncated.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
	}
	if strings.Contains(out, "://") {
		out = reURLCreds.ReplaceAllStringFunc(out, func(m string) string {
			sub := reURLCreds.FindStringSubmatch(m)
			if len(sub) < 4 || isAlreadyMasked(sub[2]) {
				return m
			}
			return sub[1] + "[REDACTED]" + sub[3]
		})
	}
	out = maskGroup2(reAuthHeader, out)
	if reSecretFlag.MatchString(out) || strings.Contains(strings.ToLower(out), "curl") {
		out = maskGroup2(reCLIFlagVal, out)
		out = maskGroup2(reMySQLPass, out)
		out = maskGroup2(reSSHPass, out)
		out = maskGroup2(reRedisPass, out)
		out = maskGroup2(reCurlUser, out)
	}
	out = maskGroup2(reSecretKV, out)
	out = reCloudToken.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = reSSHPubKey.ReplaceAllStringFunc(out, func(m string) string {
		sub := reSSHPubKey.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		return sub[1] + sshFingerprint(sub[2])
	})
	return out
}

// RedactAndJoinArgv redacts NUL-delimited /proc/<pid>/cmdline arguments safely.
func RedactAndJoinArgv(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	for i := range parts {
		if i > 0 {
			prev := strings.ToLower(parts[i-1])
			if prev == "--password" || prev == "--passwd" || prev == "--token" || prev == "--secret" || prev == "--api-key" {
				parts[i] = "[REDACTED]"
				continue
			}
			if (prev == "-p" && i >= 2 && (strings.Contains(strings.ToLower(parts[0]), "sshpass") || strings.Contains(strings.ToLower(parts[0]), "mysql"))) ||
				(prev == "-a" && strings.Contains(strings.ToLower(parts[0]), "redis-cli")) {
				parts[i] = "[REDACTED]"
				continue
			}
		}
		parts[i] = RedactSecrets(parts[i])
	}
	return RedactSecrets(strings.Join(parts, " "))
}

// RedactSSHAuthorizedKeyLine replaces the base64 key body with SHA256 fingerprint while redacting options.
func RedactSSHAuthorizedKeyLine(line string) string {
	return redactAndCap(strings.TrimSpace(line))
}

func sshFingerprint(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(b64)
	}
	if err != nil || len(raw) == 0 {
		sum := sha256.Sum256([]byte(b64))
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func maskGroup2(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string {
		sub := re.FindStringSubmatch(m)
		if len(sub) < 3 || isAlreadyMasked(sub[2]) {
			return m
		}
		val := sub[2]
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			q := val[:1]
			return sub[1] + q + "[REDACTED]" + q
		}
		return sub[1] + "[REDACTED]"
	})
}

func isAlreadyMasked(v string) bool {
	u := strings.Trim(v, `"'`)
	return strings.HasPrefix(u, "[REDACTED")
}

func redactAndCap(s string) string {
	return TruncateString(RedactSecrets(s), MaxStringBytes)
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func redactRecordData(data any) any {
	switch v := data.(type) {
	case MetaData:
		redactHostInfo(&v.Host)
		return v
	case *MetaData:
		if v == nil {
			return nil
		}
		cp := *v
		redactHostInfo(&cp.Host)
		return &cp
	case HostSnapshot:
		redactSnapshot(&v)
		return v
	case *HostSnapshot:
		if v == nil {
			return nil
		}
		cp := *v
		redactSnapshot(&cp)
		return &cp
	case Inventory:
		redactInventory(&v)
		return v
	case *Inventory:
		if v == nil {
			return nil
		}
		cp := *v
		redactInventory(&cp)
		return &cp
	case TimelineEvent:
		v.MountRoot = redactAndCap(v.MountRoot)
		v.Path = redactAndCap(v.Path)
		return v
	case []TimelineEvent:
		cp := make([]TimelineEvent, len(v))
		for i := range v {
			cp[i] = v[i]
			cp[i].MountRoot = redactAndCap(cp[i].MountRoot)
			cp[i].Path = redactAndCap(cp[i].Path)
		}
		return cp
	case Alert:
		redactAlert(&v)
		return v
	case *Alert:
		if v == nil {
			return nil
		}
		cp := *v
		redactAlert(&cp)
		return &cp
	case Summary:
		redactSummary(&v)
		return v
	case *Summary:
		if v == nil {
			return nil
		}
		cp := *v
		redactSummary(&cp)
		return &cp
	default:
		return data
	}
}

func redactHostInfo(h *HostInfo) {
	h.Hostname = TruncateString(h.Hostname, MaxStringBytes)
	h.OSID = redactAndCap(h.OSID)
	h.OSVersion = redactAndCap(h.OSVersion)
	h.OSPretty = redactAndCap(h.OSPretty)
	h.Kernel = redactAndCap(h.Kernel)
	h.Arch = redactAndCap(h.Arch)
}

func redactProcs(in []ProcessInfo) []ProcessInfo {
	if len(in) == 0 {
		return nil
	}
	out := make([]ProcessInfo, len(in))
	for i, p := range in {
		p.Comm = TruncateString(p.Comm, MaxStringBytes)
		p.Exe = redactAndCap(p.Exe)
		p.Cwd = redactAndCap(p.Cwd)
		p.Cmdline = redactAndCap(p.Cmdline)
		if len(p.Ancestors) > 0 {
			anc := make([]Ancestor, len(p.Ancestors))
			for j, a := range p.Ancestors {
				a.Comm = TruncateString(a.Comm, MaxStringBytes)
				a.Exe = redactAndCap(a.Exe)
				a.Cmdline = redactAndCap(a.Cmdline)
				anc[j] = a
			}
			p.Ancestors = anc
		}
		if len(p.OpenFDs) > 0 {
			fds := make([]string, len(p.OpenFDs))
			for j, fd := range p.OpenFDs {
				fds[j] = redactAndCap(fd)
			}
			p.OpenFDs = fds
		}
		if len(p.SuspiciousMaps) > 0 {
			maps := make([]string, len(p.SuspiciousMaps))
			for j, mp := range p.SuspiciousMaps {
				maps[j] = redactAndCap(mp)
			}
			p.SuspiciousMaps = maps
		}
		out[i] = p
	}
	return out
}

func redactSnapshot(s *HostSnapshot) {
	s.TopCPU = redactProcs(s.TopCPU)
	s.TopMem = redactProcs(s.TopMem)
	s.TopIO = redactProcs(s.TopIO)
	s.TopNet = redactProcs(s.TopNet)
	if len(s.Processes) > 0 {
		ps := make([]ProcessBrief, len(s.Processes))
		for i, p := range s.Processes {
			p.Comm = TruncateString(p.Comm, MaxStringBytes)
			p.Exe = redactAndCap(p.Exe)
			p.Cwd = redactAndCap(p.Cwd)
			p.Cmdline = redactAndCap(p.Cmdline)
			ps[i] = p
		}
		s.Processes = ps
	}
	if len(s.ActiveSockets) > 0 {
		socks := make([]SocketInfo, len(s.ActiveSockets))
		for i, sk := range s.ActiveSockets {
			sk.Comm = TruncateString(sk.Comm, MaxStringBytes)
			sk.Exe = redactAndCap(sk.Exe)
			sk.Cmdline = redactAndCap(sk.Cmdline)
			socks[i] = sk
		}
		s.ActiveSockets = socks
	}
	if len(s.RawSockets) > 0 {
		raws := make([]RawSocketInfo, len(s.RawSockets))
		for i, rs := range s.RawSockets {
			rs.Comm = TruncateString(rs.Comm, MaxStringBytes)
			rs.Exe = redactAndCap(rs.Exe)
			rs.Cmdline = redactAndCap(rs.Cmdline)
			rs.Line = redactAndCap(rs.Line)
			raws[i] = rs
		}
		s.RawSockets = raws
	}
	s.KernelTainted = redactAndCap(s.KernelTainted)
	if len(s.KernelModules) > 0 {
		mods := make([]string, len(s.KernelModules))
		for i, m := range s.KernelModules {
			mods[i] = redactAndCap(m)
		}
		s.KernelModules = mods
	}
	if len(s.Mounts) > 0 {
		mnts := make([]string, len(s.Mounts))
		for i, m := range s.Mounts {
			mnts[i] = redactAndCap(m)
		}
		s.Mounts = mnts
	}
}

func redactFileLines(in []FileLine) []FileLine {
	if len(in) == 0 {
		return nil
	}
	out := make([]FileLine, len(in))
	for i, fl := range in {
		fl.MountRoot = redactAndCap(fl.MountRoot)
		fl.Path = redactAndCap(fl.Path)
		fl.Line = redactAndCap(fl.Line)
		out[i] = fl
	}
	return out
}

func redactInventory(inv *Inventory) {
	inv.MountRoot = redactAndCap(inv.MountRoot)
	inv.TargetHostname = TruncateString(inv.TargetHostname, MaxStringBytes)
	inv.TargetOS = redactAndCap(inv.TargetOS)
	if len(inv.Accounts) > 0 {
		accs := make([]AccountRecord, len(inv.Accounts))
		for i, a := range inv.Accounts {
			a.MountRoot = redactAndCap(a.MountRoot)
			a.User = TruncateString(a.User, MaxStringBytes)
			a.Home = redactAndCap(a.Home)
			a.Shell = redactAndCap(a.Shell)
			accs[i] = a
		}
		inv.Accounts = accs
	}
	inv.Sudoers = redactFileLines(inv.Sudoers)
	if len(inv.AuthorizedKeys) > 0 {
		aks := make([]SSHKeyRecord, len(inv.AuthorizedKeys))
		for i, ak := range inv.AuthorizedKeys {
			ak.MountRoot = redactAndCap(ak.MountRoot)
			ak.User = TruncateString(ak.User, MaxStringBytes)
			ak.Path = redactAndCap(ak.Path)
			keys := make([]string, len(ak.Keys))
			for j, k := range ak.Keys {
				keys[j] = redactAndCap(k)
			}
			ak.Keys = keys
			aks[i] = ak
		}
		inv.AuthorizedKeys = aks
	}
	inv.SSHDConfig = redactFileLines(inv.SSHDConfig)
	inv.Cron = redactFileLines(inv.Cron)
	if len(inv.Systemd) > 0 {
		sysd := make([]SystemdEntry, len(inv.Systemd))
		for i, u := range inv.Systemd {
			u.MountRoot = redactAndCap(u.MountRoot)
			u.Path = redactAndCap(u.Path)
			u.Scope = redactAndCap(u.Scope)
			u.Directive = redactAndCap(u.Directive)
			u.Value = redactAndCap(u.Value)
			sysd[i] = u
		}
		inv.Systemd = sysd
	}
	inv.RCLocal = redactFileLines(inv.RCLocal)
	inv.LDPreload = redactFileLines(inv.LDPreload)
	inv.ShellStartup = redactFileLines(inv.ShellStartup)
	inv.Hosts = redactFileLines(inv.Hosts)
	inv.AuthLog = redactFileLines(inv.AuthLog)
	if len(inv.FileTimes) > 0 {
		fts := make([]FileTimeRecord, len(inv.FileTimes))
		for i, ft := range inv.FileTimes {
			ft.MountRoot = redactAndCap(ft.MountRoot)
			ft.Path = redactAndCap(ft.Path)
			fts[i] = ft
		}
		inv.FileTimes = fts
	}
	inv.CoreBinaries = redactDigests(inv.CoreBinaries)
	inv.CoreBinChanges = redactDigests(inv.CoreBinChanges)
	if len(inv.RecentWebScripts) > 0 {
		ws := make([]ScriptPreview, len(inv.RecentWebScripts))
		for i, s := range inv.RecentWebScripts {
			s.MountRoot = redactAndCap(s.MountRoot)
			s.Path = redactAndCap(s.Path)
			s.Preview = redactAndCap(s.Preview)
			ws[i] = s
		}
		inv.RecentWebScripts = ws
	}
}

func redactDigests(in []FileDigest) []FileDigest {
	if len(in) == 0 {
		return nil
	}
	out := make([]FileDigest, len(in))
	for i, b := range in {
		b.MountRoot = redactAndCap(b.MountRoot)
		b.Path = redactAndCap(b.Path)
		out[i] = b
	}
	return out
}

func redactAlert(a *Alert) {
	a.Summary = redactAndCap(a.Summary)
	a.Evidence = redactMap(a.Evidence)
}

func redactSummary(s *Summary) {
	if len(s.Warnings) > 0 {
		ws := make([]string, len(s.Warnings))
		for i, w := range s.Warnings {
			ws[i] = redactAndCap(w)
		}
		s.Warnings = ws
	}
	if s.DeepStats != nil {
		ds := *s.DeepStats
		if len(ds.Targets) > 0 {
			ts := make([]DeepTargetStats, len(ds.Targets))
			for i, t := range ds.Targets {
				t.MountRoot = redactAndCap(t.MountRoot)
				ts[i] = t
			}
			ds.Targets = ts
		}
		s.DeepStats = &ds
	}
}

func redactMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = redactVal(k, v)
	}
	return out
}

func redactVal(key string, v any) any {
	switch tv := v.(type) {
	case string:
		if key == "sha256" && isHex64(tv) {
			return tv
		}
		return redactAndCap(tv)
	case []string:
		cp := make([]string, len(tv))
		for i, s := range tv {
			cp[i] = redactAndCap(s)
		}
		return cp
	case map[string]any:
		return redactMap(tv)
	case []any:
		cp := make([]any, len(tv))
		for i, x := range tv {
			cp[i] = redactVal("", x)
		}
		return cp
	case ProcessInfo:
		return redactProcs([]ProcessInfo{tv})[0]
	case []ProcessInfo:
		return redactProcs(tv)
	case HostSnapshot:
		redactSnapshot(&tv)
		return tv
	case *HostSnapshot:
		if tv == nil {
			return nil
		}
		cp := *tv
		redactSnapshot(&cp)
		return &cp
	case []SocketInfo:
		cp := make([]SocketInfo, len(tv))
		for i, sk := range tv {
			sk.Comm = TruncateString(sk.Comm, MaxStringBytes)
			sk.Exe = redactAndCap(sk.Exe)
			sk.Cmdline = redactAndCap(sk.Cmdline)
			cp[i] = sk
		}
		return cp
	default:
		return v
	}
}
