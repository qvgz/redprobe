package model

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	SchemaVersion  = "redprobe.v1"
	ToolName       = "redprobe"
	MaxStringBytes = 8 * 1024
)

type Mode string

const (
	ModeTriage Mode = "triage"
	ModeWatch  Mode = "watch"
	ModeDeep   Mode = "deep"
)

type AlertLevel string

const (
	LevelHigh   AlertLevel = "high"
	LevelMedium AlertLevel = "medium"
	LevelInfo   AlertLevel = "info"
)

// Record is the unified JSONL envelope emitted by all modes.
type Record struct {
	Type          string `json:"type"` // meta | snapshot | inventory | timeline | alert | summary
	SchemaVersion string `json:"schema_version"`
	Mode          Mode   `json:"mode"`
	Host          string `json:"host,omitempty"`
	Data          any    `json:"data"`
}

type ToolMeta struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	ReadOnly bool   `json:"readonly"`
}

type HostInfo struct {
	Hostname   string    `json:"hostname"`
	OSID       string    `json:"os_id,omitempty"`
	OSVersion  string    `json:"os_version,omitempty"`
	OSPretty   string    `json:"os_pretty,omitempty"`
	Kernel     string    `json:"kernel,omitempty"`
	Arch       string    `json:"arch"`
	NumCPU     int       `json:"num_cpu"`
	UID        int       `json:"uid"`
	Privileged bool      `json:"privileged"`
	StartedAt  time.Time `json:"started_at"`
	BootTime   string    `json:"boot_time,omitempty"`
	UptimeSec  int64     `json:"uptime_sec,omitempty"`
}

type MetaData struct {
	Tool ToolMeta `json:"tool"`
	Host HostInfo `json:"host"`
}

type PSIMetrics struct {
	CPUSomeAvg10 float64 `json:"cpu_some_avg10"`
	CPUSomeAvg60 float64 `json:"cpu_some_avg60"`
	IOSomeAvg10  float64 `json:"io_some_avg10"`
	IOFullAvg10  float64 `json:"io_full_avg10"`
	MemSomeAvg10 float64 `json:"mem_some_avg10"`
	MemFullAvg10 float64 `json:"mem_full_avg10"`
}

type Ancestor struct {
	PID     int    `json:"pid"`
	Comm    string `json:"comm"`
	Exe     string `json:"exe,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

type ProcessBrief struct {
	PID         int    `json:"pid"`
	PPID        int    `json:"ppid"`
	UID         int    `json:"uid"`
	Comm        string `json:"comm"`
	Exe         string `json:"exe,omitempty"`
	Cwd         string `json:"cwd,omitempty"`
	Cmdline     string `json:"cmdline,omitempty"`
	StartedAt   string `json:"started_at,omitempty"`
	InContainer bool   `json:"in_container,omitempty"`
	ExeSize     int64  `json:"exe_size,omitempty"`
	ExeMtime    string `json:"exe_mtime,omitempty"`
	ExeCtime    string `json:"exe_ctime,omitempty"`
	ExeKind     string `json:"exe_kind,omitempty"`
	ExeSHA256   string `json:"exe_sha256,omitempty"`
}

type RawSocketInfo struct {
	Proto   string `json:"proto"` // raw | raw6 | packet
	UID     int    `json:"uid"`
	Inode   uint32 `json:"inode"`
	PID     int    `json:"pid,omitempty"`
	Comm    string `json:"comm,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	Line    string `json:"line,omitempty"`
}

type ProcessInfo struct {
	PID            int        `json:"pid"`
	PPID           int        `json:"ppid"`
	UID            int        `json:"uid"`
	Comm           string     `json:"comm"`
	Exe            string     `json:"exe,omitempty"`
	Cwd            string     `json:"cwd,omitempty"`
	Cmdline        string     `json:"cmdline,omitempty"`
	State          string     `json:"state,omitempty"`
	Threads        int        `json:"threads,omitempty"`
	StartedAt      string     `json:"started_at,omitempty"`
	InContainer    bool       `json:"in_container,omitempty"`
	CPUPct         float64    `json:"cpu_pct,omitempty"`
	RSSMB          float64    `json:"rss_mb,omitempty"`
	IOReadKBPS     float64    `json:"io_read_kbps,omitempty"`
	IOWriteKBPS    float64    `json:"io_write_kbps,omitempty"`
	ConnCount      int        `json:"conn_count,omitempty"`
	ListenPorts    []uint16   `json:"listen_ports,omitempty"`
	RemotePeers    []string   `json:"remote_peers,omitempty"`
	Ancestors      []Ancestor `json:"ancestors,omitempty"`
	OpenFDs        []string   `json:"open_fds,omitempty"`
	SuspiciousMaps []string   `json:"suspicious_maps,omitempty"`
}

type SocketInfo struct {
	Proto      string `json:"proto"`
	State      string `json:"state"`
	LocalIP    string `json:"local_ip"`
	LocalPort  uint16 `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort uint16 `json:"remote_port"`
	UID        int    `json:"uid"`
	Inode      uint32 `json:"inode"`
	PID        int    `json:"pid,omitempty"`
	Comm       string `json:"comm,omitempty"`
	Exe        string `json:"exe,omitempty"`
	Cmdline    string `json:"cmdline,omitempty"`
}

type HostSnapshot struct {
	CapturedAt       time.Time     `json:"captured_at"`
	SampleMS         int64         `json:"sample_ms"`
	TriggerReasons   []string      `json:"trigger_reasons,omitempty"`
	SocketOwnerScope string        `json:"socket_owner_scope,omitempty"`
	CPUTotalPct      float64       `json:"cpu_total_pct"`
	CPUUserPct       float64       `json:"cpu_user_pct"`
	CPUSysPct        float64       `json:"cpu_sys_pct"`
	CPUIOWaitPct     float64       `json:"cpu_iowait_pct"`
	Load1            float64       `json:"load1"`
	Load5            float64       `json:"load5"`
	Load15           float64       `json:"load15"`
	PSI              *PSIMetrics   `json:"psi,omitempty"`
	MemTotalMB       float64       `json:"mem_total_mb"`
	MemUsedPct       float64       `json:"mem_used_pct"`
	TotalProcs       int           `json:"total_procs"`
	TCPEstablished   int           `json:"tcp_established"`
	Listening        int           `json:"listening"`
	TopCPU           []ProcessInfo `json:"top_cpu,omitempty"`
	TopMem           []ProcessInfo `json:"top_mem,omitempty"`
	TopIO            []ProcessInfo   `json:"top_io,omitempty"`
	TopNet           []ProcessInfo   `json:"top_net,omitempty"`
	Processes        []ProcessBrief  `json:"processes,omitempty"`
	ActiveSockets    []SocketInfo    `json:"active_sockets,omitempty"`
	RawSockets       []RawSocketInfo `json:"raw_sockets,omitempty"`
	KernelTainted    string          `json:"kernel_tainted,omitempty"`
	KernelModules    []string        `json:"kernel_modules,omitempty"`
	Mounts           []string        `json:"mounts,omitempty"`
}

type AccountRecord struct {
	MountRoot string `json:"mount_root,omitempty"`
	User      string `json:"user"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
	Home      string `json:"home"`
	Shell     string `json:"shell"`
}

type FileLine struct {
	MountRoot string `json:"mount_root,omitempty"`
	Path      string `json:"path"`
	LineNo    int    `json:"line_no,omitempty"`
	Line      string `json:"line"`
}

type SSHKeyRecord struct {
	MountRoot string   `json:"mount_root,omitempty"`
	User      string   `json:"user"`
	Path      string   `json:"path"`
	Mtime     string   `json:"mtime,omitempty"`
	Keys      []string `json:"keys"`
}

type SystemdEntry struct {
	MountRoot string `json:"mount_root,omitempty"`
	Path      string `json:"path"`
	Scope     string `json:"scope"`
	Directive string `json:"directive"`
	Value     string `json:"value"`
}

type FileTimeRecord struct {
	MountRoot string `json:"mount_root,omitempty"`
	Path      string `json:"path"`
	Mtime     string `json:"mtime"`
	Ctime     string `json:"ctime,omitempty"`
}

type FileDigest struct {
	MountRoot string `json:"mount_root,omitempty"`
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Mode      string `json:"mode"`
	Kind      string `json:"kind,omitempty"` // elf | script | other
	Mtime     string `json:"mtime"`
	Ctime     string `json:"ctime,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

type ScriptPreview struct {
	MountRoot string `json:"mount_root"`
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Mode      string `json:"mode"`
	Mtime     string `json:"mtime"`
	Ctime     string `json:"ctime,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Preview   string `json:"preview"`
}

// Inventory captures core static persistence & host config evidence once per root for AI review.
type Inventory struct {
	MountRoot        string           `json:"mount_root,omitempty"`
	TargetHostname   string           `json:"target_hostname,omitempty"`
	TargetOS         string           `json:"target_os,omitempty"`
	Accounts         []AccountRecord  `json:"accounts,omitempty"`
	Sudoers          []FileLine       `json:"sudoers,omitempty"`
	AuthorizedKeys   []SSHKeyRecord   `json:"authorized_keys,omitempty"`
	SSHDConfig       []FileLine       `json:"sshd_config,omitempty"`
	Cron             []FileLine       `json:"cron,omitempty"`
	Systemd          []SystemdEntry   `json:"systemd,omitempty"`
	RCLocal          []FileLine       `json:"rc_local,omitempty"`
	LDPreload        []FileLine       `json:"ld_preload,omitempty"`
	ShellStartup     []FileLine       `json:"shell_startup,omitempty"`
	Hosts            []FileLine       `json:"hosts,omitempty"`
	AuthLog          []FileLine       `json:"auth_log,omitempty"`
	FileTimes        []FileTimeRecord `json:"file_times,omitempty"`
	CoreBinaries     []FileDigest     `json:"core_binaries,omitempty"`
	CoreBinChanges   []FileDigest     `json:"core_bin_changes,omitempty"`
	RecentWebScripts []ScriptPreview  `json:"recent_web_scripts,omitempty"`
}

type TimelineEvent struct {
	Timestamp time.Time `json:"timestamp"`
	MountRoot string    `json:"mount_root"`
	Path      string    `json:"path"`
	Event     string    `json:"event"` // mtime | ctime
	Mode      string    `json:"mode"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256,omitempty"`
}

// Alert highlights high-signal anomalies to guide AI attention without acting as an authoritative verdict engine.
type Alert struct {
	ID         string         `json:"id,omitempty"`
	Level      AlertLevel     `json:"level"`
	Category   string         `json:"category"` // proc | net | persist | auth | antiforensics | fs | watch
	Rule       string         `json:"rule"`
	ObservedAt *time.Time     `json:"observed_at,omitempty"`
	Summary    string         `json:"summary"`
	Evidence   map[string]any `json:"evidence,omitempty"`
}

type WatchStats struct {
	DurationMS        int64  `json:"duration_ms"`
	SampleIntervalMS  int64  `json:"sample_interval_ms"`
	SnapshotsCaptured int    `json:"snapshots_captured"`
	AlertsCaptured    int    `json:"alerts_captured"`
	PollErrors        int64  `json:"poll_errors,omitempty"`
	StopReason        string `json:"stop_reason"`
}

type DeepTargetStats struct {
	MountRoot       string `json:"mount_root"`
	IsOSRoot        bool   `json:"is_os_root"`
	DirsVisited     int64  `json:"dirs_visited"`
	FilesVisited    int64  `json:"files_visited"`
	SymlinksSkipped int64  `json:"symlinks_skipped"`
	CrossDevSkipped int64  `json:"cross_dev_skipped"`
	ErrorsSkipped   int64  `json:"errors_skipped"`
	DurationMS      int64  `json:"duration_ms"`
}

type DeepStats struct {
	Workers         int               `json:"workers"`
	Since           string            `json:"since,omitempty"`
	TimelineTotal   int64             `json:"timeline_total,omitempty"`
	TimelineOmitted int64             `json:"timeline_omitted,omitempty"`
	Targets         []DeepTargetStats `json:"targets"`
}

type Summary struct {
	DurationMS     int64       `json:"duration_ms"`
	AlertCount     int         `json:"alert_count"`
	HighAlertCount int         `json:"high_alert_count"`
	Warnings       []string    `json:"warnings,omitempty"`
	WatchStats     *WatchStats `json:"watch_stats,omitempty"`
	DeepStats      *DeepStats  `json:"deep_stats,omitempty"`
}

// TruncateString caps s to at most maxBytes without breaking UTF-8 rune boundaries.
func TruncateString(s string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = MaxStringBytes
	}
	if len(s) <= maxBytes {
		return s
	}
	suffix := fmt.Sprintf("...[truncated:%dB]", len(s))
	if maxBytes <= len(suffix) {
		limit := maxBytes
		for limit > 0 && !utf8.RuneStart(s[limit]) {
			limit--
		}
		return s[:limit]
	}
	limit := maxBytes - len(suffix)
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + suffix
}

// JSONLWriter serializes records with uniform redaction and 8 KiB string caps.
type JSONLWriter struct {
	mu   sync.Mutex
	bw   *bufio.Writer
	enc  *json.Encoder
	mode Mode
	host string
}

func NewJSONLWriter(w io.Writer, mode Mode, host string) *JSONLWriter {
	bw := bufio.NewWriterSize(w, 64*1024)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	return &JSONLWriter{
		bw:   bw,
		enc:  enc,
		mode: mode,
		host: TruncateString(host, MaxStringBytes),
	}
}

func (jw *JSONLWriter) Write(recType string, data any, flushNow bool) error {
	jw.mu.Lock()
	defer jw.mu.Unlock()

	sanitized := redactRecordData(data)
	rec := Record{
		Type:          recType,
		SchemaVersion: SchemaVersion,
		Mode:          jw.mode,
		Host:          jw.host,
		Data:          sanitized,
	}
	if err := jw.enc.Encode(rec); err != nil {
		return err
	}
	if flushNow {
		return jw.bw.Flush()
	}
	return nil
}

func (jw *JSONLWriter) Flush() error {
	jw.mu.Lock()
	defer jw.mu.Unlock()
	return jw.bw.Flush()
}
