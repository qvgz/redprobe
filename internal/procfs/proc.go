package procfs

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"redprobe/internal/model"
)

const (
	TCPStateEstablished = 1
	TCPStateSynSent     = 2
	TCPStateClose       = 7
	TCPStateListen      = 10

	MaxActiveSockets  = 500
	MaxBriefProcesses = 2000
	MaxKernelModules  = 512
	MaxMounts         = 500
	MaxRawSockets     = 100
)

type CPUJiffies struct {
	User, Nice, System, Idle, IOWait, IRQ, SoftIRQ, Total uint64
}

type LoadAvg struct {
	Load1, Load5, Load15 float64
}

type MemInfo struct {
	TotalMB float64
	UsedPct float64
}

type ProcSample struct {
	PID         int
	PPID        int
	UID         int
	Comm        string
	State       string
	Threads     int
	UTime       uint64
	STime       uint64
	StartTicks  uint64
	InContainer bool
	RSSBytes    uint64
	ReadBytes   uint64
	WriteBytes  uint64
	Exe         string
	Cwd         string
	Cmdline     string
}

type NetSocket struct {
	Proto      string
	State      uint8
	LocalIP    string
	LocalPort  uint16
	RemoteIP   string
	RemotePort uint16
	UID        int
	Inode      uint32
}

type InodeOwner struct {
	PID     int
	Comm    string
	Exe     string
	Cmdline string
}

func readFileCap(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func ReadCPUJiffies(procDir string) (CPUJiffies, error) {
	b, err := readFileCap(filepath.Join(procDir, "stat"), 16*1024)
	if err != nil {
		return CPUJiffies{}, err
	}
	firstLine, _, _ := strings.Cut(string(b), "\n")
	fields := strings.Fields(firstLine)
	if len(fields) < 8 || fields[0] != "cpu" {
		return CPUJiffies{}, fmt.Errorf("unexpected /proc/stat header")
	}
	parseU := func(s string) uint64 { v, _ := strconv.ParseUint(s, 10, 64); return v }
	c := CPUJiffies{
		User:    parseU(fields[1]),
		Nice:    parseU(fields[2]),
		System:  parseU(fields[3]),
		Idle:    parseU(fields[4]),
		IOWait:  parseU(fields[5]),
		IRQ:     parseU(fields[6]),
		SoftIRQ: parseU(fields[7]),
	}
	for _, f := range fields[1:] {
		c.Total += parseU(f)
	}
	return c, nil
}

func ReadLoadAvg(procDir string) (LoadAvg, error) {
	b, err := readFileCap(filepath.Join(procDir, "loadavg"), 1024)
	if err != nil {
		return LoadAvg{}, err
	}
	fields := strings.Fields(string(b))
	if len(fields) < 3 {
		return LoadAvg{}, fmt.Errorf("unexpected /proc/loadavg")
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return LoadAvg{Load1: l1, Load5: l5, Load15: l15}, nil
}

func ReadMemInfo(procDir string) (MemInfo, error) {
	b, err := readFileCap(filepath.Join(procDir, "meminfo"), 16*1024)
	if err != nil {
		return MemInfo{}, err
	}
	var totalKB, availKB, freeKB float64
	for line := range strings.SplitSeq(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseFloat(fields[1], 64)
		switch fields[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			availKB = v
		case "MemFree:":
			freeKB = v
		}
	}
	if totalKB <= 0 {
		return MemInfo{}, fmt.Errorf("missing MemTotal")
	}
	if availKB <= 0 {
		availKB = freeKB
	}
	usedPct := 0.0
	if totalKB > availKB {
		usedPct = round2((totalKB - availKB) / totalKB * 100.0)
	}
	return MemInfo{TotalMB: round2(totalKB / 1024.0), UsedPct: usedPct}, nil
}

func ReadPSI(procDir string) *model.PSIMetrics {
	parse := func(name string) (some10, some60, full10 float64, ok bool) {
		b, err := readFileCap(filepath.Join(procDir, "pressure", name), 4096)
		if err != nil {
			return 0, 0, 0, false
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			for _, f := range fields[1:] {
				k, v, has := strings.Cut(f, "=")
				if !has {
					continue
				}
				val, _ := strconv.ParseFloat(v, 64)
				switch {
				case fields[0] == "some" && k == "avg10":
					some10 = val
					ok = true
				case fields[0] == "some" && k == "avg60":
					some60 = val
				case fields[0] == "full" && k == "avg10":
					full10 = val
				}
			}
		}
		return some10, some60, full10, ok
	}
	c10, c60, _, okC := parse("cpu")
	i10, _, if10, okI := parse("io")
	m10, _, mf10, okM := parse("memory")
	if !okC && !okI && !okM {
		return nil
	}
	return &model.PSIMetrics{
		CPUSomeAvg10: c10,
		CPUSomeAvg60: c60,
		IOSomeAvg10:  i10,
		IOFullAvg10:  if10,
		MemSomeAvg10: m10,
		MemFullAvg10: mf10,
	}
}

func ListPIDs(procDir string) ([]int, error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

func ReadProcSample(procDir string, pid int) (ProcSample, bool) {
	pdir := filepath.Join(procDir, strconv.Itoa(pid))
	ps := ProcSample{PID: pid}

	if b, err := readFileCap(filepath.Join(pdir, "stat"), 8192); err == nil {
		s := string(b)
		lpar := strings.IndexByte(s, '(')
		rpar := strings.LastIndexByte(s, ')')
		if lpar >= 0 && rpar > lpar {
			ps.Comm = s[lpar+1 : rpar]
			rest := strings.Fields(s[rpar+1:])
			if len(rest) >= 18 {
				ps.State = rest[0]
				ps.PPID, _ = strconv.Atoi(rest[1])
				ps.UTime, _ = strconv.ParseUint(rest[11], 10, 64)
				ps.STime, _ = strconv.ParseUint(rest[12], 10, 64)
				ps.Threads, _ = strconv.Atoi(rest[17])
			}
			if len(rest) >= 20 {
				ps.StartTicks, _ = strconv.ParseUint(rest[19], 10, 64)
			}
		}
	} else {
		if b, err := readFileCap(filepath.Join(pdir, "comm"), 256); err == nil {
			ps.Comm = strings.TrimSpace(string(b))
		} else {
			return ProcSample{}, false
		}
	}

	if b, err := readFileCap(filepath.Join(pdir, "status"), 16*1024); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields := strings.Fields(v)
			if len(fields) == 0 {
				continue
			}
			switch k {
			case "PPid":
				if ps.PPID == 0 {
					ps.PPID, _ = strconv.Atoi(fields[0])
				}
			case "Uid":
				ps.UID, _ = strconv.Atoi(fields[0])
			case "VmRSS":
				kb, _ := strconv.ParseUint(fields[0], 10, 64)
				ps.RSSBytes = kb * 1024
			case "Threads":
				if ps.Threads == 0 {
					ps.Threads, _ = strconv.Atoi(fields[0])
				}
			}
		}
	}

	if b, err := readFileCap(filepath.Join(pdir, "io"), 4096); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			val, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			switch k {
			case "read_bytes":
				ps.ReadBytes = val
			case "write_bytes":
				ps.WriteBytes = val
			}
		}
	}

	if exe, err := os.Readlink(filepath.Join(pdir, "exe")); err == nil {
		ps.Exe = exe
	}
	if cwd, err := os.Readlink(filepath.Join(pdir, "cwd")); err == nil {
		ps.Cwd = cwd
	}
	if b, err := readFileCap(filepath.Join(pdir, "cmdline"), 16*1024); err == nil && len(b) > 0 {
		ps.Cmdline = model.RedactAndJoinArgv(b)
	}
	return ps, true
}

func BuildAncestors(procDir string, ppid, maxDepth int) []model.Ancestor {
	var chain []model.Ancestor
	seen := make(map[int]bool, maxDepth)
	cur := ppid
	for depth := 0; depth < maxDepth && cur > 0; depth++ {
		if seen[cur] {
			break
		}
		seen[cur] = true
		ps, ok := ReadProcSample(procDir, cur)
		if !ok {
			break
		}
		chain = append(chain, model.Ancestor{
			PID:     ps.PID,
			Comm:    ps.Comm,
			Exe:     ps.Exe,
			Cmdline: ps.Cmdline,
		})
		if ps.PPID == cur || ps.PID == 1 {
			break
		}
		cur = ps.PPID
	}
	return chain
}

// ReadPIDSocketInodes inspects ONLY /proc/<pid>/fd for socket:[inode] symlinks.
func ReadPIDSocketInodes(procDir string, pid int) map[uint32]bool {
	fdDir := filepath.Join(procDir, strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}
	out := make(map[uint32]bool)
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
			continue
		}
		if ino, err := strconv.ParseUint(target[8:len(target)-1], 10, 32); err == nil && ino > 0 {
			out[uint32(ino)] = true
		}
	}
	return out
}

func ReadPIDOpenFDs(procDir string, pid, limit int) []string {
	fdDir := filepath.Join(procDir, strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if len(out) >= limit {
			break
		}
		if target, err := os.Readlink(filepath.Join(fdDir, e.Name())); err == nil {
			out = append(out, e.Name()+"->"+target)
		}
	}
	return out
}

func InspectSuspiciousMaps(procDir string, pid int) []string {
	b, err := readFileCap(filepath.Join(procDir, strconv.Itoa(pid), "maps"), 256*1024)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var hits []string
	for line := range strings.SplitSeq(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		path := strings.Join(fields[5:], " ")
		if seen[path] {
			continue
		}
		if strings.HasPrefix(path, "/tmp/") || strings.HasPrefix(path, "/dev/shm/") ||
			strings.HasPrefix(path, "/var/tmp/") || strings.HasPrefix(path, "memfd:") ||
			(strings.Contains(path, ".so") && strings.HasSuffix(path, "(deleted)")) {
			seen[path] = true
			hits = append(hits, path)
			if len(hits) >= 24 {
				break
			}
		}
	}
	return hits
}

func MapAllSocketInodes(ctx context.Context, procDir string) map[uint32]InodeOwner {
	owners := make(map[uint32]InodeOwner, 256)
	pids, err := ListPIDs(procDir)
	if err != nil {
		return owners
	}
	for _, pid := range pids {
		if ctx.Err() != nil {
			break
		}
		inodes := ReadPIDSocketInodes(procDir, pid)
		if len(inodes) == 0 {
			continue
		}
		ps, _ := ReadProcSample(procDir, pid)
		owner := InodeOwner{PID: pid, Comm: ps.Comm, Exe: ps.Exe, Cmdline: ps.Cmdline}
		for ino := range inodes {
			owners[ino] = owner
		}
	}
	return owners
}

func ReadAllProcNet(procDir string) ([]NetSocket, []string) {
	tables := []struct {
		name string
		ipv6 bool
	}{
		{"tcp", false}, {"tcp6", true}, {"udp", false}, {"udp6", true},
	}
	var all []NetSocket
	var warnings []string
	for _, tbl := range tables {
		p := filepath.Join(procDir, "net", tbl.name)
		socks, trunc, err := parseProcNet(p, tbl.name, tbl.ipv6)
		if err != nil {
			if !os.IsNotExist(err) {
				warnings = append(warnings, fmt.Sprintf("read /proc/net/%s failed: %v", tbl.name, err))
			}
			continue
		}
		if trunc {
			warnings = append(warnings, fmt.Sprintf("/proc/net/%s truncated at safety limit", tbl.name))
		}
		all = append(all, socks...)
	}
	return all, warnings
}

func parseProcNet(path, proto string, ipv6 bool) ([]NetSocket, bool, error) {
	b, err := readFileCap(path, 16*1024*1024+1)
	if err != nil {
		return nil, false, err
	}
	trunc := len(b) > 16*1024*1024
	if trunc {
		b = b[:16*1024*1024]
	}
	var out []NetSocket
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		lip, lport, ok1 := decodeHexAddr(fields[1], ipv6)
		rip, rport, ok2 := decodeHexAddr(fields[2], ipv6)
		if !ok1 || !ok2 {
			continue
		}
		stVal, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil {
			continue
		}
		uid, _ := strconv.Atoi(fields[7])
		ino, _ := strconv.ParseUint(fields[9], 10, 32)
		out = append(out, NetSocket{
			Proto:      proto,
			State:      uint8(stVal),
			LocalIP:    lip,
			LocalPort:  lport,
			RemoteIP:   rip,
			RemotePort: rport,
			UID:        uid,
			Inode:      uint32(ino),
		})
		if len(out) >= 20000 {
			trunc = true
			break
		}
	}
	return out, trunc, nil
}

func decodeHexAddr(addr string, ipv6 bool) (string, uint16, bool) {
	ipHex, portHex, ok := strings.Cut(addr, ":")
	if !ok {
		return "", 0, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return "", 0, false
	}
	if !ipv6 && len(raw) == 4 {
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		return ip.String(), uint16(portVal), true
	}
	if ipv6 && len(raw) == 16 {
		ip := make(net.IP, 16)
		for g := 0; g < 16; g += 4 {
			ip[g], ip[g+1], ip[g+2], ip[g+3] = raw[g+3], raw[g+2], raw[g+1], raw[g]
		}
		return ip.String(), uint16(portVal), true
	}
	return "", 0, false
}

func SocketStateName(proto string, st uint8) string {
	switch st {
	case TCPStateEstablished:
		return "ESTABLISHED"
	case TCPStateSynSent:
		return "SYN_SENT"
	case TCPStateListen:
		return "LISTEN"
	case TCPStateClose:
		if strings.HasPrefix(proto, "udp") {
			return "UNCONN"
		}
		return "CLOSE"
	default:
		return fmt.Sprintf("0x%02X", st)
	}
}

func IsActiveSocket(s NetSocket) bool {
	if s.State == TCPStateEstablished || s.State == TCPStateSynSent || s.State == TCPStateListen {
		return true
	}
	return strings.HasPrefix(s.Proto, "udp") && s.State == TCPStateClose && s.LocalPort > 0
}

// SampleSnapshot performs a two-point resource & socket sample.
// When mapAllFDs is false (watch mode), socket attribution inspects ONLY selected top PIDs (zero host-wide /proc/*/fd sweep).
func SampleSnapshot(ctx context.Context, procDir string, window time.Duration, topN int, mapAllFDs bool) (*model.HostSnapshot, []ProcSample, []string) {
	var warnings []string
	pids0, err := ListPIDs(procDir)
	if err != nil {
		return nil, nil, []string{"read /proc failed: " + err.Error()}
	}
	if topN <= 0 {
		topN = 20
	}

	t0 := time.Now().UTC()
	cpu0, errCPU0 := ReadCPUJiffies(procDir)
	snap0 := make(map[int]ProcSample, len(pids0))
	for _, pid := range pids0 {
		if ps, ok := ReadProcSample(procDir, pid); ok {
			snap0[pid] = ps
		}
	}

	if window > 0 {
		timer := time.NewTimer(window)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}

	t1 := time.Now().UTC()
	elapsedSec := max(t1.Sub(t0).Seconds(), 0.001)
	cpu1, errCPU1 := ReadCPUJiffies(procDir)
	bootTime, _ := ReadBootTimeAndUptime(procDir)
	pid1MntNS, _ := os.Readlink(filepath.Join(procDir, "1/ns/mnt"))
	pids1, err := ListPIDs(procDir)
	if err != nil {
		pids1 = pids0
	}
	allSamples := make([]ProcSample, 0, len(pids1))
	for _, pid := range pids1 {
		if ps, ok := ReadProcSample(procDir, pid); ok {
			if pid1MntNS != "" && pid != 1 {
				if mntNS, err := os.Readlink(filepath.Join(procDir, strconv.Itoa(pid), "ns/mnt")); err == nil && mntNS != "" && mntNS != pid1MntNS {
					ps.InContainer = true
				}
			}
			allSamples = append(allSamples, ps)
		}
	}

	load, _ := ReadLoadAvg(procDir)
	mem, _ := ReadMemInfo(procDir)
	psi := ReadPSI(procDir)
	socks, netWarns := ReadAllProcNet(procDir)
	warnings = append(warnings, netWarns...)

	var cpuTotalPct, cpuUserPct, cpuSysPct, cpuIOWaitPct float64
	var deltaTotal uint64
	if errCPU0 == nil && errCPU1 == nil && cpu1.Total > cpu0.Total {
		deltaTotal = cpu1.Total - cpu0.Total
		deltaIdle := cpu1.Idle - cpu0.Idle
		deltaIO := cpu1.IOWait - cpu0.IOWait
		deltaUser := (cpu1.User + cpu1.Nice) - (cpu0.User + cpu0.Nice)
		deltaSys := (cpu1.System + cpu1.IRQ + cpu1.SoftIRQ) - (cpu0.System + cpu0.IRQ + cpu0.SoftIRQ)
		busy := uint64(0)
		if deltaTotal > deltaIdle+deltaIO {
			busy = deltaTotal - deltaIdle - deltaIO
		}
		cpuTotalPct = round2(float64(busy) / float64(deltaTotal) * 100.0)
		cpuUserPct = round2(float64(deltaUser) / float64(deltaTotal) * 100.0)
		cpuSysPct = round2(float64(deltaSys) / float64(deltaTotal) * 100.0)
		cpuIOWaitPct = round2(float64(deltaIO) / float64(deltaTotal) * 100.0)
	}

	numCPU := float64(max(runtime.NumCPU(), 1))
	procs := make([]model.ProcessInfo, 0, len(allSamples))
	for _, cur := range allSamples {
		pm := model.ProcessInfo{
			PID:         cur.PID,
			PPID:        cur.PPID,
			UID:         cur.UID,
			Comm:        cur.Comm,
			Exe:         cur.Exe,
			Cwd:         cur.Cwd,
			Cmdline:     cur.Cmdline,
			State:       cur.State,
			Threads:     cur.Threads,
			StartedAt:   formatProcStartTime(bootTime, cur.StartTicks),
			InContainer: cur.InContainer,
			RSSMB:       round2(float64(cur.RSSBytes) / (1024 * 1024)),
		}
		if prev, ok := snap0[cur.PID]; ok {
			if deltaTotal > 0 {
				pCur := cur.UTime + cur.STime
				pPrev := prev.UTime + prev.STime
				if pCur >= pPrev {
					pm.CPUPct = round2(float64(pCur-pPrev) / float64(deltaTotal) * numCPU * 100.0)
				}
			}
			if cur.ReadBytes >= prev.ReadBytes {
				pm.IOReadKBPS = round2(float64(cur.ReadBytes-prev.ReadBytes) / 1024.0 / elapsedSec)
			}
			if cur.WriteBytes >= prev.WriteBytes {
				pm.IOWriteKBPS = round2(float64(cur.WriteBytes-prev.WriteBytes) / 1024.0 / elapsedSec)
			}
		}
		procs = append(procs, pm)
	}

	topCPU := pickTopProcs(procs, topN, func(a, b model.ProcessInfo) int { return cmp.Compare(b.CPUPct, a.CPUPct) }, func(p model.ProcessInfo) bool { return p.CPUPct > 0 })
	topMem := pickTopProcs(procs, topN, func(a, b model.ProcessInfo) int { return cmp.Compare(b.RSSMB, a.RSSMB) }, func(p model.ProcessInfo) bool { return p.RSSMB > 0 })
	topIO := pickTopProcs(procs, topN, func(a, b model.ProcessInfo) int {
		return cmp.Compare(b.IOReadKBPS+b.IOWriteKBPS, a.IOReadKBPS+a.IOWriteKBPS)
	}, func(p model.ProcessInfo) bool { return p.IOReadKBPS+p.IOWriteKBPS > 0 })

	var owners map[uint32]InodeOwner
	scope := "all_host_pids"
	if mapAllFDs {
		owners = MapAllSocketInodes(ctx, procDir)
	} else {
		scope = "selected_top_pids_only"
		owners = make(map[uint32]InodeOwner)
		seenPID := make(map[int]bool)
		addSelected := func(list []model.ProcessInfo) {
			for _, p := range list {
				if p.PID <= 0 || seenPID[p.PID] || ctx.Err() != nil {
					continue
				}
				seenPID[p.PID] = true
				o := InodeOwner{PID: p.PID, Comm: p.Comm, Exe: p.Exe, Cmdline: p.Cmdline}
				for ino := range ReadPIDSocketInodes(procDir, p.PID) {
					owners[ino] = o
				}
			}
		}
		addSelected(topCPU)
		addSelected(topMem)
		addSelected(topIO)
	}

	type netAgg struct {
		conns   int
		listens map[uint16]bool
		peers   map[string]bool
	}
	pidNet := make(map[int]*netAgg)
	estCount, listenCount := 0, 0
	var activeSockets []model.SocketInfo
	for _, s := range socks {
		if s.State == TCPStateEstablished {
			estCount++
		}
		isListen := s.State == TCPStateListen || (strings.HasPrefix(s.Proto, "udp") && s.State == TCPStateClose && s.LocalPort > 0)
		if isListen {
			listenCount++
		}
		o, hasOwner := owners[s.Inode]
		if hasOwner {
			agg := pidNet[o.PID]
			if agg == nil {
				agg = &netAgg{listens: map[uint16]bool{}, peers: map[string]bool{}}
				pidNet[o.PID] = agg
			}
			if isListen {
				agg.listens[s.LocalPort] = true
			} else if s.State == TCPStateEstablished || s.State == TCPStateSynSent {
				agg.conns++
				if len(agg.peers) < 32 {
					agg.peers[fmt.Sprintf("%s:%d", s.RemoteIP, s.RemotePort)] = true
				}
			}
		}
		if IsActiveSocket(s) {
			sk := model.SocketInfo{
				Proto:      s.Proto,
				State:      SocketStateName(s.Proto, s.State),
				LocalIP:    s.LocalIP,
				LocalPort:  s.LocalPort,
				RemoteIP:   s.RemoteIP,
				RemotePort: s.RemotePort,
				UID:        s.UID,
				Inode:      s.Inode,
			}
			if hasOwner {
				sk.PID = o.PID
				sk.Comm = o.Comm
				// In triage (mapAllFDs=true), snapshot.processes already provides full pid->exe/cmdline;
				// avoid repeating up to 500x cmdlines in active_sockets. Watch snapshots keep inline details.
				if !mapAllFDs {
					sk.Exe = o.Exe
					sk.Cmdline = o.Cmdline
				}
			}
			activeSockets = append(activeSockets, sk)
		}
	}

	cappedSockets, omittedSockets := capActiveSockets(activeSockets, MaxActiveSockets)
	if omittedSockets > 0 {
		warnings = append(warnings, fmt.Sprintf("active_sockets capped at %d (omitted %d of %d active sockets; LISTEN and unique remote peers prioritized)",
			MaxActiveSockets, omittedSockets, len(activeSockets)))
	}

	applyNet := func(list []model.ProcessInfo) {
		for i := range list {
			agg := pidNet[list[i].PID]
			if agg == nil {
				continue
			}
			list[i].ConnCount = agg.conns + len(agg.listens)
			for p := range agg.listens {
				list[i].ListenPorts = append(list[i].ListenPorts, p)
			}
			slices.Sort(list[i].ListenPorts)
			for peer := range agg.peers {
				list[i].RemotePeers = append(list[i].RemotePeers, peer)
			}
			slices.Sort(list[i].RemotePeers)
		}
	}
	applyNet(procs)
	applyNet(topCPU)
	applyNet(topMem)
	applyNet(topIO)

	topNet := pickTopProcs(procs, topN, func(a, b model.ProcessInfo) int { return cmp.Compare(b.ConnCount, a.ConnCount) }, func(p model.ProcessInfo) bool { return p.ConnCount > 0 })

	for i := range topCPU {
		topCPU[i].Ancestors = BuildAncestors(procDir, topCPU[i].PPID, 8)
	}
	for i := range topNet {
		topNet[i].Ancestors = BuildAncestors(procDir, topNet[i].PPID, 8)
	}

	snap := &model.HostSnapshot{
		CapturedAt:       t1,
		SampleMS:         t1.Sub(t0).Milliseconds(),
		SocketOwnerScope: scope,
		CPUTotalPct:      cpuTotalPct,
		CPUUserPct:       cpuUserPct,
		CPUSysPct:        cpuSysPct,
		CPUIOWaitPct:     cpuIOWaitPct,
		Load1:            load.Load1,
		Load5:            load.Load5,
		Load15:           load.Load15,
		PSI:              psi,
		MemTotalMB:       mem.TotalMB,
		MemUsedPct:       mem.UsedPct,
		TotalProcs:       len(allSamples),
		TCPEstablished:   estCount,
		Listening:        listenCount,
		TopCPU:           topCPU,
		TopMem:           topMem,
		TopIO:            topIO,
		TopNet:           topNet,
		ActiveSockets:    cappedSockets,
	}

	if mapAllFDs {
		briefs, procTrunc := buildUserProcessBriefs(allSamples, bootTime, MaxBriefProcesses)
		snap.Processes = briefs
		if procTrunc {
			warnings = append(warnings, fmt.Sprintf("user process brief list capped at %d", MaxBriefProcesses))
		}
		snap.RawSockets = ReadRawSockets(procDir, owners)
		snap.KernelTainted = ReadKernelTainted(procDir)
		snap.KernelModules = ReadKernelModules(procDir)
		snap.Mounts = ReadMounts(procDir)
	}

	return snap, allSamples, warnings
}

// ReadBootTimeAndUptime parses /proc/stat btime and /proc/uptime for cross-artifact timeline correlation.
func ReadBootTimeAndUptime(procDir string) (time.Time, int64) {
	var boot time.Time
	if b, err := readFileCap(filepath.Join(procDir, "stat"), 64*1024); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			if strings.HasPrefix(line, "btime ") {
				if sec, err := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64); err == nil && sec > 0 {
					boot = time.Unix(sec, 0).UTC()
				}
				break
			}
		}
	}
	var uptimeSec int64
	if b, err := readFileCap(filepath.Join(procDir, "uptime"), 256); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil && f >= 0 {
				uptimeSec = int64(f)
			}
		}
	}
	return boot, uptimeSec
}

func formatProcStartTime(bootTime time.Time, startTicks uint64) string {
	if bootTime.IsZero() || startTicks == 0 {
		return ""
	}
	// Linux USER_HZ is 100 on amd64/arm64 (10ms per tick).
	return bootTime.Add(time.Duration(startTicks) * 10 * time.Millisecond).UTC().Format(time.RFC3339)
}

func buildUserProcessBriefs(samples []ProcSample, bootTime time.Time, limit int) ([]model.ProcessBrief, bool) {
	briefs := make([]model.ProcessBrief, 0, len(samples))
	for _, ps := range samples {
		// Skip pure kernel threads (neither exe link nor cmdline).
		if ps.Exe == "" && ps.Cmdline == "" {
			continue
		}
		briefs = append(briefs, model.ProcessBrief{
			PID:         ps.PID,
			PPID:        ps.PPID,
			UID:         ps.UID,
			Comm:        ps.Comm,
			Exe:         ps.Exe,
			Cwd:         ps.Cwd,
			Cmdline:     ps.Cmdline,
			StartedAt:   formatProcStartTime(bootTime, ps.StartTicks),
			InContainer: ps.InContainer,
		})
	}
	slices.SortFunc(briefs, func(a, b model.ProcessBrief) int { return cmp.Compare(a.PID, b.PID) })
	if limit > 0 && len(briefs) > limit {
		return briefs[:limit], true
	}
	return briefs, false
}

// capActiveSockets keeps all LISTEN/UNCONN sockets first, then deduplicated remote peers, then remaining sockets up to limit.
func capActiveSockets(all []model.SocketInfo, limit int) ([]model.SocketInfo, int) {
	if limit <= 0 || len(all) <= limit {
		return all, 0
	}
	out := make([]model.SocketInfo, 0, limit)
	used := make([]bool, len(all))

	// Pass 1: Listening / bound UDP sockets.
	for i, s := range all {
		if len(out) >= limit {
			break
		}
		if s.State == "LISTEN" || s.State == "UNCONN" {
			out = append(out, s)
			used[i] = true
		}
	}

	// Pass 2: One representative per unique (proto, state, remoteIP, remotePort, pid).
	seenPeer := make(map[string]bool)
	for i, s := range all {
		if len(out) >= limit {
			break
		}
		if used[i] {
			continue
		}
		key := fmt.Sprintf("%s|%s|%s:%d|%d", s.Proto, s.State, s.RemoteIP, s.RemotePort, s.PID)
		if !seenPeer[key] {
			seenPeer[key] = true
			out = append(out, s)
			used[i] = true
		}
	}

	// Pass 3: Fill remaining budget in original order.
	for i, s := range all {
		if len(out) >= limit {
			break
		}
		if !used[i] {
			out = append(out, s)
		}
	}
	return out, len(all) - len(out)
}

func ReadKernelTainted(procDir string) string {
	b, err := readFileCap(filepath.Join(procDir, "sys/kernel/tainted"), 64)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func ReadKernelModules(procDir string) []string {
	b, err := readFileCap(filepath.Join(procDir, "modules"), 256*1024)
	if err != nil {
		return nil
	}
	var out []string
	for line := range strings.SplitSeq(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		out = append(out, fields[0]+" "+fields[1])
		if len(out) >= MaxKernelModules {
			break
		}
	}
	return out
}

func ReadMounts(procDir string) []string {
	b, err := readFileCap(filepath.Join(procDir, "mounts"), 256*1024)
	if err != nil {
		return nil
	}
	var out []string
	for line := range strings.SplitSeq(string(b), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		out = append(out, t)
		if len(out) >= MaxMounts {
			break
		}
	}
	return out
}

// ReadRawSockets reads /proc/net/{raw,raw6,packet} to surface passive/raw listeners (e.g. BPFDoor) with PID attribution.
func ReadRawSockets(procDir string, owners map[uint32]InodeOwner) []model.RawSocketInfo {
	tables := []struct {
		name     string
		uidIdx   int
		inodeIdx int
	}{
		{"raw", 7, 9},
		{"raw6", 7, 9},
		{"packet", 7, 8},
	}
	var out []model.RawSocketInfo
	for _, tbl := range tables {
		b, err := readFileCap(filepath.Join(procDir, "net", tbl.name), 256*1024)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			if i == 0 {
				continue
			}
			t := strings.TrimSpace(line)
			if t == "" {
				continue
			}
			fields := strings.Fields(t)
			if len(fields) <= tbl.inodeIdx {
				continue
			}
			uid, _ := strconv.Atoi(fields[tbl.uidIdx])
			inoVal, _ := strconv.ParseUint(fields[tbl.inodeIdx], 10, 32)
			rec := model.RawSocketInfo{
				Proto: tbl.name,
				UID:   uid,
				Inode: uint32(inoVal),
				Line:  t,
			}
			if o, ok := owners[rec.Inode]; ok && rec.Inode > 0 {
				rec.PID = o.PID
				rec.Comm = o.Comm
			}
			out = append(out, rec)
			if len(out) >= MaxRawSockets {
				return out
			}
		}
	}
	return out
}

func pickTopProcs(list []model.ProcessInfo, limit int, cmpFn func(a, b model.ProcessInfo) int, keep func(model.ProcessInfo) bool) []model.ProcessInfo {
	var filtered []model.ProcessInfo
	for _, p := range list {
		if keep(p) {
			filtered = append(filtered, p)
		}
	}
	slices.SortStableFunc(filtered, cmpFn)
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return filtered
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
