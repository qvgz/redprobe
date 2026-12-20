package collect

import "strings"

// HighRiskPorts maps common C2, reverse shell, and cryptomining pool ports.
var HighRiskPorts = map[uint16]string{
	1337:  "common_c2",
	3333:  "mining_pool",
	4444:  "metasploit_c2",
	5555:  "mining_or_c2",
	6666:  "irc_botnet",
	6667:  "irc_botnet",
	7777:  "mining_or_c2",
	8888:  "mining_or_c2",
	9001:  "tor_or_c2",
	9050:  "tor_socks",
	14433: "mining_pool",
	14444: "mining_pool",
	45700: "mining_pool",
}

// IsTempExecPath returns true for typical staging/tmp directories where legitimate services should not execute binaries.
func IsTempExecPath(p string) bool {
	p = strings.TrimSuffix(strings.TrimSpace(p), " (deleted)")
	return strings.HasPrefix(p, "/tmp/") ||
		strings.HasPrefix(p, "/var/tmp/") ||
		strings.HasPrefix(p, "/dev/shm/")
}

func IsMemfdPath(p string) bool {
	return strings.HasPrefix(strings.TrimSpace(p), "memfd:") || strings.Contains(p, "/memfd:")
}

type cmdPattern struct {
	tag string
	sub string
}

var suspiciousCmdPatterns = []cmdPattern{
	{"reverse_shell_dev_tcp", "/dev/tcp/"},
	{"reverse_shell_bash_i", "bash -i"},
	{"reverse_shell_nc_e", "nc -e "},
	{"reverse_shell_ncat_e", "ncat -e "},
	{"reverse_shell_mkfifo", "mkfifo "},
	{"cryptominer_stratum", "stratum+tcp://"},
	{"cryptominer_stratum_ssl", "stratum+ssl://"},
	{"cryptominer_xmrig", "xmrig"},
	{"download_exec_curl_sh", "curl "},
	{"download_exec_wget_sh", "wget "},
	{"base64_decode_pipe", "base64 -d"},
	{"python_socket_exec", "socket.socket("},
	{"ld_preload_inject", "ld_preload="},
}

// MatchSuspiciousCommand returns high-signal command tags for triage/watch/persist highlighting.
func MatchSuspiciousCommand(cmd string) []string {
	low := strings.ToLower(cmd)
	var hits []string
	for _, p := range suspiciousCmdPatterns {
		if !strings.Contains(low, p.sub) {
			continue
		}
		// Require pipe to shell for curl/wget/base64 to avoid noise on ordinary downloads.
		if p.tag == "download_exec_curl_sh" || p.tag == "download_exec_wget_sh" || p.tag == "base64_decode_pipe" {
			if !strings.Contains(low, "| sh") && !strings.Contains(low, "|sh") &&
				!strings.Contains(low, "| bash") && !strings.Contains(low, "|bash") &&
				!strings.Contains(low, "| python") {
				continue
			}
		}
		hits = append(hits, p.tag)
	}
	return hits
}

var suspiciousScriptPatterns = []cmdPattern{
	{"php_eval_input", "eval($_"},
	{"php_assert_input", "assert($_"},
	{"php_system_input", "system($_"},
	{"php_passthru_input", "passthru($_"},
	{"php_shell_exec_input", "shell_exec($_"},
	{"php_base64_eval", "eval(base64_decode("},
	{"php_gzinflate_eval", "eval(gzinflate("},
	{"jsp_runtime_exec", "runtime.getruntime().exec("},
	{"jsp_processbuilder", "new processbuilder("},
	{"reverse_shell_dev_tcp", "/dev/tcp/"},
	{"reverse_shell_bash_i", "bash -i"},
	{"cryptominer_stratum", "stratum+tcp://"},
	{"python_pty_spawn", "pty.spawn("},
}

// MatchSuspiciousScriptLine returns high-signal webshell or backdoor script tags on a single line.
func MatchSuspiciousScriptLine(line string) []string {
	low := strings.ToLower(line)
	var hits []string
	for _, p := range suspiciousScriptPatterns {
		if strings.Contains(low, p.sub) {
			hits = append(hits, p.tag)
		}
	}
	return hits
}
