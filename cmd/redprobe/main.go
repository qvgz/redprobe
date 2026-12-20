package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"redprobe/internal/deep"
	"redprobe/internal/model"
	"redprobe/internal/osfs"
	"redprobe/internal/triage"
	"redprobe/internal/watch"
)

var version = "1.0.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		emitError("missing_subcommand", "usage: redprobe <triage|watch|deep|version> [flags]")
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "triage":
		return runTriage(ctx, args[1:])
	case "watch":
		return runWatch(ctx, args[1:])
	case "deep":
		return runDeep(ctx, args[1:])
	case "version", "-v", "--version":
		fmt.Printf("%s %s (%s)\n", model.ToolName, version, model.SchemaVersion)
		return 0
	case "-h", "--help", "help":
		printUsage()
		return 0
	default:
		emitError("unknown_subcommand", fmt.Sprintf("unknown subcommand %q; expected triage, watch, deep, or version", args[0]))
		return 1
	}
}

func runTriage(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outPath := fs.String("o", "", "output JSONL file path (default stdout)")
	if err := fs.Parse(args); err != nil {
		emitError("invalid_flags", err.Error())
		return 1
	}
	if fs.NArg() > 0 {
		emitError("unexpected_args", "triage takes no positional arguments")
		return 1
	}

	w, cleanup, err := openOutput(*outPath, nil)
	if err != nil {
		emitError("output_open_failed", err.Error())
		return 1
	}
	defer cleanup()

	if _, err := triage.Run(ctx, w, triage.Options{Version: version}); err != nil {
		emitError("triage_failed", err.Error())
		return 1
	}
	return 0
}

func runWatch(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outPath := fs.String("o", "", "output JSONL file path (default stdout)")
	durStr := fs.String("duration", "2h", "watch duration (e.g. 30m, 2h, 12h)")
	if err := fs.Parse(args); err != nil {
		emitError("invalid_flags", err.Error())
		return 1
	}
	if fs.NArg() > 0 {
		emitError("unexpected_args", "watch takes no positional arguments")
		return 1
	}
	dur, err := parseDurationEx(*durStr)
	if err != nil || dur <= 0 {
		emitError("invalid_duration", fmt.Sprintf("invalid --duration %q", *durStr))
		return 1
	}

	w, cleanup, err := openOutput(*outPath, nil)
	if err != nil {
		emitError("output_open_failed", err.Error())
		return 1
	}
	defer cleanup()

	if _, err := watch.Run(ctx, w, watch.Options{Version: version, Duration: dur}); err != nil {
		emitError("watch_failed", err.Error())
		return 1
	}
	return 0
}

func runDeep(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("deep", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outPath := fs.String("o", "", "output JSONL file path (default stdout)")
	sinceStr := fs.String("since", "7d", "timeline lookback window (e.g. 72h, 7d, 0 to disable)")
	if err := fs.Parse(args); err != nil {
		emitError("invalid_flags", err.Error())
		return 1
	}
	mounts := fs.Args()
	if len(mounts) == 0 {
		emitError("missing_mounts", "usage: redprobe deep [-o out.jsonl] [--since 7d] <mount_path...>")
		return 1
	}
	since, err := parseDurationEx(*sinceStr)
	if err != nil || since < 0 {
		emitError("invalid_since", fmt.Sprintf("invalid --since %q", *sinceStr))
		return 1
	}

	w, cleanup, err := openOutput(*outPath, mounts)
	if err != nil {
		emitError("output_open_failed", err.Error())
		return 1
	}
	defer cleanup()

	if _, err := deep.Run(ctx, w, deep.Options{Version: version, Mounts: mounts, Since: since}); err != nil {
		emitError("deep_failed", err.Error())
		return 1
	}
	return 0
}

func openOutput(path string, scanRoots []string) (io.Writer, func(), error) {
	if strings.TrimSpace(path) == "" {
		return os.Stdout, func() {}, nil
	}
	f, err := osfs.OpenSafeOutputFile(path, scanRoots)
	if err != nil {
		return nil, func() {}, err
	}
	return f, func() { _ = f.Close() }, nil
}

// parseDurationEx supports Go durations plus day suffix "d" (e.g. "7d", "0").
func parseDurationEx(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		days, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil {
			return 0, err
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func emitError(code, msg string) {
	b, _ := json.Marshal(map[string]any{
		"type":           "error",
		"schema_version": model.SchemaVersion,
		"code":           code,
		"error":          msg,
	})
	_, _ = fmt.Fprintln(os.Stderr, string(b))
}

func printUsage() {
	_, _ = fmt.Fprintf(os.Stderr, `redprobe %s (%s) — Read-only, AI-first Linux incident triage tool

Usage:
  redprobe triage [-o <file.jsonl>]
  redprobe watch  [-o <file.jsonl>] [--duration 2h]
  redprobe deep   [-o <file.jsonl>] [--since 7d] <mount_path...>
  redprobe version

Exit Codes:
  0  completed (inspect JSONL summary/alerts/warnings with AI)
  1  invalid usage, unsafe output path, or fatal runtime error
`, version, model.SchemaVersion)
}
