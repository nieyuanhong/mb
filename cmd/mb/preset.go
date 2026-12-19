package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/nieyuanhong/mb/internal/preset"
)

func cmdPreset(args []string) {
	if len(args) == 0 {
		presetUsage()
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "approve":
		cmdPresetApprove(rest)
	case "list":
		cmdPresetList(rest)
	case "run":
		cmdPresetRun(rest)
	case "log":
		cmdPresetLog(rest)
	case "-h", "--help", "help":
		presetUsage()
	default:
		presetUsage()
		os.Exit(2)
	}
}

func presetUsage() {
	fmt.Fprintf(os.Stderr, `Usage:
  mb preset approve <name> <script_path> [--cwd <dir>] [--timeout <sec>] [--args-regex <re>] [--enabled=true|false] [--config-dir <dir>]
  mb preset list [--config-dir <dir>]
  mb preset run <name> [--arg <val>...] [--config-dir <dir>]
  mb preset log <job_id> [--tail <n>] [--config-dir <dir>]

Environment:
  MB_CONFIG_DIR   Override config dir (default: ~/.config/mb, or ~/.config/mb-next when invoked as mb-next)
`)
}

// parseInterspersed parses flags mixed before/after positional arguments so both
// `approve foo bar.sh --timeout 10` and `approve --timeout 10 foo bar.sh` work.
func parseInterspersed(args []string, valueFlags map[string]bool) (pos []string, vals map[string][]string, bools map[string]bool, err error) {
	vals = map[string][]string{}
	bools = map[string]bool{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			pos = append(pos, a)
			continue
		}
		trimmed := strings.TrimLeft(a, "-")
		name, eqVal, hasEq := strings.Cut(trimmed, "=")
		if valueFlags[name] {
			if hasEq {
				vals[name] = append(vals[name], eqVal)
			} else {
				if i+1 >= len(args) {
					return nil, nil, nil, fmt.Errorf("flag --%s requires a value", name)
				}
				i++
				vals[name] = append(vals[name], args[i])
			}
			continue
		}
		if hasEq {
			b, bErr := strconv.ParseBool(eqVal)
			if bErr != nil {
				return nil, nil, nil, fmt.Errorf("flag --%s expects boolean value, got %q", name, eqVal)
			}
			bools[name] = b
		} else {
			bools[name] = true
		}
	}
	return pos, vals, bools, nil
}

func lastVal(vals map[string][]string, key string) string {
	s := vals[key]
	if len(s) == 0 {
		return ""
	}
	return s[len(s)-1]
}

func cmdPresetApprove(args []string) {
	pos, vals, bools, err := parseInterspersed(args, map[string]bool{
		"cwd":        true,
		"timeout":    true,
		"args-regex": true,
		"config-dir": true,
	})
	if err != nil {
		fatal(err)
	}
	if len(pos) != 2 {
		fatal(fmt.Errorf("usage: mb preset approve <name> <script_path> [--cwd <dir>] [--timeout <sec>] [--args-regex <re>] [--enabled=true|false] [--config-dir <dir>]"))
	}
	cfgDir, err := preset.ResolveConfigDir(lastVal(vals, "config-dir"))
	if err != nil {
		fatal(err)
	}
	timeoutSec := preset.DefaultTimeoutSec
	if ts := lastVal(vals, "timeout"); ts != "" {
		n, convErr := strconv.Atoi(ts)
		if convErr != nil {
			fatal(fmt.Errorf("invalid --timeout %q: %w", ts, convErr))
		}
		timeoutSec = n
	}
	enabled := true
	if v, ok := bools["enabled"]; ok {
		enabled = v
	}
	p, err := preset.Approve(cfgDir, preset.ApproveOptions{
		Name:       pos[0],
		ScriptPath: pos[1],
		Cwd:        lastVal(vals, "cwd"),
		TimeoutSec: timeoutSec,
		ArgsRegex:  lastVal(vals, "args-regex"),
		Enabled:    enabled,
	})
	if err != nil {
		fatalPresetErr(err)
	}
	printJSON(map[string]any{
		"ok":       true,
		"manifest": preset.ManifestPath(cfgDir),
		"preset":   p,
	})
}

func cmdPresetList(args []string) {
	_, vals, _, err := parseInterspersed(args, map[string]bool{
		"config-dir": true,
	})
	if err != nil {
		fatal(err)
	}
	cfgDir, err := preset.ResolveConfigDir(lastVal(vals, "config-dir"))
	if err != nil {
		fatal(err)
	}
	list, err := preset.List(cfgDir)
	if err != nil {
		fatalPresetErr(err)
	}
	printJSON(map[string]any{
		"ok":       true,
		"manifest": preset.ManifestPath(cfgDir),
		"presets":  list,
	})
}

func cmdPresetRun(args []string) {
	pos, vals, _, err := parseInterspersed(args, map[string]bool{
		"arg":        true,
		"config-dir": true,
	})
	if err != nil {
		fatal(err)
	}
	if len(pos) != 1 {
		fatal(fmt.Errorf("usage: mb preset run <name> [--arg <val>...] [--config-dir <dir>]"))
	}
	cfgDir, err := preset.ResolveConfigDir(lastVal(vals, "config-dir"))
	if err != nil {
		fatal(err)
	}
	res, err := preset.Run(context.Background(), cfgDir, pos[0], vals["arg"])
	printJSON(res)
	if err != nil {
		if res.ExitCode != 0 {
			os.Exit(res.ExitCode)
		}
		os.Exit(1)
	}
	if res.ExitCode != 0 {
		os.Exit(res.ExitCode)
	}
}

func cmdPresetLog(args []string) {
	pos, vals, bools, err := parseInterspersed(args, map[string]bool{
		"tail":       true,
		"config-dir": true,
	})
	if err != nil {
		fatal(err)
	}
	if len(pos) != 1 {
		fatal(fmt.Errorf("usage: mb preset log <job_id> [--tail <n>] [--full] [--config-dir <dir>]"))
	}
	cfgDir, err := preset.ResolveConfigDir(lastVal(vals, "config-dir"))
	if err != nil {
		fatal(err)
	}
	tailLines := 0
	if !bools["full"] {
		if t := lastVal(vals, "tail"); t != "" {
			n, convErr := strconv.Atoi(t)
			if convErr != nil || n < 0 {
				fatal(fmt.Errorf("invalid --tail %q", t))
			}
			tailLines = n
		}
	}
	res, err := preset.ReadLog(cfgDir, pos[0], tailLines)
	if err != nil {
		fatalPresetErr(err)
	}
	printJSON(map[string]any{
		"ok":          true,
		"job_id":      res.JobID,
		"log_path":    res.LogPath,
		"total_lines": res.TotalLines,
		"truncated":   res.Truncated,
		"content":     res.Content,
	})
}

func fatalPresetErr(err error) {
	printJSON(map[string]any{
		"ok":         false,
		"error_code": preset.ErrorCode(err),
		"error":      err.Error(),
	})
	os.Exit(1)
}
