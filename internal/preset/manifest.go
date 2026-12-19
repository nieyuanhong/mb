package preset

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	ManifestFilename  = "presets.toml"
	LogsDirname       = "logs"
	LocksDirname      = "locks"
	DefaultTimeoutSec = 60
	MaxTimeoutSec     = 3600
	TailLinesLimit    = 30
)

// Stable machine-readable error codes returned by preset operations.
const (
	ErrCodeNotFound       = "not_found"
	ErrCodeDisabled       = "disabled"
	ErrCodeSHA256Mismatch = "sha256_mismatch"
	ErrCodeInvalidArg     = "invalid_arg"
	ErrCodeBusy           = "busy"
	ErrCodeTimeout        = "timeout"
	ErrCodeExecFailed     = "exec_failed"
	ErrCodeInvalidInput   = "invalid_input"
)

var (
	nameRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	jobIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
)

// Error carries a stable error code alongside a human-readable message.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Msg)
}

func codeError(code, format string, args ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// ErrorCode extracts the stable error code from err, if present.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ErrCodeExecFailed
}

// Preset describes one approved, SHA-256-locked local script.
type Preset struct {
	Name       string `json:"name"`
	Script     string `json:"script"`
	SHA256     string `json:"sha256"`
	Cwd        string `json:"cwd,omitempty"`
	TimeoutSec int    `json:"timeout_sec"`
	ArgsRegex  string `json:"args_regex,omitempty"`
	Enabled    bool   `json:"enabled"`
}

// Manifest maps preset names to their definitions in presets.toml.
type Manifest struct {
	Presets map[string]Preset `json:"presets"`
}

// ResolveConfigDir determines the isolated config directory.
// Precedence: explicit flag > MB_CONFIG_DIR env > binary-name default (~/.config/mb-next for mb-next, else ~/.config/mb).
func ResolveConfigDir(explicit string) (string, error) {
	if d := strings.TrimSpace(explicit); d != "" {
		return filepath.Abs(d)
	}
	if d := strings.TrimSpace(os.Getenv("MB_CONFIG_DIR")); d != "" {
		return filepath.Abs(d)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", codeError(ErrCodeInvalidInput, "cannot resolve home directory: %v", err)
	}
	base := "mb"
	if len(os.Args) > 0 {
		exe := strings.ToLower(filepath.Base(os.Args[0]))
		exe = strings.TrimSuffix(exe, ".exe")
		if exe == "mb-next" {
			base = "mb-next"
		}
	}
	return filepath.Join(home, ".config", base), nil
}

// ManifestPath returns the full path to presets.toml inside configDir.
func ManifestPath(configDir string) string {
	return filepath.Join(configDir, ManifestFilename)
}

// LogsDir returns the full path to logs/ inside configDir.
func LogsDir(configDir string) string {
	return filepath.Join(configDir, LogsDirname)
}

// LocksDir returns the full path to locks/ inside configDir.
func LocksDir(configDir string) string {
	return filepath.Join(configDir, LocksDirname)
}

// ValidateName checks that a preset name is safe for TOML table keys and lock filenames.
func ValidateName(name string) error {
	if !nameRe.MatchString(name) {
		return codeError(ErrCodeInvalidInput, "invalid preset name %q (allowed: [a-zA-Z0-9._-], 1-64 chars)", name)
	}
	return nil
}

// ValidateJobID checks that a job ID is safe and contains no path traversal.
func ValidateJobID(jobID string) error {
	if !jobIDRe.MatchString(jobID) || strings.Contains(jobID, "..") {
		return codeError(ErrCodeInvalidInput, "invalid job_id %q", jobID)
	}
	return nil
}

// FileSHA256 returns the lowercase hex SHA-256 digest of a file.
func FileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// LoadManifest reads presets.toml from configDir. A missing file returns an empty manifest.
func LoadManifest(configDir string) (*Manifest, error) {
	m := &Manifest{Presets: map[string]Preset{}}
	raw, err := os.ReadFile(ManifestPath(configDir))
	if err != nil {
		if os.IsNotExist(err) {
			return m, nil
		}
		return nil, err
	}
	parsed, err := parseTOMLManifest(string(raw))
	if err != nil {
		return nil, codeError(ErrCodeInvalidInput, "parse %s: %v", ManifestPath(configDir), err)
	}
	return parsed, nil
}

// SaveManifest atomically writes presets.toml inside configDir (mode 0600).
func SaveManifest(configDir string, m *Manifest) error {
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return err
	}
	data := formatTOMLManifest(m)
	tmp, err := os.CreateTemp(configDir, ".presets-*.toml.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(data); err != nil {
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, ManifestPath(configDir)); err != nil {
		return err
	}
	keep = true
	return nil
}

func formatTOMLManifest(m *Manifest) string {
	var names []string
	for k := range m.Presets {
		names = append(names, k)
	}
	sort.Strings(names)

	var b strings.Builder
	b.WriteString("# mb preset trust manifest (SHA-256 locked)\n")
	for _, k := range names {
		p := m.Presets[k]
		if p.Name == "" {
			p.Name = k
		}
		if p.TimeoutSec <= 0 {
			p.TimeoutSec = DefaultTimeoutSec
		}
		b.WriteString("\n[presets.")
		b.WriteString(k)
		b.WriteString("]\n")
		fmt.Fprintf(&b, "name = %s\n", strconv.Quote(p.Name))
		fmt.Fprintf(&b, "script = %s\n", strconv.Quote(p.Script))
		fmt.Fprintf(&b, "sha256 = %s\n", strconv.Quote(strings.ToLower(p.SHA256)))
		fmt.Fprintf(&b, "cwd = %s\n", strconv.Quote(p.Cwd))
		fmt.Fprintf(&b, "timeout_sec = %d\n", p.TimeoutSec)
		if p.ArgsRegex != "" {
			fmt.Fprintf(&b, "args_regex = %s\n", strconv.Quote(p.ArgsRegex))
		}
		fmt.Fprintf(&b, "enabled = %t\n", p.Enabled)
	}
	return b.String()
}

// parseTOMLManifest parses the strict subset of TOML used by presets.toml.
func parseTOMLManifest(content string) (*Manifest, error) {
	m := &Manifest{Presets: map[string]Preset{}}
	content = strings.TrimPrefix(content, "\uFEFF")

	var currentKey string
	var current Preset
	hasCurrent := false
	seenEnabled := false

	flush := func() error {
		if !hasCurrent {
			return nil
		}
		if current.Name == "" {
			current.Name = currentKey
		}
		if err := ValidateName(currentKey); err != nil {
			return err
		}
		if current.TimeoutSec <= 0 {
			current.TimeoutSec = DefaultTimeoutSec
		}
		if !seenEnabled {
			current.Enabled = true
		}
		m.Presets[currentKey] = current
		hasCurrent = false
		seenEnabled = false
		return nil
	}

	lines := strings.Split(content, "\n")
	for i, rawLine := range lines {
		lineNo := i + 1
		line := strings.TrimSpace(stripTOMLComment(rawLine))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if err := flush(); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
			sec := strings.TrimSpace(line[1 : len(line)-1])
			if !strings.HasPrefix(sec, "presets.") {
				return nil, fmt.Errorf("line %d: unsupported section [%s] (expected [presets.<name>])", lineNo, sec)
			}
			key := strings.Trim(strings.TrimPrefix(sec, "presets."), `"' `)
			if err := ValidateName(key); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
			currentKey = key
			current = Preset{Name: key, TimeoutSec: DefaultTimeoutSec, Enabled: true}
			hasCurrent = true
			seenEnabled = false
			continue
		}
		if !hasCurrent {
			return nil, fmt.Errorf("line %d: key-value outside [presets.<name>] section", lineNo)
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)

		switch k {
		case "name":
			s, err := parseTOMLString(v)
			if err != nil {
				return nil, fmt.Errorf("line %d name: %w", lineNo, err)
			}
			current.Name = s
		case "script":
			s, err := parseTOMLString(v)
			if err != nil {
				return nil, fmt.Errorf("line %d script: %w", lineNo, err)
			}
			current.Script = s
		case "sha256":
			s, err := parseTOMLString(v)
			if err != nil {
				return nil, fmt.Errorf("line %d sha256: %w", lineNo, err)
			}
			current.SHA256 = strings.ToLower(s)
		case "cwd":
			s, err := parseTOMLString(v)
			if err != nil {
				return nil, fmt.Errorf("line %d cwd: %w", lineNo, err)
			}
			current.Cwd = s
		case "args_regex":
			s, err := parseTOMLString(v)
			if err != nil {
				return nil, fmt.Errorf("line %d args_regex: %w", lineNo, err)
			}
			current.ArgsRegex = s
		case "timeout_sec":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > MaxTimeoutSec {
				return nil, fmt.Errorf("line %d timeout_sec: invalid value %q (must be 1..%d)", lineNo, v, MaxTimeoutSec)
			}
			current.TimeoutSec = n
		case "enabled":
			b, err := strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("line %d enabled: invalid bool %q", lineNo, v)
			}
			current.Enabled = b
			seenEnabled = true
		default:
			return nil, fmt.Errorf("line %d: unknown field %q", lineNo, k)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return m, nil
}

func parseTOMLString(v string) (string, error) {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return strconv.Unquote(v)
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		// TOML literal string (no escapes).
		return v[1 : len(v)-1], nil
	}
	return "", fmt.Errorf("expected quoted string, got %q", v)
}

func stripTOMLComment(line string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return line[:i]
		}
	}
	return line
}
