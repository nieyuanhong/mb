package protocol

import "encoding/json"

// Envelope is the ONLY structure visible to the blind relay (sjc).
// Relay sees only the target queue name (To), expiration TTL, and opaque AEAD ciphertext (Box).
// To is bound as AEAD AAD so a compromised relay cannot redirect an envelope to another queue.
type Envelope struct {
	To  string `json:"to"`
	TTL int    `json:"ttl"` // seconds before relay drops unclaimed message (clamped 5..3600)
	Box string `json:"box"` // base64(version[1] || nonce[12] || aes256gcm(plaintext, aad=to))
}

// Message is the decrypted inner payload inside Envelope.Box.
type Message struct {
	ID       string          `json:"id"`                  // unique message ID for replay protection
	TS       int64           `json:"ts"`                  // unix timestamp (seconds) when created
	Exp      int64           `json:"exp"`                 // unix timestamp (seconds) when message expires
	From     string          `json:"from"`                // logical sender ID (e.g. "cli-work", "gemini-task")
	ReplyTo  string          `json:"reply_to,omitempty"`  // ephemeral reply queue name
	ReplyKey string          `json:"reply_key,omitempty"` // base64 32-byte one-time AEAD key for reply
	Kind     string          `json:"kind"`                // "ping", "exec", "batch", "http_local", "file_put", "file_get", "upgrade", "reply"
	Body     json.RawMessage `json:"body,omitempty"`
}

// ExecRequest is the body for Kind == "exec".
type ExecRequest struct {
	Cmd     string `json:"cmd"`
	Shell   string `json:"shell,omitempty"` // git-bash, powershell, wsl, bash
	Cwd     string `json:"cwd,omitempty"`
	Timeout int    `json:"timeout,omitempty"` // seconds (5..600)
	Weight  string `json:"weight,omitempty"`  // "light", "normal" (default), or "heavy"
}

// ExecResponse is the body for Kind == "reply" to an exec request.
type ExecResponse struct {
	OK         bool   `json:"ok"`
	Node       string `json:"node"`
	Shell      string `json:"shell,omitempty"`
	Cwd        string `json:"cwd,omitempty"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// BatchStep is a single command step inside a BatchRequest.
type BatchStep struct {
	Name     string `json:"name,omitempty"`
	Cmd      string `json:"cmd"`
	Shell    string `json:"shell,omitempty"`     // overrides BatchRequest.Shell if non-empty
	Cwd      string `json:"cwd,omitempty"`       // overrides BatchRequest.Cwd if non-empty
	Timeout  int    `json:"timeout,omitempty"`   // per-step timeout seconds (5..600)
	MaxBytes int    `json:"max_bytes,omitempty"` // per-step output cap in bytes (default 16384, max 65536)
}

// BatchRequest is the body for Kind == "batch".
type BatchRequest struct {
	Steps       []BatchStep `json:"steps"`
	Shell       string      `json:"shell,omitempty"`         // default shell for steps
	Cwd         string      `json:"cwd,omitempty"`           // default cwd for steps
	StopOnError bool        `json:"stop_on_error,omitempty"` // abort remaining steps on first failure
	Timeout     int         `json:"timeout,omitempty"`       // overall batch timeout seconds (10..600)
	MaxBytes    int         `json:"max_bytes,omitempty"`     // default per-step output cap in bytes
	Weight      string      `json:"weight,omitempty"`        // "light", "normal" (default), or "heavy"
}

// BatchStepResult is the per-step execution outcome inside BatchResponse.
type BatchStepResult struct {
	Index      int    `json:"index"`
	Name       string `json:"name,omitempty"`
	Shell      string `json:"shell,omitempty"`
	Cwd        string `json:"cwd,omitempty"`
	OK         bool   `json:"ok"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// BatchResponse is the body for Kind == "reply" to a batch request.
type BatchResponse struct {
	OK           bool              `json:"ok"`
	Node         string            `json:"node"`
	StoppedEarly bool              `json:"stopped_early,omitempty"`
	Results      []BatchStepResult `json:"results"`
	Error        string            `json:"error,omitempty"`
	DurationMs   int64             `json:"duration_ms"`
}

// PingResponse is the body for Kind == "reply" to a ping request.
type PingResponse struct {
	OK              bool     `json:"ok"`
	Node            string   `json:"node"`
	Version         string   `json:"version,omitempty"`
	Hostname        string   `json:"hostname"`
	OS              string   `json:"os"`
	Arch            string   `json:"arch"`
	DefaultShell    string   `json:"default_shell"`
	AvailableShells []string `json:"available_shells"`
	DefaultCwd      string   `json:"default_cwd"`
	Queues          []string `json:"queues"`
	UptimeSec          int64    `json:"uptime_sec"`
	Concurrency        int      `json:"concurrency,omitempty"`
	ActiveTasks        int      `json:"active_tasks,omitempty"`
	EnableTestConsumer bool     `json:"enable_test_consumer,omitempty"`
	MemUsedPct         float64  `json:"mem_used_pct,omitempty"`
	MemAvailMB         int64    `json:"mem_avail_mb,omitempty"`
	Load1              float64  `json:"load_1,omitempty"`
	PidsCurrent        int64    `json:"pids_current,omitempty"`
	PidsMax            int64    `json:"pids_max,omitempty"`
	PidsUsedPct        float64  `json:"pids_used_pct,omitempty"`
}

// HTTPLocalRequest is the body for Kind == "http_local" (whitelisted local services like app-api/metrics).
type HTTPLocalRequest struct {
	Service string            `json:"service"` // must match worker's local_http_allowlist key
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Timeout int               `json:"timeout,omitempty"`
}

// HTTPLocalResponse is the body for Kind == "reply" to an http_local request.
type HTTPLocalResponse struct {
	OK         bool   `json:"ok"`
	Node       string `json:"node"`
	StatusCode int    `json:"status_code"`
	Body       string `json:"body,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// UpgradeRequest is the body for Kind == "upgrade" to self-update a remote worker (and optionally its companion mb CLI).
type UpgradeRequest struct {
	Repo       string `json:"repo,omitempty"`        // default nieyuanhong/mb
	Tag        string `json:"tag,omitempty"`         // "" or "latest" or explicit release tag
	Force      bool   `json:"force,omitempty"`       // force upgrade even if already on target tag
	DryRun     bool   `json:"dry_run,omitempty"`     // check release metadata only
	IncludeCLI bool   `json:"include_cli,omitempty"` // also update companion mb CLI if writable
}

// UpgradeResponse is the body for Kind == "reply" to an upgrade request.
type UpgradeResponse struct {
	OK          bool   `json:"ok"`
	Node        string `json:"node"`
	Updated     bool   `json:"updated"`
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	CLIStatus   string `json:"cli_status,omitempty"`
	Restarting  bool   `json:"restarting"`
	Message     string `json:"message,omitempty"`
	Error       string `json:"error,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
}

// FilePutRequest is the body for Kind == "file_put" (atomic, chunked, E2EE file upload).
type FilePutRequest struct {
	Path        string `json:"path"`                   // target remote path (relative to cwd/default_cwd or absolute)
	Cwd         string `json:"cwd,omitempty"`          // optional base directory for relative path
	TransferID  string `json:"transfer_id,omitempty"`  // required when TotalChunks > 1
	ChunkIndex  int    `json:"chunk_index,omitempty"`  // 0-based chunk index
	TotalChunks int    `json:"total_chunks,omitempty"` // default 1
	Encoding    string `json:"encoding,omitempty"`     // "raw" or "gzip" (applied to full stream before chunking)
	DataB64     string `json:"data_b64"`               // base64 of this chunk
	TotalSize   int64  `json:"total_size,omitempty"`   // expected uncompressed byte size
	SHA256      string `json:"sha256,omitempty"`       // expected lowercase hex SHA-256 of uncompressed content
	Mkdir       bool   `json:"mkdir,omitempty"`        // create missing parent directories
	Mode        string `json:"mode,omitempty"`         // optional octal file mode (e.g. "0644", "0755")
}

// FilePutResponse is the body for Kind == "reply" to a file_put request.
type FilePutResponse struct {
	OK          bool   `json:"ok"`
	Node        string `json:"node"`
	Path        string `json:"path,omitempty"`
	Bytes       int64  `json:"bytes,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	ChunkIndex  int    `json:"chunk_index,omitempty"`
	TotalChunks int    `json:"total_chunks,omitempty"`
	Complete    bool   `json:"complete,omitempty"`
	Error       string `json:"error,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
}

// FileGetRequest is the body for Kind == "file_get" (stateless, chunked, E2EE file download).
type FileGetRequest struct {
	Path       string `json:"path"`                  // remote path (relative to cwd/default_cwd or absolute)
	Cwd        string `json:"cwd,omitempty"`         // optional base directory for relative path
	ChunkIndex int    `json:"chunk_index,omitempty"` // 0-based chunk index
}

// FileGetResponse is the body for Kind == "reply" to a file_get request.
type FileGetResponse struct {
	OK          bool   `json:"ok"`
	Node        string `json:"node"`
	Path        string `json:"path,omitempty"`
	TotalSize   int64  `json:"total_size,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Encoding    string `json:"encoding,omitempty"` // "raw" or "gzip"
	ChunkIndex  int    `json:"chunk_index,omitempty"`
	TotalChunks int    `json:"total_chunks,omitempty"`
	DataB64     string `json:"data_b64,omitempty"`
	Error       string `json:"error,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
}

// QueueStatus is returned by relay GET /v1/status (metadata only, never message contents).
type QueueStatus struct {
	Queue        string `json:"queue"`
	Online       bool   `json:"online"`
	LastSeenUnix int64  `json:"last_seen_unix"`
	Pending      int    `json:"pending"`
}

// TestRunRequest is the body for Kind == "test_run" (decoupled test consumer channel).
type TestRunRequest struct {
	JobID      string   `json:"job_id"`
	Filename   string   `json:"filename"`
	ContentB64 string   `json:"content_b64"`
	SHA256     string   `json:"sha256"`
	Args       []string `json:"args,omitempty"`
	Timeout    int      `json:"timeout,omitempty"` // seconds (1..120, default 60)
	Weight     string   `json:"weight,omitempty"`  // "light", "normal" (default), or "heavy"
}

// TestRunResponse is the body for Kind == "reply" to a test_run request (also persisted as a report).
type TestRunResponse struct {
	OK         bool   `json:"ok"`
	JobID      string `json:"job_id"`
	Node       string `json:"node"`
	Route      string `json:"route,omitempty"`
	Filename   string `json:"filename,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Status     string `json:"status"` // "ok", "failed", "rejected", "cancelled", "timeout", "busy"
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	StartedAt  int64  `json:"started_at,omitempty"`
	FinishedAt int64  `json:"finished_at,omitempty"`
}

// TestStatusRequest is the body for Kind == "test_status" (fast-lane control query).
type TestStatusRequest struct {
	JobID      string `json:"job_id,omitempty"` // optional filter; empty returns active + recent jobs
	IncludeLog bool   `json:"include_log,omitempty"`
	LogOffset  int    `json:"log_offset,omitempty"`
}

// TestJobSummary describes an active or recently completed test consumer job on a worker.
type TestJobSummary struct {
	JobID      string `json:"job_id"`
	Filename   string `json:"filename,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Status     string `json:"status"` // "running", "ok", "failed", "cancelled", "timeout", "rejected"
	ExitCode   int    `json:"exit_code"`
	StartedAt  int64  `json:"started_at,omitempty"`
	FinishedAt int64  `json:"finished_at,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
	Error      string `json:"error,omitempty"`
	LogChunk   string `json:"log_chunk,omitempty"`
	LogOffset  int    `json:"log_offset,omitempty"`
	LogTotal   int    `json:"log_total,omitempty"`
}

// TestStatusResponse is the body for Kind == "reply" to a test_status request.
type TestStatusResponse struct {
	OK                 bool             `json:"ok"`
	Node               string           `json:"node"`
	EnableTestConsumer bool             `json:"enable_test_consumer"`
	Jobs               []TestJobSummary `json:"jobs,omitempty"`
	Error              string           `json:"error,omitempty"`
}

// TestCancelRequest is the body for Kind == "test_cancel" (fast-lane interrupt).
type TestCancelRequest struct {
	JobID string `json:"job_id"`
}

// TestCancelResponse is the body for Kind == "reply" to a test_cancel request.
type TestCancelResponse struct {
	OK        bool   `json:"ok"`
	Node      string `json:"node"`
	JobID     string `json:"job_id"`
	Cancelled bool   `json:"cancelled"`
	Message   string `json:"message,omitempty"`
	Error     string `json:"error,omitempty"`
}

// GuardRequest is the body for Kind == "guard" (zero-fork in-process rescue control plane).
type GuardRequest struct {
	Action string `json:"action"`            // "status" (default), "kill", "release_ballast", "reset"
	PID    int    `json:"pid,omitempty"`     // target PID (or PGID when PGID=true) for action=="kill"
	PGID   bool   `json:"pgid,omitempty"`    // kill process group (-pid)
	Signal string `json:"signal,omitempty"`  // "TERM" (default) or "KILL"
	DryRun bool   `json:"dry_run,omitempty"` // for action=="reset": check gates without signaling PID 1
	Match  string `json:"match,omitempty"`   // optional substring filter for action=="purge"
}

// GuardProcInfo summarizes a live process discovered via zero-fork /proc scan.
type GuardProcInfo struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	State   string `json:"state"`
	Threads int    `json:"threads"`
	Comm    string `json:"comm"`
}

// GuardResponse is the body for Kind == "reply" to a guard request.
type GuardResponse struct {
	OK             bool            `json:"ok"`
	Node           string          `json:"node"`
	OS             string          `json:"os"`
	Action         string          `json:"action"`
	PidsValid      bool            `json:"pids_valid,omitempty"`
	PidsCurrent    int64           `json:"pids_current,omitempty"`
	PidsMax        int64           `json:"pids_max,omitempty"`
	PidsUsedPct    float64         `json:"pids_used_pct,omitempty"`
	ZombiesTotal   int             `json:"zombies_total,omitempty"`
	ZombiePPID1    int             `json:"zombie_ppid1,omitempty"`
	PID1Comm       string          `json:"pid1_comm,omitempty"`
	PID1SigtermOK  bool            `json:"pid1_sigterm_ok,omitempty"`
	PID1TargetSafe bool            `json:"pid1_target_safe,omitempty"`
	ShellSockPath  string          `json:"shell_sock_path,omitempty"`
	ShellSockOK    *bool           `json:"shell_sock_ok,omitempty"`
	BallastCount   int             `json:"ballast_count,omitempty"`
	TopProcs       []GuardProcInfo `json:"top_procs,omitempty"`
	Triggered      bool            `json:"triggered,omitempty"`
	Message        string          `json:"message,omitempty"`
	Error          string          `json:"error,omitempty"`
	DurationMs     int64           `json:"duration_ms"`
}
