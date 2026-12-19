package worker

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	// MaxFileTransferBytes is the maximum uncompressed file size for file_put / file_get (4 MiB).
	MaxFileTransferBytes = 4 * 1024 * 1024
	// FileChunkBytes is the per-message encoded payload chunk size (192 KiB).
	// Base64 expansion + JSON + AEAD stays well below the 512 KiB relay MaxBodyBytes.
	FileChunkBytes = 192 * 1024
	// maxStagedPuts limits concurrent multi-chunk upload sessions per worker.
	maxStagedPuts = 16
	// stagedPutTTL expires incomplete multi-chunk uploads after 5 minutes.
	stagedPutTTL = 5 * time.Minute
)

type stagedPut struct {
	targetPath  string
	encoding    string
	totalChunks int
	nextChunk   int
	tempPath    string
	writtenEnc  int64
	updatedAt   time.Time
}

var deniedPathSegments = []string{
	".secrets",
	".ssh",
	".gnupg",
	".aws",
}

var deniedFileNames = []string{
	"mb-worker.json",
	"mb-client.json",
	"mailbox.env",
}

func isValidTransferID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func normalizeForPolicy(p string) string {
	clean := filepath.ToSlash(filepath.Clean(p))
	return strings.ToLower(clean)
}

func isDeniedPath(candidate string, configPath string) string {
	norm := normalizeForPolicy(candidate)
	if configPath != "" && norm == normalizeForPolicy(configPath) {
		return "access to worker config file is denied"
	}

	// Check /.config/gh anywhere in path
	if strings.Contains(norm, "/.config/gh/") || strings.HasSuffix(norm, "/.config/gh") {
		return "access to .config/gh is denied"
	}

	parts := strings.Split(norm, "/")
	for _, seg := range parts {
		for _, denied := range deniedPathSegments {
			if seg == denied {
				return fmt.Sprintf("access to %s is denied", denied)
			}
		}
	}

	base := strings.ToLower(filepath.Base(candidate))
	for _, denied := range deniedFileNames {
		if base == denied {
			return fmt.Sprintf("access to %s is denied", denied)
		}
	}
	return ""
}

func isWithinRoot(target, root string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	slash := filepath.ToSlash(rel)
	return slash != ".." && !strings.HasPrefix(slash, "../")
}

// resolveNearestRealPath resolves symlinks on the deepest existing ancestor of p
// and appends the remaining non-existent path components.
func resolveNearestRealPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	cur := abs
	var tail []string
	for {
		realPath, err := filepath.EvalSymlinks(cur)
		if err == nil {
			res := realPath
			for i := len(tail) - 1; i >= 0; i-- {
				res = filepath.Join(res, tail[i])
			}
			return filepath.Clean(res), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func (w *Worker) resolveAndValidateFilePath(rawPath, reqCwd string) (string, error) {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return "", fmt.Errorf("path is required")
	}
	if strings.ContainsRune(rawPath, 0) {
		return "", fmt.Errorf("invalid null byte in path")
	}

	var combined string
	if filepath.IsAbs(rawPath) {
		combined = rawPath
	} else {
		base := strings.TrimSpace(reqCwd)
		if base == "" {
			base = strings.TrimSpace(w.cfg.DefaultCwd)
		}
		if base == "" {
			wd, err := os.Getwd()
			if err != nil {
				return "", fmt.Errorf("resolve working directory: %w", err)
			}
			base = wd
		}
		combined = filepath.Join(base, rawPath)
	}

	absPath, err := filepath.Abs(combined)
	if err != nil {
		return "", fmt.Errorf("resolve absolute path: %w", err)
	}
	if reason := isDeniedPath(absPath, w.cfg.ConfigPath); reason != "" {
		return "", fmt.Errorf("path blocked by security policy: %s", reason)
	}

	realPath, err := resolveNearestRealPath(absPath)
	if err != nil {
		return "", fmt.Errorf("resolve real path: %w", err)
	}
	if reason := isDeniedPath(realPath, w.cfg.ConfigPath); reason != "" {
		return "", fmt.Errorf("resolved path blocked by security policy: %s", reason)
	}

	if len(w.cfg.FileAllowedRoots) > 0 {
		allowed := false
		for _, r := range w.cfg.FileAllowedRoots {
			r = strings.TrimSpace(r)
			if r == "" {
				continue
			}
			realRoot, err := resolveNearestRealPath(r)
			if err != nil {
				continue
			}
			if runtime.GOOS == "windows" {
				if isWithinRoot(strings.ToLower(realPath), strings.ToLower(realRoot)) {
					allowed = true
					break
				}
			} else if isWithinRoot(realPath, realRoot) {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", fmt.Errorf("path %q is outside configured file_allowed_roots", realPath)
		}
	}

	return realPath, nil
}

func parseFileMode(modeStr string, targetPath string) (os.FileMode, error) {
	modeStr = strings.TrimSpace(modeStr)
	if modeStr != "" {
		v, err := strconv.ParseUint(modeStr, 8, 32)
		if err != nil || v == 0 || v > 0777 {
			return 0, fmt.Errorf("invalid octal mode %q (expected e.g. 0644 or 0755)", modeStr)
		}
		return os.FileMode(v), nil
	}
	if info, err := os.Stat(targetPath); err == nil {
		return info.Mode().Perm(), nil
	}
	return 0644, nil
}

func (w *Worker) cleanupStalePutsLocked(now time.Time) {
	for id, st := range w.stagedPuts {
		if now.Sub(st.updatedAt) > stagedPutTTL {
			_ = os.Remove(st.tempPath)
			delete(w.stagedPuts, id)
		}
	}
}

func decodeAndWriteAtomic(encReader io.Reader, encoding, targetPath, expectedSHA string, mode os.FileMode) (int64, string, error) {
	var src io.Reader = encReader
	var gz *gzip.Reader
	if encoding == "gzip" {
		var err error
		gz, err = gzip.NewReader(encReader)
		if err != nil {
			return 0, "", fmt.Errorf("invalid gzip stream: %w", err)
		}
		defer gz.Close()
		src = gz
	} else if encoding != "" && encoding != "raw" {
		return 0, "", fmt.Errorf("unsupported encoding %q", encoding)
	}

	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".mb-put-*.tmp")
	if err != nil {
		return 0, "", fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(src, MaxFileTransferBytes+1)
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if err != nil {
		return 0, "", fmt.Errorf("write temp file: %w", err)
	}
	if written > MaxFileTransferBytes {
		return 0, "", fmt.Errorf("uncompressed file exceeds max size (%d bytes)", MaxFileTransferBytes)
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			return 0, "", fmt.Errorf("finalize gzip stream: %w", err)
		}
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && !strings.EqualFold(expectedSHA, actualSHA) {
		return 0, "", fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedSHA, actualSHA)
	}

	if runtime.GOOS != "windows" {
		if err := tmpFile.Chmod(mode); err != nil {
			return 0, "", fmt.Errorf("chmod temp file: %w", err)
		}
	}
	if err := tmpFile.Sync(); err != nil {
		return 0, "", fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return 0, "", fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return 0, "", fmt.Errorf("atomic rename to %s: %w", targetPath, err)
	}
	keepTmp = true
	return written, actualSHA, nil
}

func (w *Worker) handleFilePut(raw json.RawMessage) protocol.FilePutResponse {
	start := time.Now()
	var req protocol.FilePutRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "invalid file_put request: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}

	targetPath, err := w.resolveAndValidateFilePath(req.Path, req.Cwd)
	if err != nil {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}

	if req.TotalSize < 0 || req.TotalSize > MaxFileTransferBytes {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: fmt.Sprintf("total_size %d exceeds limit %d bytes", req.TotalSize, MaxFileTransferBytes), DurationMs: time.Since(start).Milliseconds()}
	}

	totalChunks := req.TotalChunks
	if totalChunks <= 0 {
		totalChunks = 1
	}
	if req.ChunkIndex < 0 || req.ChunkIndex >= totalChunks {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: fmt.Sprintf("invalid chunk_index %d for total_chunks %d", req.ChunkIndex, totalChunks), DurationMs: time.Since(start).Milliseconds()}
	}

	chunkBytes, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "invalid base64 data_b64: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}
	if len(chunkBytes) > FileChunkBytes+4096 {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: fmt.Sprintf("chunk size %d exceeds limit %d", len(chunkBytes), FileChunkBytes), DurationMs: time.Since(start).Milliseconds()}
	}

	enc := strings.ToLower(strings.TrimSpace(req.Encoding))
	if enc == "" {
		enc = "raw"
	}

	// Ensure target parent directory exists when creating/finalizing
	if req.ChunkIndex == 0 || req.ChunkIndex == totalChunks-1 {
		parentDir := filepath.Dir(targetPath)
		if req.Mkdir {
			if err := os.MkdirAll(parentDir, 0755); err != nil {
				return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "mkdir parent: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
			}
		} else if info, err := os.Stat(parentDir); err != nil || !info.IsDir() {
			return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: fmt.Sprintf("parent directory %q does not exist (pass -mkdir to create)", parentDir), DurationMs: time.Since(start).Milliseconds()}
		}
	}

	mode, err := parseFileMode(req.Mode, targetPath)
	if err != nil {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}

	// Single-chunk fast path (most files)
	if totalChunks == 1 {
		written, actualSHA, err := decodeAndWriteAtomic(bytes.NewReader(chunkBytes), enc, targetPath, req.SHA256, mode)
		if err != nil {
			return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: err.Error(), DurationMs: time.Since(start).Milliseconds()}
		}
		return protocol.FilePutResponse{
			OK:          true,
			Node:        w.cfg.NodeName,
			Path:        targetPath,
			Bytes:       written,
			SHA256:      actualSHA,
			ChunkIndex:  0,
			TotalChunks: 1,
			Complete:    true,
			DurationMs:  time.Since(start).Milliseconds(),
		}
	}

	// Multi-chunk staged path
	if !isValidTransferID(req.TransferID) {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "valid transfer_id is required when total_chunks > 1", DurationMs: time.Since(start).Milliseconds()}
	}

	w.putMu.Lock()
	if w.stagedPuts == nil {
		w.stagedPuts = make(map[string]*stagedPut)
	}
	w.cleanupStalePutsLocked(time.Now())

	st, exists := w.stagedPuts[req.TransferID]
	if req.ChunkIndex == 0 {
		if exists {
			_ = os.Remove(st.tempPath)
			delete(w.stagedPuts, req.TransferID)
		}
		if len(w.stagedPuts) >= maxStagedPuts {
			w.putMu.Unlock()
			return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "too many concurrent staged uploads; try again later", DurationMs: time.Since(start).Milliseconds()}
		}
		stageFile, err := os.CreateTemp("", "mb-stage-"+req.TransferID+"-*.part")
		if err != nil {
			w.putMu.Unlock()
			return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "create stage file: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
		}
		stagePath := stageFile.Name()
		if _, err := stageFile.Write(chunkBytes); err != nil {
			_ = stageFile.Close()
			_ = os.Remove(stagePath)
			w.putMu.Unlock()
			return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "write stage chunk 0: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
		}
		_ = stageFile.Close()
		w.stagedPuts[req.TransferID] = &stagedPut{
			targetPath:  targetPath,
			encoding:    enc,
			totalChunks: totalChunks,
			nextChunk:   1,
			tempPath:    stagePath,
			writtenEnc:  int64(len(chunkBytes)),
			updatedAt:   time.Now(),
		}
		w.putMu.Unlock()
		return protocol.FilePutResponse{
			OK:          true,
			Node:        w.cfg.NodeName,
			Path:        targetPath,
			ChunkIndex:  0,
			TotalChunks: totalChunks,
			Complete:    false,
			DurationMs:  time.Since(start).Milliseconds(),
		}
	}

	if !exists {
		w.putMu.Unlock()
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: fmt.Sprintf("unknown or expired transfer_id %q", req.TransferID), DurationMs: time.Since(start).Milliseconds()}
	}
	if st.targetPath != targetPath || st.totalChunks != totalChunks || st.nextChunk != req.ChunkIndex {
		_ = os.Remove(st.tempPath)
		delete(w.stagedPuts, req.TransferID)
		w.putMu.Unlock()
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: fmt.Sprintf("chunk sequence mismatch (expected chunk %d, got %d)", st.nextChunk, req.ChunkIndex), DurationMs: time.Since(start).Milliseconds()}
	}
	if st.writtenEnc+int64(len(chunkBytes)) > MaxFileTransferBytes+64*1024 {
		_ = os.Remove(st.tempPath)
		delete(w.stagedPuts, req.TransferID)
		w.putMu.Unlock()
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: fmt.Sprintf("staged upload exceeds max size (%d bytes)", MaxFileTransferBytes), DurationMs: time.Since(start).Milliseconds()}
	}

	f, err := os.OpenFile(st.tempPath, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		_ = os.Remove(st.tempPath)
		delete(w.stagedPuts, req.TransferID)
		w.putMu.Unlock()
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "open stage file: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}
	if _, err := f.Write(chunkBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(st.tempPath)
		delete(w.stagedPuts, req.TransferID)
		w.putMu.Unlock()
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Error: "append stage chunk: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}
	_ = f.Close()
	st.writtenEnc += int64(len(chunkBytes))
	st.nextChunk++
	st.updatedAt = time.Now()

	if st.nextChunk < st.totalChunks {
		w.putMu.Unlock()
		return protocol.FilePutResponse{
			OK:          true,
			Node:        w.cfg.NodeName,
			Path:        targetPath,
			ChunkIndex:  req.ChunkIndex,
			TotalChunks: totalChunks,
			Complete:    false,
			DurationMs:  time.Since(start).Milliseconds(),
		}
	}

	// Final chunk received: remove from map, decode & atomically rename
	stagePath := st.tempPath
	stageEnc := st.encoding
	delete(w.stagedPuts, req.TransferID)
	w.putMu.Unlock()
	defer os.Remove(stagePath)

	sf, err := os.Open(stagePath)
	if err != nil {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: "reopen stage file: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}
	defer sf.Close()

	written, actualSHA, err := decodeAndWriteAtomic(sf, stageEnc, targetPath, req.SHA256, mode)
	if err != nil {
		return protocol.FilePutResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}

	return protocol.FilePutResponse{
		OK:          true,
		Node:        w.cfg.NodeName,
		Path:        targetPath,
		Bytes:       written,
		SHA256:      actualSHA,
		ChunkIndex:  req.ChunkIndex,
		TotalChunks: totalChunks,
		Complete:    true,
		DurationMs:  time.Since(start).Milliseconds(),
	}
}

func (w *Worker) handleFileGet(raw json.RawMessage) protocol.FileGetResponse {
	start := time.Now()
	var req protocol.FileGetRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Error: "invalid file_get request: " + err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}
	if req.ChunkIndex < 0 {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Error: "chunk_index must be >= 0", DurationMs: time.Since(start).Milliseconds()}
	}

	targetPath, err := w.resolveAndValidateFilePath(req.Path, req.Cwd)
	if err != nil {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Error: err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}

	info, err := os.Stat(targetPath)
	if err != nil {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}
	if info.IsDir() {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: "target path is a directory, not a regular file", DurationMs: time.Since(start).Milliseconds()}
	}
	if info.Size() > MaxFileTransferBytes {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: fmt.Sprintf("file size %d exceeds max transfer limit %d bytes", info.Size(), MaxFileTransferBytes), DurationMs: time.Since(start).Milliseconds()}
	}

	data, err := os.ReadFile(targetPath)
	if err != nil {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: err.Error(), DurationMs: time.Since(start).Milliseconds()}
	}
	if len(data) > MaxFileTransferBytes {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: fmt.Sprintf("file size %d exceeds max transfer limit %d bytes", len(data), MaxFileTransferBytes), DurationMs: time.Since(start).Milliseconds()}
	}

	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])

	encoded := data
	encoding := "raw"
	if len(data) > 0 {
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write(data); err == nil && gz.Close() == nil && gzBuf.Len() < len(data) {
			encoded = gzBuf.Bytes()
			encoding = "gzip"
		}
	}

	totalChunks := 1
	if len(encoded) > 0 {
		totalChunks = (len(encoded) + FileChunkBytes - 1) / FileChunkBytes
	}
	if req.ChunkIndex >= totalChunks {
		return protocol.FileGetResponse{OK: false, Node: w.cfg.NodeName, Path: targetPath, Error: fmt.Sprintf("chunk_index %d out of range (total_chunks=%d)", req.ChunkIndex, totalChunks), DurationMs: time.Since(start).Milliseconds()}
	}

	startOff := req.ChunkIndex * FileChunkBytes
	endOff := startOff + FileChunkBytes
	if endOff > len(encoded) {
		endOff = len(encoded)
	}
	var chunk []byte
	if startOff < len(encoded) {
		chunk = encoded[startOff:endOff]
	}

	return protocol.FileGetResponse{
		OK:          true,
		Node:        w.cfg.NodeName,
		Path:        targetPath,
		TotalSize:   int64(len(data)),
		SHA256:      shaHex,
		Mode:        fmt.Sprintf("%04o", info.Mode().Perm()),
		Encoding:    encoding,
		ChunkIndex:  req.ChunkIndex,
		TotalChunks: totalChunks,
		DataB64:     base64.StdEncoding.EncodeToString(chunk),
		DurationMs:  time.Since(start).Milliseconds(),
	}
}
