package worker

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func newTestWorker(t *testing.T, defaultCwd string, allowedRoots []string) *Worker {
	t.Helper()
	return &Worker{
		cfg: Config{
			NodeName:         "test-node",
			DefaultCwd:       defaultCwd,
			FileAllowedRoots: allowedRoots,
			ConfigPath:       filepath.Join(defaultCwd, "custom-worker.json"),
		},
	}
}

func mustMarshal(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(b); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestFilePutGetSingleChunkAndEmpty(t *testing.T) {
	tmp := t.TempDir()
	w := newTestWorker(t, tmp, nil)

	// 1. Gzipped text put + get
	content := []byte(strings.Repeat("hello mb put/get atomic transfer\n", 100))
	gz := gzipBytes(t, content)
	putResp := w.handleFilePut(mustMarshal(t, protocol.FilePutRequest{
		Path:        "sub/hello.txt",
		Encoding:    "gzip",
		DataB64:     base64.StdEncoding.EncodeToString(gz),
		TotalSize:   int64(len(content)),
		SHA256:      sha256Hex(content),
		Mkdir:       true,
		Mode:        "0644",
		TotalChunks: 1,
	}))
	if !putResp.OK || !putResp.Complete {
		t.Fatalf("put failed: %+v", putResp)
	}
	if putResp.Bytes != int64(len(content)) || putResp.SHA256 != sha256Hex(content) {
		t.Fatalf("unexpected put metadata: %+v", putResp)
	}

	getResp := w.handleFileGet(mustMarshal(t, protocol.FileGetRequest{
		Path: "sub/hello.txt",
	}))
	if !getResp.OK || getResp.TotalChunks != 1 || getResp.SHA256 != sha256Hex(content) {
		t.Fatalf("get failed: %+v", getResp)
	}
	rawChunk, err := base64.StdEncoding.DecodeString(getResp.DataB64)
	if err != nil {
		t.Fatalf("decode get b64: %v", err)
	}
	var decoded []byte
	if getResp.Encoding == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(rawChunk))
		if err != nil {
			t.Fatalf("gzip reader: %v", err)
		}
		var out bytes.Buffer
		if _, err := out.ReadFrom(zr); err != nil {
			t.Fatalf("gunzip: %v", err)
		}
		_ = zr.Close()
		decoded = out.Bytes()
	} else {
		decoded = rawChunk
	}
	if !bytes.Equal(decoded, content) {
		t.Fatalf("round-trip content mismatch")
	}

	// 2. Empty 0-byte file put + get
	emptyPut := w.handleFilePut(mustMarshal(t, protocol.FilePutRequest{
		Path:        "empty.txt",
		Encoding:    "raw",
		DataB64:     "",
		TotalSize:   0,
		SHA256:      sha256Hex(nil),
		TotalChunks: 1,
	}))
	if !emptyPut.OK || emptyPut.Bytes != 0 {
		t.Fatalf("empty put failed: %+v", emptyPut)
	}
	emptyGet := w.handleFileGet(mustMarshal(t, protocol.FileGetRequest{Path: "empty.txt"}))
	if !emptyGet.OK || emptyGet.TotalSize != 0 || emptyGet.TotalChunks != 1 {
		t.Fatalf("empty get failed: %+v", emptyGet)
	}
}

func TestFilePutGetMultiChunk(t *testing.T) {
	tmp := t.TempDir()
	w := newTestWorker(t, tmp, nil)

	// 512 KiB incompressible random payload -> 3 chunks at 192 KiB each
	rng := rand.New(rand.NewSource(42))
	data := make([]byte, 512*1024)
	_, _ = rng.Read(data)
	wantSHA := sha256Hex(data)

	totalChunks := (len(data) + FileChunkBytes - 1) / FileChunkBytes
	if totalChunks < 3 {
		t.Fatalf("expected >= 3 chunks, got %d", totalChunks)
	}

	for i := 0; i < totalChunks; i++ {
		start := i * FileChunkBytes
		end := start + FileChunkBytes
		if end > len(data) {
			end = len(data)
		}
		resp := w.handleFilePut(mustMarshal(t, protocol.FilePutRequest{
			Path:        "big.bin",
			TransferID:  "tx_multi_001",
			ChunkIndex:  i,
			TotalChunks: totalChunks,
			Encoding:    "raw",
			DataB64:     base64.StdEncoding.EncodeToString(data[start:end]),
			TotalSize:   int64(len(data)),
			SHA256:      wantSHA,
		}))
		if !resp.OK {
			t.Fatalf("chunk %d put failed: %+v", i, resp)
		}
		if i < totalChunks-1 && resp.Complete {
			t.Fatalf("chunk %d unexpectedly marked complete", i)
		}
		if i == totalChunks-1 && (!resp.Complete || resp.SHA256 != wantSHA || resp.Bytes != int64(len(data))) {
			t.Fatalf("final chunk mismatch: %+v", resp)
		}
	}

	// Reassemble via multi-chunk file_get
	var encodedBuf bytes.Buffer
	first := w.handleFileGet(mustMarshal(t, protocol.FileGetRequest{Path: "big.bin", ChunkIndex: 0}))
	if !first.OK || first.TotalChunks < 3 || first.SHA256 != wantSHA {
		t.Fatalf("get chunk 0 failed: %+v", first)
	}
	c0, _ := base64.StdEncoding.DecodeString(first.DataB64)
	encodedBuf.Write(c0)
	for i := 1; i < first.TotalChunks; i++ {
		ci := w.handleFileGet(mustMarshal(t, protocol.FileGetRequest{Path: "big.bin", ChunkIndex: i}))
		if !ci.OK || ci.SHA256 != wantSHA {
			t.Fatalf("get chunk %d failed: %+v", i, ci)
		}
		b, _ := base64.StdEncoding.DecodeString(ci.DataB64)
		encodedBuf.Write(b)
	}
	if !bytes.Equal(encodedBuf.Bytes(), data) {
		t.Fatalf("multi-chunk get reassembly mismatch")
	}
}

func TestFilePutAtomicPreservesExistingOnMismatch(t *testing.T) {
	tmp := t.TempDir()
	w := newTestWorker(t, tmp, nil)

	origPath := filepath.Join(tmp, "keep.txt")
	if err := os.WriteFile(origPath, []byte("original-good-content"), 0644); err != nil {
		t.Fatal(err)
	}

	resp := w.handleFilePut(mustMarshal(t, protocol.FilePutRequest{
		Path:        "keep.txt",
		Encoding:    "raw",
		DataB64:     base64.StdEncoding.EncodeToString([]byte("corrupted-content")),
		TotalSize:   17,
		SHA256:      "0000000000000000000000000000000000000000000000000000000000000000",
		TotalChunks: 1,
	}))
	if resp.OK {
		t.Fatalf("expected sha256 mismatch error, got OK")
	}
	got, err := os.ReadFile(origPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original-good-content" {
		t.Fatalf("existing file was modified on failed put: %q", string(got))
	}
}

func TestFilePutMkdirRequiredWhenMissing(t *testing.T) {
	tmp := t.TempDir()
	w := newTestWorker(t, tmp, nil)

	resp := w.handleFilePut(mustMarshal(t, protocol.FilePutRequest{
		Path:        "missing_dir/file.txt",
		Encoding:    "raw",
		DataB64:     base64.StdEncoding.EncodeToString([]byte("hi")),
		TotalChunks: 1,
		Mkdir:       false,
	}))
	if resp.OK || !strings.Contains(resp.Error, "does not exist") {
		t.Fatalf("expected missing parent error, got: %+v", resp)
	}
}

func TestFileSecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	allowed := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(allowed, 0755); err != nil {
		t.Fatal(err)
	}
	w := newTestWorker(t, allowed, []string{allowed})

	blockedCases := []string{
		filepath.Join(allowed, ".secrets", "mailbox.env"),
		filepath.Join(allowed, ".ssh", "id_ed25519"),
		filepath.Join(allowed, ".config", "gh", "hosts.yml"),
		filepath.Join(allowed, "mb-worker.json"),
		filepath.Join(allowed, "..", "outside.txt"),
	}
	for _, p := range blockedCases {
		resp := w.handleFilePut(mustMarshal(t, protocol.FilePutRequest{
			Path:        p,
			Encoding:    "raw",
			DataB64:     base64.StdEncoding.EncodeToString([]byte("x")),
			Mkdir:       true,
			TotalChunks: 1,
		}))
		if resp.OK {
			t.Fatalf("expected path %q to be blocked, but succeeded", p)
		}
	}

	// Symlink escape test (Unix)
	if runtime.GOOS != "windows" {
		secretDir := filepath.Join(tmp, ".secrets")
		if err := os.MkdirAll(secretDir, 0700); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(allowed, "innocent-link")
		if err := os.Symlink(secretDir, linkPath); err != nil {
			t.Fatal(err)
		}
		resp := w.handleFilePut(mustMarshal(t, protocol.FilePutRequest{
			Path:        filepath.Join(linkPath, "leak.txt"),
			Encoding:    "raw",
			DataB64:     base64.StdEncoding.EncodeToString([]byte("x")),
			TotalChunks: 1,
		}))
		if resp.OK {
			t.Fatalf("expected symlink escape into .secrets to be blocked")
		}
	}

	// Oversize rejection
	over := w.handleFilePut(mustMarshal(t, protocol.FilePutRequest{
		Path:        "too-big.bin",
		Encoding:    "raw",
		DataB64:     "",
		TotalSize:   MaxFileTransferBytes + 1,
		TotalChunks: 1,
	}))
	if over.OK {
		t.Fatalf("expected oversize file to be rejected")
	}
}
