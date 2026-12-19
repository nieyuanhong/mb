package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nieyuanhong/mb/internal/crypto"
	"github.com/nieyuanhong/mb/internal/protocol"
	"github.com/nieyuanhong/mb/internal/worker"
)

func cmdPut(args []string) {
	fs := flag.NewFlagSet("put", flag.ExitOnError)
	to := fs.String("to", "home", "Target node queue (e.g. home, work, ii)")
	cwd := fs.String("cwd", "", "Optional remote base directory for relative remote path")
	mkdir := fs.Bool("mkdir", false, "Create missing remote parent directories")
	mode := fs.String("mode", "", "Optional octal file mode on Unix (e.g. 0644, 0755)")
	timeoutSec := fs.Int("timeout", 60, "Per-chunk timeout seconds")
	ttlSec := fs.Int("ttl", 120, "Queue message TTL seconds")
	asJSON := fs.Bool("json", false, "Print raw JSON response")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	if fs.NArg() != 2 {
		fatal(fmt.Errorf("usage: mb put -to <queue> [-cwd <dir>] [-mkdir] [-mode 0644] <local-path|-> <remote-path>"))
	}
	localPath := fs.Arg(0)
	remotePath := fs.Arg(1)

	var raw []byte
	var err error
	if localPath == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, worker.MaxFileTransferBytes+1))
		if err != nil {
			fatal(fmt.Errorf("read stdin: %w", err))
		}
	} else {
		info, statErr := os.Stat(localPath)
		if statErr != nil {
			fatal(statErr)
		}
		if info.IsDir() {
			fatal(fmt.Errorf("local path %q is a directory", localPath))
		}
		if info.Size() > worker.MaxFileTransferBytes {
			fatal(fmt.Errorf("local file %q (%d bytes) exceeds max transfer size (%d bytes)", localPath, info.Size(), worker.MaxFileTransferBytes))
		}
		raw, err = os.ReadFile(localPath)
		if err != nil {
			fatal(err)
		}
	}
	if len(raw) > worker.MaxFileTransferBytes {
		fatal(fmt.Errorf("input size exceeds max transfer size (%d bytes)", worker.MaxFileTransferBytes))
	}

	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])

	encoded := raw
	encoding := "raw"
	if len(raw) > 0 {
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write(raw); err == nil && gz.Close() == nil && gzBuf.Len() < len(raw) {
			encoded = gzBuf.Bytes()
			encoding = "gzip"
		}
	}

	totalChunks := 1
	if len(encoded) > 0 {
		totalChunks = (len(encoded) + worker.FileChunkBytes - 1) / worker.FileChunkBytes
	}
	transferID := ""
	if totalChunks > 1 {
		transferID, err = crypto.RandomHex(12)
		if err != nil {
			fatal(err)
		}
	}

	key, err := resolveQueueKey(*to, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)
	waitPerChunk := time.Duration(*timeoutSec) * time.Second
	if waitPerChunk < 15*time.Second {
		waitPerChunk = 15 * time.Second
	}

	var lastResp protocol.FilePutResponse
	for i := 0; i < totalChunks; i++ {
		startOff := i * worker.FileChunkBytes
		endOff := startOff + worker.FileChunkBytes
		if endOff > len(encoded) {
			endOff = len(encoded)
		}
		var chunk []byte
		if startOff < len(encoded) {
			chunk = encoded[startOff:endOff]
		}

		req := protocol.FilePutRequest{
			Path:        remotePath,
			Cwd:         *cwd,
			TransferID:  transferID,
			ChunkIndex:  i,
			TotalChunks: totalChunks,
			Encoding:    encoding,
			DataB64:     base64.StdEncoding.EncodeToString(chunk),
			TotalSize:   int64(len(raw)),
			SHA256:      shaHex,
			Mkdir:       *mkdir,
			Mode:        *mode,
		}

		ctx, cancel := context.WithTimeout(context.Background(), waitPerChunk+10*time.Second)
		reply, _, err := sc.RoundTrip(ctx, key, *to, defaultSenderID(), "file_put", req, *ttlSec, waitPerChunk)
		cancel()
		if err != nil {
			fatal(fmt.Errorf("chunk %d/%d: %w", i+1, totalChunks, err))
		}
		var resp protocol.FilePutResponse
		if err := json.Unmarshal(reply.Body, &resp); err != nil {
			fatal(fmt.Errorf("decode file_put response: %w", err))
		}
		if !resp.OK {
			if *asJSON {
				printJSON(resp)
				os.Exit(1)
			}
			fatal(fmt.Errorf("remote error (%s): %s", resp.Node, resp.Error))
		}
		lastResp = resp
	}

	if !lastResp.Complete || !strings.EqualFold(lastResp.SHA256, shaHex) {
		fatal(fmt.Errorf("transfer verification failed: complete=%v remote_sha=%s local_sha=%s", lastResp.Complete, lastResp.SHA256, shaHex))
	}

	if *asJSON {
		printJSON(lastResp)
		return
	}
	fmt.Printf("OK %s: %d bytes (%s, %d chunk(s), sha256=%s) -> %s\n",
		lastResp.Node, lastResp.Bytes, encoding, totalChunks, lastResp.SHA256, lastResp.Path)
}

func cmdGet(args []string) {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	to := fs.String("to", "home", "Target node queue (e.g. home, work, ii)")
	cwd := fs.String("cwd", "", "Optional remote base directory for relative remote path")
	mkdir := fs.Bool("mkdir", false, "Create missing local parent directories")
	timeoutSec := fs.Int("timeout", 60, "Per-chunk timeout seconds")
	ttlSec := fs.Int("ttl", 120, "Queue message TTL seconds")
	asJSON := fs.Bool("json", false, "Print JSON metadata summary (cannot be combined with stdout '-')")
	keyHex := fs.String("key", "", "Optional explicit 64-hex queue key")
	relayURL := fs.String("relay", "", "Override relay URL (single endpoint)")
	token := fs.String("token", "", "Override MB_INGRESS_TOKEN")
	_ = fs.Parse(args)

	if fs.NArg() != 2 {
		fatal(fmt.Errorf("usage: mb get -to <queue> [-cwd <dir>] [-mkdir] <remote-path> <local-path|->"))
	}
	remotePath := fs.Arg(0)
	localPath := fs.Arg(1)
	if localPath == "-" && *asJSON {
		fatal(fmt.Errorf("cannot combine -json with stdout '-' output"))
	}

	key, err := resolveQueueKey(*to, *keyHex)
	if err != nil {
		fatal(err)
	}
	sc := buildSmartClient(*relayURL, *token)
	waitPerChunk := time.Duration(*timeoutSec) * time.Second
	if waitPerChunk < 15*time.Second {
		waitPerChunk = 15 * time.Second
	}

	fetchChunk := func(idx int) protocol.FileGetResponse {
		req := protocol.FileGetRequest{
			Path:       remotePath,
			Cwd:        *cwd,
			ChunkIndex: idx,
		}
		ctx, cancel := context.WithTimeout(context.Background(), waitPerChunk+10*time.Second)
		reply, _, err := sc.RoundTrip(ctx, key, *to, defaultSenderID(), "file_get", req, *ttlSec, waitPerChunk)
		cancel()
		if err != nil {
			fatal(fmt.Errorf("chunk %d: %w", idx, err))
		}
		var resp protocol.FileGetResponse
		if err := json.Unmarshal(reply.Body, &resp); err != nil {
			fatal(fmt.Errorf("decode file_get response: %w", err))
		}
		if !resp.OK {
			if *asJSON {
				printJSON(resp)
				os.Exit(1)
			}
			fatal(fmt.Errorf("remote error (%s): %s", resp.Node, resp.Error))
		}
		return resp
	}

	first := fetchChunk(0)
	if first.TotalChunks <= 0 {
		first.TotalChunks = 1
	}

	var encBuf bytes.Buffer
	chunk0, err := base64.StdEncoding.DecodeString(first.DataB64)
	if err != nil {
		fatal(fmt.Errorf("decode chunk 0: %w", err))
	}
	encBuf.Write(chunk0)

	for i := 1; i < first.TotalChunks; i++ {
		ci := fetchChunk(i)
		if !strings.EqualFold(ci.SHA256, first.SHA256) || ci.Encoding != first.Encoding {
			fatal(fmt.Errorf("remote file changed during transfer (chunk %d sha256=%s != initial %s)", i, ci.SHA256, first.SHA256))
		}
		b, err := base64.StdEncoding.DecodeString(ci.DataB64)
		if err != nil {
			fatal(fmt.Errorf("decode chunk %d: %w", i, err))
		}
		encBuf.Write(b)
	}

	var decoded []byte
	switch strings.ToLower(strings.TrimSpace(first.Encoding)) {
	case "", "raw":
		decoded = encBuf.Bytes()
	case "gzip":
		gz, err := gzip.NewReader(&encBuf)
		if err != nil {
			fatal(fmt.Errorf("open gzip stream: %w", err))
		}
		decoded, err = io.ReadAll(io.LimitReader(gz, worker.MaxFileTransferBytes+1))
		_ = gz.Close()
		if err != nil {
			fatal(fmt.Errorf("decompress gzip stream: %w", err))
		}
		if len(decoded) > worker.MaxFileTransferBytes {
			fatal(fmt.Errorf("decompressed file exceeds max size (%d bytes)", worker.MaxFileTransferBytes))
		}
	default:
		fatal(fmt.Errorf("unsupported encoding %q", first.Encoding))
	}

	actualSum := sha256.Sum256(decoded)
	actualSHA := hex.EncodeToString(actualSum[:])
	if first.SHA256 != "" && !strings.EqualFold(actualSHA, first.SHA256) {
		fatal(fmt.Errorf("sha256 mismatch: expected %s, got %s", first.SHA256, actualSHA))
	}

	if localPath == "-" {
		if _, err := os.Stdout.Write(decoded); err != nil {
			fatal(err)
		}
		return
	}

	parentDir := filepath.Dir(localPath)
	if *mkdir {
		if err := os.MkdirAll(parentDir, 0755); err != nil {
			fatal(err)
		}
	}
	tmpFile, err := os.CreateTemp(parentDir, ".mb-get-*.tmp")
	if err != nil {
		fatal(fmt.Errorf("create local temp file: %w", err))
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(decoded); err != nil {
		fatal(err)
	}
	if runtime.GOOS != "windows" && first.Mode != "" {
		if v, err := strconv.ParseUint(first.Mode, 8, 32); err == nil && v > 0 && v <= 0777 {
			_ = tmpFile.Chmod(os.FileMode(v))
		}
	}
	if err := tmpFile.Sync(); err != nil {
		fatal(err)
	}
	if err := tmpFile.Close(); err != nil {
		fatal(err)
	}
	if err := os.Rename(tmpPath, localPath); err != nil {
		fatal(err)
	}
	keepTmp = true

	if *asJSON {
		first.DataB64 = ""
		printJSON(map[string]any{
			"ok":           true,
			"node":         first.Node,
			"remote_path":  first.Path,
			"local_path":   localPath,
			"bytes":        len(decoded),
			"sha256":       actualSHA,
			"encoding":     first.Encoding,
			"total_chunks": first.TotalChunks,
		})
		return
	}
	fmt.Printf("OK %s: %d bytes (%s, %d chunk(s), sha256=%s) <- %s\n",
		first.Node, len(decoded), first.Encoding, first.TotalChunks, actualSHA, first.Path)
}
