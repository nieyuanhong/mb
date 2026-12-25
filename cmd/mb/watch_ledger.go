package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	completedLedgerFilename  = "completed-ledger.json"
	completedLedgerMaxSize   = 5000
	defaultStartupHorizonSec = 300 // 5 minutes: cold-start skips scripts older than startedAt - 5m
	defaultWatchGCHours      = 24  // 24 hours: paired cleanup of completed scripts + reports
)

type ledgerEntry struct {
	Key        string `json:"k"`
	FinishedAt int64  `json:"t"`
}

// completedLedger is a lightweight, thread-safe, atomically persisted ring buffer
// of recently completed jobID+sha256 pairs so deleting .reports/*.log never causes
// a cold-start replay storm.
type completedLedger struct {
	mu      sync.RWMutex
	path    string
	maxSize int
	order   []ledgerEntry
	index   map[string]int64
}

func newCompletedLedger(cfgDir string) *completedLedger {
	p := ""
	if cfgDir != "" {
		p = filepath.Join(cfgDir, completedLedgerFilename)
	}
	l := &completedLedger{
		path:    p,
		maxSize: completedLedgerMaxSize,
		index:   make(map[string]int64),
	}
	l.load()
	return l
}

func ledgerKey(jobID, shaHex string) string {
	return jobID + ":" + shaHex
}

func (l *completedLedger) load() {
	if l == nil || l.path == "" {
		return
	}
	raw, err := os.ReadFile(l.path)
	if err != nil {
		return
	}
	var entries []ledgerEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(entries) > l.maxSize {
		entries = entries[len(entries)-l.maxSize:]
	}
	l.order = make([]ledgerEntry, 0, len(entries))
	l.index = make(map[string]int64, len(entries))
	for _, e := range entries {
		if e.Key == "" {
			continue
		}
		if _, dup := l.index[e.Key]; dup {
			continue
		}
		l.index[e.Key] = e.FinishedAt
		l.order = append(l.order, e)
	}
}

func (l *completedLedger) Has(jobID, shaHex string) bool {
	if l == nil || jobID == "" || shaHex == "" {
		return false
	}
	l.mu.RLock()
	_, ok := l.index[ledgerKey(jobID, shaHex)]
	l.mu.RUnlock()
	return ok
}

func (l *completedLedger) Record(jobID, shaHex string, finishedAt int64) {
	if l == nil || jobID == "" || shaHex == "" {
		return
	}
	if finishedAt <= 0 {
		finishedAt = time.Now().Unix()
	}
	k := ledgerKey(jobID, shaHex)
	l.mu.Lock()
	if _, exists := l.index[k]; exists {
		l.index[k] = finishedAt
		l.mu.Unlock()
		return
	}
	l.index[k] = finishedAt
	l.order = append(l.order, ledgerEntry{Key: k, FinishedAt: finishedAt})
	if len(l.order) > l.maxSize {
		excess := len(l.order) - l.maxSize
		for _, old := range l.order[:excess] {
			delete(l.index, old.Key)
		}
		l.order = append([]ledgerEntry(nil), l.order[excess:]...)
	}
	snapshot := append([]ledgerEntry(nil), l.order...)
	path := l.path
	l.mu.Unlock()

	if path == "" {
		return
	}
	_ = writeLedgerAtomic(path, snapshot)
}

func writeLedgerAtomic(path string, entries []ledgerEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func resolveStartupHorizon() time.Duration {
	raw := strings.TrimSpace(os.Getenv("MB_WATCH_STARTUP_HORIZON_SEC"))
	if raw == "" {
		return defaultStartupHorizonSec * time.Second
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return defaultStartupHorizonSec * time.Second
	}
	if v <= 0 {
		return 0
	}
	return time.Duration(v) * time.Second
}

func resolveWatchGCTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv("MB_WATCH_GC_HOURS"))
	if raw == "" {
		return defaultWatchGCHours * time.Hour
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return defaultWatchGCHours * time.Hour
	}
	if v <= 0 {
		return 0
	}
	return time.Duration(v) * time.Hour
}

// gcExpiredChannelFiles cleans up:
//  1. Dangling symlinks inside .reports/ (always safe to remove).
//  2. Paired completed scripts + their .reports/<jobID>.log (and pointing <name>.log symlink)
//     whose mtime is older than ttl. Never removes uncompleted or recent (<ttl) scripts.
func gcExpiredChannelFiles(testDir, reportsDir string, ledger *completedLedger, ttl time.Duration, now time.Time) (removedScripts int, removedSymlinks int) {
	// 1. Clean dangling symlinks in reportsDir
	if repEntries, err := os.ReadDir(reportsDir); err == nil {
		for _, ent := range repEntries {
			p := filepath.Join(reportsDir, ent.Name())
			linfo, err := os.Lstat(p)
			if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
				continue
			}
			if _, statErr := os.Stat(p); os.IsNotExist(statErr) {
				if os.Remove(p) == nil {
					removedSymlinks++
				}
			}
		}
	}

	if ttl <= 0 {
		return removedScripts, removedSymlinks
	}
	cutoff := now.Add(-ttl)

	entries, err := os.ReadDir(testDir)
	if err != nil {
		return removedScripts, removedSymlinks
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".part") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if !slices.Contains(supportedTestExts, ext) {
			continue
		}
		info, err := ent.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		fullPath := filepath.Join(testDir, name)
		content, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(content)
		shaHex := hex.EncodeToString(sum[:])
		jobID := computeTestJobID(name, shaHex)

		completed := (ledger != nil && ledger.Has(jobID, shaHex))
		if !completed {
			if _, _, ok := readCompletedReport(reportsDir, jobID, shaHex); ok {
				completed = true
			}
		}
		if !completed {
			continue
		}

		// Paired removal: script + hashed report + matching latest symlink
		_ = os.Remove(fullPath)
		_ = os.Remove(filepath.Join(reportsDir, jobID+".log"))
		_ = os.Remove(filepath.Join(reportsDir, jobID+".json"))
		base := strings.TrimSuffix(name, filepath.Ext(name))
		symPath := filepath.Join(reportsDir, base+".log")
		if target, err := os.Readlink(symPath); err == nil && target == jobID+".log" {
			_ = os.Remove(symPath)
		}
		removedScripts++
	}
	return removedScripts, removedSymlinks
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
