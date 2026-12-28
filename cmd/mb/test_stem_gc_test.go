package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestComputeTestStemLongNamesAndTailPreservation(t *testing.T) {
	f1 := "lv69_plyfs_cas_nonprefix_kv_metastability_redteam.sh"
	f2 := "lv69_plyfs_cas_nonprefix_kv_metastability_redteam_v2.sh"
	f3 := "lv69_plyfs_cas_nonprefix_kv_metastability_redteam_v3.sh"

	s1 := computeTestStem(f1)
	s2 := computeTestStem(f2)
	s3 := computeTestStem(f3)

	if s1 != "lv69_plyfs_cas_nonprefix_kv_metastability_redteam" {
		t.Fatalf("unexpected s1: %q", s1)
	}
	if s2 != "lv69_plyfs_cas_nonprefix_kv_metastability_redteam_v2" {
		t.Fatalf("unexpected s2: %q", s2)
	}
	if s3 != "lv69_plyfs_cas_nonprefix_kv_metastability_redteam_v3" {
		t.Fatalf("unexpected s3: %q", s3)
	}
	if s1 == s2 || s2 == s3 || s1 == s3 {
		t.Fatalf("stems collided: %q %q %q", s1, s2, s3)
	}

	// Extreme >180 char names with identical 180-char prefix must preserve distinct version suffixes
	longPrefix := strings.Repeat("a", 190)
	l1 := computeTestStem(longPrefix + "_v1.sh")
	l2 := computeTestStem(longPrefix + "_v2.sh")
	if len(l1) != maxTestStemLen || len(l2) != maxTestStemLen {
		t.Fatalf("expected capped len=%d, got %d and %d", maxTestStemLen, len(l1), len(l2))
	}
	if l1 == l2 {
		t.Fatalf("extreme long stems collided despite distinct suffix: %q", l1)
	}
	if !strings.HasSuffix(l1, "_v1") || !strings.HasSuffix(l2, "_v2") {
		t.Fatalf("expected version suffixes preserved, got %q and %q", l1, l2)
	}
}

func TestLongScriptSymlinksAndPairedGC(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks may require elevated privileges on Windows")
	}

	testDir := t.TempDir()
	reportsDir := filepath.Join(testDir, testReportsSubdir)
	if err := os.MkdirAll(reportsDir, 0755); err != nil {
		t.Fatal(err)
	}

	files := []struct {
		name    string
		content []byte
	}{
		{"lv69_plyfs_cas_nonprefix_kv_metastability_redteam_v1.sh", []byte("#!/bin/sh\necho v1\n")},
		{"lv69_plyfs_cas_nonprefix_kv_metastability_redteam_v2.sh", []byte("#!/bin/sh\necho v2\n")},
		{strings.Repeat("x", 195) + "_v1.sh", []byte("#!/bin/sh\necho long_v1\n")},
		{strings.Repeat("x", 195) + "_v2.sh", []byte("#!/bin/sh\necho long_v2\n")},
	}

	oldTime := time.Now().Add(-48 * time.Hour)
	for _, f := range files {
		scriptPath := filepath.Join(testDir, f.name)
		if err := os.WriteFile(scriptPath, f.content, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(scriptPath, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		sha := sha256Hex(f.content)
		jobID := computeTestJobID(f.name, sha)
		logPath := filepath.Join(reportsDir, jobID+".log")
		resp := protocol.TestRunResponse{
			OK:       true,
			JobID:    jobID,
			Node:     "local",
			Filename: f.name,
			SHA256:   sha,
			Status:   "ok",
			ExitCode: 0,
			Output:   "ok\n",
		}
		if err := writeLogReportAtomic(logPath, "local", resp); err != nil {
			t.Fatalf("writeLogReportAtomic(%s): %v", f.name, err)
		}
	}

	// (a) Verify each script has its own distinct symlink pointing to its exact hashed log
	for _, f := range files {
		sha := sha256Hex(f.content)
		jobID := computeTestJobID(f.name, sha)
		symPath := latestLogSymlinkPath(reportsDir, f.name)
		target, err := os.Readlink(symPath)
		if err != nil {
			t.Fatalf("expected symlink %s to exist, err=%v", symPath, err)
		}
		if target != jobID+".log" {
			t.Fatalf("symlink %s target=%q want=%q", symPath, target, jobID+".log")
		}
	}

	// (b) Verify single gcExpiredChannelFiles pass removes scripts, logs, AND symlinks cleanly
	removedScripts, _ := gcExpiredChannelFiles(testDir, reportsDir, nil, 24*time.Hour, time.Now())
	if removedScripts != len(files) {
		t.Fatalf("expected %d expired scripts removed, got %d", len(files), removedScripts)
	}
	for _, f := range files {
		sha := sha256Hex(f.content)
		jobID := computeTestJobID(f.name, sha)
		for _, p := range []string{
			filepath.Join(testDir, f.name),
			filepath.Join(reportsDir, jobID+".log"),
			latestLogSymlinkPath(reportsDir, f.name),
		} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("expected %s to be removed by paired GC, lstat err=%v", p, err)
			}
		}
	}
}
