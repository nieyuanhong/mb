package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newMockReleaseServer(t *testing.T, tag, assetName string, payload []byte, checksumOverride string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/owner/repo/releases/latest", "/repos/owner/repo/releases/tags/" + tag:
			rel := Release{
				TagName: tag,
				Name:    "Release " + tag,
				Assets: []ReleaseAsset{
					{ID: 1, Name: assetName, URL: srv.URL + "/assets/" + assetName, Size: int64(len(payload))},
					{ID: 2, Name: "SHA256SUMS.txt", URL: srv.URL + "/assets/SHA256SUMS.txt"},
				},
			}
			_ = json.NewEncoder(w).Encode(rel)
		case "/assets/" + assetName:
			_, _ = w.Write(payload)
		case "/assets/SHA256SUMS.txt":
			h := checksumOverride
			if h == "" {
				h = sha256Hex(payload)
			}
			fmt.Fprintf(w, "%s  %s\n", h, assetName)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestApplySuccessAndBackup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "mb")
	oldBytes := []byte("old-binary-v1")
	newBytes := []byte("new-binary-v2")
	if err := os.WriteFile(target, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	srv := newMockReleaseServer(t, "mb-v2.0.0", "mb-linux-amd64", newBytes, "")
	verifyCalled := false

	res, err := Apply(context.Background(), Options{
		Repo:           "owner/repo",
		AssetName:      "mb-linux-amd64",
		TargetPath:     target,
		CurrentVersion: "mb-v1.0.0",
		APIBaseURL:     srv.URL,
		VerifyFn: func(newBin string) error {
			verifyCalled = true
			got, err := os.ReadFile(newBin)
			if err != nil {
				return err
			}
			if string(got) != string(newBytes) {
				return fmt.Errorf("unexpected staged content")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !verifyCalled || !res.Updated || res.ToVersion != "mb-v2.0.0" {
		t.Fatalf("unexpected result: verifyCalled=%v res=%+v", verifyCalled, res)
	}

	gotNew, _ := os.ReadFile(target)
	if string(gotNew) != string(newBytes) {
		t.Fatalf("target not updated: got %q", gotNew)
	}
	gotBak, _ := os.ReadFile(res.BackupPath)
	if string(gotBak) != string(oldBytes) {
		t.Fatalf("backup mismatch: got %q", gotBak)
	}

	// Verify Rollback restores old binary cleanly.
	if err := Rollback(target, res.BackupPath); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	gotRestored, _ := os.ReadFile(target)
	if string(gotRestored) != string(oldBytes) {
		t.Fatalf("rollback did not restore old bytes: got %q", gotRestored)
	}
}

func TestApplyChecksumMismatchKeepsOldVersion(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "mb")
	oldBytes := []byte("old-binary-v1")
	if err := os.WriteFile(target, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	badHash := strings.Repeat("0", 64)
	srv := newMockReleaseServer(t, "mb-v2.0.0", "mb-linux-amd64", []byte("corrupted"), badHash)

	_, err := Apply(context.Background(), Options{
		Repo:           "owner/repo",
		AssetName:      "mb-linux-amd64",
		TargetPath:     target,
		CurrentVersion: "mb-v1.0.0",
		APIBaseURL:     srv.URL,
	})
	if err == nil || !strings.Contains(err.Error(), "SHA256 mismatch") {
		t.Fatalf("expected SHA256 mismatch error, got: %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(oldBytes) {
		t.Fatalf("old binary was modified on checksum failure: got %q", got)
	}
}

func TestApplyVerifyFailureKeepsOldVersion(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "mb-worker")
	oldBytes := []byte("old-worker-v1")
	if err := os.WriteFile(target, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	srv := newMockReleaseServer(t, "mb-v2.0.0", "mb-worker-linux-amd64", []byte("broken-worker"), "")

	_, err := Apply(context.Background(), Options{
		Repo:           "owner/repo",
		AssetName:      "mb-worker-linux-amd64",
		TargetPath:     target,
		CurrentVersion: "mb-v1.0.0",
		APIBaseURL:     srv.URL,
		VerifyFn: func(string) error {
			return errors.New("self-test failed: bad config")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "pre-swap verification failed") {
		t.Fatalf("expected verification error, got: %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(oldBytes) {
		t.Fatalf("old binary was modified on verify failure: got %q", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected staged file cleaned up, remaining entries: %d", len(entries))
	}
}

func TestApplyAlreadyUpToDateSkips(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "mb")
	_ = os.WriteFile(target, []byte("same"), 0o755)
	srv := newMockReleaseServer(t, "mb-v2.0.0", "mb-linux-amd64", []byte("new"), "")

	res, err := Apply(context.Background(), Options{
		Repo:           "owner/repo",
		AssetName:      "mb-linux-amd64",
		TargetPath:     target,
		CurrentVersion: "mb-v2.0.0",
		APIBaseURL:     srv.URL,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Updated {
		t.Fatalf("expected no-op when already at target version")
	}
}
