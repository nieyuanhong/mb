package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	DefaultRepo        = "nieyuanhong/mb"
	DefaultAPIBaseURL  = "https://api.github.com"
	maxAssetBytes      = 64 * 1024 * 1024
	maxChecksumBytes   = 256 * 1024
	downloadRetryCount = 2
)

// Release describes a GitHub Release returned by the REST API.
type Release struct {
	TagName string         `json:"tag_name"`
	Name    string         `json:"name"`
	Assets  []ReleaseAsset `json:"assets"`
}

// ReleaseAsset describes a single downloadable asset in a GitHub Release.
type ReleaseAsset struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// Options configures an Update run.
type Options struct {
	Repo           string // e.g. "nieyuanhong/mb"
	Tag            string // "" or "latest" for latest release, or explicit tag e.g. "mb-v1.0.0"
	AssetName      string // e.g. "mb-linux-amd64" or "mb-worker-windows-amd64.exe"
	TargetPath     string // absolute path to executable being replaced
	CurrentVersion string // current running version tag (e.g. "mb-v1.0.0" or "dev")
	Token          string // optional GitHub token (auto-resolved if empty)
	Force          bool   // update even if CurrentVersion == release.TagName
	DryRun         bool   // fetch & verify metadata only, do not download/swap
	APIBaseURL     string // override for tests (default https://api.github.com)
	HTTPClient     *http.Client
	VerifyFn       func(newBinPath string) error // mandatory pre-swap smoke test
}

// Result reports the outcome of an Update call.
type Result struct {
	Updated     bool   `json:"updated"`
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	AssetName   string `json:"asset_name"`
	TargetPath  string `json:"target_path"`
	BackupPath  string `json:"backup_path,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Message     string `json:"message,omitempty"`
}

// ExpectedAssetName returns the canonical Release asset name for a binary ("mb" or "mb-worker").
func ExpectedAssetName(binName string) string {
	name := fmt.Sprintf("%s-%s-%s", binName, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// ResolveToken finds a GitHub token from explicit value, env vars, or `gh auth token`.
func ResolveToken(explicit string) string {
	for _, candidate := range []string{
		explicit,
		os.Getenv("MB_GH_TOKEN"),
		os.Getenv("GH_TOKEN"),
		os.Getenv("GITHUB_TOKEN"),
	} {
		if t := strings.TrimSpace(candidate); t != "" {
			return t
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gh", "auth", "token").Output()
	if err == nil {
		if t := strings.TrimSpace(string(out)); t != "" {
			return t
		}
	}
	return ""
}

// ResolveRepo resolves the GitHub repository for updates.
func ResolveRepo(explicit string) string {
	for _, c := range []string{explicit, os.Getenv("MB_UPDATE_REPO"), DefaultRepo} {
		if v := strings.TrimSpace(c); v != "" {
			return v
		}
	}
	return DefaultRepo
}

func newHTTPClient(base *http.Client) *http.Client {
	if base != nil {
		return base
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   2 * time.Minute,
		// Do NOT forward GitHub Authorization header to third-party redirect hosts (e.g. S3/CDN).
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

// FetchRelease retrieves GitHub Release metadata for the given tag (or latest).
func FetchRelease(ctx context.Context, client *http.Client, apiBase, repo, tag, token string) (*Release, error) {
	if apiBase == "" {
		apiBase = DefaultAPIBaseURL
	}
	apiBase = strings.TrimRight(apiBase, "/")
	var url string
	if tag == "" || strings.EqualFold(tag, "latest") {
		url = fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	} else {
		url = fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, tag)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "mb-updater/1.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch release %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("github release API %s returned HTTP %d: %s", url, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rel Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("decode release JSON: %w", err)
	}
	if rel.TagName == "" {
		return nil, fmt.Errorf("release metadata missing tag_name")
	}
	return &rel, nil
}

func findAsset(rel *Release, name string) *ReleaseAsset {
	for i := range rel.Assets {
		if rel.Assets[i].Name == name {
			return &rel.Assets[i]
		}
	}
	return nil
}

func downloadAssetTo(ctx context.Context, client *http.Client, asset *ReleaseAsset, token string, dst io.Writer, maxBytes int64) (string, error) {
	url := asset.URL
	if url == "" {
		url = asset.BrowserDownloadURL
	}
	if url == "" {
		return "", fmt.Errorf("asset %s has no download URL", asset.Name)
	}

	var lastErr error
	for attempt := 0; attempt <= downloadRetryCount; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			}
			// Reset seeker if dst supports it on retry
			if seeker, ok := dst.(io.ReadWriteSeeker); ok {
				_, _ = seeker.Seek(0, io.SeekStart)
			}
			if trunc, ok := dst.(interface{ Truncate(int64) error }); ok {
				_ = trunc.Truncate(0)
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Accept", "application/octet-stream")
		req.Header.Set("User-Agent", "mb-updater/1.0")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			lastErr = fmt.Errorf("download %s returned HTTP %d: %s", asset.Name, resp.StatusCode, strings.TrimSpace(string(body)))
			continue
		}

		h := sha256.New()
		mw := io.MultiWriter(dst, h)
		n, copyErr := io.Copy(mw, io.LimitReader(resp.Body, maxBytes+1))
		resp.Body.Close()
		if copyErr != nil {
			lastErr = copyErr
			continue
		}
		if n > maxBytes {
			return "", fmt.Errorf("asset %s exceeds size limit (%d bytes)", asset.Name, maxBytes)
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	return "", fmt.Errorf("download %s failed after %d attempts: %w", asset.Name, downloadRetryCount+1, lastErr)
}

// ParseSHA256Sums parses standard `sha256sum` output ("<hex>  <filename>").
func ParseSHA256Sums(r io.Reader) map[string]string {
	sums := make(map[string]string)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		if len(hash) == 64 {
			sums[name] = hash
		}
	}
	return sums
}

// Apply downloads the target release binary, verifies SHA256 (if SHA256SUMS.txt exists),
// executes VerifyFn smoke test, and atomically swaps TargetPath while preserving a .bak backup.
// If any verification step fails, the staged file is removed and TargetPath is untouched.
func Apply(ctx context.Context, opts Options) (*Result, error) {
	if opts.TargetPath == "" {
		return nil, fmt.Errorf("target path is required")
	}
	if opts.AssetName == "" {
		return nil, fmt.Errorf("asset name is required")
	}
	repo := ResolveRepo(opts.Repo)
	token := ResolveToken(opts.Token)
	httpClient := newHTTPClient(opts.HTTPClient)

	rel, err := FetchRelease(ctx, httpClient, opts.APIBaseURL, repo, opts.Tag, token)
	if err != nil {
		return nil, err
	}

	res := &Result{
		FromVersion: opts.CurrentVersion,
		ToVersion:   rel.TagName,
		AssetName:   opts.AssetName,
		TargetPath:  opts.TargetPath,
	}

	if !opts.Force && opts.CurrentVersion != "" && opts.CurrentVersion == rel.TagName {
		res.Updated = false
		res.Message = "already up to date"
		return res, nil
	}

	asset := findAsset(rel, opts.AssetName)
	if asset == nil {
		return nil, fmt.Errorf("release %s does not contain asset %q", rel.TagName, opts.AssetName)
	}

	if opts.DryRun {
		res.Updated = false
		res.Message = fmt.Sprintf("dry-run: would update %s -> %s (%s)", opts.CurrentVersion, rel.TagName, opts.AssetName)
		return res, nil
	}

	// Optional-but-enforced-when-present SHA256SUMS.txt verification.
	var expectedHash string
	if sumAsset := findAsset(rel, "SHA256SUMS.txt"); sumAsset != nil {
		var buf strings.Builder
		if _, err := downloadAssetTo(ctx, httpClient, sumAsset, token, &buf, maxChecksumBytes); err != nil {
			return nil, fmt.Errorf("download SHA256SUMS.txt: %w", err)
		}
		sums := ParseSHA256Sums(strings.NewReader(buf.String()))
		h, ok := sums[opts.AssetName]
		if !ok {
			return nil, fmt.Errorf("SHA256SUMS.txt in release %s has no entry for %q", rel.TagName, opts.AssetName)
		}
		expectedHash = h
	}

	// Stage new binary in the same directory so os.Rename is atomic on the same filesystem.
	dir := filepath.Dir(opts.TargetPath)
	base := filepath.Base(opts.TargetPath)
	stagedPath := filepath.Join(dir, fmt.Sprintf(".%s.new.%d", base, os.Getpid()))
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(stagedPath), ".exe") {
		stagedPath += ".exe"
	}
	cleanupStaged := func() { _ = os.Remove(stagedPath) }

	f, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return nil, fmt.Errorf("create staged binary %s: %w", stagedPath, err)
	}
	actualHash, dlErr := downloadAssetTo(ctx, httpClient, asset, token, f, maxAssetBytes)
	closeErr := f.Close()
	if dlErr != nil {
		cleanupStaged()
		return nil, dlErr
	}
	if closeErr != nil {
		cleanupStaged()
		return nil, closeErr
	}
	_ = os.Chmod(stagedPath, 0o755)

	if expectedHash != "" && !strings.EqualFold(actualHash, expectedHash) {
		cleanupStaged()
		return nil, fmt.Errorf("SHA256 mismatch for %s: expected %s, got %s (kept old version)", opts.AssetName, expectedHash, actualHash)
	}
	res.SHA256 = actualHash

	// Layer 2: Pre-swap smoke test. If this fails, delete staged binary and keep old version untouched.
	if opts.VerifyFn != nil {
		if err := opts.VerifyFn(stagedPath); err != nil {
			cleanupStaged()
			return nil, fmt.Errorf("pre-swap verification failed (kept old version): %w", err)
		}
	}

	// Layer 3: Atomic swap with .bak preservation.
	backupPath, err := SwapBinary(opts.TargetPath, stagedPath)
	if err != nil {
		cleanupStaged()
		return nil, fmt.Errorf("swap binary failed (kept old version): %w", err)
	}

	res.Updated = true
	res.BackupPath = backupPath
	res.Message = fmt.Sprintf("updated %s -> %s", opts.CurrentVersion, rel.TagName)
	return res, nil
}

// SwapBinary replaces targetPath with stagedPath while preserving a backup at targetPath+".bak".
// On Windows, a running executable cannot be overwritten directly, so it is renamed to .bak first.
func SwapBinary(targetPath, stagedPath string) (string, error) {
	backupPath := targetPath + ".bak"
	if runtime.GOOS == "windows" {
		_ = os.Remove(backupPath)
		if _, err := os.Stat(targetPath); err == nil {
			if err := os.Rename(targetPath, backupPath); err != nil {
				return "", fmt.Errorf("rename current exe to backup: %w", err)
			}
		}
		if err := os.Rename(stagedPath, targetPath); err != nil {
			// Rollback rename immediately if moving new binary into place fails.
			_ = os.Rename(backupPath, targetPath)
			return "", fmt.Errorf("move staged exe into place: %w", err)
		}
		return backupPath, nil
	}

	// Unix: copy current binary to .bak first, then atomically rename stagedPath over targetPath.
	if _, err := os.Stat(targetPath); err == nil {
		if err := copyFile(targetPath, backupPath, 0o755); err != nil {
			return "", fmt.Errorf("backup current binary: %w", err)
		}
	}
	if err := os.Rename(stagedPath, targetPath); err != nil {
		return "", fmt.Errorf("atomic rename into place: %w", err)
	}
	return backupPath, nil
}

// Rollback restores backupPath over targetPath.
func Rollback(targetPath, backupPath string) error {
	if backupPath == "" {
		return fmt.Errorf("no backup path to roll back")
	}
	if runtime.GOOS == "windows" {
		failedPath := targetPath + ".failed"
		_ = os.Remove(failedPath)
		_ = os.Rename(targetPath, failedPath)
		if err := os.Rename(backupPath, targetPath); err != nil {
			return err
		}
		_ = os.Remove(failedPath)
		return nil
	}
	return os.Rename(backupPath, targetPath)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
