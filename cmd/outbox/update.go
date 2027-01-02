package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/josemussa/outbox-cli/internal/version"
)

const (
	defaultReleaseRepo   = "josemussa/outbox-cli"
	defaultReleaseBase   = "https://github.com"
	maxArchiveDownloadSz = 64 << 20 // 64 MiB
)

const updateHelp = `outbox update — Update outbox CLI to the latest GitHub Release

Checks the latest release of josemussa/outbox-cli, verifies the SHA-256
checksum against checksums.txt, and replaces the current binary atomically.

USAGE
  outbox update [flags]

FLAGS
  --check            Check if a newer version is available without installing
  --version TAG      Install a specific release tag (e.g. v0.2.2)
  --force            Reinstall even if already on the target version
`

type updater struct {
	repo       string
	baseURL    string
	goos       string
	goarch     string
	httpClient *http.Client
}

func newDefaultUpdater() *updater {
	return &updater{
		repo:       defaultReleaseRepo,
		baseURL:    defaultReleaseBase,
		goos:       runtime.GOOS,
		goarch:     runtime.GOARCH,
		httpClient: &http.Client{Timeout: 60 * time.Second},
	}
}

func (u *updater) latestTag(ctx context.Context) (string, error) {
	url := fmt.Sprintf("%s/%s/releases/latest", strings.TrimRight(u.baseURL, "/"), u.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "outbox-cli/"+version.Version)
	resp, err := u.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to check latest release (HTTP %d)", resp.StatusCode)
	}
	finalPath := resp.Request.URL.Path
	parts := strings.Split(strings.TrimRight(finalPath, "/"), "/")
	tag := parts[len(parts)-1]
	if tag == "" || tag == "latest" || tag == "releases" {
		return "", fmt.Errorf("could not determine latest release tag from %s", resp.Request.URL.String())
	}
	return tag, nil
}

func (u *updater) archiveName(tag string) (string, error) {
	switch u.goos {
	case "darwin", "linux":
		if u.goarch != "amd64" && u.goarch != "arm64" {
			return "", fmt.Errorf("unsupported architecture %s/%s", u.goos, u.goarch)
		}
		return fmt.Sprintf("outbox_%s_%s_%s.tar.gz", tag, u.goos, u.goarch), nil
	case "windows":
		if u.goarch != "amd64" {
			return "", fmt.Errorf("unsupported architecture %s/%s", u.goos, u.goarch)
		}
		return fmt.Sprintf("outbox_%s_windows_amd64.zip", tag), nil
	default:
		return "", fmt.Errorf("unsupported OS %s", u.goos)
	}
}

func (u *updater) downloadBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "outbox-cli/"+version.Version)
	resp, err := u.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s failed (HTTP %d)", rawURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("download %s exceeded %d byte limit", rawURL, maxBytes)
	}
	return data, nil
}

func verifyChecksum(checksumsTxt []byte, archiveName string, archiveBytes []byte) error {
	var expected string
	for _, line := range strings.Split(string(checksumsTxt), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == archiveName {
			expected = strings.ToLower(fields[0])
			break
		}
	}
	if expected == "" {
		return fmt.Errorf("checksum entry not found for %s", archiveName)
	}
	sum := sha256.Sum256(archiveBytes)
	actual := hex.EncodeToString(sum[:])
	if actual != expected {
		return fmt.Errorf("SHA-256 mismatch for %s (expected %s, got %s)", archiveName, expected, actual)
	}
	return nil
}

func extractBinary(archiveName string, archiveBytes []byte) ([]byte, error) {
	wantName := "outbox"
	if strings.HasSuffix(archiveName, ".zip") {
		wantName = "outbox.exe"
		zr, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
		if err != nil {
			return nil, fmt.Errorf("open zip: %w", err)
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == wantName {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, maxArchiveDownloadSz))
			}
		}
		return nil, fmt.Errorf("%s not found in %s", wantName, archiveName)
	}

	gz, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return nil, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == wantName {
			return io.ReadAll(io.LimitReader(tr, maxArchiveDownloadSz))
		}
	}
	return nil, fmt.Errorf("%s not found in %s", wantName, archiveName)
}

func replaceBinary(destPath string, binBytes []byte) error {
	dir := filepath.Dir(destPath)
	tmp, err := os.CreateTemp(dir, ".outbox-update-*")
	if err != nil {
		if os.IsPermission(err) {
			return fmt.Errorf("permission denied writing %s — try: sudo outbox update", destPath)
		}
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0755); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(binBytes); err != nil {
		tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}

	if runtime.GOOS == "windows" {
		oldPath := destPath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(destPath, oldPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Rename(tmpPath, destPath); err != nil {
			_ = os.Rename(oldPath, destPath)
			return err
		}
		_ = os.Remove(oldPath)
		return nil
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		if os.IsPermission(err) {
			return fmt.Errorf("permission denied replacing %s — try: sudo outbox update", destPath)
		}
		return err
	}
	return nil
}

func (u *updater) run(ctx context.Context, currentVersion, targetTag string, checkOnly, force bool, destPath string, out io.Writer) error {
	tag := strings.TrimSpace(targetTag)
	if tag == "" {
		var err error
		tag, err = u.latestTag(ctx)
		if err != nil {
			return err
		}
	}
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}

	if checkOnly {
		if currentVersion == tag {
			fmt.Fprintf(out, "outbox %s is up to date.\n", currentVersion)
		} else {
			fmt.Fprintf(out, "Update available: %s -> %s (run `outbox update` to install)\n", currentVersion, tag)
		}
		return nil
	}

	if !force && currentVersion == tag {
		fmt.Fprintf(out, "outbox %s is already up to date.\n", currentVersion)
		return nil
	}

	archive, err := u.archiveName(tag)
	if err != nil {
		return err
	}
	dlBase := fmt.Sprintf("%s/%s/releases/download/%s", strings.TrimRight(u.baseURL, "/"), u.repo, tag)

	fmt.Fprintf(out, "Downloading outbox %s (%s/%s)...\n", tag, u.goos, u.goarch)
	checksumsBytes, err := u.downloadBytes(ctx, dlBase+"/checksums.txt", 64<<10)
	if err != nil {
		return err
	}
	archiveBytes, err := u.downloadBytes(ctx, dlBase+"/"+archive, maxArchiveDownloadSz)
	if err != nil {
		return err
	}
	if err := verifyChecksum(checksumsBytes, archive, archiveBytes); err != nil {
		return err
	}
	binBytes, err := extractBinary(archive, archiveBytes)
	if err != nil {
		return err
	}
	if err := replaceBinary(destPath, binBytes); err != nil {
		return err
	}
	fmt.Fprintf(out, "✓ Updated outbox %s -> %s (%s)\n", currentVersion, tag, destPath)
	return nil
}

func updateCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("outbox update", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), updateHelp)
	}
	checkOnly := flags.Bool("check", false, "check for updates without installing")
	targetTag := flags.String("version", "", "install a specific release tag (e.g. v0.2.2)")
	force := flags.Bool("force", false, "reinstall even if already on the target version")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("update takes no positional arguments")
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current executable: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	return newDefaultUpdater().run(ctx, version.Version, *targetTag, *checkOnly, *force, exePath, os.Stdout)
}
