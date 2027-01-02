package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeTestTarGz(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name: name,
		Mode: 0755,
		Size: int64(len(content)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSelfUpdateEndToEnd(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho outbox v0.9.9\n")
	archiveName := "outbox_v0.9.9_linux_amd64.tar.gz"
	archiveBytes := makeTestTarGz(t, "outbox", newBin)
	sum := sha256.Sum256(archiveBytes)
	checksums := hex.EncodeToString(sum[:]) + "  " + archiveName + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/josemussa/outbox-cli/releases/latest":
			http.Redirect(w, r, "/josemussa/outbox-cli/releases/tag/v0.9.9", http.StatusFound)
		case "/josemussa/outbox-cli/releases/tag/v0.9.9":
			w.WriteHeader(http.StatusOK)
		case "/josemussa/outbox-cli/releases/download/v0.9.9/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		case "/josemussa/outbox-cli/releases/download/v0.9.9/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u := &updater{
		repo:       "josemussa/outbox-cli",
		baseURL:    srv.URL,
		goos:       "linux",
		goarch:     "amd64",
		httpClient: srv.Client(),
	}

	dest := filepath.Join(t.TempDir(), "outbox")
	if err := os.WriteFile(dest, []byte("old-binary"), 0755); err != nil {
		t.Fatal(err)
	}

	// 1. --check reports update available without touching binary.
	var out bytes.Buffer
	if err := u.run(context.Background(), "v0.1.0", "", true, false, dest, &out); err != nil {
		t.Fatalf("check failed: %v", err)
	}
	if !strings.Contains(out.String(), "v0.1.0 -> v0.9.9") {
		t.Fatalf("unexpected check output: %q", out.String())
	}

	// 2. Real update downloads, verifies SHA-256, extracts, and atomically replaces binary.
	out.Reset()
	if err := u.run(context.Background(), "v0.1.0", "", false, false, dest, &out); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, newBin) {
		t.Fatalf("binary not updated: got %q want %q", got, newBin)
	}

	// 3. Running again on v0.9.9 is a clean no-op.
	out.Reset()
	if err := u.run(context.Background(), "v0.9.9", "", false, false, dest, &out); err != nil {
		t.Fatalf("up-to-date check failed: %v", err)
	}
	if !strings.Contains(out.String(), "already up to date") {
		t.Fatalf("expected up-to-date message, got %q", out.String())
	}

	// 4. Tampered checksum is rejected.
	if err := verifyChecksum([]byte("0000000000000000000000000000000000000000000000000000000000000000  "+archiveName+"\n"), archiveName, archiveBytes); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
}
