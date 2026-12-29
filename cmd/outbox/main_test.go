package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopMCPConfigInstallAndRemove(t *testing.T) {
	dir := t.TempDir()
	bigTok := filepath.Join(dir, "huge.tok")
	if err := os.WriteFile(bigTok, make([]byte, 17<<10), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBearerToken("", bigTok); err == nil {
		t.Fatal("expected oversized token file to be rejected")
	}
	cfg := filepath.Join(dir, "claude.json")
	if err := os.WriteFile(cfg, []byte(`{"mcpServers":{"other":{"url":"https://other.example/mcp"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installMCPClientConfig(cfg, "https://mcp.outbox.pm/mcp", "obx_test_token"); err != nil {
		t.Fatalf("install: %v", err)
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	servers := doc["mcpServers"].(map[string]any)
	if _, ok := servers["other"]; !ok {
		t.Fatal("existing MCP server was removed")
	}
	outboxEntry, ok := servers["outbox"].(map[string]any)
	if !ok || outboxEntry["url"] != "https://mcp.outbox.pm/mcp" {
		t.Fatalf("unexpected outbox entry: %+v", outboxEntry)
	}
	if err := removeMCPClientConfig(cfg); err != nil {
		t.Fatalf("remove: %v", err)
	}
	raw, _ = os.ReadFile(cfg)
	doc = nil
	_ = json.Unmarshal(raw, &doc)
	servers = doc["mcpServers"].(map[string]any)
	if _, ok := servers["outbox"]; ok {
		t.Fatal("outbox entry was not removed")
	}
	if _, ok := servers["other"]; !ok {
		t.Fatal("other server was unexpectedly removed")
	}
}

func TestResolveBearerTokenPrecedence(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "passport.txt")
	if err := os.WriteFile(tokFile, []byte("obx_from_file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OUTBOX_TOKEN", "obx_from_env")

	if got, err := resolveBearerToken("obx_from_flag", tokFile); err != nil || got != "obx_from_flag" {
		t.Fatalf("flag precedence failed: %q, %v", got, err)
	}
	if got, err := resolveBearerToken("", tokFile); err != nil || got != "obx_from_file" {
		t.Fatalf("file precedence failed: %q, %v", got, err)
	}
	if got, err := resolveBearerToken("", ""); err != nil || got != "obx_from_env" {
		t.Fatalf("env fallback failed: %q, %v", got, err)
	}
	backupFile := filepath.Join(dir, "outbox-passport-maya.txt")
	backupText := "Outbox Passport Backup\nHandle: maya@outbox.pm\nConnect at: https://mcp.outbox.pm/mcp\n\nPassport (keep this secret):\nobx_from_backup_file\n"
	if err := os.WriteFile(backupFile, []byte(backupText), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveBearerToken("", backupFile); err != nil || got != "obx_from_backup_file" {
		t.Fatalf("expected downloaded backup .txt extraction, got %q, %v", got, err)
	}
}

func TestClientConfigPathCrossPlatform(t *testing.T) {
	if got, err := clientConfigPathForOS("claude-desktop", "darwin", "/Users/a", ""); err != nil || got != "/Users/a/Library/Application Support/Claude/claude_desktop_config.json" {
		t.Fatalf("darwin path: %q, %v", got, err)
	}
	if got, err := clientConfigPathForOS("claude-desktop", "linux", "/home/a", ""); err != nil || got != "/home/a/.config/Claude/claude_desktop_config.json" {
		t.Fatalf("linux path: %q, %v", got, err)
	}
	if got, err := clientConfigPathForOS("claude-desktop", "windows", "/Users/a", "/AppData"); err != nil || got != "/AppData/Claude/claude_desktop_config.json" {
		t.Fatalf("windows path: %q, %v", got, err)
	}
}

func TestNormalizeOrigin(t *testing.T) {
	cases := map[string]string{
		"outbox.pm":                   "https://outbox.pm",
		"https://outbox.pm/":          "https://outbox.pm",
		"https://mcp.outbox.pm/mcp":   "https://mcp.outbox.pm",
		"https://mcp.outbox.pm/mcp/":  "https://mcp.outbox.pm",
		"http://127.0.0.1:8080/mcp":   "http://127.0.0.1:8080",
	}
	for in, want := range cases {
		if got := normalizeOrigin(in); got != want {
			t.Errorf("normalizeOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}
