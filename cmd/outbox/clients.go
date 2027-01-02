package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/josemussa/outbox-cli/internal/client"
	"github.com/josemussa/outbox-cli/internal/configfile"
	"github.com/josemussa/outbox-cli/internal/discovery"
)

type savedConnection struct {
	Network   string `json:"network"`
	Origin    string `json:"origin"`
	MCPURL    string `json:"mcp_url"`
	TokenFile string `json:"token_file,omitempty"`
	Client    string `json:"client,omitempty"`
	Config    string `json:"config_path,omitempty"`
	E2EE      bool   `json:"e2ee,omitempty"`
	ProxyURL  string `json:"proxy_url,omitempty"`
}

func configDir() string {
	if override := os.Getenv("OUTBOX_CONFIG_DIR"); override != "" {
		return override
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "outbox")
	}
	return ".outbox"
}

func connectionPath() string { return filepath.Join(configDir(), "connection.json") }

func saveConnection(conn savedConnection) error {
	if err := os.MkdirAll(configDir(), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(conn, "", "  ")
	if err != nil {
		return err
	}
	return configfile.ReplacePrivate(connectionPath(), append(raw, '\n'))
}

func loadConnection() (savedConnection, error) {
	var conn savedConnection
	if err := configfile.ReadConfig(connectionPath(), &conn); err != nil {
		return savedConnection{}, errors.New("no saved Outbox connection (run `outbox connect <origin>` first)")
	}
	return conn, nil
}

func mcpServerEntry(mcpURL, token string) map[string]any {
	entry := map[string]any{
		"type": "http",
		"url":  mcpURL,
	}
	if token != "" {
		entry["headers"] = map[string]string{
			"Authorization": "Bearer " + token,
		}
	}
	return entry
}

func extractTokenText(raw string) string {
	const quoteCut = "`\"'\u201c\u201d\u2018\u2019"
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var invFallback string
	for _, field := range strings.Fields(trimmed) {
		cand := strings.Trim(field, quoteCut+".,;:()[]")
		if strings.HasPrefix(cand, "obx_inv_") {
			if invFallback == "" {
				invFallback = cand
			}
			continue
		}
		if strings.HasPrefix(cand, "obx_") {
			return cand
		}
	}
	if invFallback != "" {
		return invFallback
	}
	return strings.Trim(trimmed, quoteCut)
}

func resolveBearerToken(flagToken, tokenFile string) (string, error) {
	if tok := extractTokenText(flagToken); tok != "" {
		return tok, nil
	}
	if tokenFile != "" {
		f, err := os.Open(tokenFile)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 16<<10+1))
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		if len(data) > 16<<10 {
			return "", errors.New("token file exceeds 16 KiB limit")
		}
		return extractTokenText(string(data)), nil
	}
	return extractTokenText(os.Getenv("OUTBOX_TOKEN")), nil
}

func clientConfigPath(name string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return clientConfigPathForOS(name, runtime.GOOS, home, os.Getenv("APPDATA"))
}

func clientConfigPathForOS(name, goos, home, appData string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "claude-code":
		return filepath.Join(home, ".claude.json"), nil
	case "cursor":
		return filepath.Join(home, ".cursor", "mcp.json"), nil
	case "claude-desktop":
		switch goos {
		case "darwin":
			return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), nil
		case "windows":
			if appData != "" {
				return filepath.Join(appData, "Claude", "claude_desktop_config.json"), nil
			}
			return filepath.Join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json"), nil
		default:
			return filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"), nil
		}
	default:
		return "", fmt.Errorf("unsupported desktop MCP client %q (supported: claude-code, cursor, claude-desktop, print)", name)
	}
}

func installMCPClientConfig(configPath, mcpURL, token string) error {
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		return err
	}
	doc := map[string]any{}
	if existing, err := os.ReadFile(configPath); err == nil && len(strings.TrimSpace(string(existing))) > 0 {
		if err := json.Unmarshal(existing, &doc); err != nil {
			return fmt.Errorf("parse existing %s: %w (fix or back up that file and retry)", configPath, err)
		}
		if doc == nil {
			doc = map[string]any{}
		}
	}
	servers, ok := doc["mcpServers"].(map[string]any)
	if !ok || servers == nil {
		servers = map[string]any{}
	}
	servers["outbox"] = mcpServerEntry(mcpURL, token)
	doc["mcpServers"] = servers
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return configfile.ReplacePrivate(configPath, append(raw, '\n'))
}

func removeMCPClientConfig(configPath string) error {
	existing, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	doc := map[string]any{}
	if err := json.Unmarshal(existing, &doc); err != nil {
		return err
	}
	servers, ok := doc["mcpServers"].(map[string]any)
	if !ok {
		return nil
	}
	if _, exists := servers["outbox"]; !exists {
		return nil
	}
	delete(servers, "outbox")
	doc["mcpServers"] = servers
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return configfile.ReplacePrivate(configPath, append(raw, '\n'))
}

func verifyEndpoint(ctx context.Context, mcpURL, token, caFile string) (int, map[string]any, error) {
	if strings.HasPrefix(strings.TrimSpace(token), "obx_inv_") {
		return 0, nil, errors.New("that looks like a party invite code (obx_inv_...), not your private Outbox passport (obx_...) — pass your passport in --token-file instead")
	}
	if _, err := discovery.ValidateMCPEndpoint(mcpURL); err != nil {
		return 0, nil, err
	}
	transport := discovery.NewClient(5 * time.Second)
	if err := discovery.TrustCA(transport, caFile); err != nil {
		return 0, nil, err
	}
	session, err := client.Connect(ctx, mcpURL, token, transport)
	if err != nil {
		if strings.Contains(err.Error(), "401") || strings.Contains(strings.ToLower(err.Error()), "unauthorized") {
			return 0, nil, fmt.Errorf("authentication failed (HTTP 401) — verify your obx_... passport matches %s and hasn't been revoked or rotated", mcpURL)
		}
		return 0, nil, fmt.Errorf("Streamable HTTP connection failed: %w", err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("MCP connected but could not list tools: %w", err)
	}
	required := map[string]bool{"send_message": false, "list_threads": false, "read_thread": false}
	hasWhoami := false
	for _, tool := range tools.Tools {
		if _, ok := required[tool.Name]; ok {
			required[tool.Name] = true
		}
		if tool.Name == "whoami" {
			hasWhoami = true
		}
	}
	for name, found := range required {
		if !found {
			return 0, nil, fmt.Errorf("the service is missing the Outbox tool %s", name)
		}
	}
	var who map[string]any
	if hasWhoami {
		who, _ = client.Call[map[string]any](ctx, session, "whoami", struct{}{})
	}
	return len(tools.Tools), who, nil
}
