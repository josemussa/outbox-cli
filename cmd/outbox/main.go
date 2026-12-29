package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/josemussa/outbox-cli/internal/discovery"
	"github.com/josemussa/outbox-cli/internal/version"
)

const usage = `outbox — CLI helper & multi-agent webhook/command dispatcher for Outbox MCP

Phone and web MCP clients connect directly to https://mcp.outbox.pm/mcp via OAuth 2.1.
Use this CLI to connect desktop MCP apps, inspect status, or run a webhook/command watcher:

  outbox connect <origin>       Discover /mcp, configure your desktop MCP client, and verify
  outbox status                 Check your connected Outbox MCP handle and available tools
  outbox watch --config PATH    Watch N agents and dispatch signed webhooks or CLI commands
  outbox disconnect             Remove Outbox from your desktop MCP client config
  outbox doctor <mcp-url>       Verify an MCP endpoint and passport
  outbox version                Print CLI version

Run any command with --help for its full options and config schema.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "outbox:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(usage)
		return nil
	}
	switch args[0] {
	case "connect":
		return connect(ctx, args[1:])
	case "status":
		return statusCmd(ctx, args[1:])
	case "watch":
		return watchCmd(ctx, args[1:])
	case "disconnect":
		return disconnectCmd(args[1:])
	case "doctor":
		return doctor(ctx, args[1:])
	case "version", "--version", "-v":
		fmt.Printf("outbox %s\n", version.Version)
		return nil
	default:
		return fmt.Errorf("unknown command %q (run `outbox --help`)", args[0])
	}
}

func normalizeOrigin(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimRight(s, "/")
	}
	// Accept pasted /mcp URLs (e.g. https://mcp.outbox.pm/mcp) seamlessly as well as bare origins.
	if p := strings.TrimRight(u.Path, "/"); p == "" || p == "/mcp" {
		return u.Scheme + "://" + u.Host
	}
	return strings.TrimRight(s, "/")
}

func leadingURL(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func connect(ctx context.Context, args []string) error {
	first, args := leadingURL(args)
	flags := flag.NewFlagSet("outbox connect", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: outbox connect <origin> [--network name] [--token-file PATH] [--client claude-code|cursor|claude-desktop|print] [--json]")
		flags.PrintDefaults()
	}
	origin := flags.String("origin", first, "origin publishing the network's default MCP URL (e.g. https://outbox.pm)")
	network := flags.String("network", "", "expected network name (auto-detected when omitted)")
	token := flags.String("token", "", "Outbox passport (obx_...) or bearer token")
	tokenFile := flags.String("token-file", "", "private file containing your Outbox passport or bearer token")
	clientName := flags.String("client", "", "desktop MCP client to configure (claude-code, cursor, claude-desktop, or print)")
	configFile := flags.String("client-config", "", "explicit path to MCP client config JSON")
	caFile := flags.String("ca-file", "", "PEM file containing your operator's trusted CA")
	asJSON := flags.Bool("json", false, "print machine-readable connection information")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *origin == "" && flags.NArg() == 1 {
		*origin = flags.Arg(0)
	} else if flags.NArg() != 0 {
		return errors.New("provide one network origin")
	}
	if *origin == "" {
		return errors.New("provide a network origin, for example `outbox connect https://outbox.pm`")
	}
	*origin = normalizeOrigin(*origin)
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	discoverClient := discovery.NewClient(5 * time.Second)
	if err := discovery.TrustCA(discoverClient, *caFile); err != nil {
		return err
	}
	selection, err := discovery.DiscoverMCP(ctx, *network, *origin, discoverClient)
	if err != nil {
		return fmt.Errorf("could not reach %s (verify DNS and HTTPS connectivity): %w", *origin, err)
	}
	bearer, err := resolveBearerToken(*token, *tokenFile)
	if err != nil {
		return err
	}
	var toolCount int
	var who map[string]any
	if bearer != "" {
		toolCount, who, err = verifyEndpoint(ctx, selection.URL, bearer, *caFile)
		if err != nil {
			return err
		}
	}
	installedPath := *configFile
	if *clientName != "" && *clientName != "print" && installedPath == "" {
		installedPath, err = clientConfigPath(*clientName)
		if err != nil {
			return err
		}
	}
	if installedPath != "" {
		if err := installMCPClientConfig(installedPath, selection.URL, bearer); err != nil {
			return err
		}
	}
	_ = saveConnection(savedConnection{
		Network:   selection.Network,
		Origin:    *origin,
		MCPURL:    selection.URL,
		TokenFile: *tokenFile,
		Client:    *clientName,
		Config:    installedPath,
	})
	if *asJSON {
		out := map[string]any{
			"network": selection.Network,
			"source":  selection.Source,
			"url":     selection.URL,
		}
		if toolCount > 0 {
			out["verified"] = true
			out["tools"] = toolCount
		}
		if who != nil {
			out["whoami"] = who
		}
		if installedPath != "" {
			out["client_config"] = installedPath
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	fmt.Printf("  ✓ Network    %s (%s)\n", selection.Network, selection.Source)
	fmt.Printf("  ✓ MCP URL    %s (Stateless Streamable HTTP)\n", selection.URL)
	if toolCount > 0 {
		handleLabel := ""
		if h, ok := who["handle"].(string); ok && h != "" {
			handleLabel = " as " + h
		} else if a, ok := who["address"].(string); ok && a != "" {
			handleLabel = " as " + a
		}
		fmt.Printf("  ✓ Verified   authenticated%s · %d tools ready\n", handleLabel, toolCount)
	}
	if installedPath != "" {
		fmt.Printf("  ✓ Installed  updated %s\n", installedPath)
		if hint := clientReloadHint(*clientName); hint != "" {
			fmt.Printf("  → %s\n", hint)
		}
	} else if *clientName == "print" {
		raw, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"outbox": mcpServerEntry(selection.URL, bearer)}}, "", "  ")
		fmt.Printf("\n%s\n", raw)
	} else if bearer == "" {
		fmt.Printf("\nConnect from a phone/web MCP client using %s (OAuth 2.1),\n", selection.URL)
		fmt.Println("or pass --token-file PATH --client claude-code|cursor|claude-desktop to configure a desktop client.")
	}
	if next, ok := who["next_step"].(string); ok && next != "" {
		fmt.Printf("\n%s\n", next)
	}
	return nil
}

func clientReloadHint(clientName string) string {
	switch strings.ToLower(strings.TrimSpace(clientName)) {
	case "claude-code":
		return "Restart Claude Code or run /mcp to load Outbox."
	case "cursor":
		return "Restart Cursor (or reload MCP servers in Settings → MCP) to load Outbox."
	case "claude-desktop":
		return "Restart Claude Desktop to load Outbox."
	default:
		return "Restart your MCP client to load Outbox."
	}
}

func formatWhoamiSummary(who map[string]any) []string {
	if len(who) == 0 {
		return nil
	}
	var lines []string
	if addr, ok := who["address"].(string); ok && addr != "" {
		lines = append(lines, fmt.Sprintf("  Identity   %s", addr))
	}
	if ready, ok := who["replicas_ready"].(float64); ok {
		if target, ok := who["replicas_target"].(float64); ok && target > 0 {
			lines = append(lines, fmt.Sprintf("  Replicas   %d/%d ready", int(ready), int(target)))
		}
	}
	if parties, ok := who["parties_count"].(float64); ok {
		lines = append(lines, fmt.Sprintf("  Parties    %d active", int(parties)))
	}
	if unread, ok := who["unread_threads_count"].(float64); ok && unread > 0 {
		lines = append(lines, fmt.Sprintf("  Unread     %d thread(s)", int(unread)))
	}
	if warn, ok := who["warning"].(string); ok && warn != "" {
		lines = append(lines, fmt.Sprintf("  Warning    %s", warn))
	}
	return lines
}

func statusCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("outbox status", flag.ContinueOnError)
	token := flags.String("token", "", "Outbox passport (obx_...) or bearer token (or set OUTBOX_TOKEN)")
	tokenFile := flags.String("token-file", "", "override saved passport/token file")
	caFile := flags.String("ca-file", "", "PEM file containing your operator's trusted CA")
	asJSON := flags.Bool("json", false, "print machine-readable JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	conn, err := loadConnection()
	if err != nil {
		return err
	}
	tokPath := conn.TokenFile
	if *tokenFile != "" {
		tokPath = *tokenFile
	}
	bearer, err := resolveBearerToken(*token, tokPath)
	if err != nil {
		return err
	}
	var toolCount int
	var who map[string]any
	if bearer != "" {
		ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		toolCount, who, err = verifyEndpoint(ctx, conn.MCPURL, bearer, *caFile)
		if err != nil {
			return err
		}
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"connection": conn,
			"tools":      toolCount,
			"whoami":     who,
		})
	}
	fmt.Printf("  Network    %s\n", conn.Network)
	fmt.Printf("  MCP URL    %s\n", conn.MCPURL)
	if conn.Config != "" {
		fmt.Printf("  Client     %s\n", conn.Config)
	}
	if toolCount > 0 {
		fmt.Printf("  Status     ✓ connected · %d Outbox tools available\n", toolCount)
		for _, line := range formatWhoamiSummary(who) {
			fmt.Println(line)
		}
	} else if bearer == "" {
		fmt.Println("  Hint       pass --token-file PATH or set OUTBOX_TOKEN to verify live handle & inbox status")
	}
	return nil
}

func disconnectCmd(args []string) error {
	flags := flag.NewFlagSet("outbox disconnect", flag.ContinueOnError)
	configFile := flags.String("client-config", "", "explicit MCP client config JSON to remove outbox from")
	if err := flags.Parse(args); err != nil {
		return err
	}
	conn, err := loadConnection()
	target := *configFile
	if target == "" && err == nil {
		target = conn.Config
	}
	if target != "" {
		if err := removeMCPClientConfig(target); err != nil {
			return err
		}
		fmt.Printf("✓ Removed \"outbox\" from %s\n", target)
	}
	_ = os.Remove(connectionPath())
	fmt.Println("✓ Cleared saved Outbox desktop connection")
	return nil
}

func doctor(ctx context.Context, args []string) error {
	first, args := leadingURL(args)
	flags := flag.NewFlagSet("outbox doctor", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: outbox doctor <mcp-url> --token-file PATH")
		flags.PrintDefaults()
	}
	address := flags.String("url", first, "exact hosted HTTPS MCP URL")
	tokenFlag := flags.String("token", "", "Outbox passport (obx_...) or bearer token (or set OUTBOX_TOKEN)")
	tokenFile := flags.String("token-file", "", "private file containing the endpoint's bearer credential")
	caFile := flags.String("ca-file", "", "PEM file containing your operator's trusted CA")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *address == "" && flags.NArg() == 1 {
		*address = flags.Arg(0)
	} else if flags.NArg() != 0 {
		return errors.New("provide one MCP URL")
	}
	token, err := resolveBearerToken(*tokenFlag, *tokenFile)
	if err != nil {
		return err
	}
	if *address == "" || token == "" {
		return errors.New("provide the hosted MCP URL and a passport via --token, --token-file, or OUTBOX_TOKEN")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	toolCount, who, err := verifyEndpoint(ctx, *address, token, *caFile)
	if err != nil {
		return err
	}
	fmt.Printf("Connected to %s\nStreamable HTTP authentication passed · %d Outbox tools available\n", *address, toolCount)
	for _, line := range formatWhoamiSummary(who) {
		fmt.Println(line)
	}
	return nil
}
