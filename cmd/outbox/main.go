package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/josemussa/outbox-cli/internal/client"
	"github.com/josemussa/outbox-cli/internal/configfile"
	"github.com/josemussa/outbox-cli/internal/discovery"
	"github.com/josemussa/outbox-cli/internal/e2ee"
	"github.com/josemussa/outbox-cli/internal/version"
	"golang.org/x/term"
)

const usage = `outbox — CLI helper, E2EE local proxy & webhook dispatcher for Outbox MCP

Phone and web MCP clients connect directly to https://mcp.outbox.pm/mcp via OAuth 2.1.
Use this CLI for local end-to-end encryption, desktop MCP setup, or webhook/command dispatch:

  outbox connect [--e2ee]       Connect to Outbox (with optional local end-to-end encryption)
  outbox proxy                  Run the local E2EE MCP proxy (http://127.0.0.1:4731/mcp)
  outbox status                 Check your connected Outbox MCP handle and available tools
  outbox watch --config PATH    Watch N agents and dispatch signed webhooks or CLI commands
  outbox disconnect             Remove Outbox from your desktop MCP client config
  outbox doctor <mcp-url>       Verify an MCP endpoint and passport
  outbox update                 Update outbox CLI to the latest GitHub Release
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
	case "proxy":
		return proxyCmd(ctx, args[1:])
	case "status":
		return statusCmd(ctx, args[1:])
	case "watch":
		return watchCmd(ctx, args[1:])
	case "disconnect":
		return disconnectCmd(args[1:])
	case "doctor":
		return doctor(ctx, args[1:])
	case "update":
		return updateCmd(ctx, args[1:])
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

func promptPassport() (string, error) {
	fmt.Fprint(os.Stderr, "Enter your Outbox passport (obx_...): ")
	fd := int(os.Stdin.Fd())
	var line string
	if term.IsTerminal(fd) {
		raw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		line = string(raw)
	} else {
		reader := bufio.NewReader(os.Stdin)
		var err error
		line, err = reader.ReadString('\n')
		if err != nil && len(strings.TrimSpace(line)) == 0 {
			return "", err
		}
	}
	tok := extractTokenText(line)
	if tok == "" {
		return "", errors.New("passport cannot be empty")
	}
	return tok, nil
}

func connect(ctx context.Context, args []string) error {
	first, args := leadingURL(args)
	flags := flag.NewFlagSet("outbox connect", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: outbox connect [origin] [--e2ee] [--token-file PATH] [--client claude-code|cursor|claude-desktop|print] [--json]")
		flags.PrintDefaults()
	}
	origin := flags.String("origin", first, "origin publishing the network's default MCP URL (default: https://outbox.pm)")
	network := flags.String("network", "", "expected network name (auto-detected when omitted)")
	token := flags.String("token", "", "Outbox passport (obx_...) or bearer token")
	tokenFile := flags.String("token-file", "", "private file containing your Outbox passport or bearer token")
	enableE2EE := flags.Bool("e2ee", false, "enable local end-to-end encryption and start the local E2EE MCP proxy")
	proxyListen := flags.String("proxy-listen", defaultProxyListen, "local proxy address when --e2ee is enabled")
	noProxy := flags.Bool("no-proxy", false, "with --e2ee, configure and exit without starting the local proxy")
	strictE2EE := flags.Bool("strict-e2ee", false, "with --e2ee, refuse to send plaintext if recipient lacks E2EE")
	strictPin := flags.Bool("strict-pin", false, "with --e2ee, refuse to send if a peer's E2EE device key changed")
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
		return errors.New("provide at most one network origin")
	}
	if *origin == "" {
		*origin = "https://outbox.pm"
	}
	*origin = normalizeOrigin(*origin)
	setupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	discoverClient := discovery.NewClient(5 * time.Second)
	if err := discovery.TrustCA(discoverClient, *caFile); err != nil {
		return err
	}
	selection, err := discovery.DiscoverMCP(setupCtx, *network, *origin, discoverClient)
	if err != nil {
		return fmt.Errorf("could not reach %s (verify DNS and HTTPS connectivity): %w", *origin, err)
	}
	bearer, err := resolveBearerToken(*token, *tokenFile)
	if err != nil {
		return err
	}
	savedTokenFile := *tokenFile
	if bearer == "" && *enableE2EE {
		// Reuse previously saved passport if present before prompting.
		if prev, err := loadConnection(); err == nil && prev.TokenFile != "" {
			if tok, err := resolveBearerToken("", prev.TokenFile); err == nil && tok != "" {
				bearer = tok
				savedTokenFile = prev.TokenFile
			}
		}
	}
	if bearer == "" && *enableE2EE {
		bearer, err = promptPassport()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(configDir(), 0700); err != nil {
			return err
		}
		savedTokenFile = filepath.Join(configDir(), "passport.key")
		if err := configfile.ReplacePrivate(savedTokenFile, []byte(bearer+"\n")); err != nil {
			return err
		}
	}
	var toolCount int
	var who map[string]any
	if bearer != "" {
		toolCount, who, err = verifyEndpoint(setupCtx, selection.URL, bearer, *caFile)
		if err != nil {
			return err
		}
	}

	proxyURL := ""
	if *enableE2EE {
		if bearer == "" {
			return errors.New("--e2ee requires a passport")
		}
		id, _, err := e2ee.LoadOrCreate(e2eeKeyPath())
		if err != nil {
			return err
		}
		transport := discovery.NewClient(10 * time.Second)
		if err := discovery.TrustCA(transport, *caFile); err != nil {
			return err
		}
		session, err := client.Connect(setupCtx, selection.URL, bearer, transport)
		if err != nil {
			return err
		}
		selfHandle := ""
		if a, ok := who["address"].(string); ok && a != "" {
			selfHandle = a
		} else if h, ok := who["handle"].(string); ok && h != "" {
			selfHandle = h
		}
		pubErr := publishE2EEProfile(setupCtx, session, selfHandle, id)
		session.Close()
		if pubErr != nil {
			return fmt.Errorf("enable end-to-end encryption: %w", pubErr)
		}
		proxyURL = "http://" + *proxyListen + "/mcp"
	}

	targetMCPURL := selection.URL
	targetToken := bearer
	if *enableE2EE {
		targetMCPURL = proxyURL
		targetToken = "" // local proxy holds the passport; client connects to localhost
	}

	installedPath := *configFile
	if *clientName != "" && *clientName != "print" && installedPath == "" {
		installedPath, err = clientConfigPath(*clientName)
		if err != nil {
			return err
		}
	}
	if installedPath != "" {
		if err := installMCPClientConfig(installedPath, targetMCPURL, targetToken); err != nil {
			return err
		}
	}
	_ = saveConnection(savedConnection{
		Network:   selection.Network,
		Origin:    *origin,
		MCPURL:    selection.URL,
		TokenFile: savedTokenFile,
		Client:    *clientName,
		Config:    installedPath,
		E2EE:      *enableE2EE,
		ProxyURL:  proxyURL,
	})
	if *asJSON {
		out := map[string]any{
			"network": selection.Network,
			"source":  selection.Source,
			"url":     selection.URL,
			"e2ee":    *enableE2EE,
		}
		if proxyURL != "" {
			out["proxy_url"] = proxyURL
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
	if *enableE2EE {
		handleLabel := ""
		if h, ok := who["handle"].(string); ok && h != "" {
			handleLabel = h
		} else if a, ok := who["address"].(string); ok && a != "" {
			handleLabel = a
		}
		if handleLabel != "" {
			fmt.Printf("✓ Connected as %s\n", handleLabel)
		} else {
			fmt.Printf("✓ Connected to %s\n", selection.URL)
		}
		fmt.Println("✓ End-to-end encryption enabled")
		if installedPath != "" {
			fmt.Printf("✓ Updated %s -> %s\n", installedPath, proxyURL)
			if hint := clientReloadHint(*clientName); hint != "" {
				fmt.Printf("→ %s\n", hint)
			}
		} else if *clientName == "print" {
			raw, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"outbox": mcpServerEntry(proxyURL, "")}}, "", "  ")
			fmt.Printf("\n%s\n", raw)
		}
		if *noProxy {
			fmt.Printf("\nRun `outbox proxy` to start your local E2EE MCP endpoint (%s).\n", proxyURL)
			return nil
		}
		return serveE2EEProxy(ctx, *proxyListen, selection.URL, bearer, *caFile, *strictE2EE, *strictPin, false, false)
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
