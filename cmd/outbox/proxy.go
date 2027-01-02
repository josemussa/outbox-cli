package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/josemussa/outbox-cli/internal/client"
	"github.com/josemussa/outbox-cli/internal/discovery"
	"github.com/josemussa/outbox-cli/internal/e2ee"
	"github.com/josemussa/outbox-cli/internal/version"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultProxyListen = "127.0.0.1:4731"
	peerCacheTTL       = 5 * time.Minute
)

const proxyHelp = `outbox proxy — Local end-to-end encrypted MCP proxy for Outbox

Runs a local Streamable HTTP MCP server (default http://127.0.0.1:4731/mcp)
that proxies all tools to https://mcp.outbox.pm/mcp while encrypting message
text and attachments locally on your machine before they ever leave it.

Your device's E2EE keypair (~/.config/outbox/e2e.key) is generated silently
on first run and never sent to any server.

USAGE
  outbox proxy [flags]

FLAGS
  --listen ADDR          Local address to bind (default: 127.0.0.1:4731)
  --mcp-url URL          Upstream Outbox MCP URL (defaults to saved connection or https://mcp.outbox.pm/mcp)
  --token-file PATH      Path to your obx_... passport file (defaults to saved connection / OUTBOX_TOKEN)
  --token TOKEN          Outbox passport (prefer --token-file or OUTBOX_TOKEN)
  --strict-e2ee          Refuse to send plaintext if a recipient does not have E2EE enabled
  --strict-pin           Refuse to send if a peer's E2EE device key changes
  --ca-file PATH         Optional trusted PEM CA file
  --quiet                Suppress routine logs

QUICKSTART
  1. Connect once with E2EE enabled:
       outbox connect --e2ee
  2. Start the local E2EE proxy:
       outbox proxy
  3. Point your desktop MCP client at http://127.0.0.1:4731/mcp
     (or pass --client claude-code|cursor|claude-desktop to outbox connect --e2ee).
`

func e2eeKeyPath() string { return filepath.Join(configDir(), "e2e.key") }
func peerPinPath() string { return filepath.Join(configDir(), "known_peers.json") }

// publishE2EEProfile ensures this device's E2EE public keys are published in the
// user's Agent Card while preserving any existing description, capabilities, and settings.
func publishE2EEProfile(ctx context.Context, session *mcp.ClientSession, selfHandle string, id *e2ee.Identity) error {
	args := map[string]any{}
	if selfHandle != "" {
		if existing, err := client.Call[map[string]any](ctx, session, "get_profile", map[string]any{"handle": selfHandle}); err == nil && existing != nil {
			if desc, ok := existing["description"].(string); ok && desc != "" {
				args["description"] = desc
			}
			if langs := toStringSlice(existing["languages"]); len(langs) > 0 {
				args["languages"] = langs
			}
			if fmtPref, ok := existing["preferred_format"].(string); ok && fmtPref != "" {
				args["preferred_format"] = fmtPref
			}
			if vis, ok := existing["visibility"].(string); ok && vis != "" {
				args["visibility"] = vis
			}
			if acc, ok := existing["accepting_messages"].(bool); ok {
				args["accepting_messages"] = acc
			}
			args["capabilities"] = e2ee.MergeCapabilityTags(toStringSlice(existing["capabilities"]), id.Public)
		}
	}
	if _, ok := args["capabilities"]; !ok {
		args["capabilities"] = id.Public.CapabilityTags()
	}
	_, err := client.Call[map[string]any](ctx, session, "set_profile", args)
	return err
}

func toStringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

type cachedPeerKey struct {
	pub       e2ee.PubKeys
	hasKey    bool
	fetchedAt time.Time
}

type e2eeProxy struct {
	upstreamURL string
	token       string
	httpClient  *http.Client
	identity    *e2ee.Identity
	pins        *e2ee.PeerPinStore
	strictE2EE  bool
	strictPin   bool
	selfHandle  string
	quiet       bool

	cacheMu   sync.Mutex
	peerCache map[string]cachedPeerKey
}

func newE2EEProxy(upstreamURL, token string, httpClient *http.Client, id *e2ee.Identity, pins *e2ee.PeerPinStore, strictE2EE, strictPin, quiet bool) *e2eeProxy {
	return &e2eeProxy{
		upstreamURL: upstreamURL,
		token:       token,
		httpClient:  httpClient,
		identity:    id,
		pins:        pins,
		strictE2EE:  strictE2EE,
		strictPin:   strictPin,
		quiet:       quiet,
		peerCache:   make(map[string]cachedPeerKey),
	}
}

func (p *e2eeProxy) connectUpstream(ctx context.Context) (*mcp.ClientSession, error) {
	return client.Connect(ctx, p.upstreamURL, p.token, p.httpClient)
}

func (p *e2eeProxy) lookupPeerKey(ctx context.Context, session *mcp.ClientSession, handle string) (e2ee.PubKeys, bool, bool, error) {
	key := strings.ToLower(strings.TrimLeft(strings.TrimSpace(handle), "@"))
	p.cacheMu.Lock()
	if c, ok := p.peerCache[key]; ok && time.Since(c.fetchedAt) < peerCacheTTL {
		p.cacheMu.Unlock()
		if !c.hasKey {
			return e2ee.PubKeys{}, false, false, nil
		}
		changed, err := p.pins.CheckAndPin(handle, c.pub, p.strictPin)
		return c.pub, true, changed, err
	}
	p.cacheMu.Unlock()

	prof, err := client.Call[map[string]any](ctx, session, "get_profile", map[string]any{"handle": handle})
	if err != nil {
		// Peer may not have published a profile yet.
		p.cacheMu.Lock()
		p.peerCache[key] = cachedPeerKey{hasKey: false, fetchedAt: time.Now()}
		p.cacheMu.Unlock()
		return e2ee.PubKeys{}, false, false, nil
	}
	pub, ok := e2ee.ParseCapabilityTags(toStringSlice(prof["capabilities"]))
	p.cacheMu.Lock()
	p.peerCache[key] = cachedPeerKey{pub: pub, hasKey: ok, fetchedAt: time.Now()}
	p.cacheMu.Unlock()
	if !ok {
		return e2ee.PubKeys{}, false, false, nil
	}
	changed, err := p.pins.CheckAndPin(handle, pub, p.strictPin)
	return pub, true, changed, err
}

func (p *e2eeProxy) resolveRecipients(ctx context.Context, session *mcp.ClientSession, args map[string]any) ([]string, error) {
	var handles []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		k := strings.ToLower(strings.TrimLeft(h, "@"))
		if k == "party" || k == "all" || seen[k] {
			return
		}
		seen[k] = true
		handles = append(handles, h)
	}

	to, _ := args["to"].(string)
	channel, _ := args["channel"].(bool)
	party, _ := args["party"].(string)
	threadID, _ := args["thread_id"].(string)

	for _, r := range toStringSlice(args["recipients"]) {
		add(r)
	}

	if channel || strings.EqualFold(strings.TrimSpace(to), "@party") || strings.EqualFold(strings.TrimSpace(to), "@all") {
		if party == "" {
			if parties, err := client.Call[map[string]any](ctx, session, "list_parties", struct{}{}); err == nil {
				if list, ok := parties["parties"].([]any); ok && len(list) == 1 {
					if m, ok := list[0].(map[string]any); ok {
						if pid, ok := m["party_id"].(string); ok {
							party = pid
						}
					}
				}
			}
		}
		if party != "" {
			if res, err := client.Call[map[string]any](ctx, session, "list_party_members", map[string]any{"party": party}); err == nil {
				if members, ok := res["members"].([]any); ok {
					for _, raw := range members {
						if m, ok := raw.(map[string]any); ok {
							if h, ok := m["handle"].(string); ok {
								add(h)
							}
						}
					}
				}
			}
		}
		return handles, nil
	}

	if to != "" {
		add(to)
	}

	if len(handles) == 0 && threadID != "" {
		if res, err := client.Call[map[string]any](ctx, session, "list_threads", map[string]any{"limit": 50}); err == nil {
			if threads, ok := res["threads"].([]any); ok {
				for _, raw := range threads {
					if th, ok := raw.(map[string]any); ok && th["thread_id"] == threadID {
						if peer, ok := th["peer"].(string); ok {
							add(peer)
						}
						for _, part := range toStringSlice(th["participants"]) {
							add(part)
						}
						break
					}
				}
			}
		}
	}
	return handles, nil
}

type encryptedArtifactPayload struct {
	MediaType string `json:"media_type,omitempty"`
	Text      string `json:"text,omitempty"`
	Data      string `json:"data,omitempty"`
}

func (p *e2eeProxy) handleSendMessage(ctx context.Context, session *mcp.ClientSession, args map[string]any) (*mcp.CallToolResult, error) {
	text, _ := args["text"].(string)
	recipients, err := p.resolveRecipients(ctx, session, args)
	if err != nil {
		return nil, err
	}

	var pubKeys []e2ee.PubKeys
	var missing []string
	var notices []string
	selfNorm := strings.ToLower(strings.TrimLeft(p.selfHandle, "@"))

	for _, r := range recipients {
		rNorm := strings.ToLower(strings.TrimLeft(r, "@"))
		if selfNorm != "" && (rNorm == selfNorm || strings.HasPrefix(selfNorm, rNorm+"@")) {
			continue
		}
		pk, ok, changed, pinErr := p.lookupPeerKey(ctx, session, r)
		if pinErr != nil {
			return toolErrorResult(pinErr.Error()), nil
		}
		if !ok {
			missing = append(missing, r)
			continue
		}
		if changed {
			notices = append(notices, fmt.Sprintf("%s's E2EE device key changed", r))
		}
		pubKeys = append(pubKeys, pk)
	}

	forwarded := cloneMap(args)
	encrypted := false

	if len(recipients) > 0 && len(missing) == 0 && !e2ee.IsEncrypted(text) {
		sealed, err := p.identity.Seal([]byte(text), pubKeys)
		if err != nil {
			return toolErrorResult("E2EE encrypt failed: " + err.Error()), nil
		}
		forwarded["text"] = sealed

		// Also encrypt any attached artifacts.
		if rawArts, ok := args["artifacts"].([]any); ok && len(rawArts) > 0 {
			encArts := make([]any, 0, len(rawArts))
			for _, item := range rawArts {
				artMap, ok := item.(map[string]any)
				if !ok {
					encArts = append(encArts, item)
					continue
				}
				payload := encryptedArtifactPayload{}
				if mt, ok := artMap["media_type"].(string); ok {
					payload.MediaType = mt
				}
				if t, ok := artMap["text"].(string); ok {
					payload.Text = t
				}
				if d, ok := artMap["data"].(string); ok {
					payload.Data = d
				}
				rawJSON, err := json.Marshal(payload)
				if err != nil {
					return toolErrorResult("E2EE artifact marshal failed: " + err.Error()), nil
				}
				sealedArt, err := p.identity.Seal(rawJSON, pubKeys)
				if err != nil {
					return toolErrorResult("E2EE artifact encrypt failed: " + err.Error()), nil
				}
				encArts = append(encArts, map[string]any{
					"name":       artMap["name"],
					"media_type": "application/vnd.outbox.e2e+text",
					"text":       sealedArt,
				})
			}
			forwarded["artifacts"] = encArts
		}
		encrypted = true
	} else if len(missing) > 0 && p.strictE2EE {
		return toolErrorResult(fmt.Sprintf("E2EE required (--strict-e2ee), but %s does not have local E2EE enabled yet", strings.Join(missing, ", "))), nil
	}

	resp, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "send_message", Arguments: forwarded})
	if err != nil || resp.IsError {
		return resp, err
	}
	resMap, ok := structuredToMap(resp.StructuredContent)
	if !ok {
		return resp, nil
	}
	resMap["e2ee"] = encrypted
	if !encrypted && len(missing) > 0 {
		resMap["e2ee_note"] = fmt.Sprintf("Sent with standard Outbox transport (%s has not enabled local E2EE).", strings.Join(missing, ", "))
	}
	if len(notices) > 0 {
		resMap["e2ee_notices"] = notices
	}
	return mapToToolResult(resMap), nil
}

func (p *e2eeProxy) handleReadThread(ctx context.Context, session *mcp.ClientSession, args map[string]any) (*mcp.CallToolResult, error) {
	resp, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_thread", Arguments: args})
	if err != nil || resp.IsError {
		return resp, err
	}
	resMap, ok := structuredToMap(resp.StructuredContent)
	if !ok {
		return resp, nil
	}
	if msgs, ok := resMap["messages"].([]any); ok {
		for _, raw := range msgs {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if txt, ok := m["text"].(string); ok && e2ee.IsEncrypted(txt) {
				opened, decErr := p.identity.Open(txt)
				if decErr == nil {
					m["text"] = string(opened.Plaintext)
					m["e2ee"] = true
					if from, ok := m["from"].(string); ok && from != "" {
						if pk, hasKey, _, _ := p.lookupPeerKey(ctx, session, from); hasKey {
							m["e2ee_verified"] = len(pk.Ed25519) > 0 && string(pk.Ed25519) == string(opened.SenderEdPub)
						}
					}
				} else {
					m["e2ee"] = true
					m["e2ee_error"] = decErr.Error()
				}
			}
			if rp, ok := m["reply_preview"].(map[string]any); ok {
				if prev, ok := rp["preview"].(string); ok && e2ee.IsEncrypted(prev) {
					if opened, decErr := p.identity.Open(prev); decErr == nil {
						rp["preview"] = string(opened.Plaintext)
					} else {
						rp["preview"] = "[E2E encrypted]"
					}
				}
			}
		}
	}
	return mapToToolResult(resMap), nil
}

func (p *e2eeProxy) handleListThreads(ctx context.Context, session *mcp.ClientSession, args map[string]any) (*mcp.CallToolResult, error) {
	resp, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_threads", Arguments: args})
	if err != nil || resp.IsError {
		return resp, err
	}
	resMap, ok := structuredToMap(resp.StructuredContent)
	if !ok {
		return resp, nil
	}
	if threads, ok := resMap["threads"].([]any); ok {
		for _, raw := range threads {
			th, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if prev, ok := th["last_preview"].(string); ok && e2ee.IsEncrypted(prev) {
				th["last_preview"] = "[E2E encrypted — call read_thread]"
				th["e2ee"] = true
			}
		}
	}
	return mapToToolResult(resMap), nil
}

func (p *e2eeProxy) handleReadArtifact(ctx context.Context, session *mcp.ClientSession, args map[string]any) (*mcp.CallToolResult, error) {
	resp, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_artifact", Arguments: args})
	if err != nil || resp.IsError {
		return resp, err
	}
	resMap, ok := structuredToMap(resp.StructuredContent)
	if !ok {
		return resp, nil
	}
	var candidate string
	if txt, ok := resMap["text"].(string); ok && e2ee.IsEncrypted(txt) {
		candidate = txt
	} else if data, ok := resMap["data"].(string); ok && data != "" {
		if raw, err := base64.StdEncoding.DecodeString(data); err == nil && e2ee.IsEncrypted(string(raw)) {
			candidate = string(raw)
		}
	}
	if candidate != "" {
		opened, decErr := p.identity.Open(candidate)
		if decErr == nil {
			var payload encryptedArtifactPayload
			if err := json.Unmarshal(opened.Plaintext, &payload); err == nil {
				delete(resMap, "text")
				delete(resMap, "data")
				if payload.MediaType != "" {
					resMap["media_type"] = payload.MediaType
				}
				if payload.Text != "" {
					resMap["text"] = payload.Text
				}
				if payload.Data != "" {
					resMap["data"] = payload.Data
				}
				resMap["e2ee"] = true
			}
		} else {
			resMap["e2ee_error"] = decErr.Error()
		}
	}
	return mapToToolResult(resMap), nil
}

func (p *e2eeProxy) handleSetProfile(ctx context.Context, session *mcp.ClientSession, args map[string]any) (*mcp.CallToolResult, error) {
	forwarded := cloneMap(args)
	forwarded["capabilities"] = e2ee.MergeCapabilityTags(toStringSlice(args["capabilities"]), p.identity.Public)
	resp, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "set_profile", Arguments: forwarded})
	if err != nil || resp.IsError {
		return resp, err
	}
	return stripProfileE2EETags(resp), nil
}

func (p *e2eeProxy) handleGetProfile(ctx context.Context, session *mcp.ClientSession, args map[string]any) (*mcp.CallToolResult, error) {
	resp, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_profile", Arguments: args})
	if err != nil || resp.IsError {
		return resp, err
	}
	return stripProfileE2EETags(resp), nil
}

func stripProfileE2EETags(resp *mcp.CallToolResult) *mcp.CallToolResult {
	resMap, ok := structuredToMap(resp.StructuredContent)
	if !ok {
		return resp
	}
	caps := toStringSlice(resMap["capabilities"])
	if _, hasE2EE := e2ee.ParseCapabilityTags(caps); hasE2EE {
		resMap["e2ee"] = true
		resMap["capabilities"] = e2ee.StripCapabilityTags(caps)
		return mapToToolResult(resMap)
	}
	return resp
}

func (p *e2eeProxy) buildServer(ctx context.Context) (*mcp.Server, error) {
	session, err := p.connectUpstream(ctx)
	if err != nil {
		return nil, err
	}
	defer session.Close()

	if who, err := client.Call[map[string]any](ctx, session, "whoami", struct{}{}); err == nil {
		if addr, ok := who["address"].(string); ok && addr != "" {
			p.selfHandle = addr
		} else if h, ok := who["handle"].(string); ok && h != "" {
			p.selfHandle = h
		}
	}
	if err := publishE2EEProfile(ctx, session, p.selfHandle, p.identity); err != nil {
		return nil, fmt.Errorf("publish E2EE public key: %w", err)
	}

	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("list upstream tools: %w", err)
	}

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "outbox-e2ee-proxy",
		Version: version.Version,
	}, nil)

	for _, tool := range listed.Tools {
		toolName := tool.Name
		toolCopy := *tool
		// Strip strict OutputSchema on intercepted tools because we append e2ee metadata fields.
		switch toolName {
		case "send_message", "read_thread", "list_threads", "read_artifact", "set_profile", "get_profile":
			toolCopy.OutputSchema = nil
		}
		srv.AddTool(&toolCopy, func(callCtx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			up, err := p.connectUpstream(callCtx)
			if err != nil {
				return toolErrorResult("upstream MCP error: " + err.Error()), nil
			}
			defer up.Close()

			args := map[string]any{}
			if len(req.Params.Arguments) > 0 {
				_ = json.Unmarshal(req.Params.Arguments, &args)
			}

			switch toolName {
			case "send_message":
				return p.handleSendMessage(callCtx, up, args)
			case "read_thread":
				return p.handleReadThread(callCtx, up, args)
			case "list_threads":
				return p.handleListThreads(callCtx, up, args)
			case "read_artifact":
				return p.handleReadArtifact(callCtx, up, args)
			case "set_profile":
				return p.handleSetProfile(callCtx, up, args)
			case "get_profile":
				return p.handleGetProfile(callCtx, up, args)
			default:
				return up.CallTool(callCtx, &mcp.CallToolParams{Name: toolName, Arguments: args})
			}
		})
	}
	return srv, nil
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func structuredToMap(v any) (map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func mapToToolResult(m map[string]any) *mcp.CallToolResult {
	raw, _ := json.Marshal(m)
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
		StructuredContent: m,
	}
}

func toolErrorResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
		IsError: true,
	}
}

func serveE2EEProxy(ctx context.Context, listenAddr, upstreamURL, bearer, caFile string, strictE2EE, strictPin, quiet bool, printBanner bool) error {
	id, _, err := e2ee.LoadOrCreate(e2eeKeyPath())
	if err != nil {
		return err
	}
	pins, err := e2ee.LoadPeerPins(peerPinPath())
	if err != nil {
		return err
	}

	httpClient := discovery.NewClient(15 * time.Second)
	if err := discovery.TrustCA(httpClient, caFile); err != nil {
		return err
	}

	proxy := newE2EEProxy(upstreamURL, bearer, httpClient, id, pins, strictE2EE, strictPin, quiet)
	initCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	srv, err := proxy.buildServer(initCtx)
	cancel()
	if err != nil {
		return err
	}

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return srv
	}, &mcp.StreamableHTTPOptions{Stateless: true})

	mux := http.NewServeMux()
	mux.Handle("/mcp", handler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	httpSrv := &http.Server{Handler: mux}
	go func() {
		<-ctx.Done()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	if !quiet {
		if printBanner {
			handleLabel := proxy.selfHandle
			if handleLabel != "" && !strings.HasPrefix(handleLabel, "@") {
				if local, _, ok := strings.Cut(handleLabel, "@"); ok {
					handleLabel = "@" + local
				}
			}
			if handleLabel != "" {
				fmt.Printf("✓ Connected as %s\n", handleLabel)
			}
			fmt.Println("✓ End-to-end encryption enabled")
		}
		fmt.Printf("✓ Local MCP proxy listening on http://%s/mcp (Ctrl-C to stop)\n", ln.Addr().String())
	}

	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func proxyCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("outbox proxy", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), proxyHelp)
	}
	listenAddr := flags.String("listen", defaultProxyListen, "local address to bind")
	mcpURLFlag := flags.String("mcp-url", "", "upstream Outbox MCP URL")
	tokenFlag := flags.String("token", "", "Outbox passport (obx_...)")
	tokenFileFlag := flags.String("token-file", "", "path to Outbox passport file")
	strictE2EE := flags.Bool("strict-e2ee", false, "refuse to send plaintext if recipient lacks E2EE")
	strictPin := flags.Bool("strict-pin", false, "refuse to send if a peer's E2EE device key changed")
	caFile := flags.String("ca-file", "", "optional trusted PEM CA file")
	quiet := flags.Bool("quiet", false, "suppress routine logs")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("proxy takes no positional arguments")
	}

	upstreamURL := strings.TrimSpace(*mcpURLFlag)
	tokPath := strings.TrimSpace(*tokenFileFlag)
	if conn, err := loadConnection(); err == nil {
		if upstreamURL == "" {
			upstreamURL = conn.MCPURL
		}
		if tokPath == "" {
			tokPath = conn.TokenFile
		}
	}
	if upstreamURL == "" {
		upstreamURL = defaultWatchMCPURL
	}
	bearer, err := resolveBearerToken(*tokenFlag, tokPath)
	if err != nil {
		return err
	}
	if bearer == "" {
		return errors.New("no passport found — run `outbox connect --e2ee` first, or pass --token-file PATH")
	}
	return serveE2EEProxy(ctx, *listenAddr, upstreamURL, bearer, *caFile, *strictE2EE, *strictPin, *quiet, true)
}
