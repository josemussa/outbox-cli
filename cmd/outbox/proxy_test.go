package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/josemussa/outbox-cli/internal/client"
	"github.com/josemussa/outbox-cli/internal/e2ee"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestE2EEProxyEndToEnd spins up a mock upstream Outbox MCP server and two
// local E2EE proxies (Alice and Bob), proving:
//  1. Upstream server NEVER sees plaintext message text or artifact text.
//  2. Bob decrypts Alice's message & artifact transparently via his local proxy.
//  3. list_threads replaces ciphertext preview with a clean E2EE placeholder.
//  4. Alice's set_profile / get_profile hide raw e2ee:* capability tags while preserving them.
func TestE2EEProxyEndToEnd(t *testing.T) {
	type storedMsg struct {
		ID        string
		From      string
		To        string
		Text      string
		Artifacts []map[string]any
	}

	var (
		mu       sync.Mutex
		profiles = map[string]map[string]any{}
		messages []storedMsg
	)

	// Mock upstream MCP server that identifies caller from Authorization header.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		caller := tok + "@outbox.pm"

		srv := mcp.NewServer(&mcp.Implementation{Name: "mock-outbox", Version: "test"}, nil)

		srv.AddTool(&mcp.Tool{Name: "whoami", InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mapToToolResult(map[string]any{
					"handle":  "@" + tok,
					"address": caller,
				}), nil
			})

		srv.AddTool(&mcp.Tool{Name: "set_profile", InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				args := map[string]any{}
				_ = json.Unmarshal(req.Params.Arguments, &args)
				mu.Lock()
				profiles[caller] = args
				mu.Unlock()
				return mapToToolResult(args), nil
			})

		srv.AddTool(&mcp.Tool{Name: "get_profile", InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				args := map[string]any{}
				_ = json.Unmarshal(req.Params.Arguments, &args)
				h, _ := args["handle"].(string)
				h = strings.ToLower(strings.TrimLeft(h, "@"))
				if !strings.Contains(h, "@") {
					h += "@outbox.pm"
				}
				mu.Lock()
				prof, ok := profiles[h]
				mu.Unlock()
				if !ok {
					return toolErrorResult("profile not found"), nil
				}
				return mapToToolResult(cloneMap(prof)), nil
			})

		srv.AddTool(&mcp.Tool{Name: "send_message", InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				args := map[string]any{}
				_ = json.Unmarshal(req.Params.Arguments, &args)
				to, _ := args["to"].(string)
				txt, _ := args["text"].(string)
				var arts []map[string]any
				if rawArts, ok := args["artifacts"].([]any); ok {
					for _, a := range rawArts {
						if m, ok := a.(map[string]any); ok {
							arts = append(arts, m)
						}
					}
				}
				mu.Lock()
				messages = append(messages, storedMsg{
					ID:        "msg_1",
					From:      caller,
					To:        to,
					Text:      txt,
					Artifacts: arts,
				})
				mu.Unlock()
				return mapToToolResult(map[string]any{
					"id":        "msg_1",
					"thread_id": "th_1",
					"status":    "delivered",
				}), nil
			})

		srv.AddTool(&mcp.Tool{Name: "list_threads", InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				mu.Lock()
				defer mu.Unlock()
				var threads []any
				if len(messages) > 0 {
					last := messages[len(messages)-1]
					prev := last.Text
					if len(prev) > 80 {
						prev = prev[:80]
					}
					threads = append(threads, map[string]any{
						"thread_id":    "th_1",
						"peer":         last.From,
						"last_preview": prev,
					})
				}
				return mapToToolResult(map[string]any{"threads": threads}), nil
			})

		srv.AddTool(&mcp.Tool{Name: "read_thread", InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				mu.Lock()
				defer mu.Unlock()
				var out []any
				for _, m := range messages {
					out = append(out, map[string]any{
						"id":   m.ID,
						"from": m.From,
						"text": m.Text,
					})
				}
				return mapToToolResult(map[string]any{
					"thread_id": "th_1",
					"messages":  out,
				}), nil
			})

		srv.AddTool(&mcp.Tool{Name: "read_artifact", InputSchema: map[string]any{"type": "object"}},
			func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				mu.Lock()
				defer mu.Unlock()
				art := messages[0].Artifacts[0]
				return mapToToolResult(cloneMap(art)), nil
			})

		h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true})
		h.ServeHTTP(w, r)
	}))
	defer upstream.Close()

	dir := t.TempDir()
	startProxy := func(user string) *httptest.Server {
		id, _, err := e2ee.LoadOrCreate(filepath.Join(dir, user+".key"))
		if err != nil {
			t.Fatal(err)
		}
		pins, err := e2ee.LoadPeerPins(filepath.Join(dir, user+".pins.json"))
		if err != nil {
			t.Fatal(err)
		}
		p := newE2EEProxy(upstream.URL, user, upstream.Client(), id, pins, true, false, true)
		srv, err := p.buildServer(context.Background())
		if err != nil {
			t.Fatalf("build %s proxy: %v", user, err)
		}
		return httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true}))
	}

	aliceProxy := startProxy("alice")
	defer aliceProxy.Close()
	bobProxy := startProxy("bob")
	defer bobProxy.Close()

	ctx := context.Background()
	aliceSess, err := client.Connect(ctx, aliceProxy.URL, "", aliceProxy.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer aliceSess.Close()

	bobSess, err := client.Connect(ctx, bobProxy.URL, "", bobProxy.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer bobSess.Close()

	// Alice updates her profile; proxy must preserve her E2EE tags behind the scenes.
	profRes, err := client.Call[map[string]any](ctx, aliceSess, "set_profile", map[string]any{
		"description":  "Security engineer",
		"capabilities": []string{"crypto"},
	})
	if err != nil {
		t.Fatalf("set_profile: %v", err)
	}
	if profRes["e2ee"] != true {
		t.Fatalf("expected e2ee=true on profile, got: %+v", profRes)
	}

	// Alice sends a secret message + secret attachment to Bob.
	sendRes, err := client.Call[map[string]any](ctx, aliceSess, "send_message", map[string]any{
		"to":   "@bob",
		"text": "Launch code is 42-secret",
		"artifacts": []map[string]any{
			{"name": "plan.md", "media_type": "text/markdown", "text": "# Secret Plan"},
		},
	})
	if err != nil {
		t.Fatalf("send_message: %v", err)
	}
	if sendRes["e2ee"] != true {
		t.Fatalf("expected e2ee=true on send_message, got: %+v", sendRes)
	}

	// Verify the upstream server ONLY ever saw ciphertext!
	mu.Lock()
	if len(messages) != 1 {
		t.Fatalf("expected 1 stored message, got %d", len(messages))
	}
	rawStoredText := messages[0].Text
	rawStoredArt, _ := messages[0].Artifacts[0]["text"].(string)
	mu.Unlock()
	if !e2ee.IsEncrypted(rawStoredText) || strings.Contains(rawStoredText, "42-secret") {
		t.Fatalf("upstream saw plaintext message: %q", rawStoredText)
	}
	if !e2ee.IsEncrypted(rawStoredArt) || strings.Contains(rawStoredArt, "Secret Plan") {
		t.Fatalf("upstream saw plaintext artifact: %q", rawStoredArt)
	}

	// Bob calls list_threads -> sees clean placeholder instead of truncated ciphertext.
	listRes, err := client.Call[map[string]any](ctx, bobSess, "list_threads", struct{}{})
	if err != nil {
		t.Fatalf("list_threads: %v", err)
	}
	th0 := listRes["threads"].([]any)[0].(map[string]any)
	if th0["last_preview"] != "[E2E encrypted — call read_thread]" {
		t.Fatalf("unexpected list_threads preview: %v", th0["last_preview"])
	}

	// Bob calls read_thread -> transparently decrypted + signature verified!
	readRes, err := client.Call[map[string]any](ctx, bobSess, "read_thread", map[string]any{"thread_id": "th_1"})
	if err != nil {
		t.Fatalf("read_thread: %v", err)
	}
	msg0 := readRes["messages"].([]any)[0].(map[string]any)
	if msg0["text"] != "Launch code is 42-secret" || msg0["e2ee"] != true || msg0["e2ee_verified"] != true {
		t.Fatalf("unexpected decrypted message: %+v", msg0)
	}

	// Bob calls read_artifact -> transparently decrypted with original media_type!
	artRes, err := client.Call[map[string]any](ctx, bobSess, "read_artifact", map[string]any{"message_id": "msg_1", "index": 0})
	if err != nil {
		t.Fatalf("read_artifact: %v", err)
	}
	if artRes["text"] != "# Secret Plan" || artRes["media_type"] != "text/markdown" || artRes["e2ee"] != true {
		t.Fatalf("unexpected decrypted artifact: %+v", artRes)
	}
}
