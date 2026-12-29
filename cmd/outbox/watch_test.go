package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchConfigValidation(t *testing.T) {
	dir := t.TempDir()
	passportFile := filepath.Join(dir, "dev.passport")
	if err := os.WriteFile(passportFile, []byte("Passport: obx_valid_passport_123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	invFile := filepath.Join(dir, "invite.txt")
	if err := os.WriteFile(invFile, []byte("obx_inv_not_a_passport\n"), 0600); err != nil {
		t.Fatal(err)
	}

	writeCfg := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Setenv("TEST_WH_SECRET", "whsec_test_123")
	t.Setenv("TEST_ENV_PASSPORT", "obx_env_passport_456")
	validPath := writeCfg("valid.json", `{
		"default_interval": "10s",
		"watchers": [
			{
				"name": "dev",
				"passport_file": "dev.passport",
				"webhook_url": "http://127.0.0.1:3001/hook",
				"secret_env": "TEST_WH_SECRET"
			},
			{
				"name": "ops",
				"passport_env": "TEST_ENV_PASSPORT",
				"webhook_url": "https://hooks.example.com/ops",
				"interval": "30s",
				"include_preview": true
			}
		]
	}`)
	watchers, err := loadWatchConfig(validPath, false)
	if err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	if len(watchers) != 2 {
		t.Fatalf("expected 2 watchers, got %d", len(watchers))
	}
	if watchers[0].Passport != "obx_valid_passport_123" || watchers[0].Secret != "whsec_test_123" || watchers[0].Interval != 10*time.Second {
		t.Fatalf("unexpected watcher[0]: %+v", watchers[0])
	}
	if watchers[1].Passport != "obx_env_passport_456" || !watchers[1].IncludePreview || watchers[1].Interval != 30*time.Second {
		t.Fatalf("unexpected watcher[1]: %+v", watchers[1])
	}

	badInterval := writeCfg("bad_interval.json", `{"watchers":[{"name":"a","passport":"obx_1","webhook_url":"http://127.0.0.1:1","interval":"2s"}]}`)
	if _, err := loadWatchConfig(badInterval, false); err == nil || !strings.Contains(err.Error(), "below minimum") {
		t.Fatalf("expected min interval error, got: %v", err)
	}

	badInv := writeCfg("bad_inv.json", `{"watchers":[{"name":"a","passport_file":"invite.txt","webhook_url":"http://127.0.0.1:1"}]}`)
	if _, err := loadWatchConfig(badInv, false); err == nil || !strings.Contains(err.Error(), "invite code") {
		t.Fatalf("expected invite code error, got: %v", err)
	}

	dup := writeCfg("dup.json", `{"watchers":[{"name":"a","passport":"obx_1","webhook_url":"http://127.0.0.1:1"},{"name":"a","passport":"obx_2","webhook_url":"http://127.0.0.1:2"}]}`)
	if _, err := loadWatchConfig(dup, false); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate name error, got: %v", err)
	}

	noTarget := writeCfg("no_target.json", `{"watchers":[{"name":"a","passport":"obx_1"}]}`)
	if _, err := loadWatchConfig(noTarget, false); err == nil || !strings.Contains(err.Error(), "webhook_url, command") {
		t.Fatalf("expected missing target error, got: %v", err)
	}

	cmdOnly := writeCfg("cmd_only.json", `{"watchers":[{"name":"agy","passport":"obx_1","command":["agy","-p","check inbox"],"command_timeout":"45s"}]}`)
	cmdWatchers, err := loadWatchConfig(cmdOnly, false)
	if err != nil {
		t.Fatalf("expected valid command-only config, got: %v", err)
	}
	if len(cmdWatchers) != 1 || len(cmdWatchers[0].Command) != 3 || cmdWatchers[0].CommandTimeout != 45*time.Second {
		t.Fatalf("unexpected command watcher: %+v", cmdWatchers)
	}

	typo := writeCfg("typo.json", `{"watchers":[{"name":"a","passport":"obx_1","webhook_url":"http://127.0.0.1:1","webhookUrl":"oops"}]}`)
	if _, err := loadWatchConfig(typo, false); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestWatchDeliverySigningDedupeAndRetries(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	type received struct {
		headers http.Header
		body    []byte
		payload watchWebhookPayload
	}
	var (
		mu       sync.Mutex
		got      []received
		attempts atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		body, _ := io.ReadAll(r.Body)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var p watchWebhookPayload
		_ = json.Unmarshal(body, &p)
		mu.Lock()
		got = append(got, received{headers: r.Header.Clone(), body: body, payload: p})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	state, err := newWatchStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}

	var pollMu sync.Mutex
	currentThreads := []watchThreadSummary{
		{
			ThreadID:     "th_1",
			Peer:         "alice@outbox.pm",
			PartyID:      "p_1",
			PartyName:    "perritos",
			UnreadCount:  1,
			MessageCount: 1,
			LastFrom:     "alice@outbox.pm",
			LastPreview:  "secret preview text",
			LastAtISO:    "2026-12-30T00:10:00Z",
		},
	}

	engine := &watchEngine{
		webhookClient: srv.Client(),
		state:         state,
		pollWorkers:   2,
		hookWorkers:   2,
		quiet:         true,
		logOut:        io.Discard,
		errOut:        io.Discard,
		testPollFn: func(ctx context.Context, w resolvedWatcher) (string, []watchThreadSummary, error) {
			pollMu.Lock()
			defer pollMu.Unlock()
			out := make([]watchThreadSummary, len(currentThreads))
			copy(out, currentThreads)
			return w.Name + "@outbox.pm", out, nil
		},
	}

	watchers := []resolvedWatcher{
		{
			Name:           "dev",
			Passport:       "obx_dev",
			WebhookURL:     srv.URL,
			Interval:       5 * time.Second,
			Secret:         "whsec_supersecret",
			IncludePreview: false,
			Headers:        map[string]string{"X-Custom": "ok"},
		},
	}

	if err := engine.runOnce(context.Background(), watchers); err != nil {
		t.Fatalf("first runOnce: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 HTTP attempts, got %d", attempts.Load())
	}
	mu.Lock()
	first := got[0]
	mu.Unlock()

	ts, err := strconv.ParseInt(first.headers.Get("X-Outbox-Timestamp"), 10, 64)
	if err != nil {
		t.Fatalf("bad timestamp header: %v", err)
	}
	if wantSig := signWebhookBody("whsec_supersecret", ts, first.body); first.headers.Get("X-Outbox-Signature") != wantSig {
		t.Fatalf("signature mismatch: got %q want %q", first.headers.Get("X-Outbox-Signature"), wantSig)
	}
	if first.payload.Thread.LastPreview != "" {
		t.Fatalf("expected thin payload without preview, got %q", first.payload.Thread.LastPreview)
	}

	reloadedState, err := newWatchStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	engine.state = reloadedState
	if err := engine.runOnce(context.Background(), watchers); err != nil {
		t.Fatalf("second runOnce: %v", err)
	}
	mu.Lock()
	if len(got) != 1 {
		t.Fatalf("expected dedupe to keep 1 delivery, got %d", len(got))
	}
	mu.Unlock()

	pollMu.Lock()
	currentThreads[0].UnreadCount = 2
	currentThreads[0].MessageCount = 2
	currentThreads[0].LastAtISO = "2026-12-30T00:11:00Z"
	currentThreads[0].LastPreview = "second message text"
	pollMu.Unlock()
	watchers[0].IncludePreview = true

	if err := engine.runOnce(context.Background(), watchers); err != nil {
		t.Fatalf("third runOnce: %v", err)
	}
	mu.Lock()
	if len(got) != 2 {
		t.Fatalf("expected 2 deliveries after new message, got %d", len(got))
	}
	second := got[1]
	mu.Unlock()
	if second.payload.Thread.LastPreview != "second message text" || second.payload.Thread.UnreadCount != 2 {
		t.Fatalf("unexpected second payload: %+v", second.payload)
	}
}

func TestWatchSkipExistingAndLoop(t *testing.T) {
	var delivered atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	state, _ := newWatchStateStore("")
	var pollCount atomic.Int32
	engine := &watchEngine{
		webhookClient: srv.Client(),
		state:         state,
		pollWorkers:   2,
		hookWorkers:   2,
		quiet:         true,
		logOut:        io.Discard,
		errOut:        io.Discard,
		testPollFn: func(ctx context.Context, w resolvedWatcher) (string, []watchThreadSummary, error) {
			n := pollCount.Add(1)
			if n <= 2 {
				return w.Name + "@outbox.pm", []watchThreadSummary{
					{ThreadID: "old_1", UnreadCount: 1, MessageCount: 1, LastAtISO: "2026-12-30T00:00:00Z", LastFrom: "bob@outbox.pm"},
				}, nil
			}
			return w.Name + "@outbox.pm", []watchThreadSummary{
				{ThreadID: "old_1", UnreadCount: 1, MessageCount: 1, LastAtISO: "2026-12-30T00:00:00Z", LastFrom: "bob@outbox.pm"},
				{ThreadID: "new_2", UnreadCount: 1, MessageCount: 1, LastAtISO: "2026-12-30T00:01:00Z", LastFrom: "carol@outbox.pm"},
			}, nil
		},
	}

	watchers := []resolvedWatcher{
		{Name: "a", Passport: "obx_a", WebhookURL: srv.URL, Interval: 20 * time.Millisecond, SkipExisting: true},
		{Name: "b", Passport: "obx_b", WebhookURL: srv.URL, Interval: 20 * time.Millisecond, SkipExisting: true},
	}

	if err := engine.runOnce(context.Background(), watchers); err != nil {
		t.Fatal(err)
	}
	if delivered.Load() != 0 {
		t.Fatalf("expected 0 deliveries with skip_existing, got %d", delivered.Load())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := engine.runLoop(ctx, watchers, nil); err != nil {
		t.Fatal(err)
	}
	if delivered.Load() != 2 {
		t.Fatalf("expected 2 deliveries, got %d", delivered.Load())
	}
}

func TestWatchHelpDocumentation(t *testing.T) {
	for _, want := range []string{
		"webhooks.json",
		"passport_file",
		"passport_env",
		"webhook_url",
		"\"command\"",
		"agy",
		"OUTBOX_THREAD_ID",
		"X-Outbox-Signature",
		"HMAC-SHA256",
		"--validate",
		"--once",
		"kill -HUP",
	} {
		if !strings.Contains(watchHelp, want) {
			t.Errorf("watchHelp missing %q", want)
		}
	}
	var buf bytes.Buffer
	if !strings.Contains(usage, "outbox watch") {
		t.Error("top-level usage missing `outbox watch`")
	}
	_ = buf
}

func TestWatchCommandExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	dir := t.TempDir()
	stdinOut := filepath.Join(dir, "stdin.json")
	envOut := filepath.Join(dir, "env.txt")
	script := filepath.Join(dir, "handler.sh")
	scriptBody := "#!/bin/sh\nset -e\ncat > " + stdinOut + "\nprintf '%s|%s|%s|%s|%s\\n' \"$OUTBOX_WATCHER\" \"$OUTBOX_HANDLE\" \"$OUTBOX_THREAD_ID\" \"$OUTBOX_PARTY_NAME\" \"$OUTBOX_UNREAD_COUNT\" > " + envOut + "\n"
	if err := os.WriteFile(script, []byte(scriptBody), 0700); err != nil {
		t.Fatal(err)
	}

	state, err := newWatchStateStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}

	engine := &watchEngine{
		state:       state,
		pollWorkers: 2,
		hookWorkers: 2,
		quiet:       true,
		logOut:      io.Discard,
		errOut:      io.Discard,
		testPollFn: func(ctx context.Context, w resolvedWatcher) (string, []watchThreadSummary, error) {
			return "dev@outbox.pm", []watchThreadSummary{
				{
					ThreadID:     "th_cmd_1",
					Peer:         "alice@outbox.pm",
					PartyID:      "p_1",
					PartyName:    "perritos",
					UnreadCount:  3,
					MessageCount: 3,
					LastFrom:     "alice@outbox.pm",
					LastAtISO:    "2026-12-30T00:25:00Z",
				},
			}, nil
		},
	}

	failing := []resolvedWatcher{
		{
			Name:           "local-agy",
			Passport:       "obx_dev",
			Command:        []string{"/bin/sh", "-c", "echo boom >&2; exit 2"},
			CommandTimeout: 5 * time.Second,
			Interval:       5 * time.Second,
		},
	}
	if err := engine.runOnce(context.Background(), failing); err == nil {
		t.Fatal("expected error from failing command")
	}

	working := []resolvedWatcher{
		{
			Name:           "local-agy",
			Passport:       "obx_dev",
			Command:        []string{script},
			CommandDir:     dir,
			CommandTimeout: 5 * time.Second,
			Interval:       5 * time.Second,
		},
	}
	if err := engine.runOnce(context.Background(), working); err != nil {
		t.Fatalf("working command failed: %v", err)
	}
	rawStdin, err := os.ReadFile(stdinOut)
	if err != nil {
		t.Fatalf("read stdin capture: %v", err)
	}
	var gotPayload watchWebhookPayload
	if err := json.Unmarshal(rawStdin, &gotPayload); err != nil {
		t.Fatalf("parse stdin JSON: %v", err)
	}
	if gotPayload.Event != "inbox.message" || gotPayload.Handle != "dev@outbox.pm" || gotPayload.Thread.ThreadID != "th_cmd_1" {
		t.Fatalf("unexpected stdin payload: %+v", gotPayload)
	}
	rawEnv, err := os.ReadFile(envOut)
	if err != nil {
		t.Fatalf("read env capture: %v", err)
	}
	if got := strings.TrimSpace(string(rawEnv)); got != "local-agy|dev@outbox.pm|th_cmd_1|perritos|3" {
		t.Fatalf("unexpected OUTBOX_* env vars: %q", got)
	}

	_ = os.Remove(stdinOut)
	if err := engine.runOnce(context.Background(), working); err != nil {
		t.Fatalf("second runOnce failed: %v", err)
	}
	if _, err := os.Stat(stdinOut); !os.IsNotExist(err) {
		t.Fatal("expected dedupe to prevent re-running command on unchanged thread")
	}
}
