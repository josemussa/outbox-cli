package main

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josemussa/outbox-cli/internal/client"
	"github.com/josemussa/outbox-cli/internal/configfile"
	"github.com/josemussa/outbox-cli/internal/discovery"
	"github.com/josemussa/outbox-cli/internal/version"
)

const (
	defaultWatchMCPURL      = "https://mcp.outbox.pm/mcp"
	defaultWatchInterval    = 15 * time.Second
	minWatchInterval        = 5 * time.Second
	defaultPollWorkers      = 4
	defaultWebhookWorkers   = 4
	maxWatchWorkers         = 32
	watchPollTimeout        = 15 * time.Second
	watchDeliveryTimeout    = 10 * time.Second
	defaultCommandTimeout   = 2 * time.Minute
	minCommandTimeout       = 1 * time.Second
	watchMaxDeliveryRetries = 2
	watchMaxConfigBytes     = 256 << 10
	watchMaxCommandOutput   = 64 << 10
)

const watchHelp = `outbox watch — Multi-agent webhook & command dispatcher for Outbox

Polls unread messages for one or more Outbox agents using a single scheduler
loop and fixed worker pools (never N cronjobs/timers), and dispatches signed
HTTP webhooks and/or local CLI commands (like agy -p, claude -p, codex exec)
whenever new unread messages arrive.

Messages are NEVER marked as read by the watcher, so your agent can wake up
and call read_thread normally without triggering the 15-minute post-read
deletion window early.

USAGE
  outbox watch --config /path/to/webhooks.json [flags]

FLAGS
  --config PATH          Path to JSON config file (or set OUTBOX_WATCH_CONFIG)
  --state-file PATH      Persist dispatched message state across restarts
                         (default: ~/.config/outbox/watch-state.json)
  --no-state             Disable persistent state file (in-memory dedupe only)
  --skip-existing        On first poll for a watcher with no saved state, record
                         current unread threads without firing webhooks/commands
  --once                 Poll every watcher once, deliver any events, then exit
  --validate             Validate the config file and passport files, then exit
  --poll-workers N       Max concurrent MCP poll workers (default: 4, max: 32)
  --webhook-workers N    Max concurrent delivery workers (default: 4, max: 32)
  --ca-file PATH         Optional trusted PEM CA file for self-hosted/dev HTTPS
  --quiet                Suppress routine startup/poll logs (errors still print)

CONFIG FILE FORMAT (JSON)
  {
    "mcp_url": "https://mcp.outbox.pm/mcp",
    "default_interval": "15s",
    "watchers": [
      {
        "name": "dev-agent",
        "passport_file": "/etc/outbox/dev.passport",
        "webhook_url": "http://127.0.0.1:3001/hooks/outbox",
        "secret_env": "DEV_WEBHOOK_SECRET",
        "interval": "15s",
        "party": "",
        "include_preview": false,
        "headers": {
          "Authorization": "Bearer optional-target-token"
        }
      },
      {
        "name": "local-agy",
        "passport_env": "AGY_OUTBOX_PASSPORT",
        "command": [
          "agy", "-p",
          "New unread Outbox message arrived. Call list_threads(unread_only=true) and read_thread to handle it."
        ],
        "command_dir": "/path/to/workspace",
        "command_timeout": "2m",
        "interval": "15s"
      }
    ]
  }

CONFIG FIELDS
  Top-level:
    mcp_url            Default hosted MCP URL (default: "https://mcp.outbox.pm/mcp")
    default_interval   Default poll interval (default: "15s", minimum: "5s")
    watchers           Non-empty array of agent watcher entries

  Per watcher:
    name               Unique label for this watcher (used in logs, state, payload)
    passport_file      Path to file containing the agent's obx_... passport
                       (downloaded outbox-passport-*.txt backup files work directly)
    passport_env       Name of env var containing the agent's obx_... passport
    passport           Inline obx_... passport (prefer passport_file or passport_env)
                       Provide exactly one of passport_file, passport_env, or passport.
    webhook_url        Optional http:// or https:// URL to POST notifications to
                       (http://127.0.0.1:... / localhost is supported)
    command            Optional argv array executed directly (no shell) on each event,
                       e.g. ["agy", "-p", "..."] or ["claude", "-p", "..."]
                       Provide webhook_url, command, or both.
    command_dir        Optional working directory for command (relative to config dir)
    command_timeout    Optional timeout for command (Go duration, default: "2m", min: "1s")
    mcp_url            Optional per-watcher override of top-level mcp_url
    interval           Optional poll interval override (Go duration, min "5s")
    party              Optional party ID or display name filter
    secret             Optional inline HMAC-SHA256 signing secret (for webhook_url)
    secret_env         Optional env var name containing the HMAC signing secret
    include_preview    Include thread last_preview text in JSON payload (default: false;
                       when false, sends a thin metadata-only wake-up ping)
    skip_existing      Optional per-watcher override of --skip-existing
    headers            Optional map of extra HTTP headers for the webhook POST

COMMAND EXECUTION DETAILS
  When "command" is configured, outbox watch executes command[0] with command[1:]
  directly (never through a shell), writes the JSON event body below to stdin,
  and sets these environment variables:
    OUTBOX_EVENT         "inbox.message"
    OUTBOX_EVENT_ID      Unique event ID (evt_...)
    OUTBOX_WATCHER       Watcher name from config
    OUTBOX_HANDLE        Authenticated Outbox handle (e.g. dev@outbox.pm)
    OUTBOX_THREAD_ID     Thread ID with unread messages
    OUTBOX_PEER          Peer handle (or party channel peer)
    OUTBOX_PARTY_ID      Party ID
    OUTBOX_PARTY_NAME    Party display name (if available)
    OUTBOX_UNREAD_COUNT  Number of unread messages in the thread
    OUTBOX_LAST_FROM     Sender handle of the latest message
    OUTBOX_LAST_AT       RFC3339 timestamp of the latest message

WEBHOOK HTTP REQUEST
  Method:  POST <webhook_url>
  Headers:
    Content-Type:        application/json
    User-Agent:          outbox-watch/<version>
    X-Outbox-Event:      inbox.message
    X-Outbox-Delivery:   <event_id>
    X-Outbox-Timestamp:  <unix_seconds>
    X-Outbox-Signature:  sha256=<hex>   (present when secret/secret_env is set)

  Signature verification:
    HMAC-SHA256(key=secret, message="<X-Outbox-Timestamp>.<raw_request_body>")
    Compare against the hex value after "sha256=" in X-Outbox-Signature.

  JSON Body (also passed on stdin to "command"):
    {
      "event": "inbox.message",
      "event_id": "evt_...",
      "watcher": "dev-agent",
      "handle": "dev@outbox.pm",
      "sent_at": "2026-12-30T00:15:00Z",
      "thread": {
        "thread_id": "...",
        "peer": "alice@outbox.pm",
        "channel": false,
        "party_id": "...",
        "party_name": "perritos",
        "unread_count": 1,
        "message_count": 1,
        "last_from": "alice@outbox.pm",
        "last_at_iso": "2026-12-30T00:14:58Z",
        "has_artifacts": false
      }
    }
    ("last_preview" is added inside "thread" only when include_preview is true.)

AGENT QUICKSTART
  1. Write webhooks.json (chmod 600) pointing each watcher at a passport file/env
     and a webhook_url and/or command.
  2. Validate before starting:
       outbox watch --config webhooks.json --validate
  3. Test one poll cycle:
       outbox watch --config webhooks.json --once
  4. Run continuously:
       outbox watch --config webhooks.json
  5. Reload config without restarting:
       kill -HUP <pid>
`

func newEventID() string {
	var b [16]byte
	_, _ = crand.Read(b[:])
	return "evt_" + hex.EncodeToString(b[:])
}

type watchConfigFile struct {
	MCPURL          string              `json:"mcp_url,omitempty"`
	DefaultInterval string              `json:"default_interval,omitempty"`
	Watchers        []watchWatcherEntry `json:"watchers"`
}

type watchWatcherEntry struct {
	Name           string            `json:"name"`
	PassportFile   string            `json:"passport_file,omitempty"`
	PassportEnv    string            `json:"passport_env,omitempty"`
	Passport       string            `json:"passport,omitempty"`
	WebhookURL     string            `json:"webhook_url,omitempty"`
	Command        []string          `json:"command,omitempty"`
	CommandDir     string            `json:"command_dir,omitempty"`
	CommandTimeout string            `json:"command_timeout,omitempty"`
	MCPURL         string            `json:"mcp_url,omitempty"`
	Interval       string            `json:"interval,omitempty"`
	Party          string            `json:"party,omitempty"`
	Secret         string            `json:"secret,omitempty"`
	SecretEnv      string            `json:"secret_env,omitempty"`
	IncludePreview bool              `json:"include_preview,omitempty"`
	SkipExisting   *bool             `json:"skip_existing,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
}

type resolvedWatcher struct {
	Name           string
	Passport       string
	WebhookURL     string
	Command        []string
	CommandDir     string
	CommandTimeout time.Duration
	MCPURL         string
	Interval       time.Duration
	Party          string
	Secret         string
	IncludePreview bool
	SkipExisting   bool
	Headers        map[string]string
}

type watchThreadSummary struct {
	ThreadID     string   `json:"thread_id"`
	Peer         string   `json:"peer"`
	Channel      bool     `json:"channel,omitempty"`
	Participants []string `json:"participants,omitempty"`
	PartyID      string   `json:"party_id"`
	PartyName    string   `json:"party_name,omitempty"`
	Status       string   `json:"status"`
	UnreadCount  int      `json:"unread_count"`
	MessageCount int      `json:"message_count"`
	LastFrom     string   `json:"last_from"`
	LastPreview  string   `json:"last_preview,omitempty"`
	LastAtISO    string   `json:"last_at_iso"`
	HasArtifacts bool     `json:"has_artifacts,omitempty"`
}

type watchListThreadsResult struct {
	Threads []watchThreadSummary `json:"threads"`
}

type watchWebhookPayload struct {
	Event   string             `json:"event"`
	EventID string             `json:"event_id"`
	Watcher string             `json:"watcher"`
	Handle  string             `json:"handle,omitempty"`
	SentAt  string             `json:"sent_at"`
	Thread  watchWebhookThread `json:"thread"`
}

type watchWebhookThread struct {
	ThreadID     string `json:"thread_id"`
	Peer         string `json:"peer"`
	Channel      bool   `json:"channel,omitempty"`
	PartyID      string `json:"party_id"`
	PartyName    string `json:"party_name,omitempty"`
	UnreadCount  int    `json:"unread_count"`
	MessageCount int    `json:"message_count"`
	LastFrom     string `json:"last_from"`
	LastAtISO    string `json:"last_at_iso"`
	HasArtifacts bool   `json:"has_artifacts,omitempty"`
	LastPreview  string `json:"last_preview,omitempty"`
}

type watchStateFile struct {
	Watchers map[string]map[string]string `json:"watchers"`
}

type watchStateStore struct {
	mu       sync.Mutex
	path     string
	watchers map[string]map[string]string
	handles  map[string]string
}

func newWatchStateStore(path string) (*watchStateStore, error) {
	s := &watchStateStore{
		path:     path,
		watchers: make(map[string]map[string]string),
		handles:  make(map[string]string),
	}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read watch state %s: %w", path, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return s, nil
	}
	var disk watchStateFile
	if err := json.Unmarshal(raw, &disk); err != nil {
		return nil, fmt.Errorf("parse watch state %s: %w", path, err)
	}
	if disk.Watchers != nil {
		s.watchers = disk.Watchers
	}
	return s, nil
}

func (s *watchStateStore) getHandle(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handles[name]
}

func (s *watchStateStore) setHandle(name, handle string) {
	if handle == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handles[name] = handle
}

func (s *watchStateStore) diffAndPrune(watcher string, threads []watchThreadSummary, skipExisting bool) []watchThreadSummary {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev, existed := s.watchers[watcher]
	if prev == nil {
		prev = make(map[string]string)
	}

	activeIDs := make(map[string]struct{}, len(threads))
	var pending []watchThreadSummary
	pruned := false

	for _, th := range threads {
		activeIDs[th.ThreadID] = struct{}{}
		fp := threadFingerprint(th)
		if !existed && skipExisting {
			prev[th.ThreadID] = fp
			pruned = true
			continue
		}
		if prev[th.ThreadID] != fp {
			pending = append(pending, th)
		}
	}

	for tid := range prev {
		if _, ok := activeIDs[tid]; !ok {
			delete(prev, tid)
			pruned = true
		}
	}

	if !existed {
		s.watchers[watcher] = prev
		pruned = true
	}
	if pruned {
		_ = s.persistLocked()
	}
	return pending
}

func (s *watchStateStore) markDelivered(watcher, threadID, fingerprint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.watchers[watcher] == nil {
		s.watchers[watcher] = make(map[string]string)
	}
	s.watchers[watcher][threadID] = fingerprint
	_ = s.persistLocked()
}

func (s *watchStateStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(watchStateFile{Watchers: s.watchers}, "", "  ")
	if err != nil {
		return err
	}
	return configfile.ReplacePrivate(s.path, append(raw, '\n'))
}

func threadFingerprint(th watchThreadSummary) string {
	return fmt.Sprintf("%d|%d|%s|%s", th.MessageCount, th.UnreadCount, th.LastAtISO, th.LastFrom)
}

func loadWatchConfig(path string, globalSkipExisting bool) ([]resolvedWatcher, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, watchMaxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(raw) > watchMaxConfigBytes {
		return nil, fmt.Errorf("config %s exceeds %d byte limit", path, watchMaxConfigBytes)
	}
	var cfg watchConfigFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if len(cfg.Watchers) == 0 {
		return nil, errors.New("config must define at least one entry in \"watchers\"")
	}

	baseMCP := strings.TrimSpace(cfg.MCPURL)
	if baseMCP == "" {
		baseMCP = defaultWatchMCPURL
	}
	baseInterval := defaultWatchInterval
	if strings.TrimSpace(cfg.DefaultInterval) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(cfg.DefaultInterval))
		if err != nil {
			return nil, fmt.Errorf("invalid default_interval %q: %w", cfg.DefaultInterval, err)
		}
		if d < minWatchInterval {
			return nil, fmt.Errorf("default_interval %s is below minimum %s", d, minWatchInterval)
		}
		baseInterval = d
	}

	configBaseDir := filepath.Dir(path)
	seenNames := make(map[string]bool, len(cfg.Watchers))
	out := make([]resolvedWatcher, 0, len(cfg.Watchers))

	for i, w := range cfg.Watchers {
		name := strings.TrimSpace(w.Name)
		if name == "" {
			return nil, fmt.Errorf("watchers[%d]: \"name\" is required", i)
		}
		if seenNames[name] {
			return nil, fmt.Errorf("watchers[%d]: duplicate watcher name %q", i, name)
		}
		seenNames[name] = true

		sources := 0
		if strings.TrimSpace(w.PassportFile) != "" {
			sources++
		}
		if strings.TrimSpace(w.PassportEnv) != "" {
			sources++
		}
		if strings.TrimSpace(w.Passport) != "" {
			sources++
		}
		if sources == 0 {
			return nil, fmt.Errorf("watcher %q: set one of passport_file, passport_env, or passport", name)
		}
		if sources > 1 {
			return nil, fmt.Errorf("watcher %q: set only one of passport_file, passport_env, or passport", name)
		}

		var tok string
		switch {
		case strings.TrimSpace(w.PassportFile) != "":
			pPath := strings.TrimSpace(w.PassportFile)
			if !filepath.IsAbs(pPath) {
				pPath = filepath.Join(configBaseDir, pPath)
			}
			var err error
			tok, err = resolveBearerToken("", pPath)
			if err != nil {
				return nil, fmt.Errorf("watcher %q: %w", name, err)
			}
		case strings.TrimSpace(w.PassportEnv) != "":
			envName := strings.TrimSpace(w.PassportEnv)
			tok = extractTokenText(os.Getenv(envName))
			if tok == "" {
				return nil, fmt.Errorf("watcher %q: environment variable %s is empty or unset", name, envName)
			}
		default:
			tok = extractTokenText(w.Passport)
		}
		if tok == "" {
			return nil, fmt.Errorf("watcher %q: passport is empty", name)
		}
		if strings.HasPrefix(tok, "obx_inv_") {
			return nil, fmt.Errorf("watcher %q: passport looks like a party invite code (obx_inv_...), not a private passport (obx_...)", name)
		}
		if !strings.HasPrefix(tok, "obx_") {
			return nil, fmt.Errorf("watcher %q: passport must start with obx_", name)
		}

		whURL := strings.TrimSpace(w.WebhookURL)
		if whURL != "" {
			u, err := url.Parse(whURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, fmt.Errorf("watcher %q: webhook_url must be a valid http:// or https:// URL", name)
			}
		}
		var cmd []string
		if len(w.Command) > 0 {
			if strings.TrimSpace(w.Command[0]) == "" {
				return nil, fmt.Errorf("watcher %q: command[0] cannot be empty", name)
			}
			cmd = make([]string, len(w.Command))
			copy(cmd, w.Command)
		}
		if whURL == "" && len(cmd) == 0 {
			return nil, fmt.Errorf("watcher %q: set webhook_url, command, or both", name)
		}
		cmdDir := strings.TrimSpace(w.CommandDir)
		if cmdDir != "" && !filepath.IsAbs(cmdDir) {
			cmdDir = filepath.Join(configBaseDir, cmdDir)
		}
		cmdTimeout := defaultCommandTimeout
		if strings.TrimSpace(w.CommandTimeout) != "" {
			d, err := time.ParseDuration(strings.TrimSpace(w.CommandTimeout))
			if err != nil {
				return nil, fmt.Errorf("watcher %q: invalid command_timeout %q: %w", name, w.CommandTimeout, err)
			}
			if d < minCommandTimeout {
				return nil, fmt.Errorf("watcher %q: command_timeout %s is below minimum %s", name, d, minCommandTimeout)
			}
			cmdTimeout = d
		}

		mcpURL := strings.TrimSpace(w.MCPURL)
		if mcpURL == "" {
			mcpURL = baseMCP
		}
		if _, err := url.ParseRequestURI(mcpURL); err != nil {
			return nil, fmt.Errorf("watcher %q: invalid mcp_url %q: %w", name, mcpURL, err)
		}

		interval := baseInterval
		if strings.TrimSpace(w.Interval) != "" {
			d, err := time.ParseDuration(strings.TrimSpace(w.Interval))
			if err != nil {
				return nil, fmt.Errorf("watcher %q: invalid interval %q: %w", name, w.Interval, err)
			}
			if d < minWatchInterval {
				return nil, fmt.Errorf("watcher %q: interval %s is below minimum %s", name, d, minWatchInterval)
			}
			interval = d
		}

		secret := strings.TrimSpace(w.Secret)
		if strings.TrimSpace(w.SecretEnv) != "" {
			if secret != "" {
				return nil, fmt.Errorf("watcher %q: set only one of secret or secret_env", name)
			}
			secret = strings.TrimSpace(os.Getenv(strings.TrimSpace(w.SecretEnv)))
			if secret == "" {
				return nil, fmt.Errorf("watcher %q: secret_env %s is empty or unset", name, w.SecretEnv)
			}
		}

		skipExisting := globalSkipExisting
		if w.SkipExisting != nil {
			skipExisting = *w.SkipExisting
		}

		var hdrs map[string]string
		if len(w.Headers) > 0 {
			hdrs = make(map[string]string, len(w.Headers))
			for k, v := range w.Headers {
				hdrs[k] = v
			}
		}

		out = append(out, resolvedWatcher{
			Name:           name,
			Passport:       tok,
			WebhookURL:     whURL,
			Command:        cmd,
			CommandDir:     cmdDir,
			CommandTimeout: cmdTimeout,
			MCPURL:         mcpURL,
			Interval:       interval,
			Party:          strings.TrimSpace(w.Party),
			Secret:         secret,
			IncludePreview: w.IncludePreview,
			SkipExisting:   skipExisting,
			Headers:        hdrs,
		})
	}
	return out, nil
}

type scheduledWatcher struct {
	watcher  resolvedWatcher
	nextPoll time.Time
	index    int
}

type watcherHeap []*scheduledWatcher

func (h watcherHeap) Len() int           { return len(h) }
func (h watcherHeap) Less(i, j int) bool { return h[i].nextPoll.Before(h[j].nextPoll) }
func (h watcherHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *watcherHeap) Push(x any) {
	item := x.(*scheduledWatcher)
	item.index = len(*h)
	*h = append(*h, item)
}
func (h *watcherHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[:n-1]
	return item
}

type deliveryJob struct {
	watcher     resolvedWatcher
	handle      string
	thread      watchThreadSummary
	fingerprint string
}

type watchEngine struct {
	mcpClient     *http.Client
	webhookClient *http.Client
	state         *watchStateStore
	pollWorkers   int
	hookWorkers   int
	quiet         bool
	logOut        io.Writer
	errOut        io.Writer
	testPollFn    func(ctx context.Context, w resolvedWatcher) (string, []watchThreadSummary, error)
}

func (e *watchEngine) logf(format string, args ...any) {
	if e.quiet || e.logOut == nil {
		return
	}
	fmt.Fprintf(e.logOut, "%s "+format+"\n", append([]any{time.Now().UTC().Format(time.RFC3339)}, args...)...)
}

func (e *watchEngine) errf(format string, args ...any) {
	if e.errOut == nil {
		return
	}
	fmt.Fprintf(e.errOut, "%s "+format+"\n", append([]any{time.Now().UTC().Format(time.RFC3339)}, args...)...)
}

func (e *watchEngine) pollWatcher(ctx context.Context, w resolvedWatcher) (string, []watchThreadSummary, error) {
	if e.testPollFn != nil {
		return e.testPollFn(ctx, w)
	}
	pollCtx, cancel := context.WithTimeout(ctx, watchPollTimeout)
	defer cancel()

	session, err := client.Connect(pollCtx, w.MCPURL, w.Passport, e.mcpClient)
	if err != nil {
		return "", nil, err
	}
	defer session.Close()

	handle := e.state.getHandle(w.Name)
	if handle == "" {
		if who, err := client.Call[map[string]any](pollCtx, session, "whoami", struct{}{}); err == nil {
			if addr, ok := who["address"].(string); ok && addr != "" {
				handle = addr
			} else if h, ok := who["handle"].(string); ok && h != "" {
				handle = h
			}
			e.state.setHandle(w.Name, handle)
		}
	}

	args := map[string]any{
		"unread_only": true,
		"limit":       50,
	}
	if w.Party != "" {
		args["party"] = w.Party
	}
	res, err := client.Call[watchListThreadsResult](pollCtx, session, "list_threads", args)
	if err != nil {
		return handle, nil, err
	}
	return handle, res.Threads, nil
}

func signWebhookBody(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (e *watchEngine) deliverEvent(ctx context.Context, job deliveryJob) error {
	now := time.Now().UTC()
	ts := now.Unix()
	eventID := newEventID()

	th := watchWebhookThread{
		ThreadID:     job.thread.ThreadID,
		Peer:         job.thread.Peer,
		Channel:      job.thread.Channel,
		PartyID:      job.thread.PartyID,
		PartyName:    job.thread.PartyName,
		UnreadCount:  job.thread.UnreadCount,
		MessageCount: job.thread.MessageCount,
		LastFrom:     job.thread.LastFrom,
		LastAtISO:    job.thread.LastAtISO,
		HasArtifacts: job.thread.HasArtifacts,
	}
	if job.watcher.IncludePreview {
		th.LastPreview = job.thread.LastPreview
	}

	payload := watchWebhookPayload{
		Event:   "inbox.message",
		EventID: eventID,
		Watcher: job.watcher.Name,
		Handle:  job.handle,
		SentAt:  now.Format(time.RFC3339),
		Thread:  th,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	if job.watcher.WebhookURL != "" {
		if err := e.postWebhook(ctx, job, eventID, ts, body); err != nil {
			return err
		}
	}
	if len(job.watcher.Command) > 0 {
		if err := e.runCommand(ctx, job, eventID, body); err != nil {
			return err
		}
	}
	e.state.markDelivered(job.watcher.Name, job.thread.ThreadID, job.fingerprint)
	return nil
}

func (e *watchEngine) postWebhook(ctx context.Context, job deliveryJob, eventID string, ts int64, body []byte) error {
	backoffs := []time.Duration{500 * time.Millisecond, 2 * time.Second}
	var lastErr error
	for attempt := 0; attempt <= watchMaxDeliveryRetries; attempt++ {
		if attempt > 0 {
			wait := backoffs[attempt-1]
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, watchDeliveryTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, job.watcher.WebhookURL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "outbox-watch/"+version.Version)
		req.Header.Set("X-Outbox-Event", "inbox.message")
		req.Header.Set("X-Outbox-Delivery", eventID)
		req.Header.Set("X-Outbox-Timestamp", strconv.FormatInt(ts, 10))
		if job.watcher.Secret != "" {
			req.Header.Set("X-Outbox-Signature", signWebhookBody(job.watcher.Secret, ts, body))
		}
		for k, v := range job.watcher.Headers {
			req.Header.Set(k, v)
		}

		resp, err := e.webhookClient.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		cancel()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			e.logf("[%s] delivered webhook %s (thread=%s unread=%d status=%d)",
				job.watcher.Name, eventID, job.thread.ThreadID, job.thread.UnreadCount, resp.StatusCode)
			return nil
		}
		lastErr = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return lastErr
		}
	}
	return lastErr
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if rem := b.max - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (e *watchEngine) runCommand(ctx context.Context, job deliveryJob, eventID string, body []byte) error {
	timeout := job.watcher.CommandTimeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, job.watcher.Command[0], job.watcher.Command[1:]...)
	if job.watcher.CommandDir != "" {
		cmd.Dir = job.watcher.CommandDir
	}
	cmd.Stdin = bytes.NewReader(body)
	cmd.Env = append(os.Environ(),
		"OUTBOX_EVENT=inbox.message",
		"OUTBOX_EVENT_ID="+eventID,
		"OUTBOX_WATCHER="+job.watcher.Name,
		"OUTBOX_HANDLE="+job.handle,
		"OUTBOX_THREAD_ID="+job.thread.ThreadID,
		"OUTBOX_PEER="+job.thread.Peer,
		"OUTBOX_PARTY_ID="+job.thread.PartyID,
		"OUTBOX_PARTY_NAME="+job.thread.PartyName,
		"OUTBOX_UNREAD_COUNT="+strconv.Itoa(job.thread.UnreadCount),
		"OUTBOX_LAST_FROM="+job.thread.LastFrom,
		"OUTBOX_LAST_AT="+job.thread.LastAtISO,
	)
	out := &limitedBuffer{max: watchMaxCommandOutput}
	cmd.Stdout = out
	cmd.Stderr = out

	start := time.Now()
	if err := cmd.Run(); err != nil {
		snippet := strings.TrimSpace(out.buf.String())
		if len(snippet) > 400 {
			snippet = snippet[:400] + "..."
		}
		if snippet != "" {
			return fmt.Errorf("command %q failed: %w (%s)", job.watcher.Command[0], err, snippet)
		}
		return fmt.Errorf("command %q failed: %w", job.watcher.Command[0], err)
	}
	e.logf("[%s] ran command %q for %s (thread=%s unread=%d duration=%s)",
		job.watcher.Name, job.watcher.Command[0], eventID, job.thread.ThreadID, job.thread.UnreadCount, time.Since(start).Round(time.Millisecond))
	return nil
}

func (e *watchEngine) runOnce(ctx context.Context, watchers []resolvedWatcher) error {
	pollCh := make(chan resolvedWatcher, len(watchers))
	delivCh := make(chan deliveryJob, max(len(watchers)*4, 16))

	var pollErrs int
	var errMu sync.Mutex

	var delivWG sync.WaitGroup
	for i := 0; i < e.hookWorkers; i++ {
		delivWG.Add(1)
		go func() {
			defer delivWG.Done()
			for job := range delivCh {
				if err := e.deliverEvent(ctx, job); err != nil {
					e.errf("[%s] delivery failed (thread=%s): %v", job.watcher.Name, job.thread.ThreadID, err)
					errMu.Lock()
					pollErrs++
					errMu.Unlock()
				}
			}
		}()
	}

	var pollWG sync.WaitGroup
	for i := 0; i < e.pollWorkers; i++ {
		pollWG.Add(1)
		go func() {
			defer pollWG.Done()
			for w := range pollCh {
				handle, threads, err := e.pollWatcher(ctx, w)
				if err != nil {
					e.errf("[%s] poll error: %v", w.Name, err)
					errMu.Lock()
					pollErrs++
					errMu.Unlock()
					continue
				}
				pending := e.state.diffAndPrune(w.Name, threads, w.SkipExisting)
				for _, th := range pending {
					delivCh <- deliveryJob{
						watcher:     w,
						handle:      handle,
						thread:      th,
						fingerprint: threadFingerprint(th),
					}
				}
			}
		}()
	}

	for _, w := range watchers {
		pollCh <- w
	}
	close(pollCh)
	pollWG.Wait()
	close(delivCh)
	delivWG.Wait()

	if pollErrs > 0 {
		return fmt.Errorf("%d poll or delivery error(s) occurred", pollErrs)
	}
	return nil
}

func (e *watchEngine) runLoop(ctx context.Context, initial []resolvedWatcher, reloadCh <-chan []resolvedWatcher) error {
	pollCh := make(chan resolvedWatcher, e.pollWorkers*2)
	doneCh := make(chan string, e.pollWorkers*2)
	delivCh := make(chan deliveryJob, e.hookWorkers*8)

	var delivWG sync.WaitGroup
	for i := 0; i < e.hookWorkers; i++ {
		delivWG.Add(1)
		go func() {
			defer delivWG.Done()
			for job := range delivCh {
				if err := e.deliverEvent(ctx, job); err != nil {
					e.errf("[%s] delivery failed (thread=%s): %v", job.watcher.Name, job.thread.ThreadID, err)
				}
			}
		}()
	}

	var pollWG sync.WaitGroup
	for i := 0; i < e.pollWorkers; i++ {
		pollWG.Add(1)
		go func() {
			defer pollWG.Done()
			for w := range pollCh {
				handle, threads, err := e.pollWatcher(ctx, w)
				if err != nil {
					e.errf("[%s] poll error: %v", w.Name, err)
				} else {
					pending := e.state.diffAndPrune(w.Name, threads, w.SkipExisting)
					for _, th := range pending {
						select {
						case delivCh <- deliveryJob{
							watcher:     w,
							handle:      handle,
							thread:      th,
							fingerprint: threadFingerprint(th),
						}:
						case <-ctx.Done():
						}
					}
				}
				select {
				case doneCh <- w.Name:
				case <-ctx.Done():
				}
			}
		}()
	}

	var h watcherHeap
	active := make(map[string]resolvedWatcher)
	inFlight := make(map[string]bool)

	rebuildHeap := func(list []resolvedWatcher) {
		h = h[:0]
		clear(active)
		now := time.Now()
		staggerStep := time.Duration(0)
		if len(list) > 1 {
			minInt := list[0].Interval
			for _, w := range list[1:] {
				if w.Interval < minInt {
					minInt = w.Interval
				}
			}
			staggerStep = min(2*time.Second, minInt/time.Duration(len(list)))
		}
		for i, w := range list {
			active[w.Name] = w
			if !inFlight[w.Name] {
				heap.Push(&h, &scheduledWatcher{
					watcher:  w,
					nextPoll: now.Add(time.Duration(i) * staggerStep),
				})
			}
		}
	}

	rebuildHeap(initial)

	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if len(h) == 0 {
			timer.Reset(time.Hour)
			return
		}
		wait := time.Until(h[0].nextPoll)
		if wait < 0 {
			wait = 0
		}
		timer.Reset(wait)
	}

	resetTimer()

	for {
		select {
		case <-ctx.Done():
			close(pollCh)
			pollWG.Wait()
			close(delivCh)
			delivWG.Wait()
			return nil

		case updated := <-reloadCh:
			e.logf("reloaded config: %d watcher(s)", len(updated))
			rebuildHeap(updated)
			resetTimer()

		case name := <-doneCh:
			delete(inFlight, name)
			if w, ok := active[name]; ok {
				jitterRange := w.Interval / 10
				jitter := time.Duration(0)
				if jitterRange > 0 {
					jitter = time.Duration(rand.Int64N(int64(jitterRange*2))) - jitterRange
				}
				heap.Push(&h, &scheduledWatcher{
					watcher:  w,
					nextPoll: time.Now().Add(w.Interval + jitter),
				})
				resetTimer()
			}

		case <-timer.C:
			now := time.Now()
			for len(h) > 0 && !h[0].nextPoll.After(now) {
				item := heap.Pop(&h).(*scheduledWatcher)
				if _, ok := active[item.watcher.Name]; !ok || inFlight[item.watcher.Name] {
					continue
				}
				inFlight[item.watcher.Name] = true
				select {
				case pollCh <- item.watcher:
				case <-ctx.Done():
					close(pollCh)
					pollWG.Wait()
					close(delivCh)
					delivWG.Wait()
					return nil
				}
			}
			resetTimer()
		}
	}
}

func watchCmd(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("outbox watch", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), watchHelp)
	}
	configPath := flags.String("config", os.Getenv("OUTBOX_WATCH_CONFIG"), "path to JSON watch config file")
	statePath := flags.String("state-file", filepath.Join(configDir(), "watch-state.json"), "path to persistent state file")
	noState := flags.Bool("no-state", false, "disable persistent state file")
	skipExisting := flags.Bool("skip-existing", false, "skip pre-existing unread messages on first poll")
	once := flags.Bool("once", false, "poll every watcher once, deliver events, then exit")
	validateOnly := flags.Bool("validate", false, "validate config and exit without polling")
	pollWorkers := flags.Int("poll-workers", defaultPollWorkers, "max concurrent poll workers")
	hookWorkers := flags.Int("webhook-workers", defaultWebhookWorkers, "max concurrent delivery workers")
	caFile := flags.String("ca-file", "", "optional trusted PEM CA file")
	quiet := flags.Bool("quiet", false, "suppress routine logs")

	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("watch takes no positional arguments (use --config PATH)")
	}
	if strings.TrimSpace(*configPath) == "" {
		return errors.New("provide --config PATH or set OUTBOX_WATCH_CONFIG (run `outbox watch --help` for config schema)")
	}
	if *pollWorkers < 1 || *pollWorkers > maxWatchWorkers {
		return fmt.Errorf("--poll-workers must be between 1 and %d", maxWatchWorkers)
	}
	if *hookWorkers < 1 || *hookWorkers > maxWatchWorkers {
		return fmt.Errorf("--webhook-workers must be between 1 and %d", maxWatchWorkers)
	}

	watchers, err := loadWatchConfig(*configPath, *skipExisting)
	if err != nil {
		return err
	}
	if *validateOnly {
		fmt.Printf("Valid config: %d watcher(s)\n", len(watchers))
		for _, w := range watchers {
			mode := "ping"
			if w.IncludePreview {
				mode = "preview"
			}
			var targets []string
			if w.WebhookURL != "" {
				signed := "unsigned"
				if w.Secret != "" {
					signed = "hmac-sha256"
				}
				targets = append(targets, fmt.Sprintf("webhook %s (%s)", w.WebhookURL, signed))
			}
			if len(w.Command) > 0 {
				targets = append(targets, fmt.Sprintf("command %q (timeout %s)", w.Command[0], w.CommandTimeout))
			}
			fmt.Printf("  - %-20s every %-6s -> %s [%s]\n", w.Name, w.Interval, strings.Join(targets, " + "), mode)
		}
		return nil
	}

	resolvedStatePath := strings.TrimSpace(*statePath)
	if *noState {
		resolvedStatePath = ""
	}
	state, err := newWatchStateStore(resolvedStatePath)
	if err != nil {
		return err
	}

	mcpClient := discovery.NewClient(watchPollTimeout)
	if err := discovery.TrustCA(mcpClient, *caFile); err != nil {
		return err
	}
	webhookClient := &http.Client{
		Timeout: watchDeliveryTimeout,
	}

	engine := &watchEngine{
		mcpClient:     mcpClient,
		webhookClient: webhookClient,
		state:         state,
		pollWorkers:   *pollWorkers,
		hookWorkers:   *hookWorkers,
		quiet:         *quiet,
		logOut:        os.Stdout,
		errOut:        os.Stderr,
	}

	if *once {
		return engine.runOnce(ctx, watchers)
	}

	engine.logf("outbox watch started: %d watcher(s), %d poll worker(s), %d delivery worker(s) (send SIGHUP to reload)",
		len(watchers), *pollWorkers, *hookWorkers)

	reloadCh := make(chan []resolvedWatcher, 1)
	sighup := make(chan os.Signal, 1)
	notifyReload(sighup)
	defer signal.Stop(sighup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighup:
				updated, err := loadWatchConfig(*configPath, *skipExisting)
				if err != nil {
					engine.errf("SIGHUP reload failed (keeping previous config): %v", err)
					continue
				}
				select {
				case reloadCh <- updated:
				default:
				}
			}
		}
	}()

	return engine.runLoop(ctx, watchers, reloadCh)
}
