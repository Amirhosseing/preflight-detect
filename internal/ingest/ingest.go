// Package ingest implements the opt-in live OTLP JSON receiver.
//
// The receiver is deliberately small and defensive: it binds loopback by
// default, refuses non-loopback binds without a bearer token, caps request
// bodies, uses HTTP timeouts, never executes ingested data, and evaluates
// normalized events with the same rule engine as `preflight-detect scan`.
package ingest

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Amirhosseing/preflight-detect/internal/normalize"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

const (
	// ResponseSchema identifies the JSON body returned for each accepted request.
	ResponseSchema = "preflight-detect.ingest/v1"

	// DefaultListen binds loopback only.
	DefaultListen = "127.0.0.1:4318"
	// DefaultMaxBodyBytes caps one OTLP JSON request body (4 MiB).
	DefaultMaxBodyBytes int64 = 4 << 20
	// DefaultMaxTextBytes is the per-field text clip applied before evaluation.
	DefaultMaxTextBytes = 8 * 1024
	// DefaultStateBuffer bounds how many recent events are retained for
	// cross-request sequence correlation.
	DefaultStateBuffer = 2048
	// DefaultRetention drops buffered events older than this relative to the
	// newest timestamp seen.
	DefaultRetention = 30 * time.Minute

	// maxFutureSkew bounds how far ahead of the receiver's clock an event
	// timestamp may be before it is clamped for retention purposes. Telemetry
	// timestamps are untrusted: a single event dated in the future must not
	// become the retention anchor and evict every real event from the buffer.
	maxFutureSkew = 5 * time.Minute

	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 15 * time.Second
	defaultWriteTimeout      = 30 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	defaultShutdownTimeout   = 10 * time.Second
	defaultMaxHeaderBytes    = 64 << 10
)

// Config controls the live receiver.
type Config struct {
	// Listen is the TCP address, default 127.0.0.1:4318.
	Listen string
	// Token enables bearer authentication when non-empty. Required for any
	// non-loopback listen address.
	Token string
	// OutDir, when non-empty, receives append-only events.jsonl and
	// findings.jsonl files.
	OutDir string
	// MaxBodyBytes caps each request body. Zero uses DefaultMaxBodyBytes.
	MaxBodyBytes int64
	// MaxTextBytes is passed to the normalizer. Zero uses DefaultMaxTextBytes.
	MaxTextBytes int
	// FailOn is the severity threshold used for threshold_met and the process
	// summary (default high).
	FailOn string
	// Stateful enables bounded cross-request sequence correlation.
	Stateful bool
	// StateBuffer bounds retained events for stateful correlation. Zero uses
	// DefaultStateBuffer.
	StateBuffer int
	// Retention drops buffered events older than this relative to the newest
	// timestamp seen. Zero uses DefaultRetention.
	Retention time.Duration
}

// Stats summarizes what the receiver processed.
type Stats struct {
	Requests     int64 `json:"requests"`
	Rejected     int64 `json:"rejected"`
	Events       int64 `json:"events"`
	Findings     int64 `json:"findings"`
	ThresholdMet bool  `json:"threshold_met"`
}

// Response is returned as JSON for each accepted POST.
type Response struct {
	Schema       string          `json:"schema"`
	RequestID    string          `json:"request_id"`
	Signal       string          `json:"signal"`
	Events       int             `json:"events"`
	Findings     []rules.Finding `json:"findings"`
	Warnings     []string        `json:"warnings,omitempty"`
	ThresholdMet bool            `json:"threshold_met"`
}

// ErrUnsafeListen reports a non-loopback listen address without a token.
var ErrUnsafeListen = errors.New("refusing to listen on a non-loopback address without a bearer token")

// IsLoopbackHost reports whether host is a loopback literal or localhost.
func IsLoopbackHost(host string) bool {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateListen enforces the loopback/token policy.
func ValidateListen(addr, token string) error {
	if strings.TrimSpace(token) != "" {
		return nil
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if !IsLoopbackHost(host) {
		return fmt.Errorf("%w (%q); set --token-file or PREFLIGHT_DETECT_TOKEN, or bind 127.0.0.1", ErrUnsafeListen, addr)
	}
	return nil
}

// Handler serves OTLP JSON over HTTP. It is safe for concurrent use.
type Handler struct {
	cfg Config
	rs  *rules.RuleSet
	opt normalize.Options

	mu      sync.Mutex
	buf     []schema.Event
	eventID int64
	reqID   int64
	stats   Stats

	eventsFile   *os.File
	findingsFile *os.File

	// now is the receiver clock used to bound future-dated timestamps. Tests
	// may replace it; nil means time.Now.
	now func() time.Time
}

func (h *Handler) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

// New creates a Handler after validating the configuration.
func New(cfg Config, rs *rules.RuleSet) (*Handler, error) {
	if rs == nil || len(rs.Rules) == 0 {
		return nil, fmt.Errorf("ingest: at least one rule is required")
	}
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	if err := ValidateListen(cfg.Listen, cfg.Token); err != nil {
		return nil, err
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("ingest: --max-body-bytes must be positive")
	}
	if cfg.MaxTextBytes <= 0 {
		cfg.MaxTextBytes = DefaultMaxTextBytes
	}
	if cfg.StateBuffer == 0 {
		cfg.StateBuffer = DefaultStateBuffer
	}
	if cfg.StateBuffer < 0 {
		return nil, fmt.Errorf("ingest: state buffer must be positive")
	}
	if cfg.Retention == 0 {
		cfg.Retention = DefaultRetention
	}
	if cfg.Retention < 0 {
		return nil, fmt.Errorf("ingest: retention must be positive")
	}
	if strings.TrimSpace(cfg.FailOn) == "" {
		cfg.FailOn = rules.SeverityHigh
	}
	if !validSeverity(cfg.FailOn) {
		return nil, fmt.Errorf("ingest: invalid fail-on severity %q", cfg.FailOn)
	}
	opt := normalize.DefaultOptions()
	opt.Format = normalize.FormatOTLP
	opt.Redact = true
	opt.MaxTextBytes = cfg.MaxTextBytes
	opt.MaxFileBytes = cfg.MaxBodyBytes
	h := &Handler{cfg: cfg, rs: rs, opt: opt}
	if cfg.OutDir != "" {
		if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
			return nil, fmt.Errorf("ingest: create out-dir: %w", err)
		}
		ef, err := os.OpenFile(filepath.Join(cfg.OutDir, "events.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("ingest: open events.jsonl: %w", err)
		}
		ff, err := os.OpenFile(filepath.Join(cfg.OutDir, "findings.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			ef.Close()
			return nil, fmt.Errorf("ingest: open findings.jsonl: %w", err)
		}
		h.eventsFile, h.findingsFile = ef, ff
	}
	return h, nil
}

func validSeverity(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info", "none", "":
		return true
	default:
		return false
	}
}

// Close releases output files. It is safe to call more than once.
func (h *Handler) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	var err error
	if h.eventsFile != nil {
		err = errors.Join(err, h.eventsFile.Close())
		h.eventsFile = nil
	}
	if h.findingsFile != nil {
		err = errors.Join(err, h.findingsFile.Close())
		h.findingsFile = nil
	}
	return err
}

// Stats returns a snapshot of counters.
func (h *Handler) Stats() Stats {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stats
}

func (h *Handler) authorized(r *http.Request) bool {
	if h.cfg.Token == "" {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return false
	}
	got := strings.TrimSpace(auth[len(prefix):])
	wantHash := sha256.Sum256([]byte(h.cfg.Token))
	gotHash := sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(wantHash[:], gotHash[:]) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ServeHTTP routes GET /healthz, POST /v1/traces and POST /v1/logs.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	case "/v1/traces", "/v1/logs":
	default:
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.reject(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="preflight-detect"`)
		h.reject(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	signal := "traces"
	requiredKey := "resourceSpans"
	if r.URL.Path == "/v1/logs" {
		signal = "logs"
		requiredKey = "resourceLogs"
	}

	body := http.MaxBytesReader(w, r.Body, h.cfg.MaxBodyBytes)
	data, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.reject(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds %d bytes", h.cfg.MaxBodyBytes))
			return
		}
		h.reject(w, http.StatusBadRequest, "could not read request body")
		return
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		h.reject(w, http.StatusBadRequest, "empty request body")
		return
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || root == nil {
		h.reject(w, http.StatusBadRequest, "request body must be an OTLP JSON object")
		return
	}
	var items []json.RawMessage
	if err := json.Unmarshal(root[requiredKey], &items); err != nil || len(items) == 0 {
		h.reject(w, http.StatusBadRequest, fmt.Sprintf("expected OTLP JSON %s export with non-empty %s", signal, requiredKey))
		return
	}

	doc, perr := normalize.ParseBytes(data, "otlp-ingest://"+signal, h.opt)
	if perr != nil {
		writeError(w, http.StatusBadRequest, "could not normalize OTLP JSON")
		return
	}

	resp, status, err := h.process(signal, doc)
	if err != nil {
		writeError(w, status, "could not persist or evaluate findings")
		return
	}
	w.Header().Set("X-Preflight-Request-Id", resp.RequestID)
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) reject(w http.ResponseWriter, status int, msg string) {
	h.mu.Lock()
	h.stats.Rejected++
	h.mu.Unlock()
	writeError(w, status, msg)
}

func (h *Handler) process(signal string, doc normalize.Document) (Response, int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	current := make([]schema.Event, 0, len(doc.Events))
	currentIDs := make(map[string]bool, len(doc.Events))
	for _, ev := range doc.Events {
		h.eventID++
		id := fmt.Sprintf("evt-%08d", h.eventID)
		ev.Set("event.id", id)
		current = append(current, ev)
		currentIDs[id] = true
	}

	var scope []schema.Event
	prevBuf := h.buf
	if h.cfg.Stateful {
		h.buf = append(h.buf, current...)
		h.pruneBufferLocked()
		scope = h.buf
	} else {
		scope = current
	}
	allFindings := h.rs.Evaluate(scope)
	findings := make([]rules.Finding, 0, len(allFindings))
	thresholdMet := false
	for _, f := range allFindings {
		if !findingTouches(f, currentIDs) {
			continue
		}
		findings = append(findings, f)
		if rules.MeetsThreshold(f.Severity, h.cfg.FailOn) {
			thresholdMet = true
		}
	}

	if err := h.persistLocked(current, findings); err != nil {
		h.buf = prevBuf
		return Response{}, http.StatusInternalServerError, err
	}
	h.reqID++
	resp := Response{
		Schema:       ResponseSchema,
		RequestID:    fmt.Sprintf("req-%08d", h.reqID),
		Signal:       signal,
		Events:       len(current),
		Findings:     findings,
		Warnings:     doc.Warnings,
		ThresholdMet: thresholdMet,
	}
	h.stats.Requests++
	h.stats.Events += int64(len(current))
	h.stats.Findings += int64(len(findings))
	if thresholdMet {
		h.stats.ThresholdMet = true
	}
	return resp, http.StatusOK, nil
}

func findingTouches(f rules.Finding, ids map[string]bool) bool {
	for _, id := range f.EventIDs {
		if ids[id] {
			return true
		}
	}
	return false
}

// pruneBufferLocked enforces the event-count bound and the timestamp
// retention window relative to the newest timestamp in the buffer.
//
// Event timestamps come from untrusted telemetry. A single event dated far in
// the future would otherwise become the retention anchor and drop every real
// buffered event on the next prune, silently disabling cross-request sequence
// correlation. Timestamps beyond the receiver clock plus maxFutureSkew are
// therefore clamped to that bound when computing the anchor.
func (h *Handler) pruneBufferLocked() {
	if len(h.buf) > h.cfg.StateBuffer {
		h.buf = append([]schema.Event(nil), h.buf[len(h.buf)-h.cfg.StateBuffer:]...)
	}
	if len(h.buf) == 0 || h.cfg.Retention <= 0 {
		return
	}
	horizon := h.clock().Add(maxFutureSkew)
	var newest time.Time
	for _, ev := range h.buf {
		t := ev.Time()
		if t.IsZero() {
			continue
		}
		if t.After(horizon) {
			t = horizon
		}
		if t.After(newest) {
			newest = t
		}
	}
	if newest.IsZero() {
		return
	}
	kept := h.buf[:0]
	for _, ev := range h.buf {
		t := ev.Time()
		if !t.IsZero() {
			if t.After(horizon) {
				t = horizon
			}
			if newest.Sub(t) > h.cfg.Retention {
				continue
			}
		}
		kept = append(kept, ev)
	}
	h.buf = kept
}

func (h *Handler) persistLocked(events []schema.Event, findings []rules.Finding) error {
	if h.eventsFile == nil && h.findingsFile == nil {
		return nil
	}
	if h.eventsFile != nil {
		for _, ev := range events {
			line, err := json.Marshal(ev)
			if err != nil {
				return err
			}
			if _, err := h.eventsFile.Write(append(line, '\n')); err != nil {
				return err
			}
		}
		if err := h.eventsFile.Sync(); err != nil {
			return err
		}
	}
	if h.findingsFile != nil {
		for _, f := range findings {
			line, err := json.Marshal(f)
			if err != nil {
				return err
			}
			if _, err := h.findingsFile.Write(append(line, '\n')); err != nil {
				return err
			}
		}
		if err := h.findingsFile.Sync(); err != nil {
			return err
		}
	}
	return nil
}

// Serve runs the HTTP receiver until ctx is cancelled, then shuts down
// gracefully. It returns counters collected before shutdown.
func Serve(ctx context.Context, cfg Config, rs *rules.RuleSet, stderr io.Writer) (Stats, error) {
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	if strings.TrimSpace(cfg.FailOn) == "" {
		cfg.FailOn = rules.SeverityHigh
	}
	h, err := New(cfg, rs)
	if err != nil {
		return Stats{}, err
	}
	defer h.Close()
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return Stats{}, fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		WriteTimeout:      defaultWriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
		MaxHeaderBytes:    defaultMaxHeaderBytes,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	auth := "disabled"
	if cfg.Token != "" {
		auth = "bearer"
	}
	fmt.Fprintf(stderr, "preflight-detect: listening on http://%s (traces POST /v1/traces, logs POST /v1/logs, auth=%s, fail-on=%s)\n", ln.Addr().String(), auth, cfg.FailOn)

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
		}
		err := <-errCh
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return h.Stats(), err
		}
		return h.Stats(), nil
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return h.Stats(), err
		}
		return h.Stats(), nil
	}
}
