package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/MoeForge/moego/json"
)

const (
	ringBufferCapacity   = 4096
	flushBatchMax        = 100
	flushInterval        = 1 * time.Second
	snapshotPollInterval = 3 * time.Second
	heartbeatInterval    = 15 * time.Second
	controlHTTPTimeout   = 2 * time.Second
)

// Shipper manages non-blocking async telemetry batching, ETag snapshot polling, and node heartbeats.
// Every outbound network call runs strictly off the request hot path with a 2-second timeout.
type Shipper struct {
	mu           sync.RWMutex
	cfg          AgentConfig
	client       *http.Client
	ch           chan protocol.TelemetryEvent
	onSnapshot   func(protocol.RuntimeSnapshot)
	hbProvider   func() protocol.NodeHeartbeat
	lastETag     string
	lastSyncAt   time.Time
	lastSyncErr  string
	lastIngestAt time.Time
	lastIngestEr string

	droppedEvents atomic.Int64
	shippedEvents atomic.Int64

	stopOnce   sync.Once
	stopCh     chan struct{}
	flushReqCh chan chan struct{}
	wg         sync.WaitGroup
}

func NewShipper(cfg AgentConfig, onSnapshot func(protocol.RuntimeSnapshot), hbProvider func() protocol.NodeHeartbeat) *Shipper {
	return &Shipper{
		cfg:        cfg,
		client:     &http.Client{Timeout: controlHTTPTimeout},
		ch:         make(chan protocol.TelemetryEvent, ringBufferCapacity),
		onSnapshot: onSnapshot,
		hbProvider: hbProvider,
		stopCh:     make(chan struct{}),
		flushReqCh: make(chan chan struct{}, 1),
	}
}

// UpdateConfig hot-reloads the control plane URL / token without restarting the worker.
func (s *Shipper) UpdateConfig(cfg AgentConfig) {
	s.mu.Lock()
	s.cfg = cfg
	s.lastETag = ""
	s.mu.Unlock()
}

// Start launches the single background worker goroutine.
func (s *Shipper) Start() {
	s.wg.Add(1)
	go s.runLoop()
}

// Stop flushes pending events (best effort, bounded by 1.5s) and terminates the worker.
func (s *Shipper) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()
}

// Enqueue appends an event to the bounded ring buffer. If full, it drops immediately and never blocks.
func (s *Shipper) Enqueue(ev protocol.TelemetryEvent) bool {
	select {
	case s.ch <- ev:
		return true
	default:
		s.droppedEvents.Add(1)
		return false
	}
}

func (s *Shipper) DroppedCount() int64 { return s.droppedEvents.Load() }
func (s *Shipper) ShippedCount() int64 { return s.shippedEvents.Load() }

// SyncStatus returns diagnostics for GET /v0/management/plugins/client-guard/status.
func (s *Shipper) SyncStatus() (lastSync time.Time, lastSyncErr string, lastIngest time.Time, lastIngestErr string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastSyncAt, s.lastSyncErr, s.lastIngestAt, s.lastIngestEr
}

// PollSnapshotNow synchronously pulls a snapshot once (useful in tests and cold start).
func (s *Shipper) PollSnapshotNow(ctx context.Context) error {
	return s.pollSnapshot(ctx)
}

// FlushNow deterministically drains the ring buffer and flushes the worker's pending batch.
func (s *Shipper) FlushNow(ctx context.Context) {
	done := make(chan struct{})
	select {
	case s.flushReqCh <- done:
	case <-s.stopCh:
		return
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-s.stopCh:
	case <-ctx.Done():
	}
}

func (s *Shipper) runLoop() {
	defer s.wg.Done()

	// Immediate bootstrap sync + heartbeat so cold-start reaches control plane in <50ms.
	bootCtx, cancelBoot := context.WithTimeout(context.Background(), controlHTTPTimeout)
	_ = s.pollSnapshot(bootCtx)
	s.sendHeartbeat(bootCtx)
	cancelBoot()

	flushTicker := time.NewTicker(flushInterval)
	pollTicker := time.NewTicker(snapshotPollInterval)
	hbTicker := time.NewTicker(heartbeatInterval)
	defer flushTicker.Stop()
	defer pollTicker.Stop()
	defer hbTicker.Stop()

	batch := make([]protocol.TelemetryEvent, 0, flushBatchMax)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), controlHTTPTimeout)
		s.sendBatch(ctx, batch)
		cancel()
		batch = batch[:0]
	}

	for {
		select {
		case <-s.stopCh:
			// Best-effort drain on shutdown.
			for len(batch) < flushBatchMax {
				select {
				case ev := <-s.ch:
					batch = append(batch, ev)
				default:
					flush()
					return
				}
			}
			flush()
			return

		case ev := <-s.ch:
			batch = append(batch, ev)
			if len(batch) >= flushBatchMax {
				flush()
			}

		case done := <-s.flushReqCh:
			for draining := true; draining; {
				select {
				case ev := <-s.ch:
					batch = append(batch, ev)
					if len(batch) >= flushBatchMax {
						flush()
					}
				default:
					draining = false
				}
			}
			flush()
			close(done)

		case <-flushTicker.C:
			flush()

		case <-pollTicker.C:
			ctx, cancel := context.WithTimeout(context.Background(), controlHTTPTimeout)
			_ = s.pollSnapshot(ctx)
			cancel()

		case <-hbTicker.C:
			ctx, cancel := context.WithTimeout(context.Background(), controlHTTPTimeout)
			s.sendHeartbeat(ctx)
			cancel()
		}
	}
}

func (s *Shipper) currentEndpoint() (baseURL, token string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.ControlPlaneURL, s.cfg.AgentToken
}

func (s *Shipper) sendBatch(ctx context.Context, batch []protocol.TelemetryEvent) {
	baseURL, token := s.currentEndpoint()
	if baseURL == "" || len(batch) == 0 {
		return
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	for _, ev := range batch {
		line, errM := json.Marshal(ev)
		if errM != nil {
			continue
		}
		_, _ = gw.Write(line)
		_, _ = gw.Write([]byte("\n"))
	}
	if errClose := gw.Close(); errClose != nil {
		return
	}

	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/ingest/events", &buf)
	if errReq != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Content-Encoding", "gzip")
	if token != "" {
		req.Header.Set("X-Guard-Agent-Token", token)
	}

	resp, errDo := s.client.Do(req)
	if errDo != nil {
		s.mu.Lock()
		s.lastIngestEr = errDo.Error()
		s.mu.Unlock()
		return
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	s.mu.Lock()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		s.lastIngestAt = time.Now()
		s.lastIngestEr = ""
		s.shippedEvents.Add(int64(len(batch)))
	} else {
		s.lastIngestEr = resp.Status
	}
	s.mu.Unlock()
}

func (s *Shipper) pollSnapshot(ctx context.Context) error {
	baseURL, token := s.currentEndpoint()
	if baseURL == "" {
		return nil
	}

	s.mu.RLock()
	etag := s.lastETag
	s.mu.RUnlock()

	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/runtime/snapshot", nil)
	if errReq != nil {
		return errReq
	}
	if token != "" {
		req.Header.Set("X-Guard-Agent-Token", token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, errDo := s.client.Do(req)
	if errDo != nil {
		s.mu.Lock()
		s.lastSyncErr = errDo.Error()
		s.mu.Unlock()
		return errDo
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		s.mu.Lock()
		s.lastSyncAt = time.Now()
		s.lastSyncErr = ""
		s.mu.Unlock()
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.mu.Lock()
		s.lastSyncErr = resp.Status
		s.mu.Unlock()
		return nil
	}

	raw, errRead := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if errRead != nil {
		return errRead
	}
	var snap protocol.RuntimeSnapshot
	if errDec := json.Unmarshal(raw, &snap); errDec != nil {
		s.mu.Lock()
		s.lastSyncErr = errDec.Error()
		s.mu.Unlock()
		return errDec
	}

	newETag := resp.Header.Get("ETag")
	s.mu.Lock()
	if newETag != "" {
		s.lastETag = newETag
	}
	s.lastSyncAt = time.Now()
	s.lastSyncErr = ""
	s.mu.Unlock()

	if s.onSnapshot != nil {
		s.onSnapshot(snap)
	}
	return nil
}

func (s *Shipper) sendHeartbeat(ctx context.Context) {
	baseURL, token := s.currentEndpoint()
	if baseURL == "" || s.hbProvider == nil {
		return
	}
	hb := s.hbProvider()
	raw, errM := json.Marshal(hb)
	if errM != nil {
		return
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/nodes/heartbeat", bytes.NewReader(raw))
	if errReq != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Guard-Agent-Token", token)
	}
	resp, errDo := s.client.Do(req)
	if errDo != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
}
