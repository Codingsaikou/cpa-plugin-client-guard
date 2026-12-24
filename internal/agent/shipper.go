package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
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
	snapshotLongPollSec  = 20
	heartbeatInterval    = 15 * time.Second
	controlHTTPTimeout   = 2 * time.Second
)

// Shipper manages non-blocking async telemetry batching, urgent event flushing,
// HTTP long-poll snapshot push (with automatic fallback to 3s polling), and node heartbeats.
// Every outbound network call runs strictly off the request hot path.
type Shipper struct {
	mu           sync.RWMutex
	cfg          AgentConfig
	nowFunc      func() time.Time
	client       *http.Client
	longPollHTTP *http.Client
	ch           chan protocol.TelemetryEvent
	urgentCh     chan struct{}
	onSnapshot   func(protocol.RuntimeSnapshot)
	onIngestAck  func(revision int64, batchSentAt time.Time)
	hbProvider   func() protocol.NodeHeartbeat
	lastETag     string
	lastRev      int64
	lastSyncAt   time.Time
	lastSyncErr  string
	lastIngestAt time.Time
	lastIngestEr string

	droppedEvents atomic.Int64
	shippedEvents atomic.Int64

	stopOnce   sync.Once
	stopCh     chan struct{}
	stopCtx    context.Context
	stopCancel context.CancelFunc
	flushReqCh chan chan struct{}
	wg         sync.WaitGroup
}

func NewShipper(
	cfg AgentConfig,
	onSnapshot func(protocol.RuntimeSnapshot),
	hbProvider func() protocol.NodeHeartbeat,
	onIngestAck func(revision int64, batchSentAt time.Time),
	nowFunc func() time.Time,
) *Shipper {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	stopCtx, stopCancel := context.WithCancel(context.Background())
	return &Shipper{
		cfg:          cfg,
		nowFunc:      nowFunc,
		client:       &http.Client{Timeout: controlHTTPTimeout},
		longPollHTTP: &http.Client{},
		ch:           make(chan protocol.TelemetryEvent, ringBufferCapacity),
		urgentCh:     make(chan struct{}, 1),
		onSnapshot:   onSnapshot,
		onIngestAck:  onIngestAck,
		hbProvider:   hbProvider,
		stopCh:       make(chan struct{}),
		stopCtx:      stopCtx,
		stopCancel:   stopCancel,
		flushReqCh:   make(chan chan struct{}, 1),
	}
}

// UpdateConfig hot-reloads the control plane URL / token without restarting the workers.
func (s *Shipper) UpdateConfig(cfg AgentConfig) {
	s.mu.Lock()
	s.cfg = cfg
	s.lastETag = ""
	s.lastRev = 0
	s.mu.Unlock()
}

// Start launches the background ingest/heartbeat loop and long-poll snapshot push loop.
func (s *Shipper) Start() {
	s.wg.Add(2)
	go s.runIngestAndHeartbeatLoop()
	go s.runSnapshotLoop()
}

// Stop cancels any parked long-poll immediately, flushes queued events, and terminates workers cleanly.
func (s *Shipper) Stop() {
	s.stopOnce.Do(func() {
		s.stopCancel()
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

// EnqueueUrgent appends a high-priority event (e.g. content-safety refusal or poison) and wakes
// the ingest worker immediately without waiting for the 1s batch ticker. Never blocks the hot path.
func (s *Shipper) EnqueueUrgent(ev protocol.TelemetryEvent) bool {
	ok := s.Enqueue(ev)
	if ok {
		select {
		case s.urgentCh <- struct{}{}:
		default:
		}
	}
	return ok
}

func (s *Shipper) DroppedCount() int64 { return s.droppedEvents.Load() }
func (s *Shipper) ShippedCount() int64 { return s.shippedEvents.Load() }

// SyncStatus returns diagnostics for GET /v0/management/plugins/client-guard/status.
func (s *Shipper) SyncStatus() (lastSync time.Time, lastSyncErr string, lastIngest time.Time, lastIngestErr string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastSyncAt, s.lastSyncErr, s.lastIngestAt, s.lastIngestEr
}

// PollSnapshotNow synchronously pulls a snapshot once without long-polling (used in tests and bootstrap).
func (s *Shipper) PollSnapshotNow(ctx context.Context) error {
	_, err := s.pollSnapshot(ctx, 0)
	return err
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

func (s *Shipper) runIngestAndHeartbeatLoop() {
	defer s.wg.Done()

	bootCtx, cancelBoot := context.WithTimeout(s.stopCtx, controlHTTPTimeout)
	s.sendHeartbeat(bootCtx)
	cancelBoot()

	flushTicker := time.NewTicker(flushInterval)
	hbTicker := time.NewTicker(heartbeatInterval)
	defer flushTicker.Stop()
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
	drainAndFlush := func() {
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
	}

	for {
		select {
		case <-s.stopCh:
			drainAndFlush()
			return

		case ev := <-s.ch:
			batch = append(batch, ev)
			if len(batch) >= flushBatchMax {
				flush()
			}

		case <-s.urgentCh:
			drainAndFlush()

		case done := <-s.flushReqCh:
			drainAndFlush()
			close(done)

		case <-flushTicker.C:
			flush()

		case <-hbTicker.C:
			ctx, cancel := context.WithTimeout(s.stopCtx, controlHTTPTimeout)
			s.sendHeartbeat(ctx)
			cancel()
		}
	}
}

func (s *Shipper) runSnapshotLoop() {
	defer s.wg.Done()

	// Immediate non-blocking bootstrap snapshot pull so cold-start reaches enforce policy in <50ms.
	bootCtx, cancelBoot := context.WithTimeout(s.stopCtx, controlHTTPTimeout)
	_, _ = s.pollSnapshot(bootCtx, 0)
	cancelBoot()

	for {
		select {
		case <-s.stopCh:
			return
		default:
		}

		start := time.Now()
		pollCtx, cancel := context.WithTimeout(s.stopCtx, time.Duration(snapshotLongPollSec+5)*time.Second)
		changed, errPoll := s.pollSnapshot(pollCtx, snapshotLongPollSec)
		cancel()

		if s.stopCtx.Err() != nil {
			return
		}

		// If the server returned 200 OK (changed) or held the long-poll for >=2s before 304,
		// re-arm the next long-poll immediately. Otherwise (error or older server that ignored ?wait),
		// fall back gracefully to 3s polling to avoid spinning.
		if errPoll == nil && (changed || time.Since(start) >= 2*time.Second) {
			continue
		}

		timer := time.NewTimer(snapshotPollInterval)
		select {
		case <-s.stopCh:
			timer.Stop()
			return
		case <-timer.C:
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

	batchSentAt := s.nowFunc()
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
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	var ackRev int64
	s.mu.Lock()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		s.lastIngestAt = time.Now()
		s.lastIngestEr = ""
		s.shippedEvents.Add(int64(len(batch)))
		var ingestResp protocol.IngestResponse
		if len(rawBody) > 0 && json.Unmarshal(rawBody, &ingestResp) == nil {
			ackRev = ingestResp.Revision
		}
	} else {
		s.lastIngestEr = resp.Status
	}
	s.mu.Unlock()

	if ackRev > 0 && s.onIngestAck != nil {
		s.onIngestAck(ackRev, batchSentAt)
	}
}

func (s *Shipper) pollSnapshot(ctx context.Context, waitSec int) (changed bool, err error) {
	baseURL, token := s.currentEndpoint()
	if baseURL == "" {
		return false, nil
	}

	s.mu.RLock()
	etag := s.lastETag
	lastRev := s.lastRev
	s.mu.RUnlock()

	url := baseURL + "/api/v1/runtime/snapshot"
	if waitSec > 0 && lastRev > 0 {
		url = fmt.Sprintf("%s?wait=%d&revision=%d", url, waitSec, lastRev)
	} else if lastRev > 0 {
		url = fmt.Sprintf("%s?revision=%d", url, lastRev)
	}

	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if errReq != nil {
		return false, errReq
	}
	if token != "" {
		req.Header.Set("X-Guard-Agent-Token", token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	httpClient := s.client
	if waitSec > 0 {
		httpClient = s.longPollHTTP
	}
	resp, errDo := httpClient.Do(req)
	if errDo != nil {
		s.mu.Lock()
		s.lastSyncErr = errDo.Error()
		s.mu.Unlock()
		return false, errDo
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		s.mu.Lock()
		s.lastSyncAt = time.Now()
		s.lastSyncErr = ""
		s.mu.Unlock()
		return false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.mu.Lock()
		s.lastSyncErr = resp.Status
		s.mu.Unlock()
		return false, fmt.Errorf("snapshot status %s", resp.Status)
	}

	raw, errRead := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if errRead != nil {
		return false, errRead
	}
	var snap protocol.RuntimeSnapshot
	if errDec := json.Unmarshal(raw, &snap); errDec != nil {
		s.mu.Lock()
		s.lastSyncErr = errDec.Error()
		s.mu.Unlock()
		return false, errDec
	}

	newETag := resp.Header.Get("ETag")
	s.mu.Lock()
	if newETag != "" {
		s.lastETag = newETag
	}
	s.lastRev = snap.Revision
	s.lastSyncAt = time.Now()
	s.lastSyncErr = ""
	s.mu.Unlock()

	if s.onSnapshot != nil {
		s.onSnapshot(snap)
	}
	return true, nil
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
