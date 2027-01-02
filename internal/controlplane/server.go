package controlplane

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/protocol"
	"github.com/MoeForge/moego/json"
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

// Server exposes the HTTP endpoints for thin CPA agents, Prometheus metrics, and the console SPA.
type Server struct {
	svc             *Service
	consoleHTML     []byte
	consoleHTMLGzip []byte
	mux             *http.ServeMux
}

func NewServer(svc *Service, consoleHTML []byte) *Server {
	var gzBuf bytes.Buffer
	if len(consoleHTML) > 0 {
		if gw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression); err == nil {
			_, _ = gw.Write(consoleHTML)
			if gw.Close() == nil {
				// pre-compressed SPA ready
			} else {
				gzBuf.Reset()
			}
		}
	}
	s := &Server{
		svc:             svc,
		consoleHTML:     consoleHTML,
		consoleHTMLGzip: gzBuf.Bytes(),
		mux:             http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	// Health & Prometheus metrics
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/metrics", s.handleMetrics)

	// Agent internal APIs (authenticated by X-Guard-Agent-Token)
	s.mux.HandleFunc("/api/v1/ingest/events", s.withAgentAuth(s.handleIngestEvents))
	s.mux.HandleFunc("/api/v1/runtime/snapshot", s.withAgentAuth(s.handleRuntimeSnapshot))
	s.mux.HandleFunc("/api/v1/nodes/heartbeat", s.withAgentAuth(s.handleHeartbeat))

	// Admin Console APIs (authenticated by Nginx auth_request /_guard_auth OR Bearer AdminToken, gzipped)
	s.mux.HandleFunc("/api/v1/admin/overview", s.withAdminAuth(withGzip(s.handleOverview)))
	s.mux.HandleFunc("/api/v1/admin/nodes", s.withAdminAuth(withGzip(s.handleNodes)))
	s.mux.HandleFunc("/api/v1/admin/callers", s.withAdminAuth(withGzip(s.handleCallers)))
	s.mux.HandleFunc("/api/v1/admin/decisions", s.withAdminAuth(withGzip(s.handleDecisions)))
	s.mux.HandleFunc("/api/v1/admin/decisions/action", s.withAdminAuth(withGzip(s.handleDecisionAction)))
	s.mux.HandleFunc("/api/v1/admin/newapi/user-action", s.withAdminAuth(withGzip(s.handleNewAPIUserAction)))
	s.mux.HandleFunc("/api/v1/admin/newapi/channels", s.withAdminAuth(withGzip(s.handleNewAPIChannels)))
	s.mux.HandleFunc("/api/v1/admin/newapi/channels/resume", s.withAdminAuth(withGzip(s.handleNewAPIChannelResume)))
	s.mux.HandleFunc("/api/v1/admin/channel-pauses", s.withAdminAuth(withGzip(s.handleChannelPauses)))
	s.mux.HandleFunc("/api/v1/admin/incidents", s.withAdminAuth(withGzip(s.handleIncidents)))
	s.mux.HandleFunc("/api/v1/admin/auth-health", s.withAdminAuth(withGzip(s.handleAuthHealth)))
	s.mux.HandleFunc("/api/v1/admin/auth-daily-usage", s.withAdminAuth(withGzip(s.handleAuthDailyUsage)))
	s.mux.HandleFunc("/api/v1/admin/policy", s.withAdminAuth(withGzip(s.handlePolicy)))
	s.mux.HandleFunc("/api/v1/admin/events", s.withAdminAuth(withGzip(s.handleEvents)))
	s.mux.HandleFunc("/api/v1/admin/events/export", s.withAdminAuth(withGzip(s.handleEventsExport)))
	s.mux.HandleFunc("/api/v1/admin/alert/test", s.withAdminAuth(withGzip(s.handleAlertTest)))

	// Embedded 5-page Web Console SPA (served at "/" or under "/guard/" when proxied by Nginx)
	s.mux.HandleFunc("/", s.handleConsole)
}

func (s *Server) withAgentAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		expected := s.svc.cfg.AgentToken
		if expected != "" {
			got := strings.TrimSpace(r.Header.Get("X-Guard-Agent-Token"))
			if got == "" {
				got = extractBearer(r.Header.Get("Authorization"))
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid agent token"})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) withAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Trusted Nginx auth_request /_ops_cpa/auth (reuses NewAPI unified admin password).
		if s.svc.cfg.TrustProxyAuth && strings.TrimSpace(r.Header.Get("X-Guard-Admin-Verified")) == "1" {
			next(w, r)
			return
		}
		// 2. Direct admin bearer token (or open if neither proxy auth nor token is configured in dev).
		expected := s.svc.cfg.AdminToken
		if expected == "" && !s.svc.cfg.TrustProxyAuth {
			next(w, r)
			return
		}
		if expected != "" {
			got := extractBearer(r.Header.Get("Authorization"))
			if got == "" {
				got = strings.TrimSpace(r.Header.Get("X-Guard-Admin-Token"))
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1 {
				next(w, r)
				return
			}
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin authentication required"})
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": s.svc.Overview().Version})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if tok := s.svc.cfg.MetricsToken; tok != "" {
		got := extractBearer(r.Header.Get("Authorization"))
		if subtle.ConstantTimeCompare([]byte(got), []byte(tok)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, s.svc.RenderPrometheusMetrics())
}

func (s *Server) handleConsole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Accept-Encoding")
	if len(s.consoleHTMLGzip) > 0 && acceptsGzip(r) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(s.consoleHTMLGzip)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(s.consoleHTMLGzip)
		}
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(s.consoleHTML)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(s.consoleHTML)
	}
}

func (s *Server) handleIngestEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var reader io.Reader = io.LimitReader(r.Body, 4<<20) // 4MB cap per batch
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		gz, errGZ := gzip.NewReader(reader)
		if errGZ != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid gzip body"})
			return
		}
		defer func() { _ = gz.Close() }()
		reader = io.LimitReader(gz, 16<<20)
	}

	raw, errRead := io.ReadAll(reader)
	if errRead != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
		return
	}

	trimmed := strings.TrimSpace(string(raw))
	var events []protocol.TelemetryEvent
	if strings.HasPrefix(trimmed, "[") {
		if errDec := json.Unmarshal([]byte(trimmed), &events); errDec != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json array"})
			return
		}
	} else {
		sc := bufio.NewScanner(strings.NewReader(trimmed))
		sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var ev protocol.TelemetryEvent
			if json.Unmarshal([]byte(line), &ev) == nil {
				events = append(events, ev)
			}
		}
	}

	res := s.svc.IngestEvents(r.Context(), events)
	writeJSON(w, http.StatusOK, res)
}

const maxSnapshotLongPollSeconds = 30

func (s *Server) handleRuntimeSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	clientRev, hasClientRev := parseClientSnapshotRevision(r)
	waitSec := 0
	if rawWait := strings.TrimSpace(r.URL.Query().Get("wait")); rawWait != "" {
		if parsed, err := strconv.Atoi(rawWait); err == nil && parsed > 0 {
			if parsed > maxSnapshotLongPollSeconds {
				parsed = maxSnapshotLongPollSeconds
			}
			waitSec = parsed
		}
	}

	snap := s.svc.RuntimeSnapshot()
	if hasClientRev && clientRev == snap.Revision {
		if waitSec <= 0 {
			w.Header().Set("ETag", fmt.Sprintf(`"rev-%d"`, snap.Revision))
			w.WriteHeader(http.StatusNotModified)
			return
		}
		var changed bool
		snap, changed = s.svc.WaitSnapshotChange(r.Context(), clientRev, time.Duration(waitSec)*time.Second)
		if !changed || snap.Revision == clientRev {
			w.Header().Set("ETag", fmt.Sprintf(`"rev-%d"`, snap.Revision))
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	w.Header().Set("ETag", fmt.Sprintf(`"rev-%d"`, snap.Revision))
	writeJSON(w, http.StatusOK, snap)
}

func parseClientSnapshotRevision(r *http.Request) (int64, bool) {
	if revParam := strings.TrimSpace(r.URL.Query().Get("revision")); revParam != "" {
		if v, err := strconv.ParseInt(revParam, 10, 64); err == nil && v > 0 {
			return v, true
		}
	}
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" {
		inm = strings.Trim(inm, `"`)
		if strings.HasPrefix(inm, "rev-") {
			if v, err := strconv.ParseInt(strings.TrimPrefix(inm, "rev-"), 10, 64); err == nil && v > 0 {
				return v, true
			}
		}
	}
	return 0, false
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var hb protocol.NodeHeartbeat
	if errDec := decodeJSONBody(r, &hb); errDec != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid heartbeat body"})
		return
	}
	s.svc.RecordHeartbeat(hb)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revision": s.svc.RuntimeSnapshot().Revision})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, s.svc.Overview())
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": s.svc.ListNodes()})
}

func (s *Server) handleAuthHealth(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"auth_health": s.svc.ListAuthHealth()})
	case http.MethodDelete:
		q := r.URL.Query()
		if err := s.svc.DismissAuthHealth(r.Context(), q.Get("node_id"), q.Get("auth_id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleAuthDailyUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	days, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("days")))
	if days <= 0 {
		days = 7
	}
	if days > 30 {
		days = 30
	}
	rows, err := s.svc.ListAuthDailyUsage(r.Context(), days)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"days":      days,
		"today_cst": protocol.DayKeyCST(s.svc.nowFunc()),
		"rows":      rows,
	})
}

func (s *Server) handleCallers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	callers := s.svc.ListCallers(q.Get("level"), q.Get("search"), limit)
	writeJSON(w, http.StatusOK, map[string]any{"callers": callers})
}

func (s *Server) handleDecisions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	incAll := r.URL.Query().Get("all") == "1" || r.URL.Query().Get("all") == "true"
	list, err := s.svc.ListDecisions(r.Context(), incAll)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"decisions": list})
}

func (s *Server) handleDecisionAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		CallerID        string `json:"caller_id"`
		Action          string `json:"action"`
		Reason          string `json:"reason"`
		DurationMinutes int    `json:"duration_minutes"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	actor := nonEmpty(r.Header.Get("X-Ops-Admin-User"), "admin")
	if err := s.svc.ApplyDecisionAction(r.Context(), req.CallerID, req.Action, req.Reason, actor, req.DurationMinutes); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot_revision": s.svc.RuntimeSnapshot().Revision})
}

func (s *Server) handleNewAPIUserAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		UserID  int64  `json:"user_id"`
		Action  string `json:"action"` // disable | enable
		Reason  string `json:"reason"`
		Confirm bool   `json:"confirm"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if !req.Confirm {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "explicit admin confirmation (confirm=true) is required for NewAPI user status changes"})
		return
	}
	actor := nonEmpty(r.Header.Get("X-Ops-Admin-User"), "admin")
	if err := s.svc.ExecuteNewAPIUserAction(r.Context(), req.UserID, req.Action, req.Reason, actor); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleNewAPIChannels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	channels, err := s.svc.DiscoverNewAPIChannels(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"channels": channels,
		"pauses":   s.svc.ListActiveChannelPauses(),
	})
}

func (s *Server) handleChannelPauses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pauses": s.svc.ListActiveChannelPauses(),
	})
}

func (s *Server) handleNewAPIChannelResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		ChannelID int64 `json:"channel_id"`
	}
	if err := decodeJSONBody(r, &req); err != nil || req.ChannelID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid channel_id is required"})
		return
	}
	actor := nonEmpty(r.Header.Get("X-Ops-Admin-User"), "admin")
	if err := s.svc.ManualResumeChannel(r.Context(), req.ChannelID, actor); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	list, err := s.svc.ListIncidents(r.Context(), q.Get("category"), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	stats := s.svc.analyzer.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"incidents":     list,
		"total_errors":  stats.UpstreamMetrics.TotalErrors,
		"total_poisons": stats.UpstreamMetrics.TotalPoisons,
	})
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		pol, rev, upBy, upAt := s.svc.GetPolicy()
		writeJSON(w, http.StatusOK, map[string]any{
			"policy":     pol,
			"revision":   rev,
			"updated_by": upBy,
			"updated_at": upAt,
		})
	case http.MethodPut:
		var next protocol.PolicyConfig
		if err := decodeJSONBody(r, &next); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy json"})
			return
		}
		actor := nonEmpty(r.Header.Get("X-Ops-Admin-User"), "admin")
		rev, err := s.svc.UpdatePolicy(r.Context(), next, actor)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revision": rev, "snapshot_revision": s.svc.RuntimeSnapshot().Revision})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	page, err := s.svc.QueryEvents(r.Context(), parseEventFilter(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleEventsExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	f := parseEventFilter(r)
	f.Limit = 5000
	f.Offset = 0
	page, err := s.svc.QueryEvents(r.Context(), f)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format != "jsonl" {
		format = "csv"
	}
	data, contentType := ExportAuditEvents(page.Events, format)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="client-guard-v3-audit.%s"`, format))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleAlertTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		WebhookURL string `json:"webhook_url"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if err := s.svc.TestAlert(req.WebhookURL); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func parseEventFilter(r *http.Request) AuditEventFilter {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	sinceMs, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	return AuditEventFilter{
		NodeID:   strings.TrimSpace(q.Get("node_id")),
		Action:   strings.TrimSpace(q.Get("action")),
		Client:   strings.TrimSpace(q.Get("client")),
		Provider: strings.TrimSpace(q.Get("provider")),
		Query:    strings.TrimSpace(q.Get("q")),
		SinceMs:  sinceMs,
		Limit:    limit,
		Offset:   offset,
	}
}

func decodeJSONBody(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"marshal_failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(raw)
}

func extractBearer(authHeader string) string {
	s := strings.TrimSpace(authHeader)
	if len(s) >= 7 && strings.EqualFold(s[:7], "bearer ") {
		return strings.TrimSpace(s[7:])
	}
	return s
}

func acceptsGzip(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "gzip")
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	skipGzip    bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	if code == http.StatusNoContent || code == http.StatusNotModified || (code >= 100 && code < 200) {
		g.skipGzip = true
		g.ResponseWriter.WriteHeader(code)
		return
	}
	g.Header().Del("Content-Length")
	g.Header().Set("Content-Encoding", "gzip")
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if g.skipGzip {
		return g.ResponseWriter.Write(p)
	}
	if g.gz == nil {
		gw := gzipWriterPool.Get().(*gzip.Writer)
		gw.Reset(g.ResponseWriter)
		g.gz = gw
	}
	return g.gz.Write(p)
}

func (g *gzipResponseWriter) close() {
	if g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipWriterPool.Put(g.gz)
		g.gz = nil
	}
}

func withGzip(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept-Encoding")
		if r.Method == http.MethodHead || !acceptsGzip(r) {
			next(w, r)
			return
		}
		gw := &gzipResponseWriter{ResponseWriter: w}
		defer gw.close()
		next(gw, r)
	}
}
