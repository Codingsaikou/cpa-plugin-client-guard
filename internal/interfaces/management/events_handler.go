package management

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/app"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/infra/persistence/sqlstore"
)

func parseAuditQueryFilter(query url.Values, defaultLimit int) audit.QueryFilter {
	limit := defaultLimit
	if rawLimit := strings.TrimSpace(query.Get("limit")); rawLimit != "" {
		if parsed, errParse := strconv.Atoi(rawLimit); errParse == nil && parsed > 0 {
			limit = parsed
		}
	}
	offset := 0
	if rawOff := strings.TrimSpace(query.Get("offset")); rawOff != "" {
		if parsed, errParse := strconv.Atoi(rawOff); errParse == nil && parsed >= 0 {
			offset = parsed
		}
	}
	var sinceMS, untilMS int64
	if rawSince := strings.TrimSpace(query.Get("since")); rawSince != "" {
		if v, err := strconv.ParseInt(rawSince, 10, 64); err == nil && v > 0 {
			sinceMS = v
		}
	}
	if rawUntil := strings.TrimSpace(query.Get("until")); rawUntil != "" {
		if v, err := strconv.ParseInt(rawUntil, 10, 64); err == nil && v > 0 {
			untilMS = v
		}
	}
	return audit.QueryFilter{
		Action:         query.Get("action"),
		Client:         query.Get("client"),
		Provider:       query.Get("provider"),
		NodeID:         query.Get("node_id"),
		KeyFingerprint: query.Get("key_fp"),
		SinceMS:        sinceMS,
		UntilMS:        untilMS,
		Offset:         offset,
		Limit:          limit,
	}
}

func (h *Handler) handleGetEvents(query url.Values) Response {
	res := h.engine.QueryAuditEventsResult(parseAuditQueryFilter(query, 100))
	return jsonResponse(http.StatusOK, res)
}

func (h *Handler) handleExportEvents(query url.Values) Response {
	format := strings.ToLower(strings.TrimSpace(query.Get("format")))
	if format != "jsonl" {
		format = "csv"
	}
	filter := parseAuditQueryFilter(query, app.MaxExportRecords)
	filter.Offset = 0
	if filter.Limit > app.MaxExportRecords {
		filter.Limit = app.MaxExportRecords
	}
	res := h.engine.QueryAuditEventsResult(filter)

	var body []byte
	var contentType, ext string
	if format == "jsonl" {
		body = sqlstore.FormatEventsJSONL(res.Events)
		contentType = "application/x-ndjson; charset=utf-8"
		ext = "jsonl"
	} else {
		body = sqlstore.FormatEventsCSV(res.Events)
		contentType = "text/csv; charset=utf-8"
		ext = "csv"
	}
	return Response{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":        []string{contentType},
			"Content-Disposition": []string{fmt.Sprintf(`attachment; filename="client-guard-audit.%s"`, ext)},
			"Cache-Control":       []string{"no-store"},
		},
		Body: body,
	}
}
