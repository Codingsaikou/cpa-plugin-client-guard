package management

import (
	"net/http"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/MoeForge/moego/json"
)

func (h *Handler) handleStorageTest(body []byte) Response {
	var cfg config.StorageConfig
	if len(body) > 0 {
		if errUnmarshal := json.Unmarshal(body, &cfg); errUnmarshal != nil {
			return jsonResponse(http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "invalid storage config JSON: " + errUnmarshal.Error(),
			})
		}
	} else if cur := h.engine.CurrentConfig(); cur != nil {
		cfg = cur.Raw.Storage
	}
	result := h.engine.TestStorageConnection(cfg)
	status := http.StatusOK
	if !result.OK {
		status = http.StatusBadRequest
	}
	return jsonResponse(status, result)
}

func (h *Handler) handleStorageSyncBans() Response {
	pushed, pulled, errSync := h.engine.SyncBans()
	if errSync != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errSync.Error(),
		})
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":     true,
		"pushed": pushed,
		"pulled": pulled,
	})
}

func (h *Handler) handleStoragePushPolicy(body []byte) Response {
	var override *config.SharedPolicyPayload
	if len(strings.TrimSpace(string(body))) > 0 {
		var payload config.SharedPolicyPayload
		if errU := json.Unmarshal(body, &payload); errU != nil {
			return jsonResponse(http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "invalid shared policy JSON: " + errU.Error(),
			})
		}
		override = &payload
	}
	rec, errPush := h.engine.PushSharedPolicy(override)
	if errPush != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errPush.Error(),
		})
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":              true,
		"revision":        rec.Revision,
		"updated_by_node": rec.UpdatedByNode,
		"updated_at":      rec.UpdatedAt,
	})
}

func (h *Handler) handleStoragePullPolicy() Response {
	rec, errPull := h.engine.PullSharedPolicy()
	if errPull != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": errPull.Error(),
		})
	}
	if rec == nil {
		return jsonResponse(http.StatusOK, map[string]any{
			"ok":    true,
			"found": false,
		})
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":              true,
		"found":           true,
		"revision":        rec.Revision,
		"updated_by_node": rec.UpdatedByNode,
		"updated_at":      rec.UpdatedAt,
	})
}
