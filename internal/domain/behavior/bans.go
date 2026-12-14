package behavior

import (
	"fmt"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

// ApplyCallerAction executes an operator action ("ban", "unban", "reset") on one caller profile.
func (b *Tracker) ApplyCallerAction(callerID, action string, durationMinutes int, reason string) (CallerRiskSnapshot, error) {
	callerID = strings.TrimSpace(callerID)
	action = strings.ToLower(strings.TrimSpace(action))
	if callerID == "" {
		return CallerRiskSnapshot{}, fmt.Errorf("caller_id is required")
	}
	now := b.now()

	b.mu.Lock()
	cp, exists := b.callers[callerID]
	if !exists && action != "ban" {
		b.mu.Unlock()
		return CallerRiskSnapshot{}, fmt.Errorf("caller %q not found", callerID)
	}
	if !exists {
		cp = b.getOrCreateCallerLocked(callerID, callerID, "", now, 5000)
	}

	switch action {
	case "ban":
		if durationMinutes <= 0 {
			durationMinutes = 60
		}
		cp.bannedUntil = now.Add(time.Duration(durationMinutes) * time.Minute)
		cp.banReason = config.FallbackText(strings.TrimSpace(reason), "manual operator ban")
		cp.manualBan = true
	case "unban":
		cp.bannedUntil = time.Time{}
		cp.banReason = ""
		cp.manualBan = false
	case "reset":
		cp.reqTimestamps = nil
		cp.subnetActivity = make(map[string]*subnetWindow)
		cp.deviceActivity = make(map[string]time.Time)
		cp.uaActivity = make(map[string]time.Time)
		cp.clientTypes = make(map[config.ClientType]time.Time)
		cp.activeHours = make(map[int64]struct{})
		cp.proxyHeaderHits = nil
		cp.datacenterHits = nil
		cp.samples = nil
		cp.usageSamples = nil
		cp.lastRiskScore = 0
		cp.lastRiskLevel = config.RiskLevelNormal
		cp.lastRiskTags = nil
		cp.lastBreakdown = nil
		cp.lastAnomalyAt = time.Time{}
		cp.bannedUntil = time.Time{}
		cp.banReason = ""
		cp.manualBan = false
	default:
		b.mu.Unlock()
		return CallerRiskSnapshot{}, fmt.Errorf("unsupported action %q (expected ban, unban, or reset)", action)
	}

	banned := !cp.bannedUntil.IsZero() && now.Before(cp.bannedUntil)
	var banUntilPtr *time.Time
	if banned {
		t := cp.bannedUntil.UTC()
		banUntilPtr = &t
	}
	banRec := audit.CallerBanRecord{
		CallerID:      cp.callerID,
		CallerDisplay: cp.callerDisplay,
		KeyLabel:      cp.keyLabel,
		Banned:        banned,
		BannedUntil:   cp.bannedUntil,
		BanReason:     cp.banReason,
		ManualBan:     cp.manualBan,
		UpdatedAt:     now.UTC(),
	}
	banHook := b.OnBanChanged
	snap := CallerRiskSnapshot{
		CallerID:      cp.callerID,
		CallerDisplay: cp.callerDisplay,
		KeyLabel:      cp.keyLabel,
		RiskScore:     cp.lastRiskScore,
		RiskLevel:     cp.lastRiskLevel,
		RiskTags:      append([]string(nil), cp.lastRiskTags...),
		Banned:        banned,
		ManualBan:     banned && cp.manualBan,
		BannedUntil:   banUntilPtr,
		BanReason:     cp.banReason,
		LastSeen:      cp.lastSeen.UTC(),
	}
	b.mu.Unlock()

	if banHook != nil {
		banHook(banRec)
	}
	return snap, nil
}

// ApplyRemoteBans merges cluster-replicated ban and unban markers into local caller state.
func (b *Tracker) ApplyRemoteBans(records []audit.CallerBanRecord) {
	if len(records) == 0 {
		return
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, rec := range records {
		cid := strings.TrimSpace(rec.CallerID)
		if cid == "" {
			continue
		}
		if rec.Banned && (rec.BannedUntil.IsZero() || !now.Before(rec.BannedUntil)) {
			continue
		}
		cp, exists := b.callers[cid]
		if !exists {
			if !rec.Banned {
				continue
			}
			disp := strings.TrimSpace(rec.CallerDisplay)
			if disp == "" {
				disp = cid
			}
			cp = b.getOrCreateCallerLocked(cid, disp, rec.KeyLabel, now, 5000)
		}
		if rec.Banned {
			cp.bannedUntil = rec.BannedUntil
			cp.banReason = rec.BanReason
			cp.manualBan = rec.ManualBan
			if cp.lastRiskLevel == "" || cp.lastRiskLevel == config.RiskLevelNormal {
				cp.lastRiskLevel = config.RiskLevelBlock
			}
		} else {
			cp.bannedUntil = time.Time{}
			cp.banReason = ""
			cp.manualBan = false
		}
	}
}

// ExportActiveBans snapshots all currently active in-memory bans for storage synchronization.
func (b *Tracker) ExportActiveBans() []audit.CallerBanRecord {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]audit.CallerBanRecord, 0)
	for _, cp := range b.callers {
		if !cp.bannedUntil.IsZero() && now.Before(cp.bannedUntil) {
			out = append(out, audit.CallerBanRecord{
				CallerID:      cp.callerID,
				CallerDisplay: cp.callerDisplay,
				KeyLabel:      cp.keyLabel,
				Banned:        true,
				BannedUntil:   cp.bannedUntil,
				BanReason:     cp.banReason,
				ManualBan:     cp.manualBan,
				UpdatedAt:     now.UTC(),
			})
		}
	}
	return out
}
