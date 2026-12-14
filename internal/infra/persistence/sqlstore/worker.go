package sqlstore

import (
	"context"
	"fmt"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
)

func (s *PersistentStore) EnqueueEvent(evt audit.Event) {
	if s == nil {
		return
	}
	if evt.NodeID == "" {
		evt.NodeID = s.nodeID
	}
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now().UTC()
	}
	select {
	case s.eventCh <- evt:
	default:
		s.droppedEvents.Add(1)
	}
}

func (s *PersistentStore) runWorker() {
	defer s.wg.Done()

	flushTicker := time.NewTicker(storeFlushInterval)
	defer flushTicker.Stop()

	syncTicker := time.NewTicker(s.syncInterval)
	defer syncTicker.Stop()

	statsTicker := time.NewTicker(storeStatsInterval)
	defer statsTicker.Stop()

	cleanupTicker := time.NewTicker(storeCleanupInterval)
	defer cleanupTicker.Stop()

	s.cleanupExpiredEvents()

	batch := make([]audit.Event, 0, storeEventBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if errIns := s.insertEventsBatch(batch); errIns != nil {
			s.recordError(errIns)
		} else {
			s.recordError(nil)
		}
		batch = batch[:0]
	}

	for {
		select {
		case evt := <-s.eventCh:
			batch = append(batch, evt)
			if len(batch) >= storeEventBatchSize {
				flush()
			}
		case <-flushTicker.C:
			flush()
		case <-syncTicker.C:
			s.SyncRemoteBans()
			if s.syncPolicy {
				s.SyncRemotePolicy()
			}
		case <-statsTicker.C:
			s.FlushStats()
		case <-cleanupTicker.C:
			s.cleanupExpiredEvents()
		case <-s.stopCh:
			for {
				select {
				case evt := <-s.eventCh:
					batch = append(batch, evt)
					if len(batch) >= storeEventBatchSize {
						flush()
					}
				default:
					flush()
					s.FlushStats()
					return
				}
			}
		}
	}
}

func (s *PersistentStore) cleanupExpiredEvents() {
	if s == nil || s.db == nil || s.retentionDays <= 0 {
		return
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -s.retentionDays).UnixMilli()
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	_, errDel := s.db.ExecContext(ctx, s.Rebind(fmt.Sprintf("DELETE FROM %s WHERE created_at < ?", s.tableEvents())), cutoff)
	if errDel != nil {
		s.recordError(errDel)
	}
}
