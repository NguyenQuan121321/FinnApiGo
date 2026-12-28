package services

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/finnapigo/finnapigo/internal/audit"
	"github.com/finnapigo/finnapigo/internal/config"
	"github.com/finnapigo/finnapigo/internal/models"
)

// AuditDroppedEntries counts audit entries lost due to buffer overflow or
// failed batch inserts. Exposed via Prometheus metrics.
var AuditDroppedEntries atomic.Int64

// BatchInserter defines the bulk write method needed by the async worker.
type BatchInserter interface {
	BatchInsert(ctx context.Context, entries []*models.AuditLog) int
}

const (
	// flushTimeout bounds a single batch INSERT so a stalled DB cannot block
	// the worker or hang graceful shutdown.
	flushTimeout = 10 * time.Second
	// closeWaitTimeout bounds the shutdown drain wait in Close.
	closeWaitTimeout = 10 * time.Second
)

// AsyncAuditWriter wraps an AuditRepo to provide direct tenant-scoped writes
// in either synchronous mode (BufferSize <= 0) or non-blocking buffered mode.
type AsyncAuditWriter struct {
	closeOnce  sync.Once
	repo       AuditRepo
	inserter   BatchInserter
	buffer     chan *models.AuditLog
	flushBatch int
	stopCh     chan struct{}
	doneCh     chan struct{}
	syncMode   bool
	closing    atomic.Bool
}

// NewAsyncAuditWriter constructs an AsyncAuditWriter. When cfg.BufferSize <= 0,
// entries are written synchronously to repo.
func NewAsyncAuditWriter(repo AuditRepo, inserter BatchInserter, cfg config.AuditConfig) *AsyncAuditWriter {
	if cfg.BufferSize <= 0 {
		return &AsyncAuditWriter{
			repo:     repo,
			syncMode: true,
		}
	}
	batch := cfg.FlushBatch
	if batch <= 0 {
		batch = 64
	}
	w := &AsyncAuditWriter{
		repo:       repo,
		inserter:   inserter,
		buffer:     make(chan *models.AuditLog, cfg.BufferSize),
		flushBatch: batch,
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
	go w.worker()
	return w
}

// Record normalizes entry using ctx on the caller's goroutine (preserving
// tenant_id, actor metadata, and request correlation ID while stripping PII
// and leaving Sequence nil), then writes synchronously or enqueues for flush.
func (w *AsyncAuditWriter) Record(ctx context.Context, entry *models.AuditLog) {
	captured, err := audit.Capture(ctx, entry)
	if err != nil {
		slog.Error("audit capture rejected", "err", err)
		return
	}
	if w.syncMode || w.closing.Load() {
		w.repo.Record(ctx, captured)
		return
	}
	select {
	case w.buffer <- captured:
	default:
		AuditDroppedEntries.Add(1)
		slog.Error("audit buffer full, dropping entry", "event", captured.Event)
	}
}

func (w *AsyncAuditWriter) worker() {
	defer close(w.doneCh)
	defer func() {
		if r := recover(); r != nil {
			slog.Error("audit worker panicked", "panic", r)
		}
	}()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	var batch []*models.AuditLog
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
		n := w.inserter.BatchInsert(ctx, batch)
		cancel()
		if lost := len(batch) - n; lost > 0 {
			AuditDroppedEntries.Add(int64(lost))
			slog.Error("audit batch insert lost entries",
				"attempted", len(batch), "inserted", n, "lost", lost)
		}
		batch = nil
	}

	drainAndExit := func() {
		for {
			select {
			case entry := <-w.buffer:
				batch = append(batch, entry)
				if len(batch) >= w.flushBatch {
					flush()
				}
			default:
				flush()
				return
			}
		}
	}

	for {
		select {
		case entry := <-w.buffer:
			batch = append(batch, entry)
			if len(batch) >= w.flushBatch {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-w.stopCh:
			drainAndExit()
			return
		}
	}
}

// Buffered reports how many entries currently wait in the async buffer.
func (w *AsyncAuditWriter) Buffered() int {
	if w.syncMode || w.buffer == nil {
		return 0
	}
	return len(w.buffer)
}

// Close stops accepting async entries, drains the buffer, and waits up to closeWaitTimeout.
func (w *AsyncAuditWriter) Close() {
	if w.syncMode {
		return
	}
	w.closing.Store(true)
	w.closeOnce.Do(func() { close(w.stopCh) })
	select {
	case <-w.doneCh:
	case <-time.After(closeWaitTimeout):
		slog.Error("audit worker did not drain in time before shutdown",
			"buffered", len(w.buffer))
	}
}

// FindByUserIDPaginated delegates paginated user audit queries to the underlying repository.
func (w *AsyncAuditWriter) FindByUserIDPaginated(ctx context.Context, userID uint, page, limit int) ([]models.AuditLog, int64, error) {
	if w.repo == nil {
		return nil, 0, nil
	}
	return w.repo.FindByUserIDPaginated(ctx, userID, page, limit)
}

// AnonymizeUser delegates GDPR right-to-erasure anonymization to the underlying repository.
func (w *AsyncAuditWriter) AnonymizeUser(ctx context.Context, userID uint) error {
	if w.repo == nil {
		return nil
	}
	return w.repo.AnonymizeUser(ctx, userID)
}

// StreamAll delegates tenant audit streaming to the underlying repository.
func (w *AsyncAuditWriter) StreamAll(ctx context.Context, tenantID string) ([]models.AuditLog, error) {
	if w.repo == nil {
		return nil, nil
	}
	return w.repo.StreamAll(ctx, tenantID)
}

// StreamBounded delegates bounded tenant audit streaming to the underlying repository
// when supported, falling back to StreamAll + slice truncation.
func (w *AsyncAuditWriter) StreamBounded(ctx context.Context, tenantID string, limit int) ([]models.AuditLog, error) {
	if w.repo == nil {
		return nil, nil
	}
	if bounded, ok := w.repo.(adminAuditBoundedStreamer); ok {
		return bounded.StreamBounded(ctx, tenantID, limit)
	}
	entries, err := w.repo.StreamAll(ctx, tenantID)
	if err != nil || limit <= 0 || len(entries) <= limit {
		return entries, err
	}
	return entries[:limit], nil
}
