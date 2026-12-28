package services_test

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/finnapigo/finnapigo/internal/config"
	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/services"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

type mockBatchInserter struct {
	inserted []*models.AuditLog
}

func (m *mockBatchInserter) BatchInsert(ctx context.Context, entries []*models.AuditLog) int {
	m.inserted = append(m.inserted, entries...)
	return len(entries)
}

type mockAuditRepo struct {
	recorded []*models.AuditLog
}

func (m *mockAuditRepo) Record(ctx context.Context, entry *models.AuditLog) {
	m.recorded = append(m.recorded, entry)
}

func (m *mockAuditRepo) FindByUserIDPaginated(ctx context.Context, userID uint, page, limit int) ([]models.AuditLog, int64, error) {
	return nil, 0, nil
}

func (m *mockAuditRepo) AnonymizeUser(ctx context.Context, userID uint) error {
	return nil
}

func (m *mockAuditRepo) StreamAll(ctx context.Context, tenantID string) ([]models.AuditLog, error) {
	var out []models.AuditLog
	for _, r := range m.recorded {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out, nil
}

type mockBoundedAuditRepo struct {
	mockAuditRepo
	gotLimit int
}

func (m *mockBoundedAuditRepo) StreamBounded(ctx context.Context, tenantID string, limit int) ([]models.AuditLog, error) {
	m.gotLimit = limit
	return m.StreamAll(ctx, tenantID)
}

func TestAsyncAuditWriter(t *testing.T) {
	repo := &mockAuditRepo{}
	inserter := &mockBatchInserter{}
	cfg := config.AuditConfig{
		BufferSize: 10,
		FlushBatch: 5,
	}

	writer := services.NewAsyncAuditWriter(repo, inserter, cfg)

	entriesToRecord := 7
	for i := 0; i < entriesToRecord; i++ {
		writer.Record(context.Background(), &models.AuditLog{Event: "test"})
	}

	writer.Close()

	if len(inserter.inserted) != entriesToRecord {
		t.Fatalf("expected %d inserted, got %d", entriesToRecord, len(inserter.inserted))
	}
}

func TestAsyncAuditWriter_SyncMode(t *testing.T) {
	repo := &mockAuditRepo{}
	inserter := &mockBatchInserter{}
	cfg := config.AuditConfig{
		BufferSize: 0,
	}

	writer := services.NewAsyncAuditWriter(repo, inserter, cfg)
	ctx := tenant.WithTenant(context.Background(), "tenant-sync")
	writer.Record(ctx, &models.AuditLog{Event: "test_sync"})
	writer.Close()

	if len(repo.recorded) != 1 {
		t.Fatalf("expected 1 recorded, got %d", len(repo.recorded))
	}
	if repo.recorded[0].TenantID != "tenant-sync" || repo.recorded[0].Sequence != nil {
		t.Fatalf("unexpected sync entry: %+v", repo.recorded[0])
	}
	if len(inserter.inserted) != 0 {
		t.Fatalf("expected 0 inserted via batch, got %d", len(inserter.inserted))
	}
}

type gatingInserter struct {
	entered  chan struct{}
	release  chan struct{}
	once     sync.Once
	inserted int
}

func (g *gatingInserter) BatchInsert(ctx context.Context, entries []*models.AuditLog) int {
	g.once.Do(func() {
		g.entered <- struct{}{}
		<-g.release
	})
	g.inserted += len(entries)
	return len(entries)
}

func TestAsyncAuditWriter_CountsDroppedEntries_A6(t *testing.T) {
	repo := &mockAuditRepo{}
	gate := &gatingInserter{entered: make(chan struct{}), release: make(chan struct{})}
	writer := services.NewAsyncAuditWriter(repo, gate, config.AuditConfig{BufferSize: 2, FlushBatch: 1})

	before := services.AuditDroppedEntries.Load()
	writer.Record(context.Background(), &models.AuditLog{Event: "first"})
	<-gate.entered
	for i := 0; i < 5; i++ {
		writer.Record(context.Background(), &models.AuditLog{Event: "overflow"})
	}
	close(gate.release)
	writer.Close()

	if got := services.AuditDroppedEntries.Load() - before; got != 3 {
		t.Fatalf("dropped counter delta = %d, want 3", got)
	}
}

func TestAsyncAuditWriter_PreservesTenantAndStripsPII(t *testing.T) {
	repo := &mockAuditRepo{}
	inserter := &mockBatchInserter{}
	writer := services.NewAsyncAuditWriter(repo, inserter, config.AuditConfig{BufferSize: 4, FlushBatch: 2})

	ctx := tenant.WithTenant(context.Background(), "tenant-alpha")
	writer.Record(ctx, &models.AuditLog{
		Event:     models.AuditEventLoginFailed,
		Email:     "victim@example.com",
		IPAddress: "198.51.100.4",
		Detail:    "password=secret",
		Success:   false,
	})
	writer.Close()

	if len(inserter.inserted) != 1 {
		t.Fatalf("inserted %d entries, want 1", len(inserter.inserted))
	}
	got := inserter.inserted[0]
	if got.TenantID != "tenant-alpha" {
		t.Fatalf("TenantID = %q, want tenant-alpha", got.TenantID)
	}
	if got.Sequence != nil {
		t.Fatalf("Sequence = %v, want nil", *got.Sequence)
	}
	if _, err := uuid.Parse(got.EventID); err != nil {
		t.Fatalf("EventID %q is not a valid UUID: %v", got.EventID, err)
	}
	if got.Email != "" || got.IPAddress != "" || got.Detail != "" {
		t.Fatalf("expected PII stripped, got %+v", got)
	}
}

func TestAsyncAuditWriter_StreamBoundedDelegation(t *testing.T) {
	bounded := &mockBoundedAuditRepo{}
	writer := services.NewAsyncAuditWriter(bounded, nil, config.AuditConfig{BufferSize: 0})
	if _, err := writer.StreamBounded(context.Background(), "default", 42); err != nil {
		t.Fatalf("StreamBounded failed: %v", err)
	}
	if bounded.gotLimit != 42 {
		t.Fatalf("gotLimit = %d, want 42", bounded.gotLimit)
	}

	plain := &mockAuditRepo{
		recorded: []*models.AuditLog{{Event: "a"}, {Event: "b"}, {Event: "c"}},
	}
	writerPlain := services.NewAsyncAuditWriter(plain, nil, config.AuditConfig{BufferSize: 0})
	rows, err := writerPlain.StreamBounded(context.Background(), "default", 2)
	if err != nil || len(rows) != 2 {
		t.Fatalf("fallback StreamBounded got len=%d err=%v, want 2, nil", len(rows), err)
	}
}

type lossyInserter struct{ attempted, reported int }

func (l *lossyInserter) BatchInsert(ctx context.Context, entries []*models.AuditLog) int {
	l.attempted += len(entries)
	l.reported++
	return len(entries) - 1
}

func TestAsyncAuditWriter_CountsInsertLosses_A6(t *testing.T) {
	repo := &mockAuditRepo{}
	lossy := &lossyInserter{}
	writer := services.NewAsyncAuditWriter(repo, lossy, config.AuditConfig{BufferSize: 4, FlushBatch: 1})

	before := services.AuditDroppedEntries.Load()
	writer.Record(context.Background(), &models.AuditLog{Event: "one"})
	writer.Close()

	if got := services.AuditDroppedEntries.Load() - before; got != 1 {
		t.Fatalf("insert-loss counter delta = %d, want 1", got)
	}
}
