package repositories

import (
	"context"
	"log/slog"

	"gorm.io/gorm"

	"github.com/finnapigo/finnapigo/internal/audit"
	"github.com/finnapigo/finnapigo/internal/database"
	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

const legacyAuditErasureMarker = "anonymized@gdpr.local"

// AuditRepository persists and queries tenant-scoped security events directly
// in audit_logs without outbox locking or per-tenant sequence serialization.
type AuditRepository struct {
	db *gorm.DB
}

// NewAuditRepository constructs a direct tenant-scoped AuditRepository.
func NewAuditRepository(db *gorm.DB) *AuditRepository {
	return &AuditRepository{db: db}
}

// Record captures and inserts a single normalized, tenant-scoped audit entry.
func (r *AuditRepository) Record(ctx context.Context, e *models.AuditLog) {
	entry, err := audit.Capture(ctx, e)
	if err != nil {
		slog.Error("audit capture rejected", "err", err)
		return
	}
	if err := database.FromContext(ctx, r.db).Create(entry).Error; err != nil {
		slog.Error("audit insert failed", "event", entry.Event, "err", err)
	}
}

// BatchInsert inserts a batch of audit entries directly into audit_logs.
// Entries that have not yet been captured are normalized using ctx; already
// captured entries retain their caller-context metadata while still enforcing
// nil Sequence and stripped PII/legacy fields.
func (r *AuditRepository) BatchInsert(ctx context.Context, entries []*models.AuditLog) int {
	if len(entries) == 0 {
		return 0
	}
	prepared := make([]*models.AuditLog, 0, len(entries))
	for _, e := range entries {
		if e == nil {
			continue
		}
		if e.EventID == "" || e.Version == 0 {
			captured, err := audit.Capture(ctx, e)
			if err != nil {
				slog.Error("audit batch capture rejected", "err", err)
				continue
			}
			prepared = append(prepared, captured)
			continue
		}
		cp := *e
		cp.ID = 0
		if cp.TenantID == "" {
			cp.TenantID = tenant.FromContext(ctx)
		}
		cp.Sequence = nil
		cp.Email = ""
		cp.IPAddress = ""
		cp.Detail = ""
		cp.PrevHash = ""
		cp.RecordHash = ""
		cp.KeyID = ""
		prepared = append(prepared, &cp)
	}
	if len(prepared) == 0 {
		return 0
	}
	if err := database.FromContext(ctx, r.db).Create(&prepared).Error; err != nil {
		slog.Error("audit batch insert failed", "count", len(prepared), "err", err)
		return 0
	}
	return len(prepared)
}

// FindByUserIDPaginated returns paginated audit events for a user within the caller's tenant.
func (r *AuditRepository) FindByUserIDPaginated(ctx context.Context, userID uint, page, limit int) ([]models.AuditLog, int64, error) {
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 100 {
		limit = 20
	}
	offset := (page - 1) * limit
	var total int64
	tid := tenant.FromContext(ctx)
	if err := database.FromContext(ctx, r.db).Model(&models.AuditLog{}).Where("user_id = ? AND tenant_id = ?", userID, tid).Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var entries []models.AuditLog
	err := database.FromContext(ctx, r.db).
		Where("user_id = ? AND tenant_id = ?", userID, tid).
		Order("created_at DESC, id DESC").
		Offset(offset).
		Limit(limit).
		Find(&entries).Error
	return entries, total, err
}

// AnonymizeUser scrubs PII fields from audit records belonging to an erased user.
func (r *AuditRepository) AnonymizeUser(ctx context.Context, userID uint) error {
	return database.FromContext(ctx, r.db).Model(&models.AuditLog{}).
		Where("user_id = ? AND tenant_id = ?", userID, tenant.FromContext(ctx)).
		Updates(map[string]any{
			"email":      gorm.Expr("CASE WHEN version = 1 THEN '' ELSE ? END", legacyAuditErasureMarker),
			"ip_address": "",
			"detail":     "",
		}).Error
}

// FindAllPaginated returns paginated audit events for a tenant.
func (r *AuditRepository) FindAllPaginated(ctx context.Context, tenantID string, page, limit int) ([]models.AuditLog, int64, error) {
	var err error
	tenantID, err = scopeTenant(ctx, tenantID)
	if err != nil {
		return nil, 0, err
	}
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 100 {
		limit = 20
	}
	offset := (page - 1) * limit
	var total int64
	q := database.FromContext(ctx, r.db).Model(&models.AuditLog{}).Where("tenant_id = ?", tenantID)
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var entries []models.AuditLog
	err = q.Order("created_at DESC, id DESC").
		Offset(offset).
		Limit(limit).
		Find(&entries).Error
	return entries, total, err
}

// StreamAll returns all audit records for a tenant ordered by time.
func (r *AuditRepository) StreamAll(ctx context.Context, tenantID string) ([]models.AuditLog, error) {
	return r.StreamBounded(ctx, tenantID, 0)
}

// StreamBounded returns up to limit audit records for a tenant ordered
// deterministically for CSV/NDJSON exports. A non-positive limit returns all rows.
func (r *AuditRepository) StreamBounded(ctx context.Context, tenantID string, limit int) ([]models.AuditLog, error) {
	var err error
	tenantID, err = scopeTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var entries []models.AuditLog
	q := database.FromContext(ctx, r.db).Model(&models.AuditLog{}).
		Where("tenant_id = ?", tenantID).
		Order("created_at ASC, id ASC")
	if limit > 0 {
		q = q.Limit(limit)
	}
	err = q.Find(&entries).Error
	return entries, err
}
