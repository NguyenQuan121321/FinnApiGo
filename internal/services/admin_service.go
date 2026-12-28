package services

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/finnapigo/finnapigo/internal/audit"
	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/store"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

// AdminRepoInterfaces abstract persistence needs for AdminService.

type AdminUserRepo interface {
	FindByID(ctx context.Context, id uint) (*models.User, error)
	ListPaginated(ctx context.Context, tenantID string, page, limit int, search string) ([]models.User, int64, error)
	SetLock(ctx context.Context, userID uint, lockedUntil *time.Time) error
	BumpPwdVersion(ctx context.Context, userID uint) error
}

type AdminSessionRepo interface {
	FindAllActiveByTenant(ctx context.Context, tenantID string) ([]models.Session, error)
	RevokeAllForUser(ctx context.Context, userID uint) error
}

type AdminAuditRepo interface {
	Record(ctx context.Context, entry *models.AuditLog)
	StreamAll(ctx context.Context, tenantID string) ([]models.AuditLog, error)
}

// AdminService provides tenant administration APIs (P2.3).
type AdminService struct {
	users    AdminUserRepo
	sessions AdminSessionRepo
	tokens   RefreshTokenRepo
	audits   AdminAuditRepo
	store    store.Store
}

func NewAdminService(users AdminUserRepo, sessions AdminSessionRepo, tokens RefreshTokenRepo, audits AdminAuditRepo, store store.Store) *AdminService {
	return &AdminService{
		users:    users,
		sessions: sessions,
		tokens:   tokens,
		audits:   audits,
		store:    store,
	}
}

// DefaultMaxAuditExportRows caps the number of audit rows returned by a single
// export request to bound memory usage.
const DefaultMaxAuditExportRows = 10000

type adminUserBatchFinder interface {
	FindUsernamesByIDs(ctx context.Context, ids []uint) (map[uint]string, error)
}

type adminAuditBoundedStreamer interface {
	StreamBounded(ctx context.Context, tenantID string, limit int) ([]models.AuditLog, error)
}

// ListUsers returns paginated users in the tenant.
func (s *AdminService) ListUsers(ctx context.Context, page, limit int, search string) ([]UserProfile, int64, error) {
	tid := tenant.FromContext(ctx)
	users, total, err := s.users.ListPaginated(ctx, tid, page, limit, search)
	if err != nil {
		return nil, 0, err
	}

	profiles := make([]UserProfile, len(users))
	for i := range users {
		profiles[i] = FromUser(&users[i])
	}
	return profiles, total, nil
}

// LockUser locks a user account for lockDuration.
func (s *AdminService) LockUser(ctx context.Context, adminID, targetUserID uint, lockDuration time.Duration, ip string) error {
	ctx = audit.WithActor(ctx, adminID)
	if adminID == targetUserID {
		return ErrCannotLockSelf
	}

	u, err := s.users.FindByID(ctx, targetUserID)
	if err != nil {
		return err
	}
	if u == nil || u.TenantID != tenant.FromContext(ctx) {
		return ErrUserNotFound
	}

	if lockDuration <= 0 {
		lockDuration = 24 * time.Hour * 365 * 10 // 10 years (indefinite)
	}
	lockedUntil := time.Now().Add(lockDuration)
	if err := s.users.SetLock(ctx, targetUserID, &lockedUntil); err != nil {
		return err
	}

	if s.audits != nil {
		s.audits.Record(ctx, &models.AuditLog{
			TenantID:  tenant.FromContext(ctx),
			UserID:    &targetUserID,
			Email:     u.Email,
			Event:     models.AuditEventAdminAction,
			IPAddress: ip,
			Success:   true,
			Detail:    fmt.Sprintf("locked user %d until %s", targetUserID, lockedUntil.Format(time.RFC3339)),
			Action:    "lock",
		})
	}
	return nil
}

// UnlockUser unlocks a user account and resets failed login counters.
func (s *AdminService) UnlockUser(ctx context.Context, adminID, targetUserID uint, ip string) error {
	ctx = audit.WithActor(ctx, adminID)
	u, err := s.users.FindByID(ctx, targetUserID)
	if err != nil {
		return err
	}
	if u == nil || u.TenantID != tenant.FromContext(ctx) {
		return ErrUserNotFound
	}

	if err := s.users.SetLock(ctx, targetUserID, nil); err != nil {
		return err
	}

	if s.audits != nil {
		s.audits.Record(ctx, &models.AuditLog{
			TenantID:  tenant.FromContext(ctx),
			UserID:    &targetUserID,
			Email:     u.Email,
			Event:     models.AuditEventAdminAction,
			IPAddress: ip,
			Success:   true,
			Detail:    fmt.Sprintf("unlocked user %d", targetUserID),
			Action:    "unlock",
		})
	}
	return nil
}

// ForceLogout immediately revokes all refresh tokens, sessions, and bumps pwd_version.
func (s *AdminService) ForceLogout(ctx context.Context, adminID, targetUserID uint, ip string) error {
	ctx = audit.WithActor(ctx, adminID)
	u, err := s.users.FindByID(ctx, targetUserID)
	if err != nil {
		return err
	}
	if u == nil || u.TenantID != tenant.FromContext(ctx) {
		return ErrUserNotFound
	}

	if s.tokens != nil {
		if err := s.tokens.RevokeAllForUser(ctx, targetUserID); err != nil {
			return err
		}
	}
	if s.sessions != nil {
		if err := s.sessions.RevokeAllForUser(ctx, targetUserID); err != nil {
			return err
		}
	}
	if err := s.users.BumpPwdVersion(ctx, targetUserID); err != nil {
		return err
	}
	if s.store != nil {
		s.store.Delete(tenant.PasswordVersionKey(ctx, targetUserID))
	}

	if s.audits != nil {
		s.audits.Record(ctx, &models.AuditLog{
			TenantID:  tenant.FromContext(ctx),
			UserID:    &targetUserID,
			Email:     u.Email,
			Event:     models.AuditEventAdminAction,
			IPAddress: ip,
			Success:   true,
			Detail:    fmt.Sprintf("forced logout for user %d (sessions and tokens revoked)", targetUserID),
			Action:    "force_logout",
		})
	}
	return nil
}

// ListTenantSessions lists all active sessions in the tenant with owning user metadata.
func (s *AdminService) ListTenantSessions(ctx context.Context) ([]AdminSessionInfo, error) {
	if s.sessions == nil {
		return nil, nil
	}
	tid := tenant.FromContext(ctx)
	rows, err := s.sessions.FindAllActiveByTenant(ctx, tid)
	if err != nil {
		return nil, err
	}

	usernames := make(map[uint]string)
	if s.users != nil && len(rows) > 0 {
		seen := make(map[uint]struct{}, len(rows))
		ids := make([]uint, 0, len(rows))
		for _, r := range rows {
			if _, ok := seen[r.UserID]; !ok {
				seen[r.UserID] = struct{}{}
				ids = append(ids, r.UserID)
			}
		}
		if batch, ok := s.users.(adminUserBatchFinder); ok {
			resolved, err := batch.FindUsernamesByIDs(ctx, ids)
			if err != nil {
				return nil, err
			}
			usernames = resolved
		} else {
			for _, id := range ids {
				u, err := s.users.FindByID(ctx, id)
				if err != nil {
					return nil, err
				}
				if u != nil && u.TenantID == tid {
					usernames[id] = u.Username
				}
			}
		}
	}

	out := make([]AdminSessionInfo, len(rows))
	for i, r := range rows {
		out[i] = AdminSessionInfo{
			SessionInfo: SessionInfo{
				ID:               r.ID,
				IPAddress:        r.IPAddress,
				UserAgent:        r.UserAgent,
				DeviceName:       r.DeviceName,
				LocationEstimate: r.LocationEstimate,
				LastActiveAt:     r.LastActiveAt,
				ExpiresAt:        r.ExpiresAt,
				CreatedAt:        r.CreatedAt,
				IsCurrent:        false,
			},
			UserID:   r.UserID,
			Username: usernames[r.UserID],
		}
	}
	return out, nil
}

// ExportAuditLogs exports up to DefaultMaxAuditExportRows audit entries for the
// tenant in CSV or NDJSON format.
func (s *AdminService) ExportAuditLogs(ctx context.Context, format string) ([]byte, string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "csv" && format != "ndjson" {
		return nil, "", ErrInvalidInput
	}
	if s.audits == nil {
		return nil, "", nil
	}
	tid := tenant.FromContext(ctx)
	var entries []models.AuditLog
	var err error
	if bounded, ok := s.audits.(adminAuditBoundedStreamer); ok {
		entries, err = bounded.StreamBounded(ctx, tid, DefaultMaxAuditExportRows)
	} else {
		entries, err = s.audits.StreamAll(ctx, tid)
		if err == nil && len(entries) > DefaultMaxAuditExportRows {
			entries = entries[:DefaultMaxAuditExportRows]
		}
	}
	if err != nil {
		return nil, "", err
	}

	if format == "ndjson" {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, e := range entries {
			if err := enc.Encode(e); err != nil {
				return nil, "", err
			}
		}
		return buf.Bytes(), "application/x-ndjson", nil
	}

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"id", "event_id", "tenant_id", "user_id", "actor_kind", "actor_id", "event", "action", "request_id", "success", "created_at"})
	for _, e := range entries {
		var uidStr string
		if e.UserID != nil {
			uidStr = strconv.FormatUint(uint64(*e.UserID), 10)
		}
		_ = w.Write([]string{
			strconv.FormatUint(uint64(e.ID), 10),
			e.EventID,
			e.TenantID,
			uidStr,
			e.ActorKind,
			strconv.FormatUint(uint64(e.ActorID), 10),
			e.Event,
			e.Action,
			e.RequestID,
			strconv.FormatBool(e.Success),
			e.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	w.Flush()
	return buf.Bytes(), "text/csv", nil
}
