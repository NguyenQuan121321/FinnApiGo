package services_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/services"
	"github.com/finnapigo/finnapigo/internal/store"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

type mockAdminTokenRepo struct {
	revokedUser uint
}

func (m *mockAdminTokenRepo) Create(_ context.Context, _ *models.RefreshToken) error { return nil }
func (m *mockAdminTokenRepo) FindByHash(_ context.Context, _ string) (*models.RefreshToken, error) {
	return nil, nil
}
func (m *mockAdminTokenRepo) Revoke(_ context.Context, _ *models.RefreshToken) error { return nil }
func (m *mockAdminTokenRepo) RevokeAllForUser(_ context.Context, userID uint) error {
	m.revokedUser = userID
	return nil
}
func (m *mockAdminTokenRepo) RevokeBySession(_ context.Context, _ string) error { return nil }
func (m *mockAdminTokenRepo) FindActiveByUser(_ context.Context, _ uint) ([]models.RefreshToken, error) {
	return nil, nil
}
func (m *mockAdminTokenRepo) RevokeByID(_ context.Context, _, _ uint) error { return nil }
func (m *mockAdminTokenRepo) PurgeExpired(_ context.Context, _ time.Time) (int64, error) {
	return 0, nil
}

// mockAdminUserRepo implements services.AdminUserRepo for testing.
type mockAdminUserRepo struct {
	users       map[uint]*models.User
	lockedUntil map[uint]*time.Time
	pwdVersions map[uint]int64
}

func newMockAdminUserRepo() *mockAdminUserRepo {
	return &mockAdminUserRepo{
		users:       make(map[uint]*models.User),
		lockedUntil: make(map[uint]*time.Time),
		pwdVersions: make(map[uint]int64),
	}
}

func (m *mockAdminUserRepo) FindByID(_ context.Context, id uint) (*models.User, error) {
	return m.users[id], nil
}

func (m *mockAdminUserRepo) ListPaginated(_ context.Context, tenantID string, page, limit int, search string) ([]models.User, int64, error) {
	var list []models.User
	for _, u := range m.users {
		if tenantID == "" || u.TenantID == tenantID {
			if search == "" || strings.Contains(u.Username, search) || strings.Contains(u.Email, search) {
				list = append(list, *u)
			}
		}
	}
	return list, int64(len(list)), nil
}

func (m *mockAdminUserRepo) SetLock(_ context.Context, userID uint, lockedUntil *time.Time) error {
	m.lockedUntil[userID] = lockedUntil
	return nil
}

func (m *mockAdminUserRepo) BumpPwdVersion(_ context.Context, userID uint) error {
	m.pwdVersions[userID]++
	return nil
}

// mockAdminSessionRepo implements services.AdminSessionRepo.
type mockAdminSessionRepo struct {
	sessions []models.Session
	revoked  map[uint]bool
}

func (m *mockAdminSessionRepo) FindAllActiveByTenant(_ context.Context, tenantID string) ([]models.Session, error) {
	var out []models.Session
	for _, s := range m.sessions {
		if tenantID == "" || s.TenantID == tenantID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *mockAdminSessionRepo) RevokeAllForUser(_ context.Context, userID uint) error {
	if m.revoked == nil {
		m.revoked = make(map[uint]bool)
	}
	m.revoked[userID] = true
	return nil
}

// mockAdminAuditRepo implements services.AdminAuditRepo.
type mockAdminAuditRepo struct {
	logs []*models.AuditLog
}

func (m *mockAdminAuditRepo) Record(_ context.Context, entry *models.AuditLog) {
	m.logs = append(m.logs, entry)
}

func (m *mockAdminAuditRepo) StreamAll(_ context.Context, tenantID string) ([]models.AuditLog, error) {
	var out []models.AuditLog
	for _, l := range m.logs {
		if tenantID == "" || l.TenantID == tenantID {
			out = append(out, *l)
		}
	}
	return out, nil
}

func TestAdminService_Lifecycle(t *testing.T) {
	ctx := tenant.WithTenant(context.Background(), "tenant-alpha")
	userRepo := newMockAdminUserRepo()
	sessionRepo := &mockAdminSessionRepo{
		sessions: []models.Session{
			{ID: "sess-1", TenantID: "tenant-alpha", UserID: 10, IPAddress: "1.2.3.4", DeviceName: "MacBook"},
			{ID: "sess-2", TenantID: "tenant-beta", UserID: 20, IPAddress: "5.6.7.8", DeviceName: "iPhone"},
		},
	}
	auditRepo := &mockAdminAuditRepo{}

	userRepo.users[10] = &models.User{
		ID:       10,
		TenantID: "tenant-alpha",
		Username: "alice",
		Email:    "alice@alpha.local",
		Role:     "user",
		IsActive: true,
	}

	tokenRepo := &mockAdminTokenRepo{}
	kvStore := store.NewInMemoryStore(time.Minute)
	svc := services.NewAdminService(userRepo, sessionRepo, tokenRepo, auditRepo, kvStore)

	// 1. ListUsers
	users, total, err := svc.ListUsers(ctx, 1, 10, "")
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if total != 1 || len(users) != 1 || users[0].Username != "alice" {
		t.Fatalf("unexpected users list: %+v", users)
	}

	// 2. LockUser
	if err := svc.LockUser(ctx, 1, 10, 2*time.Hour, "10.0.0.1"); err != nil {
		t.Fatalf("LockUser failed: %v", err)
	}
	if userRepo.lockedUntil[10] == nil {
		t.Fatal("expected lockedUntil to be set")
	}

	// 2b. Attempt self-lock -> must fail
	if err := svc.LockUser(ctx, 10, 10, 2*time.Hour, "10.0.0.1"); !errors.Is(err, services.ErrCannotLockSelf) {
		t.Fatalf("expected ErrCannotLockSelf, got: %v", err)
	}

	// 2c. Lock non-existent user -> ErrUserNotFound
	if err := svc.LockUser(ctx, 1, 9999, time.Hour, "10.0.0.1"); !errors.Is(err, services.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got: %v", err)
	}

	// 3. UnlockUser
	if err := svc.UnlockUser(ctx, 1, 10, "10.0.0.1"); err != nil {
		t.Fatalf("UnlockUser failed: %v", err)
	}
	if userRepo.lockedUntil[10] != nil {
		t.Fatal("expected lockedUntil to be nil after unlock")
	}

	// 3b. Unlock non-existent user -> ErrUserNotFound
	if err := svc.UnlockUser(ctx, 1, 9999, "10.0.0.1"); !errors.Is(err, services.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got: %v", err)
	}

	// 4. ForceLogout
	if err := svc.ForceLogout(ctx, 1, 10, "10.0.0.1"); err != nil {
		t.Fatalf("ForceLogout failed: %v", err)
	}
	if !sessionRepo.revoked[10] {
		t.Fatal("expected user sessions to be revoked")
	}
	if tokenRepo.revokedUser != 10 {
		t.Fatal("expected refresh tokens to be revoked")
	}
	if userRepo.pwdVersions[10] != 1 {
		t.Fatalf("expected pwdVersion bumped, got %d", userRepo.pwdVersions[10])
	}

	// 4b. ForceLogout non-existent user -> ErrUserNotFound
	if err := svc.ForceLogout(ctx, 1, 9999, "10.0.0.1"); !errors.Is(err, services.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got: %v", err)
	}

	// 5. ListTenantSessions
	sessList, err := svc.ListTenantSessions(ctx)
	if err != nil {
		t.Fatalf("ListTenantSessions failed: %v", err)
	}
	if len(sessList) != 1 || sessList[0].ID != "sess-1" {
		t.Fatalf("unexpected tenant sessions: %+v", sessList)
	}

	// 6. Nil admin service coverage
	nilAdmin := services.NewAdminService(nil, nil, nil, nil, nil)
	_, _, _ = nilAdmin.ExportAuditLogs(ctx, "csv")
	_, _ = nilAdmin.ListTenantSessions(ctx)

	// 6. ExportAuditLogs (CSV and NDJSON)
	csvData, ct, err := svc.ExportAuditLogs(ctx, "csv")
	if err != nil || ct != "text/csv" || len(csvData) == 0 {
		t.Fatalf("ExportAuditLogs CSV failed: %v", err)
	}
	if !strings.Contains(string(csvData), "admin_action") {
		t.Fatalf("CSV missing admin_action: %s", string(csvData))
	}

	ndjsonData, ct, err := svc.ExportAuditLogs(ctx, "ndjson")
	if err != nil || ct != "application/x-ndjson" || len(ndjsonData) == 0 {
		t.Fatalf("ExportAuditLogs NDJSON failed: %v", err)
	}
}

func TestSMTPNotifier_AlertMethods(t *testing.T) {
	notifier := services.NewSMTPNotifier("", "", "", "", "")
	ctx := context.Background()
	if err := notifier.SendNewLoginAlert(ctx, "user@example.com", "192.168.1.1", "Chrome"); err == nil || !strings.Contains(err.Error(), "smtp notifier not configured") {
		t.Errorf("expected smtp notifier not configured, got %v", err)
	}
	if err := notifier.SendDuplicateRegisterAlert(ctx, "user@example.com"); err == nil || !strings.Contains(err.Error(), "smtp notifier not configured") {
		t.Errorf("expected smtp notifier not configured, got %v", err)
	}
	if err := notifier.SendSecurityAlert(ctx, "user@example.com", "Password changed", "IP: 1.2.3.4"); err == nil || !strings.Contains(err.Error(), "smtp notifier not configured") {
		t.Errorf("expected smtp notifier not configured, got %v", err)
	}
}

func TestServiceConstructors_Options(t *testing.T) {
	// Exercise option closures to achieve 100% constructor statement coverage
	sAuth := &services.AuthService{}
	services.WithSessionRepo(nil)(sAuth)
	services.WithBreachedPasswordChecker(nil)(sAuth)
	services.WithMinPasswordScore(3)(sAuth)
	services.WithAuthPasskeys(nil)(sAuth)
	services.WithAuthOAuthIdents(nil)(sAuth)

	sTOTP := &services.TOTPService{}
	services.WithTOTPUserRepo(nil)(sTOTP)
	services.WithTOTPNotifier(nil)(sTOTP)
	services.WithTOTPPasskeys(nil)(sTOTP)
}

func TestAdminService_ExportAuditLogs(t *testing.T) {
	ctx := tenant.WithTenant(context.Background(), "tenant-export")
	userRepo := newMockAdminUserRepo()
	sessionRepo := &mockAdminSessionRepo{}
	auditRepo := &mockAdminAuditRepo{}

	svc := services.NewAdminService(userRepo, sessionRepo, nil, auditRepo, nil)

	// Seed audit entries
	uID := uint(42)
	auditRepo.logs = append(auditRepo.logs, &models.AuditLog{
		ID:        1,
		TenantID:  "tenant-export",
		UserID:    &uID,
		Email:     "admin@export.org",
		Event:     models.AuditEventLogin,
		IPAddress: "127.0.0.1",
		Success:   true,
		Detail:    "successful login",
		CreatedAt: time.Now(),
	})

	// 1. Export NDJSON
	data, mime, err := svc.ExportAuditLogs(ctx, "ndjson")
	if err != nil || mime != "application/x-ndjson" || len(data) == 0 {
		t.Fatalf("ExportAuditLogs ndjson failed: len=%d, mime=%s, err=%v", len(data), mime, err)
	}

	// 2. Export CSV
	data, mime, err = svc.ExportAuditLogs(ctx, "csv")
	if err != nil || mime != "text/csv" || len(data) == 0 {
		t.Fatalf("ExportAuditLogs csv failed: len=%d, mime=%s, err=%v", len(data), mime, err)
	}

	// 3. Invalid format rejected
	if _, _, err := svc.ExportAuditLogs(ctx, "xml"); !errors.Is(err, services.ErrInvalidInput) {
		t.Fatalf("ExportAuditLogs invalid format got err=%v, want ErrInvalidInput", err)
	}

	// 4. Row cap enforced at DefaultMaxAuditExportRows (10000)
	auditRepo.logs = auditRepo.logs[:0]
	for i := 0; i < services.DefaultMaxAuditExportRows+5; i++ {
		auditRepo.logs = append(auditRepo.logs, &models.AuditLog{
			ID:        uint(i + 1),
			TenantID:  "tenant-export",
			Event:     models.AuditEventLogin,
			Success:   true,
			CreatedAt: time.Now(),
		})
	}
	csvData, _, err := svc.ExportAuditLogs(ctx, "csv")
	if err != nil {
		t.Fatalf("ExportAuditLogs capped csv failed: %v", err)
	}
	// 1 header line + 10000 data rows
	if got := bytes.Count(bytes.TrimSpace(csvData), []byte("\n")) + 1; got != services.DefaultMaxAuditExportRows+1 {
		t.Fatalf("capped csv line count=%d, want %d", got, services.DefaultMaxAuditExportRows+1)
	}
	ndjsonData, _, err := svc.ExportAuditLogs(ctx, "ndjson")
	if err != nil {
		t.Fatalf("ExportAuditLogs capped ndjson failed: %v", err)
	}
	if got := bytes.Count(bytes.TrimSpace(ndjsonData), []byte("\n")) + 1; got != services.DefaultMaxAuditExportRows {
		t.Fatalf("capped ndjson line count=%d, want %d", got, services.DefaultMaxAuditExportRows)
	}
}

func TestAdminService_ListUsersLockFieldsAndSessionUsernames(t *testing.T) {
	ctx := tenant.WithTenant(context.Background(), "tenant-alpha")
	userRepo := newMockAdminUserRepo()
	futureLock := time.Now().UTC().Add(time.Hour)
	pastLock := time.Now().UTC().Add(-time.Hour)
	userRepo.users[10] = &models.User{ID: 10, TenantID: "tenant-alpha", Username: "locked_user", Email: "l@a.local", IsActive: true, LockedUntil: &futureLock}
	userRepo.users[11] = &models.User{ID: 11, TenantID: "tenant-alpha", Username: "expired_lock", Email: "e@a.local", IsActive: true, LockedUntil: &pastLock}
	userRepo.users[12] = &models.User{ID: 12, TenantID: "tenant-alpha", Username: "open_user", Email: "o@a.local", IsActive: true}

	sessionRepo := &mockAdminSessionRepo{
		sessions: []models.Session{
			{ID: "sess-10", TenantID: "tenant-alpha", UserID: 10, DeviceName: "Laptop"},
		},
	}
	svc := services.NewAdminService(userRepo, sessionRepo, nil, nil, nil)

	users, total, err := svc.ListUsers(ctx, 1, 20, "")
	if err != nil || total != 3 {
		t.Fatalf("ListUsers total=%d err=%v", total, err)
	}
	byName := make(map[string]services.UserProfile, len(users))
	for _, u := range users {
		byName[u.Username] = u
	}
	if !byName["locked_user"].IsLocked || byName["locked_user"].LockedUntil == nil {
		t.Fatalf("expected locked_user to have isLocked=true and lockedUntil set: %+v", byName["locked_user"])
	}
	if byName["expired_lock"].IsLocked || byName["expired_lock"].LockedUntil != nil {
		t.Fatalf("expected expired_lock to have isLocked=false and lockedUntil=nil: %+v", byName["expired_lock"])
	}
	if byName["open_user"].IsLocked || byName["open_user"].LockedUntil != nil {
		t.Fatalf("expected open_user to have isLocked=false and lockedUntil=nil: %+v", byName["open_user"])
	}

	sessions, err := svc.ListTenantSessions(ctx)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("ListTenantSessions len=%d err=%v", len(sessions), err)
	}
	if sessions[0].UserID != 10 || sessions[0].Username != "locked_user" {
		t.Fatalf("expected userId=10 username=locked_user, got %+v", sessions[0])
	}
}
