package integration_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/repositories"
	"github.com/finnapigo/finnapigo/internal/services"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

func setupPhase2DB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:p2_test_%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("failed to open in-memory sqlite: %v", err)
	}

	err = db.AutoMigrate(
		&models.Tenant{},
		&models.User{},
		&models.Session{},
		&models.AuditLog{},
		&models.Permission{},
		&models.Role{},
		&models.RolePermission{},
		&models.UserRole{},
	)
	if err != nil {
		t.Fatalf("AutoMigrate failed: %v", err)
	}
	return db
}

func TestE2E_Phase2_MultiTenantIsolation(t *testing.T) {
	db := setupPhase2DB(t)
	userRepo := repositories.NewUserRepository(db)

	ctxTenantA := tenant.WithTenant(context.Background(), "org-apple")
	ctxTenantB := tenant.WithTenant(context.Background(), "org-banana")

	userA := &models.User{
		TenantID: "org-apple",
		Username: "admin",
		Email:    "admin@company.com",
		Password: "hash-apple-123",
		Role:     "admin",
		IsActive: true,
	}
	userB := &models.User{
		TenantID: "org-banana",
		Username: "admin",
		Email:    "admin@company.com",
		Password: "hash-banana-456",
		Role:     "admin",
		IsActive: true,
	}

	if err := userRepo.Create(ctxTenantA, userA); err != nil {
		t.Fatalf("failed to create user in Tenant A: %v", err)
	}
	if err := userRepo.Create(ctxTenantB, userB); err != nil {
		t.Fatalf("failed to create user in Tenant B (should coexist): %v", err)
	}

	foundA, err := userRepo.FindByEmail(ctxTenantA, "admin@company.com")
	if err != nil || foundA == nil {
		t.Fatalf("FindByEmail Tenant A failed: %v", err)
	}
	if foundA.TenantID != "org-apple" || foundA.Password != "hash-apple-123" {
		t.Fatalf("expected Tenant A user, got: %+v", foundA)
	}

	foundB, err := userRepo.FindByEmail(ctxTenantB, "admin@company.com")
	if err != nil || foundB == nil {
		t.Fatalf("FindByEmail Tenant B failed: %v", err)
	}
	if foundB.TenantID != "org-banana" || foundB.Password != "hash-banana-456" {
		t.Fatalf("expected Tenant B user, got: %+v", foundB)
	}
}

func TestE2E_Phase2_RBAC(t *testing.T) {
	db := setupPhase2DB(t)
	rbacRepo := repositories.NewRBACRepository(db)
	ctx := tenant.WithTenant(context.Background(), "corp-main")

	permRead := &models.Permission{Name: "users:read", Description: "View users"}
	permWrite := &models.Permission{Name: "users:write", Description: "Edit users"}
	db.Create(permRead)
	db.Create(permWrite)

	editorRole := &models.Role{
		TenantID: "corp-main",
		Name:     "Editor",
	}
	if err := rbacRepo.CreateRole(ctx, editorRole, []string{"users:read"}); err != nil {
		t.Fatalf("CreateRole Editor failed: %v", err)
	}

	if err := db.Create(&models.User{ID: 77, TenantID: "corp-main", Username: "rbac-owner", Email: "rbac@example.com", Password: "hash"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := rbacRepo.AssignRoleToUser(ctx, 77, editorRole.ID); err != nil {
		t.Fatalf("AssignRoleToUser failed: %v", err)
	}

	hasRead, err := rbacRepo.UserHasPermission(ctx, 77, "users:read")
	if err != nil || !hasRead {
		t.Fatalf("expected users:read allowed, got: %v (err: %v)", hasRead, err)
	}

	hasWrite, err := rbacRepo.UserHasPermission(ctx, 77, "users:write")
	if err != nil || hasWrite {
		t.Fatalf("expected users:write denied, got: %v (err: %v)", hasWrite, err)
	}
}

func TestE2E_Phase2_DirectAuditTenantIsolation(t *testing.T) {
	db := setupPhase2DB(t)
	auditRepo := repositories.NewAuditRepository(db)
	ctxA := tenant.WithTenant(context.Background(), "security-org-a")
	ctxB := tenant.WithTenant(context.Background(), "security-org-b")

	for _, ev := range []string{"login", "password_changed", "totp_enabled", "session_revoked"} {
		auditRepo.Record(ctxA, &models.AuditLog{
			TenantID:  "security-org-a",
			Event:     ev,
			Email:     "secret@org-a.example",
			IPAddress: "203.0.113.1",
			Detail:    "event " + ev,
			Success:   true,
		})
	}
	auditRepo.Record(ctxB, &models.AuditLog{
		TenantID: "security-org-b",
		Event:    "login",
		Success:  true,
	})

	rowsA, err := auditRepo.StreamAll(ctxA, "security-org-a")
	if err != nil || len(rowsA) != 4 {
		t.Fatalf("StreamAll org-a got len=%d err=%v, want 4", len(rowsA), err)
	}
	for _, row := range rowsA {
		if row.TenantID != "security-org-a" || row.Sequence != nil || row.EventID == "" {
			t.Fatalf("unexpected direct audit row: %+v", row)
		}
		if row.Email != "" || row.IPAddress != "" || row.Detail != "" {
			t.Fatalf("PII not stripped: %+v", row)
		}
	}

	adminSvc := services.NewAdminService(nil, nil, nil, auditRepo, nil)
	csvData, _, err := adminSvc.ExportAuditLogs(ctxA, "csv")
	if err != nil {
		t.Fatalf("ExportAuditLogs failed: %v", err)
	}
	if strings.Contains(string(csvData), "security-org-b") || strings.Contains(string(csvData), "secret@org-a.example") {
		t.Fatalf("export leaked foreign tenant or PII: %s", string(csvData))
	}
}
