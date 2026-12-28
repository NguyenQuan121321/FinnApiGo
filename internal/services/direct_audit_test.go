package services_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/finnapigo/finnapigo/internal/config"
	"github.com/finnapigo/finnapigo/internal/hash"
	"github.com/finnapigo/finnapigo/internal/jwt"
	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/repositories"
	"github.com/finnapigo/finnapigo/internal/services"
	"github.com/finnapigo/finnapigo/internal/store"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

func TestDirectAudit_FailedLoginAndExportIsolation(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.User{}, &models.RefreshToken{}, &models.Session{}, &models.AuditLog{}); err != nil {
		t.Fatal(err)
	}

	userRepo := repositories.NewUserRepository(db)
	tokenRepo := repositories.NewRefreshTokenRepository(db)
	sessionRepo := repositories.NewSessionRepository(db)
	baseAuditRepo := repositories.NewAuditRepository(db)
	writer := services.NewAsyncAuditWriter(baseAuditRepo, baseAuditRepo, config.AuditConfig{BufferSize: 16, FlushBatch: 4})
	kv := store.NewInMemoryStore(0)
	defer kv.Close()

	mgr := jwt.NewJWTManager("synthetic-direct-audit-secret-key-32b", "finnapigo")
	authSvc := services.NewAuthService(
		userRepo, tokenRepo, nil, writer, kv, mgr,
		config.AuthConfig{BcryptCost: hash.MinCost, MaxLoginAttempts: 5, LoginLockoutDuration: time.Minute},
		config.RateLimitConfig{},
		config.JWTConfig{AccessTTL: time.Minute, RefreshTTL: time.Hour},
		services.NewConsoleNotifier("no-reply@example.invalid"), nil, nil, nil,
		services.WithSessionRepo(sessionRepo),
	)

	ctxA := tenant.WithTenant(context.Background(), "tenant-a")
	ctxB := tenant.WithTenant(context.Background(), "tenant-b")

	// Failed login against tenant-a must record a tenant-scoped, PII-free row.
	if _, _, _, err := authSvc.Login(ctxA, services.LoginInput{Email: "nobody@example.com", Password: "wrong-password"}, "203.0.113.10", "test-ua"); err == nil {
		t.Fatal("expected login failure")
	}
	// Separate event in tenant-b to verify export isolation.
	writer.Record(ctxB, &models.AuditLog{Event: models.AuditEventLogin, Success: true, Email: "b@example.com", IPAddress: "198.51.100.2"})
	writer.Close()

	var rowsA []models.AuditLog
	if err := db.Where("tenant_id = ?", "tenant-a").Find(&rowsA).Error; err != nil {
		t.Fatal(err)
	}
	if len(rowsA) != 1 {
		t.Fatalf("tenant-a audit rows = %d, want 1", len(rowsA))
	}
	if rowsA[0].Event != models.AuditEventLoginFailed || rowsA[0].Success {
		t.Fatalf("unexpected failed login audit row: %+v", rowsA[0])
	}
	if rowsA[0].Sequence != nil || rowsA[0].EventID == "" {
		t.Fatalf("expected nil Sequence and non-empty EventID, got %+v", rowsA[0])
	}
	if rowsA[0].Email != "" || rowsA[0].IPAddress != "" || rowsA[0].Detail != "" {
		t.Fatalf("expected PII stripped from failed login row, got %+v", rowsA[0])
	}

	adminSvc := services.NewAdminService(userRepo, sessionRepo, tokenRepo, baseAuditRepo, kv)
	csvBytes, ct, err := adminSvc.ExportAuditLogs(ctxA, "csv")
	if err != nil || ct != "text/csv" {
		t.Fatalf("ExportAuditLogs failed: ct=%q err=%v", ct, err)
	}
	csvOut := string(csvBytes)
	if !strings.HasPrefix(csvOut, "id,event_id,tenant_id,user_id,actor_kind,actor_id,event,action,request_id,success,created_at\n") {
		t.Fatalf("unexpected lean CSV header: %q", csvOut)
	}
	if !strings.Contains(csvOut, "tenant-a") || strings.Contains(csvOut, "tenant-b") || strings.Contains(csvOut, "nobody@example.com") {
		t.Fatalf("CSV export leaked foreign tenant or PII: %s", csvOut)
	}
}
