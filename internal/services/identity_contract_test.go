package services

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/finnapigo/finnapigo/internal/config"
	"github.com/finnapigo/finnapigo/internal/hash"
	"github.com/finnapigo/finnapigo/internal/identity"
	"github.com/finnapigo/finnapigo/internal/jwt"
	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/repositories"
	"github.com/finnapigo/finnapigo/internal/store"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

func TestSharedIssuanceV1AndDurableLogout(t *testing.T) {
	ctx := tenant.WithTenant(context.Background(), "default")
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	conn.SetMaxOpenConns(1)
	defer func() { _ = conn.Close() }()
	if err := db.AutoMigrate(&models.User{}, &models.RefreshToken{}, &models.Session{}, &models.AccessRevocation{}, &models.Tenant{}, &models.AuditLog{}, &models.AuditHead{}, &models.AuditOutbox{}, &models.AuditBoundary{}, &models.UsedToken{}, &models.Role{}, &models.Permission{}, &models.RolePermission{}, &models.UserRole{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.Tenant{ID: "default", Slug: "default", Name: "Default", IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	users := repositories.NewUserRepository(db)
	tokens := repositories.NewRefreshTokenRepository(db)
	sessions := repositories.NewSessionRepository(db)
	rbac := repositories.NewRBACRepository(db)
	s := store.NewInMemoryStore(0)
	defer s.Close()
	key := sha256.Sum256([]byte("F02 public synthetic shared issuance key"))
	m, err := jwt.NewConfiguredJWTManager(jwt.KeyConfig{Algorithm: "HS256", CurrentID: "fixture", CurrentSecret: base64.StdEncoding.EncodeToString(key[:])})
	if err != nil {
		t.Fatal(err)
	}
	a := &identity.Authority{DB: db, Store: s}
	svc := NewAuthService(users, tokens, repositories.NewUsedTokenRepository(db), repositories.NewAuditRepository(db), s, m, config.AuthConfig{BcryptCost: hash.MinCost}, config.RateLimitConfig{}, config.JWTConfig{AccessTTL: 15 * time.Minute, RefreshTTL: time.Hour}, &mockNotifier{}, nil, nil, nil, nil, WithSessionRepo(sessions), WithAuthPermissions(rbac), WithAccessRevoker(a), WithAccessState(a.Check))
	u := &models.User{Username: "synthetic", Email: "synthetic@example.invalid", Password: "hash", IsActive: true, IsEmailVerified: true}
	if err := users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	pair, _, err := svc.IssuePasskeyTokenPair(ctx, u, "127.0.0.1", "synthetic browser")
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.VerifyAccessV1(pair.AccessToken, jwt.FinnAudience)
	if err != nil {
		t.Fatal(err)
	}
	if c.SID == "" || c.Permissions == nil || c.ContractVersion != 1 {
		t.Fatal("shared path omitted v1 claims")
	}
	if _, err := m.VerifyAccessV1(pair.AccessToken, jwt.JakeAudience); err == nil {
		t.Fatal("empty permissions granted Jake audience")
	}
	rotated, err := svc.Refresh(ctx, pair.RefreshToken, "127.0.0.1", "synthetic browser")
	if err != nil {
		t.Fatal(err)
	}
	rc, err := m.VerifyAccessV1(rotated.AccessToken, jwt.FinnAudience)
	if err != nil {
		t.Fatal(err)
	}
	if rc.SID != c.SID {
		t.Fatal("refresh changed session")
	}
	if err := svc.Logout(ctx, rotated.RefreshToken, rc.ID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := a.Check(ctx, rc); !errors.Is(err, identity.ErrInactive) {
		t.Fatal("logout did not revoke")
	}
	var count int64
	if err := db.Model(&models.AccessRevocation{}).Where("tenant_id = ? AND jti = ?", "default", rc.ID).Count(&count).Error; err != nil || count != 1 {
		t.Fatal("logout missing durable JTI")
	}
	u.AdminSuspended = true
	if _, _, _, err := svc.CheckMFAOrIssueTokens(ctx, u, "127.0.0.1", "synthetic", ""); !errors.Is(err, ErrAccountDisabled) {
		t.Fatal("suspended pre-MFA issuance accepted")
	}
	u.AdminSuspended = false
	svc.accessState = func(context.Context, *jwt.Claims) error { return errors.New("dependency down") }
	if _, _, err := svc.IssuePasskeyTokenPair(ctx, u, "127.0.0.1", "synthetic"); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatal("state failure issued credentials")
	}
	svc.permissions = nil
	if _, _, err := svc.IssuePasskeyTokenPair(ctx, u, "127.0.0.1", "synthetic"); !errors.Is(err, ErrIdentityUnavailable) {
		t.Fatal("missing authority issued credentials")
	}
}

func TestRefresh_PurgeExpiredPreservesReuseDetection(t *testing.T) {
	ctx := tenant.WithTenant(context.Background(), "default")
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	conn.SetMaxOpenConns(1)
	defer func() { _ = conn.Close() }()
	if err := db.AutoMigrate(&models.User{}, &models.RefreshToken{}, &models.Session{}, &models.AccessRevocation{}, &models.Tenant{}, &models.AuditLog{}, &models.AuditHead{}, &models.AuditOutbox{}, &models.AuditBoundary{}, &models.UsedToken{}, &models.Role{}, &models.Permission{}, &models.RolePermission{}, &models.UserRole{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.Tenant{ID: "default", Slug: "default", Name: "Default", IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	users := repositories.NewUserRepository(db)
	tokens := repositories.NewRefreshTokenRepository(db)
	sessions := repositories.NewSessionRepository(db)
	rbac := repositories.NewRBACRepository(db)
	s := store.NewInMemoryStore(0)
	defer s.Close()
	key := sha256.Sum256([]byte("F1 reuse detection purge test key"))
	m, err := jwt.NewConfiguredJWTManager(jwt.KeyConfig{Algorithm: "HS256", CurrentID: "fixture", CurrentSecret: base64.StdEncoding.EncodeToString(key[:])})
	if err != nil {
		t.Fatal(err)
	}
	a := &identity.Authority{DB: db, Store: s}
	svc := NewAuthService(users, tokens, repositories.NewUsedTokenRepository(db), repositories.NewAuditRepository(db), s, m, config.AuthConfig{BcryptCost: hash.MinCost}, config.RateLimitConfig{}, config.JWTConfig{AccessTTL: 15 * time.Minute, RefreshTTL: time.Hour}, &mockNotifier{}, nil, nil, nil, nil, WithSessionRepo(sessions), WithAuthPermissions(rbac), WithAccessRevoker(a), WithAccessState(a.Check))
	u := &models.User{Username: "reuser", Email: "reuser@example.invalid", Password: "hash", IsActive: true, IsEmailVerified: true}
	if err := users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}

	pair1, _, err := svc.IssuePasskeyTokenPair(ctx, u, "127.0.0.1", "browser")
	if err != nil {
		t.Fatal(err)
	}
	claims1, err := m.VerifyAccessV1(pair1.AccessToken, jwt.FinnAudience)
	if err != nil {
		t.Fatal(err)
	}

	// Rotate rt1 -> rt2
	pair2, err := svc.Refresh(ctx, pair1.RefreshToken, "127.0.0.1", "browser")
	if err != nil {
		t.Fatalf("first refresh failed: %v", err)
	}

	// PurgeExpired(now) must NOT delete the revoked-but-unexpired rt1 row.
	if purged, err := tokens.PurgeExpired(ctx, time.Now()); err != nil || purged != 0 {
		t.Fatalf("PurgeExpired(now) purged=%d err=%v, want 0", purged, err)
	}

	// Replay rt1 -> must return ErrInvalidToken and revoke the session family.
	if _, err := svc.Refresh(ctx, pair1.RefreshToken, "127.0.0.1", "attacker"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("replayed rotated token got err=%v, want ErrInvalidToken", err)
	}

	sess, err := sessions.FindByID(ctx, claims1.SID)
	if err != nil || sess == nil || !sess.Revoked {
		t.Fatalf("expected session family revoked after reuse, got sess=%+v err=%v", sess, err)
	}

	// Active rotated rt2 must now also be rejected because the family is revoked.
	if _, err := svc.Refresh(ctx, pair2.RefreshToken, "127.0.0.1", "browser"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("refresh with rt2 after family revocation got err=%v, want ErrInvalidToken", err)
	}
}

func TestRegisterAndLogin_DefaultUserRoleGrantsJakePermissions(t *testing.T) {
	ctx := tenant.WithTenant(context.Background(), "default")
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	conn.SetMaxOpenConns(1)
	defer func() { _ = conn.Close() }()
	if err := db.AutoMigrate(&models.User{}, &models.RefreshToken{}, &models.Session{}, &models.AccessRevocation{}, &models.Tenant{}, &models.AuditLog{}, &models.AuditHead{}, &models.AuditOutbox{}, &models.AuditBoundary{}, &models.UsedToken{}, &models.Role{}, &models.Permission{}, &models.RolePermission{}, &models.UserRole{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.Tenant{ID: "default", Slug: "default", Name: "Default", IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	userPerms := []string{"chat:read", "chat:write", "rag:read", "rag:write", "byok:read", "finops:read", "agent:read", "agent:write", "agent:execute"}
	allPerms := append(append([]string{}, userPerms...), "byok:write", "finops:write", "agent:approve", "ops:read", "users:read")
	for _, name := range allPerms {
		if err := db.Create(&models.Permission{Name: name}).Error; err != nil {
			t.Fatal(err)
		}
	}
	rbac := repositories.NewRBACRepository(db)
	if err := rbac.CreateRole(ctx, &models.Role{TenantID: "default", Name: models.RoleUser}, userPerms); err != nil {
		t.Fatal(err)
	}
	users := repositories.NewUserRepository(db)
	tokens := repositories.NewRefreshTokenRepository(db)
	sessions := repositories.NewSessionRepository(db)
	s := store.NewInMemoryStore(0)
	defer s.Close()
	key := sha256.Sum256([]byte("F1 default user role test key"))
	m, err := jwt.NewConfiguredJWTManager(jwt.KeyConfig{Algorithm: "HS256", CurrentID: "fixture", CurrentSecret: base64.StdEncoding.EncodeToString(key[:])})
	if err != nil {
		t.Fatal(err)
	}
	a := &identity.Authority{DB: db, Store: s}
	svc := NewAuthService(users, tokens, repositories.NewUsedTokenRepository(db), repositories.NewAuditRepository(db), s, m, config.AuthConfig{BcryptCost: hash.MinCost}, config.RateLimitConfig{}, config.JWTConfig{AccessTTL: 15 * time.Minute, RefreshTTL: time.Hour, VerifyTTL: time.Hour}, &mockNotifier{}, nil, nil, nil, nil, WithSessionRepo(sessions), WithAuthPermissions(rbac), WithAccessRevoker(a), WithAccessState(a.Check))

	if _, err := svc.Register(ctx, RegisterInput{Username: "newbie", Email: "newbie@example.com", Password: "Password1", FullName: "New User"}); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	pair, _, _, err := svc.Login(ctx, LoginInput{Email: "newbie@example.com", Password: "Password1"}, "127.0.0.1", "browser")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	claims, err := m.VerifyAccessV1(pair.AccessToken, jwt.JakeAudience)
	if err != nil {
		t.Fatalf("new user token must authorize %s: %v", jwt.JakeAudience, err)
	}
	gotPerms := make(map[string]bool, len(claims.Permissions))
	for _, p := range claims.Permissions {
		gotPerms[p] = true
	}
	for _, want := range userPerms {
		if !gotPerms[want] {
			t.Fatalf("missing default user permission %q in %v", want, claims.Permissions)
		}
	}
	for _, forbidden := range []string{"byok:write", "finops:write", "agent:approve", "ops:read", "users:read"} {
		if gotPerms[forbidden] {
			t.Fatalf("new user must NOT receive privileged permission %q", forbidden)
		}
	}
}
