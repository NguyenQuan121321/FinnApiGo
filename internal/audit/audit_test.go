package audit

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

func TestCapture_TenantScopingAndPIIStripping(t *testing.T) {
	uid := uint(42)
	rid := uuid.NewString()
	ctx := WithCorrelation(WithActor(tenant.WithTenant(context.Background(), "acme"), uid), rid)

	in := &models.AuditLog{
		ID:         99,
		UserID:     &uid,
		Email:      "secret@example.com",
		IPAddress:  "203.0.113.10",
		Detail:     "raw-password-or-token",
		PrevHash:   "prev",
		RecordHash: "rec",
		KeyID:      "k1",
		Event:      models.AuditEventLogin,
		Action:     "password",
		Success:    true,
	}
	seq := uint64(7)
	in.Sequence = &seq

	got, err := Capture(ctx, in)
	if err != nil {
		t.Fatalf("Capture unexpected error: %v", err)
	}
	if got.ID != 0 {
		t.Errorf("ID = %d, want 0", got.ID)
	}
	if got.TenantID != "acme" {
		t.Errorf("TenantID = %q, want %q", got.TenantID, "acme")
	}
	if got.Version != 1 {
		t.Errorf("Version = %d, want 1", got.Version)
	}
	if got.Sequence != nil {
		t.Errorf("Sequence = %v, want nil", *got.Sequence)
	}
	if _, err := uuid.Parse(got.EventID); err != nil {
		t.Errorf("EventID %q is not a valid UUID: %v", got.EventID, err)
	}
	if got.ActorKind != "authenticated" || got.ActorID != uid {
		t.Errorf("actor = (%q, %d), want (authenticated, %d)", got.ActorKind, got.ActorID, uid)
	}
	if got.RequestID != rid {
		t.Errorf("RequestID = %q, want %q", got.RequestID, rid)
	}
	if got.Email != "" || got.IPAddress != "" || got.Detail != "" || got.PrevHash != "" || got.RecordHash != "" || got.KeyID != "" {
		t.Errorf("sensitive/legacy fields were not stripped: %+v", got)
	}
	if got.UserID == nil || *got.UserID != uid || got.UserID == in.UserID {
		t.Errorf("UserID should be deep-copied with value %d", uid)
	}
	if got.CreatedAt.IsZero() {
		t.Error("CreatedAt must be populated")
	}
}

func TestCapture_ActorKindsAndCorrelationFallback(t *testing.T) {
	e, err := Capture(context.Background(), &models.AuditLog{Event: "login_failed", Success: false})
	if err != nil {
		t.Fatalf("unauthenticated capture failed: %v", err)
	}
	if e.TenantID != tenant.DefaultTenantID {
		t.Errorf("TenantID = %q, want %q", e.TenantID, tenant.DefaultTenantID)
	}
	if e.ActorKind != "unauthenticated" || e.ActorID != 0 {
		t.Errorf("actor = (%q, %d), want (unauthenticated, 0)", e.ActorKind, e.ActorID)
	}
	if _, err := uuid.Parse(e.RequestID); err != nil {
		t.Errorf("fallback RequestID %q is not a valid UUID", e.RequestID)
	}

	sysCtx := WithCorrelation(WithSystem(tenant.WithTenant(context.Background(), "sys-tenant")), "not-a-uuid")
	sysEntry, err := Capture(sysCtx, &models.AuditLog{Event: "cleanup", Success: true})
	if err != nil {
		t.Fatalf("system capture failed: %v", err)
	}
	if sysEntry.ActorKind != "system" || sysEntry.ActorID != 0 {
		t.Errorf("actor = (%q, %d), want (system, 0)", sysEntry.ActorKind, sysEntry.ActorID)
	}
	if _, err := uuid.Parse(sysEntry.RequestID); err != nil {
		t.Errorf("invalid correlation ID should be replaced with UUID, got %q", sysEntry.RequestID)
	}
}

func TestCapture_ValidationErrors(t *testing.T) {
	ctx := tenant.WithTenant(context.Background(), "tenant-a")
	cases := []struct {
		name string
		ctx  context.Context
		in   *models.AuditLog
	}{
		{"nil entry", ctx, nil},
		{"empty event", ctx, &models.AuditLog{}},
		{"event too long", ctx, &models.AuditLog{Event: strings.Repeat("a", 41)}},
		{"action too long", ctx, &models.AuditLog{Event: "ok", Action: strings.Repeat("b", 41)}},
		{"tenant mismatch", ctx, &models.AuditLog{TenantID: "tenant-b", Event: "ok"}},
		{"tenant id too long", tenant.WithTenant(context.Background(), strings.Repeat("t", 37)), &models.AuditLog{Event: "ok"}},
		{"invalid event id", ctx, &models.AuditLog{Event: "ok", EventID: "not-a-uuid"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Capture(tc.ctx, tc.in); !errors.Is(err, ErrInvalidEntry) {
				t.Fatalf("expected ErrInvalidEntry, got %v", err)
			}
		})
	}
}
