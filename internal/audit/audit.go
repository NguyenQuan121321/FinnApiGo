// Package audit provides trusted context correlation and event normalization
// for direct, tenant-scoped audit_logs inserts.
// HTTP headers never supply actor or tenant authority to this package.
package audit

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

// ErrInvalidEntry is returned when an audit event fails structural or tenant validation.
var ErrInvalidEntry = errors.New("invalid audit entry")

type contextKey uint8

const (
	actorKey contextKey = iota
	correlationKey
	systemKey
)

// WithActor attaches the verified authenticated actor ID to ctx.
// Call only after credential/factor validation or authenticated middleware.
func WithActor(ctx context.Context, id uint) context.Context {
	return context.WithValue(ctx, actorKey, id)
}

// WithCorrelation attaches the server-generated request correlation UUID to ctx.
func WithCorrelation(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, correlationKey, id)
}

// WithSystem marks ctx as originating from an internal system action.
func WithSystem(ctx context.Context) context.Context {
	return context.WithValue(ctx, systemKey, true)
}

// Capture returns a normalized deep copy of in scoped to the tenant in ctx.
// Sensitive PII and legacy hash-chain fields are stripped, Sequence is always
// left nil (required for MySQL UNIQUE KEY ux_audit_sequence on direct inserts),
// and EventID is populated with a fresh UUID when omitted.
func Capture(ctx context.Context, in *models.AuditLog) (*models.AuditLog, error) {
	if in == nil || in.Event == "" || len(in.Event) > 40 || len(in.Action) > 40 {
		return nil, ErrInvalidEntry
	}
	tid := tenant.FromContext(ctx)
	if len(tid) > 36 || (in.TenantID != "" && in.TenantID != tid) {
		return nil, ErrInvalidEntry
	}

	e := *in
	e.ID = 0
	e.TenantID = tid
	e.Version = 1
	if e.EventID == "" {
		e.EventID = uuid.NewString()
	}
	if _, err := uuid.Parse(e.EventID); err != nil {
		return nil, ErrInvalidEntry
	}
	e.CreatedAt = time.Now().UTC().Truncate(time.Millisecond)
	e.ActorKind = "unauthenticated"
	e.ActorID = 0
	if id, ok := ctx.Value(actorKey).(uint); ok && id > 0 {
		e.ActorKind = "authenticated"
		e.ActorID = id
	} else if system, _ := ctx.Value(systemKey).(bool); system {
		e.ActorKind = "system"
	}
	e.RequestID, _ = ctx.Value(correlationKey).(string)
	if _, err := uuid.Parse(e.RequestID); err != nil {
		e.RequestID = uuid.NewString()
	}
	if in.UserID != nil {
		id := *in.UserID
		e.UserID = &id
	}
	// Strip PII and legacy hash-chain fields; leave Sequence nil so MySQL
	// allows multiple direct inserts per tenant under ux_audit_sequence.
	e.Email = ""
	e.IPAddress = ""
	e.Detail = ""
	e.PrevHash = ""
	e.RecordHash = ""
	e.Sequence = nil
	e.KeyID = ""
	return &e, nil
}
