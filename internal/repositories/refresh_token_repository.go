package repositories

import (
	"context"
	"errors"
	"github.com/finnapigo/finnapigo/internal/database"
	"time"

	"gorm.io/gorm"

	"github.com/finnapigo/finnapigo/internal/models"
)

type RefreshTokenRepository struct {
	db *gorm.DB
}

func NewRefreshTokenRepository(db *gorm.DB) *RefreshTokenRepository {
	return &RefreshTokenRepository{db: db}
}

func (r *RefreshTokenRepository) Create(ctx context.Context, rt *models.RefreshToken) error {
	if err := requireOwner(r.db, ctx, rt.UserID); err != nil {
		return err
	}
	return database.FromContext(ctx, r.db).Create(rt).Error
}

// FindByHash returns the refresh-token row matching the given hash, or nil.
func (r *RefreshTokenRepository) FindByHash(ctx context.Context, hash string) (*models.RefreshToken, error) {
	var rt models.RefreshToken
	if err := ownedRows(r.db, ctx).Where("token_hash = ?", hash).First(&rt).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &rt, nil
}

// FindActiveByUser returns the caller's non-expired, non-revoked sessions,
// newest activity first. Used by the "your devices / sessions" listing.
func (r *RefreshTokenRepository) FindActiveByUser(ctx context.Context, userID uint) ([]models.RefreshToken, error) {
	var rows []models.RefreshToken
	err := ownedRows(r.db, ctx).
		Where("user_id = ? AND revoked = ? AND expires_at > ?", userID, false, time.Now()).
		Order("last_active_at DESC, id DESC").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// RevokeByID marks a single session (scoped to userID) as revoked. The userID
// scope prevents an attacker from revoking another user's session by guessing
// ids (IDOR). Returns gorm.ErrRecordNotFound when no row matched, which the
// service maps to ErrSessionNotFound.
func (r *RefreshTokenRepository) RevokeByID(ctx context.Context, id, userID uint) error {
	res := ownedRows(r.db, ctx).Model(&models.RefreshToken{}).
		Where("id = ? AND user_id = ?", id, userID).
		Update("revoked", true)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

// Revoke marks the token revoked via compare-and-set: the UPDATE only matches
// while revoked = false, so of two concurrent refreshes of the same token
// exactly one wins. RowsAffected == 0 means the row was already revoked (or
// purged) — returned as ErrTokenAlreadyRevoked so callers detect the reuse.
func (r *RefreshTokenRepository) Revoke(ctx context.Context, rt *models.RefreshToken) error {
	rt.Revoked = true
	res := ownedRows(r.db, ctx).Model(rt).
		Where("revoked = ?", false).
		Update("revoked", true)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrTokenAlreadyRevoked
	}
	return nil
}

// RevokeAllForUser revokes every active refresh token for a user — used after
// a password change to invalidate all existing sessions.
func (r *RefreshTokenRepository) RevokeAllForUser(ctx context.Context, userID uint) error {
	if err := requireOwner(r.db, ctx, userID); err != nil {
		return err
	}
	return ownedRows(r.db, ctx).Model(&models.RefreshToken{}).
		Where("user_id = ? AND revoked = ?", userID, false).
		Update("revoked", true).Error
}

// RevokeBySession revokes every refresh token linked to one session family
// (P0.3). Used by token-reuse detection so a stolen chain kills ONLY the
// affected device, never the user's other sessions.
func (r *RefreshTokenRepository) RevokeBySession(ctx context.Context, sessionID string) error {
	return ownedRows(r.db, ctx).Model(&models.RefreshToken{}).
		Where("session_id = ? AND revoked = ?", sessionID, false).
		Update("revoked", true).Error
}

// RevokeAllForUserTx is RevokeAllForUser bound to a caller-provided
// transaction — the credential-change flow revokes sessions inside the SAME
// transaction as the password update (services.TxScopedTokenRevoker).
func (r *RefreshTokenRepository) RevokeAllForUserTx(tx *gorm.DB, userID uint) error {
	return ownedRows(tx, tx.Statement.Context).Model(&models.RefreshToken{}).
		Where("user_id = ? AND revoked = ?", userID, false).
		Update("revoked", true).Error
}

// PurgeExpired removes expired rows — call from a periodic cleanup.
// Revoked rows are retained until their natural expiry (expires_at < before)
// so refresh-token reuse detection continues to trigger session-family
// revocation. Uses two indexed, LIMIT-batched delete streams so a large
// backlog never holds long locks (P1).
func (r *RefreshTokenRepository) PurgeExpired(ctx context.Context, before time.Time) (int64, error) {
	db := database.FromContext(ctx, r.db) // Internal maintenance only; no HTTP route.
	expired, err := batchedDelete(db, &models.RefreshToken{}, "expires_at < ?", before)
	if err != nil {
		return expired, err
	}
	revoked, err := batchedDelete(db, &models.RefreshToken{}, "revoked = ? AND expires_at < ?", true, before)
	return expired + revoked, err
}
