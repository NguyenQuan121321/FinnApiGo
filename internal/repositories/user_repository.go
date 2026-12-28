// Package repositories holds the GORM-backed implementations of the
// persistence interfaces declared in the services package. Repos do NO
// business logic — just DB queries (Create, Find, Update...).
//
// Every method takes a context.Context as its first parameter and threads it
// into GORM via WithContext(ctx). This lets request deadlines and client
// disconnects cancel in-flight DB queries instead of consuming a pool
// connection until completion (§1.4).
package repositories

import (
	"context"
	"errors"
	"github.com/finnapigo/finnapigo/internal/database"
	"time"

	"gorm.io/gorm"

	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

// UserRepository implements services.UserRepo backed by GORM.
type UserRepository struct {
	db *gorm.DB
}

func NewUserRepository(db *gorm.DB) *UserRepository {
	return &UserRepository{db: db}
}

func (r *UserRepository) Create(ctx context.Context, user *models.User) error {
	tid, err := scopeTenant(ctx, user.TenantID)
	if err != nil {
		return err
	}
	user.TenantID = tid
	return database.FromContext(ctx, r.db).Create(user).Error
}

func (r *UserRepository) FindByID(ctx context.Context, id uint) (*models.User, error) {
	var u models.User
	tid := tenant.FromContext(ctx)
	q := database.FromContext(ctx, r.db).Where("id = ?", id)
	q = q.Where("tenant_id = ?", tid)
	if err := q.First(&u).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &u, nil
}

func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*models.User, error) {
	var u models.User
	tid := tenant.FromContext(ctx)
	q := database.FromContext(ctx, r.db).Where("email = ?", email)
	q = q.Where("tenant_id = ?", tid)
	if err := q.First(&u).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &u, nil
}

func (r *UserRepository) FindByUsername(ctx context.Context, username string) (*models.User, error) {
	var u models.User
	tid := tenant.FromContext(ctx)
	q := database.FromContext(ctx, r.db).Where("username = ?", username)
	q = q.Where("tenant_id = ?", tid)
	if err := q.First(&u).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &u, nil
}

// Update owns only ordinary profile fields. A snapshot is never authority for
// credentials, verification, account activity, suspension, versions or lockout.
func (r *UserRepository) Update(ctx context.Context, user *models.User) error {
	if _, err := scopeTenant(ctx, user.TenantID); err != nil {
		return err
	}
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).
		Where("id = ? AND tenant_id = ?", user.ID, tenant.FromContext(ctx)).
		Select("username", "full_name"), user)
}

// UpdateEmail is the confirmed-email mutation, including intentional false
// verification values. It cannot write any security state from the snapshot.
func (r *UserRepository) UpdateEmail(ctx context.Context, user *models.User) error {
	if _, err := scopeTenant(ctx, user.TenantID); err != nil {
		return err
	}
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).
		Where("id = ? AND tenant_id = ?", user.ID, tenant.FromContext(ctx)),
		map[string]any{"email": user.Email, "is_email_verified": user.IsEmailVerified})
}

// Deactivate never allows a stale caller to reactivate an account. Version
// increments and session containment remain the service's explicit operations.
func (r *UserRepository) Deactivate(ctx context.Context, userID uint) error {
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).
		Where("id = ? AND tenant_id = ?", userID, tenant.FromContext(ctx)),
		map[string]any{"is_active": false})
}

// Erase owns the anonymization fields and forces credential/activity removal;
// it preserves suspension, monotonic versions and lockout state. Full factor,
// audit and session erasure is coordinated explicitly by AuthService.
func (r *UserRepository) Erase(ctx context.Context, user *models.User) error {
	if _, err := scopeTenant(ctx, user.TenantID); err != nil {
		return err
	}
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).
		Where("id = ? AND tenant_id = ?", user.ID, tenant.FromContext(ctx)),
		map[string]any{"email": user.Email, "username": user.Username, "password": "",
			"full_name": "", "is_active": false, "is_email_verified": false})
}

// UpdatePassword sets a new bcrypt hash and (optionally) clears lockout state.
func (r *UserRepository) UpdatePassword(ctx context.Context, user *models.User, hashedPassword string) error {
	user.Password = hashedPassword
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).Where("id = ? AND tenant_id = ?", user.ID, tenant.FromContext(ctx)), map[string]any{"password": hashedPassword})
}

// IncrementFailedAttempts bumps the failed-login counter and (when lockUntil
// is non-nil) sets the lockout timestamp. The counter bump runs as SQL
// (failed_login_attempts + 1), never as a value computed from the in-memory
// struct — parallel failures from stale snapshots must all persist or the
// lockout threshold can be evaded (C3).
func (r *UserRepository) IncrementFailedAttempts(ctx context.Context, user *models.User, lockUntil *time.Time) error {
	user.FailedLoginAttempts++
	updates := map[string]interface{}{
		"failed_login_attempts": gorm.Expr("failed_login_attempts + 1"),
	}
	if lockUntil != nil {
		user.LockedUntil = lockUntil
		updates["locked_until"] = lockUntil
	}
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).Where("id = ? AND tenant_id = ?", user.ID, tenant.FromContext(ctx)), updates)
}

// ResetFailedAttempts clears the counter and lockout timestamp.
func (r *UserRepository) ResetFailedAttempts(ctx context.Context, user *models.User) error {
	user.FailedLoginAttempts = 0
	user.LockedUntil = nil
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).Where("id = ? AND tenant_id = ?", user.ID, tenant.FromContext(ctx)), map[string]interface{}{
		"failed_login_attempts": 0,
		"locked_until":          nil,
	})
}

// BumpPwdVersion increments the credential-version counter in SQL (atomic —
// concurrent changes must both land). Access tokens carrying an older
// version are rejected afterwards (A7).
func (r *UserRepository) BumpPwdVersion(ctx context.Context, userID uint) error {
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).
		Where("id = ? AND tenant_id = ?", userID, tenant.FromContext(ctx)), map[string]any{"pwd_version": gorm.Expr("pwd_version + 1")})
}

// CredentialChangeTx applies the ENTIRE credential-change sequence as ONE
// transaction: password hash, lockout reset, pwd-version bump (A7), and the
// caller-supplied refresh-token revocation. Without the transaction, a crash
// between the UPDATEs could leave the password changed while an attacker's
// refresh tokens survive — the exact state a password change exists to end.
// Implements services.TransactionalCredentialChanger.
func (r *UserRepository) CredentialChangeTx(ctx context.Context, userID uint, hashedPassword string, revokeRefresh func(tx *gorm.DB) error) error {
	return database.FromContext(ctx, r.db).Transaction(func(tx *gorm.DB) error {
		if err := updateScoped(tx.Model(&models.User{}).
			Where("id = ? AND tenant_id = ?", userID, tenant.FromContext(ctx)), map[string]interface{}{
			"password":              hashedPassword,
			"failed_login_attempts": 0,
			"locked_until":          nil,
			"pwd_version":           gorm.Expr("pwd_version + 1"),
		}); err != nil {
			return err
		}
		return revokeRefresh(tx)
	})
}

// SetFirstPassword sets the password hash ONLY while the account has none
// (conditional UPDATE on password = ”). Returns false when the account
// already has a password — including when a concurrent setter won the race —
// so the check-then-act window in SetPassword is closed.
// Implements services.FirstPasswordSetter.
func (r *UserRepository) SetFirstPassword(ctx context.Context, userID uint, hashedPassword string) (bool, error) {
	res := database.FromContext(ctx, r.db).Model(&models.User{}).
		Where("id = ? AND tenant_id = ? AND password = ?", userID, tenant.FromContext(ctx), "").
		Update("password", hashedPassword)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

func (r *UserRepository) SetEmailVerified(ctx context.Context, user *models.User, verified bool) error {
	user.IsEmailVerified = verified
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).Where("id = ? AND tenant_id = ?", user.ID, tenant.FromContext(ctx)), map[string]any{"is_email_verified": verified})
}

// FindUsernamesByIDs resolves usernames for the given user IDs strictly within
// the caller's tenant.
func (r *UserRepository) FindUsernamesByIDs(ctx context.Context, ids []uint) (map[uint]string, error) {
	out := make(map[uint]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		ID       uint
		Username string
	}
	if err := database.FromContext(ctx, r.db).Model(&models.User{}).
		Select("id, username").
		Where("tenant_id = ? AND id IN ?", tenant.FromContext(ctx), ids).
		Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.ID] = row.Username
	}
	return out, nil
}

// ListPaginated retrieves users within a tenant with optional search filter (P2.3 admin).
func (r *UserRepository) ListPaginated(ctx context.Context, tenantID string, page, limit int, search string) ([]models.User, int64, error) {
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
	q := database.FromContext(ctx, r.db).Model(&models.User{})
	q = q.Where("tenant_id = ?", tenantID)
	if search != "" {
		searchTerm := "%" + search + "%"
		q = q.Where("username LIKE ? OR email LIKE ? OR full_name LIKE ?", searchTerm, searchTerm, searchTerm)
	}
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var users []models.User
	err = q.Order("id DESC").Offset(offset).Limit(limit).Find(&users).Error
	return users, total, err
}

// SetLock sets or clears the lockout timestamp and resets failed attempts on unlock (P2.3 admin).
func (r *UserRepository) SetLock(ctx context.Context, userID uint, lockedUntil *time.Time) error {
	updates := map[string]any{
		"locked_until": lockedUntil,
	}
	if lockedUntil == nil {
		updates["failed_login_attempts"] = 0
	}
	return updateScoped(database.FromContext(ctx, r.db).Model(&models.User{}).
		Where("id = ? AND tenant_id = ?", userID, tenant.FromContext(ctx)), updates)
}
