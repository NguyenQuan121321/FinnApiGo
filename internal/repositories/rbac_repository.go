package repositories

import (
	"context"
	"errors"
	"github.com/finnapigo/finnapigo/internal/database"

	"gorm.io/gorm"

	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

// RBACRepository persists permissions, roles, and user role assignments (P2.2).
type RBACRepository struct {
	db *gorm.DB
}

func NewRBACRepository(db *gorm.DB) *RBACRepository {
	return &RBACRepository{db: db}
}

// ListPermissions returns all available system permissions.
func (r *RBACRepository) ListPermissions(ctx context.Context) ([]models.Permission, error) {
	var perms []models.Permission
	err := database.FromContext(ctx, r.db).Order("name ASC").Find(&perms).Error
	return perms, err
}

// CreateRole inserts a new role scoped to the tenant with assigned permission names.
func (r *RBACRepository) CreateRole(ctx context.Context, role *models.Role, permNames []string) error {
	tid, err := scopeTenant(ctx, role.TenantID)
	if err != nil {
		return err
	}
	role.TenantID = tid

	return database.FromContext(ctx, r.db).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(role).Error; err != nil {
			return err
		}

		if len(permNames) > 0 {
			var perms []models.Permission
			if err := tx.Where("name IN ?", permNames).Find(&perms).Error; err != nil {
				return err
			}
			for _, p := range perms {
				rp := models.RolePermission{
					RoleID:       role.ID,
					PermissionID: p.ID,
				}
				if err := tx.Create(&rp).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// AssignRoleToUser associates a role with a user.
func (r *RBACRepository) AssignRoleToUser(ctx context.Context, userID, roleID uint) error {
	return database.FromContext(ctx, r.db).Transaction(func(tx *gorm.DB) error {
		if err := requireOwner(tx, ctx, userID); err != nil {
			return err
		}
		var role models.Role
		if err := tx.Where("id = ? AND tenant_id = ?", roleID, tenant.FromContext(ctx)).First(&role).Error; err != nil {
			return err
		}
		ur := models.UserRole{UserID: userID, RoleID: roleID}
		if err := tx.Create(&ur).Error; err != nil {
			return err
		}
		return tx.Model(&models.User{}).Where("id = ? AND tenant_id = ?", userID, tenant.FromContext(ctx)).Update("auth_epoch", gorm.Expr("auth_epoch + 1")).Error
	})
}

// AssignRoleByName assigns a tenant-scoped role by name to a user without
// bumping auth_epoch (intended for initial default-role assignment on signup).
// If the role does not exist in the caller's tenant, it returns nil safely.
func (r *RBACRepository) AssignRoleByName(ctx context.Context, userID uint, roleName string) error {
	db := database.FromContext(ctx, r.db)
	if err := requireOwner(db, ctx, userID); err != nil {
		return err
	}
	var role models.Role
	if err := db.Where("tenant_id = ? AND name = ?", tenant.FromContext(ctx), roleName).First(&role).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	var ur models.UserRole
	return db.Where("user_id = ? AND role_id = ?", userID, role.ID).
		FirstOrCreate(&ur, models.UserRole{UserID: userID, RoleID: role.ID}).Error
}

// GetUserPermissions returns all permission names granted to a user across all their roles.
func (r *RBACRepository) GetUserPermissions(ctx context.Context, userID uint) ([]string, error) {
	var permNames []string
	err := database.FromContext(ctx, r.db).Table("permissions").
		Joins("JOIN role_permissions ON role_permissions.permission_id = permissions.id").
		Joins("JOIN user_roles ON user_roles.role_id = role_permissions.role_id").
		Joins("JOIN users ON users.id = user_roles.user_id").
		Joins("JOIN roles ON roles.id = user_roles.role_id").
		Where("users.tenant_id = ? AND roles.tenant_id = ?", tenant.FromContext(ctx), tenant.FromContext(ctx)).
		Where("user_roles.user_id = ?", userID).
		Distinct("permissions.name").
		Pluck("permissions.name", &permNames).Error
	return permNames, err
}

// UserHasPermission checks whether a user holds a specific permission name.
func (r *RBACRepository) UserHasPermission(ctx context.Context, userID uint, permission string) (bool, error) {
	var count int64
	err := database.FromContext(ctx, r.db).Table("permissions").
		Joins("JOIN role_permissions ON role_permissions.permission_id = permissions.id").
		Joins("JOIN user_roles ON user_roles.role_id = role_permissions.role_id").
		Joins("JOIN users ON users.id = user_roles.user_id").
		Joins("JOIN roles ON roles.id = user_roles.role_id").
		Where("users.tenant_id = ? AND roles.tenant_id = ?", tenant.FromContext(ctx), tenant.FromContext(ctx)).
		Where("user_roles.user_id = ? AND permissions.name = ?", userID, permission).
		Count(&count).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	return count > 0, nil
}
