package database

import (
	"context"

	"gorm.io/gorm"
)

// FromContext returns fallback bound to ctx.
func FromContext(ctx context.Context, fallback *gorm.DB) *gorm.DB {
	return fallback.WithContext(ctx)
}
