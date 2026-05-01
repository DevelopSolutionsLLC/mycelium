package api

import (
	"context"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

func contextWithTenant(ctx context.Context, t *model.Tenant) context.Context {
	return context.WithValue(ctx, tenantKey, t)
}
