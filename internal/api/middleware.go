package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/DevelopSolutionsLLC/mycelium/internal/graph"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

type contextKey string

const tenantKey contextKey = "tenant"

func tenantFromContext(r *http.Request) *model.Tenant {
	t, _ := r.Context().Value(tenantKey).(*model.Tenant)
	return t
}

// TenantAuth extracts the Bearer API key, hashes it, and looks up the tenant.
func TenantAuth(g *graph.Client) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if key == "" {
				jsonError(w, "missing Authorization header", http.StatusUnauthorized)
				return
			}
			hash := hashKey(key)
			tenant, err := g.GetTenantByKeyHash(r.Context(), hash)
			if err != nil {
				jsonError(w, "invalid API key", http.StatusUnauthorized)
				return
			}
			ctx := r.Context()
			ctx = contextWithTenant(ctx, tenant)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AdminAuth checks a static admin key from config.
func AdminAuth(adminKey string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if key == "" || key != adminKey {
				jsonError(w, "admin access required", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func hashKey(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}
