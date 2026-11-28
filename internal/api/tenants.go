package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/graph"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/scope"
	"github.com/google/uuid"
)

type tenantHandlers struct {
	graph *graph.Client
}

func (h *tenantHandlers) create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		Plan string `json:"plan"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		jsonError(w, "name is required", http.StatusBadRequest)
		return
	}
	if req.Plan == "" {
		req.Plan = "free"
	}

	quotas := quotasForPlan(req.Plan)
	tenant := model.Tenant{
		ID:        uuid.New().String(),
		Name:      req.Name,
		Plan:      req.Plan,
		CreatedAt: time.Now(),
		Quotas:    quotas,
	}
	plain, hashed := generateAPIKey()
	if err := h.graph.CreateTenant(r.Context(), tenant, hashed); err != nil {
		jsonError(w, "failed to create tenant", http.StatusInternalServerError)
		return
	}

	// Return the plain key once — it cannot be recovered after this response.
	jsonOK(w, map[string]any{
		"tenant":  tenant,
		"api_key": plain,
	}, http.StatusCreated)
}

func (h *tenantHandlers) createKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Label    string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TenantID == "" {
		jsonError(w, "tenant_id is required", http.StatusBadRequest)
		return
	}
	if req.Label == "" {
		req.Label = "key-" + uuid.New().String()[:8]
	}

	plain, hashed := generateAPIKey()
	if err := h.graph.AddAPIKey(r.Context(), req.TenantID, hashed, req.Label); err != nil {
		jsonError(w, "failed to create API key", http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]any{"api_key": plain, "label": req.Label}, http.StatusCreated)
}

// setScope replaces the domains and CIDRs a tenant's scans may probe. It
// is an admin route: a tenant must not widen its own scope.
func (h *tenantHandlers) setScope(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string   `json:"tenant_id"`
		Domains  []string `json:"domains"`
		CIDRs    []string `json:"cidrs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TenantID == "" {
		jsonError(w, "tenant_id is required", http.StatusBadRequest)
		return
	}
	if _, err := scope.New(req.Domains, req.CIDRs); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	sc := model.TenantScope{Domains: req.Domains, CIDRs: req.CIDRs}
	if err := h.graph.SetTenantScope(r.Context(), req.TenantID, sc); err != nil {
		jsonError(w, "failed to set scope", http.StatusNotFound)
		return
	}
	jsonOK(w, map[string]any{"tenant_id": req.TenantID, "scope": sc}, http.StatusOK)
}

func generateAPIKey() (plain, hashed string) {
	raw := make([]byte, 32)
	rand.Read(raw) //nolint:errcheck
	plain = base64.URLEncoding.EncodeToString(raw)
	hashed = hashKey(plain)
	return
}

func quotasForPlan(plan string) model.TenantQuotas {
	switch plan {
	case "pro":
		return model.TenantQuotas{MaxScans: 50, MaxNodesPerScan: 50000, ScanConcurrency: 5}
	case "enterprise":
		return model.TenantQuotas{MaxScans: 500, MaxNodesPerScan: 500000, ScanConcurrency: 20}
	default: // free
		return model.TenantQuotas{MaxScans: 5, MaxNodesPerScan: 1000, ScanConcurrency: 1}
	}
}
