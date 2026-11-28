package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/engine"
	"github.com/DevelopSolutionsLLC/mycelium/internal/graph"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/scope"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type scanHandlers struct {
	graph  *graph.Client
	engine *engine.Engine
}

func (h *scanHandlers) create(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFromContext(r)
	if tenant == nil {
		jsonError(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		Seed            string `json:"seed"`
		SeedType        string `json:"seed_type"`
		PassiveExternal bool   `json:"passive_external"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.Seed == "" || req.SeedType == "" {
		jsonError(w, "seed and seed_type are required", http.StatusBadRequest)
		return
	}
	if !model.ValidLabels[req.SeedType] {
		jsonError(w, "invalid seed_type", http.StatusBadRequest)
		return
	}
	// With a scope set, the seed must lie inside it; otherwise any tenant
	// key could aim workers at any host.
	ts, err := scope.New(tenant.Scope.Domains, tenant.Scope.CIDRs)
	if err != nil {
		jsonError(w, "tenant scope is invalid", http.StatusInternalServerError)
		return
	}
	if !ts.Empty() && !ts.Contains(model.Node{Label: req.SeedType, Value: req.Seed}) {
		jsonError(w, "seed is outside the tenant scope", http.StatusForbidden)
		return
	}

	scan := model.Scan{
		ID:              uuid.New().String(),
		TenantID:        tenant.ID,
		Seed:            req.Seed,
		SeedType:        req.SeedType,
		PassiveExternal: req.PassiveExternal,
		Status:          model.ScanStatusRunning,
		StartedAt:       time.Now(),
	}
	if err := h.graph.CreateScan(r.Context(), scan); err != nil {
		jsonError(w, "failed to create scan", http.StatusInternalServerError)
		return
	}

	// Seed outlives the request: its context is cancelled once the
	// response is written, which failed every job publish.
	go h.engine.Seed(context.WithoutCancel(r.Context()), scan)

	jsonOK(w, scan, http.StatusCreated)
}

func (h *scanHandlers) list(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFromContext(r)
	scans, err := h.graph.ListScans(r.Context(), tenant.ID)
	if err != nil {
		jsonError(w, "failed to list scans", http.StatusInternalServerError)
		return
	}
	jsonOK(w, scans, http.StatusOK)
}

func (h *scanHandlers) get(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFromContext(r)
	scanID := chi.URLParam(r, "id")
	scan, err := h.graph.GetScan(r.Context(), scanID, tenant.ID)
	if err != nil {
		jsonError(w, "scan not found", http.StatusNotFound)
		return
	}
	jsonOK(w, scan, http.StatusOK)
}

func (h *scanHandlers) getGraph(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFromContext(r)
	scanID := chi.URLParam(r, "id")
	result, err := h.graph.GetScanGraph(r.Context(), scanID, tenant.ID)
	if err != nil {
		jsonError(w, "failed to get scan graph", http.StatusInternalServerError)
		return
	}
	jsonOK(w, result, http.StatusOK)
}
