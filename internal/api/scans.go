package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/correlation"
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
	rules  []correlation.Rule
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
		VulnScan        string `json:"vuln_scan"`
		PortScan        bool   `json:"port_scan"`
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
	if code, msg := checkNetworkSeed(req.SeedType, req.Seed, req.PortScan); code != 0 {
		jsonError(w, msg, code)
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
	if code, msg := checkVulnScan(req.VulnScan, ts.Empty()); code != 0 {
		jsonError(w, msg, code)
		return
	}
	if code, msg := checkPortScan(req.PortScan, ts.Empty()); code != 0 {
		jsonError(w, msg, code)
		return
	}

	scan := model.Scan{
		ID:              uuid.New().String(),
		TenantID:        tenant.ID,
		Seed:            req.Seed,
		SeedType:        req.SeedType,
		PassiveExternal: req.PassiveExternal,
		VulnScan:        req.VulnScan,
		PortScan:        req.PortScan,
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

// checkVulnScan returns a non-zero status for an unknown profile, or for
// any profile when the tenant has no scope: a seed-only scope would let a
// tenant key aim active probes at any host.
func checkVulnScan(profile string, scopeEmpty bool) (int, string) {
	switch {
	case profile == "":
		return 0, ""
	case !model.VulnProfiles[profile]:
		return http.StatusBadRequest, "vuln_scan must be detect or kev"
	case scopeEmpty:
		return http.StatusForbidden, "vuln_scan requires a tenant scope"
	}
	return 0, ""
}

// Smallest Network seed prefixes: 1024 addresses, the most one nmap sweep
// covers inside its job timeout.
const (
	minNetworkBits4 = 22
	minNetworkBits6 = 118
)

// checkNetworkSeed requires a Network seed to be a canonical prefix of at
// most 1024 addresses, swept only by a port_scan scan.
func checkNetworkSeed(seedType, seed string, portScan bool) (int, string) {
	if seedType != "Network" {
		return 0, ""
	}
	p, err := netip.ParsePrefix(seed)
	if err != nil {
		return http.StatusBadRequest, "Network seed must be a CIDR prefix"
	}
	if p != p.Masked() {
		return http.StatusBadRequest, fmt.Sprintf("Network seed must be the network address: %s", p.Masked())
	}
	if (p.Addr().Is4() && p.Bits() < minNetworkBits4) || (p.Addr().Is6() && p.Bits() < minNetworkBits6) {
		return http.StatusBadRequest, fmt.Sprintf("Network seed is larger than /%d (IPv4) or /%d (IPv6)", minNetworkBits4, minNetworkBits6)
	}
	if !portScan {
		return http.StatusBadRequest, "Network seeds are swept by nmap and need port_scan"
	}
	return 0, ""
}

// checkPortScan refuses port_scan for a tenant without a scope, for the
// same reason as checkVulnScan.
func checkPortScan(portScan, scopeEmpty bool) (int, string) {
	if portScan && scopeEmpty {
		return http.StatusForbidden, "port_scan requires a tenant scope"
	}
	return 0, ""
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

func (h *scanHandlers) getCorrelations(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFromContext(r)
	scanID := chi.URLParam(r, "id")
	if _, err := h.graph.GetScan(r.Context(), scanID, tenant.ID); err != nil {
		jsonError(w, "scan not found", http.StatusNotFound)
		return
	}
	cs, err := correlation.Evaluate(r.Context(), h.graph, h.rules, tenant.ID, scanID)
	if err != nil {
		slog.Error("correlations failed", "scan", scanID, "err", err)
		jsonError(w, "failed to evaluate correlations", http.StatusInternalServerError)
		return
	}
	jsonOK(w, map[string]any{"scan_id": scanID, "correlations": cs}, http.StatusOK)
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
