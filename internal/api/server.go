package api

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/DevelopSolutionsLLC/mycelium/internal/correlation"
	"github.com/DevelopSolutionsLLC/mycelium/internal/engine"
	"github.com/DevelopSolutionsLLC/mycelium/internal/graph"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

type Server struct {
	router   *chi.Mux
	graph    *graph.Client
	engine   *engine.Engine
	adminKey string
	rules    []correlation.Rule
}

// NewServer fails only if the embedded correlation rules do not load.
func NewServer(g *graph.Client, eng *engine.Engine, adminKey string) (*Server, error) {
	rules, err := correlation.Default()
	if err != nil {
		return nil, fmt.Errorf("load correlation rules: %w", err)
	}
	s := &Server{graph: g, engine: eng, adminKey: adminKey, rules: rules}
	s.router = s.buildRouter()
	return s, nil
}

func (s *Server) Handler() http.Handler {
	return s.router
}

func (s *Server) buildRouter() *chi.Mux {
	r := chi.NewRouter()
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.RequestID)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{"GET", "POST", "DELETE", "OPTIONS"},
		AllowedHeaders: []string{"Authorization", "Content-Type"},
	}))

	r.Get("/api/health", func(w http.ResponseWriter, r *http.Request) {
		jsonOK(w, map[string]string{"status": "ok"}, http.StatusOK)
	})

	// Admin routes — protected by static admin key
	r.Group(func(r chi.Router) {
		r.Use(AdminAuth(s.adminKey))
		th := &tenantHandlers{graph: s.graph}
		r.Post("/api/tenants", th.create)
		r.Post("/api/tenants/keys", th.createKey)
		r.Post("/api/tenants/scope", th.setScope)
	})

	// Tenant routes — protected by API key auth
	r.Group(func(r chi.Router) {
		r.Use(TenantAuth(s.graph))
		sh := &scanHandlers{graph: s.graph, engine: s.engine, rules: s.rules}
		r.Post("/api/scans", sh.create)
		r.Get("/api/scans", sh.list)
		r.Get("/api/scans/{id}", sh.get)
		r.Get("/api/scans/{id}/graph", sh.getGraph)
		r.Get("/api/scans/{id}/correlations", sh.getCorrelations)
	})

	// SPA fallback — serve index.html for all non-API routes
	r.Get("/*", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "web/static/index.html")
	}))

	return r
}

func jsonOK(w http.ResponseWriter, v any, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

func jsonError(w http.ResponseWriter, msg string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":%q}`, msg)
}
