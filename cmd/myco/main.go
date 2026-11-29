// Command myco runs the Mycelium API server and graph engine.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/api"
	"github.com/DevelopSolutionsLLC/mycelium/internal/config"
	"github.com/DevelopSolutionsLLC/mycelium/internal/engine"
	"github.com/DevelopSolutionsLLC/mycelium/internal/graph"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
)

// placeholderAdminKey is config.example.yaml's value; serving with it would
// let anyone who reads the example create tenants.
const placeholderAdminKey = "change-this-before-deploying"

func main() {
	cfgPath := flag.String("config", "config.yaml", "path to the YAML config")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(*cfgPath, log); err != nil {
		log.Error("myco stopped", "err", err)
		os.Exit(1)
	}
}

func run(cfgPath string, log *slog.Logger) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	// Docker Compose names the broker by service; the file may say localhost.
	if v := os.Getenv("NATS_URL"); v != "" {
		cfg.NATS.URL = v
	}
	if cfg.API.AdminKey == "" || cfg.API.AdminKey == placeholderAdminKey {
		return errors.New("config: api.admin_key is unset or the example value; generate one with openssl rand -base64 32")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	g, err := graph.New(cfg.Neo4j.URI, cfg.Neo4j.Username, cfg.Neo4j.Password, cfg.Neo4j.Database, log)
	if err != nil {
		return fmt.Errorf("connect neo4j %s: %w", cfg.Neo4j.URI, err)
	}
	defer g.Close(context.Background())
	if err := g.Bootstrap(ctx); err != nil {
		return fmt.Errorf("bootstrap neo4j schema: %w", err)
	}

	n, err := natsconn.New(cfg.NATS.URL, log)
	if err != nil {
		return fmt.Errorf("connect nats %s: %w", cfg.NATS.URL, err)
	}
	defer n.Close()
	if err := n.SetupStreams(ctx); err != nil {
		return fmt.Errorf("set up nats streams: %w", err)
	}

	eng := engine.New(g, n, log)
	apiSrv, err := api.NewServer(g, eng, cfg.API.AdminKey)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.API.Port),
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 2)
	// Start consumes results until ctx ends, so it runs beside the server.
	go func() {
		if err := eng.Start(ctx); err != nil {
			errc <- fmt.Errorf("engine: %w", err)
			return
		}
		errc <- http.ErrServerClosed
	}()
	go func() {
		log.Info("api listening", "addr", srv.Addr)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve api: %w", err)
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		log.Info("shutting down")
		return srv.Shutdown(shutdownCtx)
	}
}
