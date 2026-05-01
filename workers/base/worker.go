package base

import (
	"context"
	"log/slog"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
)

// Worker is the interface every tool worker must implement.
type Worker interface {
	// Name returns the worker identifier (e.g. "dns").
	Name() string
	// Subject returns the NATS subject this worker subscribes to (e.g. "jobs.dns").
	Subject() string
	// Process handles a single job and returns findings.
	Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error)
}

// Run connects to NATS, subscribes to the worker's subject, and calls Process
// for each job. Blocks until ctx is cancelled.
func Run(ctx context.Context, natsURL string, w Worker, log *slog.Logger) error {
	client, err := natsconn.New(natsURL, log)
	if err != nil {
		return err
	}
	defer client.Close()

	if err := client.SetupStreams(ctx); err != nil {
		return err
	}

	consumerName := w.Name() + "-workers"
	log.Info("worker ready", "name", w.Name(), "subject", w.Subject())

	return client.SubscribeJobs(ctx, w.Subject(), consumerName, func(job model.JobMsg) {
		findings, err := w.Process(ctx, job)
		result := model.ResultMsg{
			JobID:    job.JobID,
			ScanID:   job.ScanID,
			TenantID: job.TenantID,
			Worker:   w.Name(),
			Findings: findings,
		}
		if err != nil {
			result.Error = err.Error()
			log.Warn("job failed", "worker", w.Name(), "node", job.Node.Value, "err", err)
		}
		if pubErr := client.PublishResult(ctx, result); pubErr != nil {
			log.Error("publish result", "worker", w.Name(), "err", pubErr)
		}
	})
}
