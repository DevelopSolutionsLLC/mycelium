package base

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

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

// AckWaiter is implemented by workers whose jobs can run longer than
// natsconn.DefaultJobOptions allows before JetStream redelivers them.
type AckWaiter interface {
	AckWait() time.Duration
}

// MaxDeliverer is implemented by workers whose jobs must not be retried as
// often as natsconn.DefaultJobOptions allows.
type MaxDeliverer interface {
	MaxDeliver() int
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

	opts := natsconn.DefaultJobOptions()
	if aw, ok := w.(AckWaiter); ok {
		opts.AckWait = aw.AckWait()
	}
	if md, ok := w.(MaxDeliverer); ok {
		opts.MaxDeliver = md.MaxDeliver()
	}
	return client.SubscribeJobs(ctx, w.Subject(), consumerName, opts, func(job model.JobMsg) {
		findings, err := w.Process(ctx, job)
		if err != nil {
			log.Warn("job failed", "worker", w.Name(), "node", job.Node.Value, "err", err)
		}
		for _, r := range results(job, w.Name(), findings, err) {
			if pubErr := client.PublishResult(ctx, r); pubErr != nil {
				log.Error("publish result", "worker", w.Name(), "part", r.Part, "err", pubErr)
				// Without a final result the scan waits for the idle watchdog.
				r.Findings, r.More, r.Error = nil, false, "publish result: "+pubErr.Error()
				if err := client.PublishResult(ctx, r); err != nil {
					log.Error("publish error result", "worker", w.Name(), "err", err)
				}
				return
			}
		}
	})
}

// MaxResultBytes bounds the findings JSON in one result, well under NATS's
// default 1 MB message limit.
const MaxResultBytes = 256 << 10

// results splits a job's findings into parts of at most MaxResultBytes
// (a single larger finding goes alone). There is always at least one part,
// and the last carries the error, if any.
func results(job model.JobMsg, worker string, findings []model.Finding, procErr error) []model.ResultMsg {
	var parts [][]model.Finding
	var cur []model.Finding
	size := 0
	for _, f := range findings {
		b, _ := json.Marshal(f)
		if len(cur) > 0 && size+len(b) > MaxResultBytes {
			parts, cur, size = append(parts, cur), nil, 0
		}
		cur = append(cur, f)
		size += len(b)
	}
	parts = append(parts, cur)
	out := make([]model.ResultMsg, len(parts))
	for i, p := range parts {
		out[i] = model.ResultMsg{
			JobID: job.JobID, ScanID: job.ScanID, TenantID: job.TenantID, Worker: worker,
			Findings: p, Part: i, More: i < len(parts)-1,
		}
	}
	if procErr != nil {
		out[len(out)-1].Error = procErr.Error()
	}
	return out
}
