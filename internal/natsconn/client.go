package natsconn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

type Client struct {
	nc  *nats.Conn
	js  jetstream.JetStream
	log *slog.Logger
}

func New(url string, log *slog.Logger) (*Client, error) {
	nc, err := nats.Connect(url)
	if err != nil {
		return nil, fmt.Errorf("nats connect: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("nats jetstream: %w", err)
	}
	return &Client{nc: nc, js: js, log: log}, nil
}

func (c *Client) Close() {
	c.nc.Close()
}

// StreamMaxAge bounds how long an unconsumed job or result is kept.
const StreamMaxAge = 24 * time.Hour

// JobOptions bounds how a worker's jobs are redelivered.
type JobOptions struct {
	// AckWait is how long a job may run before JetStream redelivers it.
	AckWait time.Duration
	// MaxDeliver caps deliveries of one job, the first included.
	MaxDeliver int
}

// DefaultJobOptions suits jobs that finish well within a minute.
func DefaultJobOptions() JobOptions {
	return JobOptions{AckWait: time.Minute, MaxDeliver: 3}
}

func jobConsumerConfig(subject, name string, o JobOptions) jetstream.ConsumerConfig {
	d := DefaultJobOptions()
	if o.AckWait <= 0 {
		o.AckWait = d.AckWait
	}
	if o.MaxDeliver <= 0 {
		o.MaxDeliver = d.MaxDeliver
	}
	return jetstream.ConsumerConfig{
		Name:          name,
		Durable:       name,
		FilterSubject: subject,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       o.AckWait,
		MaxDeliver:    o.MaxDeliver,
	}
}

// SetupStreams creates or updates the JOBS and RESULTS streams.
func (c *Client) SetupStreams(ctx context.Context) error {
	_, err := c.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     StreamJobs,
		Subjects: []string{"jobs.>"},
		MaxAge:   StreamMaxAge,
	})
	if err != nil {
		return fmt.Errorf("create jobs stream: %w", err)
	}
	_, err = c.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     StreamResults,
		Subjects: []string{SubjectResults},
		MaxAge:   StreamMaxAge,
	})
	if err != nil {
		return fmt.Errorf("create results stream: %w", err)
	}
	return nil
}

// PublishJob serializes and publishes a JobMsg to the appropriate subject.
func (c *Client) PublishJob(ctx context.Context, subject string, job model.JobMsg) error {
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	// The job ID lets JetStream drop a republished duplicate.
	_, err = c.js.Publish(ctx, subject, data, jetstream.WithMsgID(job.JobID))
	return err
}

// SubscribeResults creates a durable pull consumer on the RESULTS stream and
// calls handler for each message. Runs until ctx is cancelled.
func (c *Client) SubscribeResults(ctx context.Context, consumerName string, handler func(model.ResultMsg)) error {
	cfg := jetstream.ConsumerConfig{Name: consumerName, Durable: consumerName, AckPolicy: jetstream.AckExplicitPolicy}
	return c.consume(ctx, StreamResults, cfg, nil, func(msg jetstream.Msg) {
		var result model.ResultMsg
		if err := json.Unmarshal(msg.Data(), &result); err != nil {
			c.log.Error("unmarshal result", "err", err)
			msg.Nak()
			return
		}
		handler(result)
		msg.Ack()
	})
}

// SubscribeJobs creates a durable pull consumer for a specific job subject.
// consumerName should be unique per worker type (e.g. "dns-workers").
func (c *Client) SubscribeJobs(ctx context.Context, subject, consumerName string, o JobOptions, handler func(model.JobMsg)) error {
	// One job at a time: a buffered job could outlive AckWait and be
	// redelivered to another worker while still queued here.
	return c.consume(ctx, StreamJobs, jobConsumerConfig(subject, consumerName, o), []jetstream.PullConsumeOpt{jetstream.PullMaxMessages(1)}, func(msg jetstream.Msg) {
		var job model.JobMsg
		if err := json.Unmarshal(msg.Data(), &job); err != nil {
			c.log.Error("unmarshal job", "err", err)
			msg.Nak()
			return
		}
		handler(job)
		msg.Ack()
	})
}

// consume runs cb for each message of a durable consumer until ctx ends.
// When the server loses the consumer or its stream, as when NATS restarts
// without its store, it recreates both; otherwise the pull waits forever
// and every scan needing this worker hangs. A setup failure on the first
// attempt is returned.
func (c *Client) consume(ctx context.Context, stream string, cfg jetstream.ConsumerConfig, opts []jetstream.PullConsumeOpt, cb jetstream.MessageHandler) error {
	for attempt := 0; ; attempt++ {
		lost, err := c.consumeOnce(ctx, stream, cfg, opts, cb)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil && attempt == 0:
			return err
		case err != nil:
			c.log.Error("recreate consumer", "stream", stream, "consumer", cfg.Name, "err", err)
		default:
			c.log.Warn("consumer lost", "stream", stream, "consumer", cfg.Name, "err", lost)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
		if err := c.SetupStreams(ctx); err != nil {
			c.log.Error("set up streams", "err", err)
		}
	}
}

// consumeOnce consumes until ctx ends (nil, nil) or the consumer is gone
// from the server (lost, nil).
func (c *Client) consumeOnce(ctx context.Context, stream string, cfg jetstream.ConsumerConfig, opts []jetstream.PullConsumeOpt, cb jetstream.MessageHandler) (lost, err error) {
	cons, err := c.js.CreateOrUpdateConsumer(ctx, stream, cfg)
	if err != nil {
		return nil, fmt.Errorf("create consumer %s on %s: %w", cfg.Name, stream, err)
	}
	// Updating an ephemeral consumer to durable keeps its 5 s inactivity
	// threshold, so the server would still delete it; replace it instead.
	if cons.CachedInfo().Config.InactiveThreshold > 0 {
		c.log.Warn("replace ephemeral consumer", "stream", stream, "consumer", cfg.Name)
		if err := c.js.DeleteConsumer(ctx, stream, cfg.Name); err != nil && !errors.Is(err, jetstream.ErrConsumerNotFound) {
			return nil, fmt.Errorf("delete ephemeral consumer %s on %s: %w", cfg.Name, stream, err)
		}
		if cons, err = c.js.CreateOrUpdateConsumer(ctx, stream, cfg); err != nil {
			return nil, fmt.Errorf("create consumer %s on %s: %w", cfg.Name, stream, err)
		}
	}
	lostc := make(chan error, 1)
	opts = append(opts[:len(opts):len(opts)], jetstream.ConsumeErrHandler(func(_ jetstream.ConsumeContext, cerr error) {
		_, infoErr := c.js.Consumer(ctx, stream, cfg.Name)
		if errors.Is(infoErr, jetstream.ErrConsumerNotFound) || errors.Is(infoErr, jetstream.ErrStreamNotFound) {
			select {
			case lostc <- cerr:
			default:
			}
		}
	}))
	cc, err := cons.Consume(cb, opts...)
	if err != nil {
		return nil, fmt.Errorf("consume %s on %s: %w", cfg.Name, stream, err)
	}
	defer cc.Stop()
	select {
	case <-ctx.Done():
		return nil, nil
	case l := <-lostc:
		return l, nil
	}
}

// PublishResult serializes and publishes a ResultMsg to the results subject.
func (c *Client) PublishResult(ctx context.Context, result model.ResultMsg) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	// One result per job part: a redelivered job's second answer is dropped.
	id := fmt.Sprintf("result:%s:%d", result.JobID, result.Part)
	_, err = c.js.Publish(ctx, SubjectResults, data, jetstream.WithMsgID(id))
	return err
}
