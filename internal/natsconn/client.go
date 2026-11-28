package natsconn

import (
	"context"
	"encoding/json"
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
	consumer, err := c.js.CreateOrUpdateConsumer(ctx, StreamResults, jetstream.ConsumerConfig{
		Name:      consumerName,
		AckPolicy: jetstream.AckExplicitPolicy,
	})
	if err != nil {
		return fmt.Errorf("create results consumer: %w", err)
	}
	cc, err := consumer.Consume(func(msg jetstream.Msg) {
		var result model.ResultMsg
		if err := json.Unmarshal(msg.Data(), &result); err != nil {
			c.log.Error("unmarshal result", "err", err)
			msg.Nak()
			return
		}
		handler(result)
		msg.Ack()
	})
	if err != nil {
		return fmt.Errorf("consume results: %w", err)
	}
	<-ctx.Done()
	cc.Stop()
	return nil
}

// SubscribeJobs creates a durable pull consumer for a specific job subject.
// consumerName should be unique per worker type (e.g. "dns-workers").
func (c *Client) SubscribeJobs(ctx context.Context, subject, consumerName string, o JobOptions, handler func(model.JobMsg)) error {
	consumer, err := c.js.CreateOrUpdateConsumer(ctx, StreamJobs, jobConsumerConfig(subject, consumerName, o))
	if err != nil {
		return fmt.Errorf("create job consumer %s: %w", consumerName, err)
	}
	cc, err := consumer.Consume(func(msg jetstream.Msg) {
		var job model.JobMsg
		if err := json.Unmarshal(msg.Data(), &job); err != nil {
			c.log.Error("unmarshal job", "err", err)
			msg.Nak()
			return
		}
		handler(job)
		msg.Ack()
	})
	if err != nil {
		return fmt.Errorf("consume jobs: %w", err)
	}
	<-ctx.Done()
	cc.Stop()
	return nil
}

// PublishResult serializes and publishes a ResultMsg to the results subject.
func (c *Client) PublishResult(ctx context.Context, result model.ResultMsg) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	// One result per job: a redelivered job's second answer is dropped.
	_, err = c.js.Publish(ctx, SubjectResults, data, jetstream.WithMsgID("result:"+result.JobID))
	return err
}
