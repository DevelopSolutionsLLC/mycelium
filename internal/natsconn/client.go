package natsconn

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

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

// SetupStreams creates the JOBS and RESULTS streams if they don't exist.
func (c *Client) SetupStreams(ctx context.Context) error {
	_, err := c.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     StreamJobs,
		Subjects: []string{"jobs.>"},
	})
	if err != nil {
		return fmt.Errorf("create jobs stream: %w", err)
	}
	_, err = c.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     StreamResults,
		Subjects: []string{SubjectResults},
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
	_, err = c.js.Publish(ctx, subject, data)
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
func (c *Client) SubscribeJobs(ctx context.Context, subject, consumerName string, handler func(model.JobMsg)) error {
	consumer, err := c.js.CreateOrUpdateConsumer(ctx, StreamJobs, jetstream.ConsumerConfig{
		Name:          consumerName,
		FilterSubject: subject,
		AckPolicy:     jetstream.AckExplicitPolicy,
	})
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
	_, err = c.js.Publish(ctx, SubjectResults, data)
	return err
}
