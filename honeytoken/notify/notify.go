// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package notify sends honey token alerts to Slack, xMatters and generic webhooks.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/hashicorp/nomad/honeytoken/event"
)

// Config holds every notifier destination. Empty fields are skipped.
type Config struct {
	SlackWebhookURL string `json:"slack_webhook_url,omitempty"`

	// XMattersURL is the URL of an xMatters inbound integration
	// (Flow Designer HTTP trigger). Basic auth or an API key header is optional.
	XMattersURL      string `json:"xmatters_url,omitempty"`
	XMattersUser     string `json:"xmatters_user,omitempty"`
	XMattersPassword string `json:"xmatters_password,omitempty"`

	WebhookURL    string `json:"webhook_url,omitempty"`
	WebhookSecret string `json:"webhook_secret,omitempty"` // HMAC-SHA256 key for X-Honeytoken-Signature
}

// Notifier delivers one event.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, e event.Event) error
}

// FromConfig builds the notifiers that have a destination set.
func FromConfig(c Config) []Notifier {
	client := &http.Client{Timeout: 10 * time.Second}
	var ns []Notifier
	if c.SlackWebhookURL != "" {
		ns = append(ns, &Slack{URL: c.SlackWebhookURL, Client: client})
	}
	if c.XMattersURL != "" {
		ns = append(ns, &XMatters{URL: c.XMattersURL, User: c.XMattersUser, Password: c.XMattersPassword, Client: client})
	}
	if c.WebhookURL != "" {
		ns = append(ns, &Webhook{URL: c.WebhookURL, Secret: c.WebhookSecret, Client: client})
	}
	return ns
}

// All sends the event to every notifier and joins the errors.
func All(ctx context.Context, ns []Notifier, e event.Event) error {
	var errs []error
	for _, n := range ns {
		if err := n.Notify(ctx, e); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// Slack posts to an incoming webhook.
type Slack struct {
	URL    string
	Client *http.Client
}

func (s *Slack) Name() string { return "slack" }

func (s *Slack) Notify(ctx context.Context, e event.Event) error {
	title := ":rotating_light: Honey token triggered"
	if !e.FirstUse {
		title = ":warning: Honey token used again"
	}
	fields := []map[string]string{
		{"type": "mrkdwn", "text": "*Service*\n" + e.Workload.Service()},
		{"type": "mrkdwn", "text": "*Token*\n" + e.Kind},
		{"type": "mrkdwn", "text": "*Request*\n`" + e.Method + " " + e.Path + "`"},
		{"type": "mrkdwn", "text": "*Source*\n" + orDash(e.RemoteAddr)},
		{"type": "mrkdwn", "text": "*Allocation*\n" + orDash(e.Workload.AllocationID)},
		{"type": "mrkdwn", "text": "*Action*\n" + actionText(e)},
	}
	body := map[string]any{
		"text": e.Summary(),
		"blocks": []any{
			map[string]any{"type": "header", "text": map[string]string{"type": "plain_text", "text": title}},
			map[string]any{"type": "section", "fields": fields},
			map[string]any{"type": "context", "elements": []map[string]string{
				{"type": "mrkdwn", "text": fmt.Sprintf("Detected by %s at %s", e.Detector, e.Time.UTC().Format(time.RFC3339))},
			}},
		},
	}
	return postJSON(ctx, s.Client, s.URL, body, nil)
}

// XMatters posts to an inbound integration URL.
type XMatters struct {
	URL, User, Password string
	Client              *http.Client
}

func (x *XMatters) Name() string { return "xmatters" }

func (x *XMatters) Notify(ctx context.Context, e event.Event) error {
	priority := "HIGH"
	if !e.FirstUse {
		priority = "MEDIUM"
	}
	body := map[string]any{
		"priority":   priority,
		"summary":    e.Summary(),
		"service":    e.Workload.Service(),
		"token_kind": e.Kind,
		"action":     actionText(e),
		"event":      e,
	}
	return postJSON(ctx, x.Client, x.URL, body, func(r *http.Request) {
		if x.User != "" {
			r.SetBasicAuth(x.User, x.Password)
		}
	})
}

// Webhook posts the raw event, optionally signed.
type Webhook struct {
	URL, Secret string
	Client      *http.Client
}

func (w *Webhook) Name() string { return "webhook" }

func (w *Webhook) Notify(ctx context.Context, e event.Event) error {
	return postJSON(ctx, w.Client, w.URL, e, func(r *http.Request) {
		if w.Secret != "" {
			b, _ := r.GetBody()
			raw, _ := io.ReadAll(b)
			m := hmac.New(sha256.New, []byte(w.Secret))
			m.Write(raw)
			r.Header.Set("X-Honeytoken-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
		}
	})
}

func postJSON(ctx context.Context, c *http.Client, url string, body any, mod func(*http.Request)) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if mod != nil {
		mod(req)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("status %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	}
	return nil
}

func actionText(e event.Event) string {
	if e.Action == "" {
		return "alert only"
	}
	if e.ActionErr != "" {
		return e.Action + " (failed: " + e.ActionErr + ")"
	}
	return e.Action
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
