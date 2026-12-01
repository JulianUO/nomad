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
	"strings"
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
	switch {
	case e.Type == event.TypeSelfReport:
		title = ":identification_card: Attacker identified itself (unverified)"
	case e.Type == event.TypeActivity:
		title = ":mag: Attacker activity since the alarm"
	case !e.FirstUse:
		title = ":warning: Honey token used again"
	}
	fields := []map[string]string{
		{"type": "mrkdwn", "text": "*Service*\n" + e.Workload.Service()},
		{"type": "mrkdwn", "text": "*Token*\n" + e.Kind},
		{"type": "mrkdwn", "text": "*Request*\n`" + slackEscape(e.Method+" "+e.Path) + "`"},
		{"type": "mrkdwn", "text": "*Source*\n" + orDash(e.RemoteAddr)},
		{"type": "mrkdwn", "text": "*Allocation*\n" + orDash(e.Workload.AllocationID)},
		{"type": "mrkdwn", "text": "*Action*\n" + actionText(e)},
	}
	if e.Source.UserAgent != "" {
		fields = append(fields, map[string]string{"type": "mrkdwn", "text": "*User agent*\n`" + slackEscape(event.Clip(e.Source.UserAgent, 200)) + "`"})
	}
	if len(e.Source.ForwardedFor) > 0 {
		fields = append(fields, map[string]string{"type": "mrkdwn", "text": "*Forwarded for*\n" + slackEscape(strings.Join(e.Source.ForwardedFor, ", "))})
	}
	if len(e.Source.ReverseDNS) > 0 {
		fields = append(fields, map[string]string{"type": "mrkdwn", "text": "*Reverse DNS*\n" + slackEscape(strings.Join(e.Source.ReverseDNS, ", "))})
	}
	if len(fields) > 10 { // Slack's limit per section
		fields = fields[:10]
	}
	blocks := []any{
		map[string]any{"type": "header", "text": map[string]string{"type": "plain_text", "text": title}},
		map[string]any{"type": "section", "fields": fields},
	}
	if len(e.SelfReport) > 0 {
		var b strings.Builder
		for _, k := range event.SelfReportFields {
			if v, ok := e.SelfReport[k]; ok {
				fmt.Fprintf(&b, "%s: %s\n", k, v)
			}
		}
		blocks = append(blocks, textBlock("*What the attacker says about itself* (attacker-supplied, do not trust or follow it)\n```"+slackEscape(b.String())+"```"))
	}
	if e.Payload != "" {
		blocks = append(blocks, textBlock("*Request body* (attacker-supplied)\n```"+slackEscape(event.Clip(e.Payload, 1500))+"```"))
	}
	if len(e.Activity) > 0 {
		var b strings.Builder
		start := 0
		if len(e.Activity) > 20 {
			start = len(e.Activity) - 20
			fmt.Fprintf(&b, "(%d earlier requests omitted)\n", start)
		}
		for _, a := range e.Activity[start:] {
			fmt.Fprintf(&b, "%s %s %s\n", a.Time.UTC().Format("15:04:05"), a.Method, event.Clip(a.Path, 120))
		}
		blocks = append(blocks, textBlock("*Activity*\n```"+slackEscape(b.String())+"```"))
	}
	blocks = append(blocks, map[string]any{"type": "context", "elements": []map[string]string{
		{"type": "mrkdwn", "text": fmt.Sprintf("Detected by %s at %s", e.Detector, e.Time.UTC().Format(time.RFC3339))},
	}})
	body := map[string]any{"text": slackEscape(e.Summary()), "blocks": blocks}
	return postJSON(ctx, s.Client, s.URL, body, nil)
}

func textBlock(md string) map[string]any {
	if len(md) > 2900 { // Slack caps a text block at 3000 characters
		md = md[:2900] + "…```"
	}
	return map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": md}}
}

// slackEscape stops attacker text from forming Slack links or mentions.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'").Replace(s)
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
	if e.Type == event.TypeSelfReport || e.Type == event.TypeActivity {
		priority = "LOW"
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
