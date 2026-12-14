// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: MPL-2.0

package api

import (
	"errors"
	"net/url"
)

// Alert types.
const (
	AlertTypeAllocFailed = "alloc-failed"
	AlertTypeNodeDown    = "node-down"
	AlertTypeJobDead     = "job-dead"
	AlertTypeHoneytoken  = "honeytoken"
)

// Webhook payload formats.
const (
	AlertWebhookFormatJSON  = "json"
	AlertWebhookFormatSlack = "slack"
)

// Alerts is used to access the alert history and its webhooks.
type Alerts struct {
	client *Client
}

// Alerts returns a handle on the alerts endpoints.
func (c *Client) Alerts() *Alerts {
	return &Alerts{client: c}
}

// Alert is a record of an allocation failure, a node going down or a job
// dying, as kept in the alert history.
type Alert struct {
	ID          string
	Type        string
	Severity    string
	Region      string
	Namespace   string
	JobID       string
	JobType     string
	TaskGroup   string
	AllocID     string
	AllocName   string
	NodeID      string
	NodeName    string
	Message     string
	Details     map[string]string
	Deliveries  []*AlertDelivery
	CreateTime  int64
	CreateIndex uint64
	ModifyIndex uint64
}

// AlertDelivery is the outcome of sending one alert to one webhook.
type AlertDelivery struct {
	WebhookID   string
	WebhookName string
	Success     bool
	StatusCode  int
	Error       string
	Attempts    int
	Time        int64
}

// AlertWebhook is a destination that alerts are posted to. Header values and
// the secret come back as "<redacted>"; sending them back unchanged keeps the
// stored values.
type AlertWebhook struct {
	ID          string
	Name        string
	URL         string
	Format      string
	Headers     map[string]string
	Secret      string
	Types       []string
	Namespaces  []string
	Enabled     bool
	CreateIndex uint64
	ModifyIndex uint64
}

// List returns the alert history, newest first. Set q.Params["type"] to
// filter by alert type and q.Reverse for oldest first.
func (a *Alerts) List(q *QueryOptions) ([]*Alert, *QueryMeta, error) {
	var resp []*Alert
	qm, err := a.client.query("/v1/alerts", &resp, q)
	if err != nil {
		return nil, nil, err
	}
	return resp, qm, nil
}

// PrefixList returns alerts whose ID starts with prefix.
func (a *Alerts) PrefixList(prefix string, q *QueryOptions) ([]*Alert, *QueryMeta, error) {
	if q == nil {
		q = &QueryOptions{}
	}
	q.Prefix = prefix
	return a.List(q)
}

// Info returns one alert.
func (a *Alerts) Info(id string, q *QueryOptions) (*Alert, *QueryMeta, error) {
	if id == "" {
		return nil, nil, errors.New("missing alert ID")
	}
	var resp Alert
	qm, err := a.client.query("/v1/alert/"+url.PathEscape(id), &resp, q)
	if err != nil {
		return nil, nil, err
	}
	return &resp, qm, nil
}

// Webhooks lists the webhook destinations.
func (a *Alerts) Webhooks(q *QueryOptions) ([]*AlertWebhook, *QueryMeta, error) {
	var resp []*AlertWebhook
	qm, err := a.client.query("/v1/alerts/webhooks", &resp, q)
	if err != nil {
		return nil, nil, err
	}
	return resp, qm, nil
}

// Webhook returns one webhook by ID or name.
func (a *Alerts) Webhook(idOrName string, q *QueryOptions) (*AlertWebhook, *QueryMeta, error) {
	if idOrName == "" {
		return nil, nil, errors.New("missing webhook ID")
	}
	var resp AlertWebhook
	qm, err := a.client.query("/v1/alerts/webhook/"+url.PathEscape(idOrName), &resp, q)
	if err != nil {
		return nil, nil, err
	}
	return &resp, qm, nil
}

// UpsertWebhook creates a webhook (no ID, or an unknown name) or updates it.
func (a *Alerts) UpsertWebhook(hook *AlertWebhook, w *WriteOptions) (*AlertWebhook, *WriteMeta, error) {
	if hook == nil {
		return nil, nil, errors.New("missing webhook")
	}
	var resp AlertWebhook
	path := "/v1/alerts/webhooks"
	if hook.ID != "" {
		path = "/v1/alerts/webhook/" + url.PathEscape(hook.ID)
	}
	wm, err := a.client.put(path, hook, &resp, w)
	if err != nil {
		return nil, nil, err
	}
	return &resp, wm, nil
}

// DeleteWebhook deletes a webhook by ID or name.
func (a *Alerts) DeleteWebhook(idOrName string, w *WriteOptions) (*WriteMeta, error) {
	if idOrName == "" {
		return nil, errors.New("missing webhook ID")
	}
	return a.client.delete("/v1/alerts/webhook/"+url.PathEscape(idOrName), nil, nil, w)
}

// TestWebhook sends a test alert to a webhook and returns the result.
func (a *Alerts) TestWebhook(idOrName string, w *WriteOptions) (*AlertDelivery, *WriteMeta, error) {
	if idOrName == "" {
		return nil, nil, errors.New("missing webhook ID")
	}
	var resp AlertDelivery
	wm, err := a.client.put("/v1/alerts/webhook/"+url.PathEscape(idOrName)+"/test", nil, &resp, w)
	if err != nil {
		return nil, nil, err
	}
	return &resp, wm, nil
}
