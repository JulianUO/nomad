// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package structs

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
)

// Alert types. An alert is recorded by the leader when it sees one of these
// state transitions in the state store.
const (
	// AlertTypeAllocFailed is raised when an allocation's client status moves
	// to failed.
	AlertTypeAllocFailed = "alloc-failed"

	// AlertTypeNodeDown is raised when a node's status moves to down.
	AlertTypeNodeDown = "node-down"

	// AlertTypeJobDead is raised when a job becomes dead without having been
	// stopped by an operator. Batch jobs that finished successfully are not
	// reported.
	AlertTypeJobDead = "job-dead"

	// AlertTypeHoneytoken records a honey token event: a honey NOMAD_TOKEN
	// or VAULT_TOKEN was used, the attacker identified itself, or an
	// activity summary. They are reported by agents rather than seen in the
	// state store, and are only sent to webhooks that list this type.
	AlertTypeHoneytoken = "honeytoken"
)

// AlertTypes lists every alert type, in display order.
var AlertTypes = []string{AlertTypeAllocFailed, AlertTypeNodeDown, AlertTypeJobDead, AlertTypeHoneytoken}

// Alert severities.
const (
	AlertSeverityCritical = "critical"
	AlertSeverityWarning  = "warning"
)

// Webhook payload formats.
const (
	// AlertWebhookFormatJSON posts the alert as a JSON document. The document
	// carries a "text" field, so it also works with Slack-compatible
	// receivers that only read that field.
	AlertWebhookFormatJSON = "json"

	// AlertWebhookFormatSlack posts a Slack incoming webhook message.
	AlertWebhookFormatSlack = "slack"
)

const (
	// AlertHistoryLimit is the number of alerts kept in the state store. The
	// oldest ones are dropped when a new alert pushes the history over it.
	AlertHistoryLimit = 2000

	// AlertWebhookRedacted replaces secret values (header values and the
	// signing secret) in read responses. Sending it back on an update keeps
	// the stored value.
	AlertWebhookRedacted = "<redacted>"

	// maxAlertWebhooks bounds the number of webhook destinations.
	maxAlertWebhooks = 64
)

// Alert is a record of something going wrong in the cluster, kept for the
// alert history and delivered to the configured webhooks.
type Alert struct {
	ID       string
	Type     string
	Severity string
	Region   string

	// Namespace and JobID are set for allocation and job alerts.
	Namespace string
	JobID     string
	JobType   string
	TaskGroup string
	AllocID   string
	AllocName string

	// NodeID and NodeName are set for node alerts and, when known, for
	// allocation alerts.
	NodeID   string
	NodeName string

	// Message is a one line human readable description.
	Message string

	// Details holds extra context such as the failing task and its last
	// event, or the reason a node was marked down.
	Details map[string]string

	// Deliveries records the outcome of sending the alert to each matching
	// webhook. It is empty when no webhook matched.
	Deliveries []*AlertDelivery

	// CreateTime is the time the alert was raised, in Unix nanoseconds.
	CreateTime int64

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

// GetID implements the paginator idGetter interface.
func (a *Alert) GetID() string {
	if a == nil {
		return ""
	}
	return a.ID
}

// GetCreateIndex implements the paginator idAndCreateIndexGetter interface.
func (a *Alert) GetCreateIndex() uint64 {
	if a == nil {
		return 0
	}
	return a.CreateIndex
}

// GetNamespace implements the paginator namespaceGetter interface. Node
// alerts have no namespace.
func (a *Alert) GetNamespace() string {
	if a == nil {
		return ""
	}
	return a.Namespace
}

// Copy returns a deep copy of the alert.
func (a *Alert) Copy() *Alert {
	if a == nil {
		return nil
	}
	c := *a
	c.Details = maps.Clone(a.Details)
	if a.Deliveries != nil {
		c.Deliveries = make([]*AlertDelivery, len(a.Deliveries))
		for i, d := range a.Deliveries {
			dc := *d
			c.Deliveries[i] = &dc
		}
	}
	return &c
}

// AlertWebhook is a destination that alerts are posted to.
type AlertWebhook struct {
	ID   string
	Name string
	URL  string

	// Format is the payload format, json (default) or slack.
	Format string

	// Headers are added to every request, for example an Authorization
	// header for the receiving paging system.
	Headers map[string]string

	// Secret, when set, signs the request body with HMAC-SHA256. The hex
	// digest is sent in the X-Nomad-Signature header.
	Secret string

	// Types limits the webhook to these alert types. Empty means all except
	// honeytoken, which must be listed explicitly.
	Types []string

	// Namespaces limits job and allocation alerts to these namespaces. Empty
	// means all. Node alerts are not filtered by namespace.
	Namespaces []string

	Enabled bool

	CreateIndex uint64
	ModifyIndex uint64
}

var validAlertWebhookName = regexp.MustCompile(`^[a-zA-Z0-9-_.]{1,128}$`)

// Canonicalize sets defaults.
func (w *AlertWebhook) Canonicalize() {
	if w.Format == "" {
		w.Format = AlertWebhookFormatJSON
	}
	if w.Headers == nil {
		w.Headers = map[string]string{}
	}
}

// Validate checks the webhook definition.
func (w *AlertWebhook) Validate() error {
	var errs []error
	if !validAlertWebhookName.MatchString(w.Name) {
		errs = append(errs, fmt.Errorf("invalid name %q, must match %s", w.Name, validAlertWebhookName))
	}
	u, err := url.Parse(w.URL)
	switch {
	case w.URL == "":
		errs = append(errs, errors.New("missing URL"))
	case err != nil:
		errs = append(errs, fmt.Errorf("invalid URL: %w", err))
	case u.Scheme != "http" && u.Scheme != "https":
		errs = append(errs, fmt.Errorf("URL scheme must be http or https, got %q", u.Scheme))
	case u.Host == "":
		errs = append(errs, errors.New("URL has no host"))
	}
	switch w.Format {
	case "", AlertWebhookFormatJSON, AlertWebhookFormatSlack:
	default:
		errs = append(errs, fmt.Errorf("invalid format %q, must be %q or %q",
			w.Format, AlertWebhookFormatJSON, AlertWebhookFormatSlack))
	}
	for _, t := range w.Types {
		if !slices.Contains(AlertTypes, t) {
			errs = append(errs, fmt.Errorf("invalid alert type %q, must be one of %v", t, AlertTypes))
		}
	}
	for k := range w.Headers {
		if k == "" {
			errs = append(errs, errors.New("header names must not be empty"))
		}
	}
	return errors.Join(errs...)
}

// Matches reports whether the alert should be sent to this webhook.
func (w *AlertWebhook) Matches(a *Alert) bool {
	if w == nil || a == nil || !w.Enabled {
		return false
	}
	if len(w.Types) == 0 {
		// Honey token events already go to the honeytoken notifiers, so
		// they are only sent to webhooks that ask for them.
		if a.Type == AlertTypeHoneytoken {
			return false
		}
	} else if !slices.Contains(w.Types, a.Type) {
		return false
	}
	if len(w.Namespaces) > 0 && a.Namespace != "" &&
		!slices.Contains(w.Namespaces, a.Namespace) && !slices.Contains(w.Namespaces, AllNamespacesSentinel) {
		return false
	}
	return true
}

// Copy returns a deep copy of the webhook.
func (w *AlertWebhook) Copy() *AlertWebhook {
	if w == nil {
		return nil
	}
	c := *w
	c.Headers = maps.Clone(w.Headers)
	c.Types = slices.Clone(w.Types)
	c.Namespaces = slices.Clone(w.Namespaces)
	return &c
}

// Redacted returns a copy without secret values, for read responses.
func (w *AlertWebhook) Redacted() *AlertWebhook {
	c := w.Copy()
	if c == nil {
		return nil
	}
	for k := range c.Headers {
		c.Headers[k] = AlertWebhookRedacted
	}
	if c.Secret != "" {
		c.Secret = AlertWebhookRedacted
	}
	return c
}

// MergeRedacted restores secret values that the caller sent back redacted,
// so that updating a webhook read from the API keeps its secrets.
func (w *AlertWebhook) MergeRedacted(existing *AlertWebhook) {
	if existing == nil {
		return
	}
	for k, v := range w.Headers {
		if v == AlertWebhookRedacted {
			if old, ok := existing.Headers[k]; ok {
				w.Headers[k] = old
			} else {
				delete(w.Headers, k)
			}
		}
	}
	if w.Secret == AlertWebhookRedacted {
		w.Secret = existing.Secret
	}
}

// AlertListRequest lists the alert history, newest first unless Reverse is
// set.
type AlertListRequest struct {
	// Type limits the list to one alert type.
	Type string
	QueryOptions
}

// AlertListResponse is the reply to AlertListRequest.
type AlertListResponse struct {
	Alerts []*Alert
	QueryMeta
}

// AlertSpecificRequest reads one alert.
type AlertSpecificRequest struct {
	AlertID string
	QueryOptions
}

// SingleAlertResponse is the reply to AlertSpecificRequest.
type SingleAlertResponse struct {
	Alert *Alert
	QueryMeta
}

// AlertUpsertRequest is the Raft message that records alerts, or updates
// their delivery results. It is only sent by the leader.
type AlertUpsertRequest struct {
	Alerts []*Alert
	WriteRequest
}

// AlertRecordRequest records an alert reported by an agent, such as a honey
// token event. Only nodes and management tokens may send it.
type AlertRecordRequest struct {
	Alert *Alert
	WriteRequest
}

// AlertRecordResponse is the reply to AlertRecordRequest.
type AlertRecordResponse struct {
	AlertID string

	// Webhooks is the number of enabled webhooks that will send the alert.
	Webhooks int

	// Duplicate is true when the same honey token event had been recorded
	// by another server a moment ago, so nothing new was stored or sent.
	Duplicate bool
	WriteMeta
}

// AlertWebhookListRequest lists webhooks.
type AlertWebhookListRequest struct {
	QueryOptions
}

// AlertWebhookListResponse is the reply to AlertWebhookListRequest.
type AlertWebhookListResponse struct {
	Webhooks []*AlertWebhook
	QueryMeta
}

// AlertWebhookSpecificRequest reads one webhook.
type AlertWebhookSpecificRequest struct {
	WebhookID string
	QueryOptions
}

// SingleAlertWebhookResponse is the reply to AlertWebhookSpecificRequest.
type SingleAlertWebhookResponse struct {
	Webhook *AlertWebhook
	QueryMeta
}

// AlertWebhookUpsertRequest creates or updates webhooks.
type AlertWebhookUpsertRequest struct {
	Webhooks []*AlertWebhook
	WriteRequest
}

// AlertWebhookUpsertResponse is the reply to AlertWebhookUpsertRequest.
type AlertWebhookUpsertResponse struct {
	Webhooks []*AlertWebhook
	WriteMeta
}

// AlertWebhookDeleteRequest deletes webhooks by ID.
type AlertWebhookDeleteRequest struct {
	WebhookIDs []string
	WriteRequest
}

// AlertWebhookTestRequest sends a test alert to one webhook.
type AlertWebhookTestRequest struct {
	WebhookID string
	WriteRequest
}

// AlertWebhookTestResponse is the outcome of a test delivery.
type AlertWebhookTestResponse struct {
	Delivery *AlertDelivery
	WriteMeta
}

// ValidateAlertWebhookCount bounds the number of webhooks.
func ValidateAlertWebhookCount(n int) error {
	if n > maxAlertWebhooks {
		return fmt.Errorf("at most %d alert webhooks are allowed", maxAlertWebhooks)
	}
	return nil
}
