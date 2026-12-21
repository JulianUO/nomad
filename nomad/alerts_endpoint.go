// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package nomad

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/hashicorp/go-memdb"
	metrics "github.com/hashicorp/go-metrics"
	"github.com/hashicorp/nomad/acl"
	"github.com/hashicorp/nomad/helper/uuid"
	"github.com/hashicorp/nomad/nomad/state"
	"github.com/hashicorp/nomad/nomad/state/paginator"
	"github.com/hashicorp/nomad/nomad/structs"
)

// Alerts is the endpoint for the alert history and its webhook destinations.
//
// Reading alerts needs read-job on the alert's namespace for job and
// allocation alerts, and node:read for node alerts. Webhooks need
// a management token, to read and to change: their URLs and headers
// carry credentials, and they decide where honey token alarms go.
type Alerts struct {
	srv *Server
	ctx *RPCContext
}

func NewAlertsEndpoint(srv *Server, ctx *RPCContext) *Alerts {
	return &Alerts{srv: srv, ctx: ctx}
}

// alertSelector returns whether the token may see an alert.
func alertSelector(aclObj *acl.ACL) func(*structs.Alert) bool {
	return func(a *structs.Alert) bool {
		if aclObj.IsManagement() {
			return true
		}
		if a.Type == structs.AlertTypeNodeDown {
			return aclObj.AllowNodeRead()
		}
		return aclObj.AllowNsOp(a.Namespace, acl.NamespaceCapabilityReadJob)
	}
}

// List returns the alert history, newest first unless Reverse is set.
func (a *Alerts) List(args *structs.AlertListRequest, reply *structs.AlertListResponse) error {
	authErr := a.srv.Authenticate(a.ctx, args)
	if done, err := a.srv.forward("Alerts.List", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricList, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "alerts", "list"}, time.Now())

	aclObj, err := a.srv.ResolveACL(args)
	if err != nil {
		return err
	}
	allowed := alertSelector(aclObj)
	namespace := args.RequestNamespace()

	// The history is newest first by default; Reverse flips it.
	newestFirst := !args.Reverse
	qo := args.QueryOptions
	qo.Reverse = newestFirst
	sortOpt := state.SortDefault
	if newestFirst {
		sortOpt = state.SortReverse
	}

	opts := blockingOptions{
		queryOpts: &args.QueryOptions,
		queryMeta: &reply.QueryMeta,
		run: func(ws memdb.WatchSet, store *state.StateStore) error {
			var iter memdb.ResultIterator
			var err error
			var tokenizer paginator.Tokenizer[*structs.Alert]
			if prefix := args.Prefix; prefix != "" {
				iter, err = store.AlertsByIDPrefix(ws, prefix)
				tokenizer = paginator.IDTokenizer[*structs.Alert](args.NextToken)
				qo.Reverse = false
			} else {
				iter, err = store.Alerts(ws, sortOpt)
				tokenizer = paginator.CreateIndexAndIDTokenizer[*structs.Alert](args.NextToken)
			}
			if err != nil {
				return err
			}

			selector := func(alert *structs.Alert) bool {
				if args.Type != "" && alert.Type != args.Type {
					return false
				}
				// A namespace other than the wildcard limits job and
				// allocation alerts to it; node alerts are always listed.
				if namespace != structs.AllNamespacesSentinel && alert.Namespace != "" &&
					alert.Namespace != namespace {
					return false
				}
				return allowed(alert)
			}

			pager, err := paginator.NewPaginator(iter, qo, selector, tokenizer,
				func(alert *structs.Alert) (*structs.Alert, error) { return alert, nil })
			if err != nil {
				return structs.NewErrRPCCodedf(http.StatusBadRequest, "failed to create result paginator: %v", err)
			}
			alerts, nextToken, err := pager.Page()
			if err != nil {
				return structs.NewErrRPCCodedf(http.StatusBadRequest, "failed to read result page: %v", err)
			}

			reply.Alerts = alerts
			reply.QueryMeta.NextToken = nextToken
			index, err := store.Index(state.TableAlerts)
			if err != nil {
				return err
			}
			reply.Index = max(1, index)
			a.srv.setQueryMeta(&reply.QueryMeta)
			return nil
		},
	}
	return a.srv.blockingRPC(&opts)
}

// GetAlert returns one alert, or nil if it does not exist.
func (a *Alerts) GetAlert(args *structs.AlertSpecificRequest, reply *structs.SingleAlertResponse) error {
	authErr := a.srv.Authenticate(a.ctx, args)
	if done, err := a.srv.forward("Alerts.GetAlert", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricRead, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "alerts", "get_alert"}, time.Now())

	aclObj, err := a.srv.ResolveACL(args)
	if err != nil {
		return err
	}
	allowed := alertSelector(aclObj)

	opts := blockingOptions{
		queryOpts: &args.QueryOptions,
		queryMeta: &reply.QueryMeta,
		run: func(ws memdb.WatchSet, store *state.StateStore) error {
			alert, err := store.AlertByID(ws, args.AlertID)
			if err != nil {
				return err
			}
			if alert != nil && !allowed(alert) {
				return structs.ErrPermissionDenied
			}
			reply.Alert = alert
			if alert != nil {
				reply.Index = alert.ModifyIndex
			} else {
				index, err := store.Index(state.TableAlerts)
				if err != nil {
					return err
				}
				reply.Index = max(1, index)
			}
			a.srv.setQueryMeta(&reply.QueryMeta)
			return nil
		},
	}
	return a.srv.blockingRPC(&opts)
}

// ListWebhooks returns the webhook destinations, with secrets redacted.
func (a *Alerts) ListWebhooks(args *structs.AlertWebhookListRequest, reply *structs.AlertWebhookListResponse) error {
	authErr := a.srv.Authenticate(a.ctx, args)
	if done, err := a.srv.forward("Alerts.ListWebhooks", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricList, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "alerts", "list_webhooks"}, time.Now())

	if aclObj, err := a.srv.ResolveACL(args); err != nil {
		return err
	} else if !aclObj.IsManagement() {
		return structs.ErrPermissionDenied
	}

	opts := blockingOptions{
		queryOpts: &args.QueryOptions,
		queryMeta: &reply.QueryMeta,
		run: func(ws memdb.WatchSet, store *state.StateStore) error {
			iter, err := store.AlertWebhooks(ws)
			if err != nil {
				return err
			}
			reply.Webhooks = []*structs.AlertWebhook{}
			for raw := iter.Next(); raw != nil; raw = iter.Next() {
				reply.Webhooks = append(reply.Webhooks, raw.(*structs.AlertWebhook).Redacted())
			}
			index, err := store.Index(state.TableAlertWebhooks)
			if err != nil {
				return err
			}
			reply.Index = max(1, index)
			a.srv.setQueryMeta(&reply.QueryMeta)
			return nil
		},
	}
	return a.srv.blockingRPC(&opts)
}

// GetWebhook returns one webhook, with secrets redacted, or nil.
func (a *Alerts) GetWebhook(args *structs.AlertWebhookSpecificRequest, reply *structs.SingleAlertWebhookResponse) error {
	authErr := a.srv.Authenticate(a.ctx, args)
	if done, err := a.srv.forward("Alerts.GetWebhook", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricRead, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "alerts", "get_webhook"}, time.Now())

	if aclObj, err := a.srv.ResolveACL(args); err != nil {
		return err
	} else if !aclObj.IsManagement() {
		return structs.ErrPermissionDenied
	}

	opts := blockingOptions{
		queryOpts: &args.QueryOptions,
		queryMeta: &reply.QueryMeta,
		run: func(ws memdb.WatchSet, store *state.StateStore) error {
			hook, err := store.AlertWebhookByID(ws, args.WebhookID)
			if err != nil {
				return err
			}
			if hook == nil {
				// Accept a name too, for the CLI.
				hook, err = store.AlertWebhookByName(ws, args.WebhookID)
				if err != nil {
					return err
				}
			}
			reply.Webhook = hook.Redacted()
			if hook != nil {
				reply.Index = hook.ModifyIndex
			} else {
				index, err := store.Index(state.TableAlertWebhooks)
				if err != nil {
					return err
				}
				reply.Index = max(1, index)
			}
			a.srv.setQueryMeta(&reply.QueryMeta)
			return nil
		},
	}
	return a.srv.blockingRPC(&opts)
}

// UpsertWebhooks creates or updates webhooks. A webhook without an ID is
// created; one whose secrets come back redacted keeps the stored values.
func (a *Alerts) UpsertWebhooks(args *structs.AlertWebhookUpsertRequest, reply *structs.AlertWebhookUpsertResponse) error {
	authErr := a.srv.Authenticate(a.ctx, args)
	if done, err := a.srv.forward("Alerts.UpsertWebhooks", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricWrite, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "alerts", "upsert_webhooks"}, time.Now())

	if aclObj, err := a.srv.ResolveACL(args); err != nil {
		return err
	} else if !aclObj.IsManagement() {
		return structs.ErrPermissionDenied
	}

	if len(args.Webhooks) == 0 {
		return structs.NewErrRPCCodedf(http.StatusBadRequest, "must specify at least one webhook")
	}

	store := a.srv.State()
	existingCount := 0
	iter, err := store.AlertWebhooks(nil)
	if err != nil {
		return err
	}
	for raw := iter.Next(); raw != nil; raw = iter.Next() {
		existingCount++
	}

	names := map[string]bool{}
	for _, hook := range args.Webhooks {
		if hook == nil {
			return structs.NewErrRPCCodedf(http.StatusBadRequest, "webhook must not be empty")
		}
		hook.Canonicalize()
		if hook.ID == "" {
			// Updating by name is allowed when the ID is unknown, which is
			// how the CLI applies a webhook file.
			if existing, err := store.AlertWebhookByName(nil, hook.Name); err != nil {
				return err
			} else if existing != nil {
				hook.ID = existing.ID
			} else {
				hook.ID = uuid.Generate()
				existingCount++
			}
		}
		existing, err := store.AlertWebhookByID(nil, hook.ID)
		if err != nil {
			return err
		}
		hook.MergeRedacted(existing)
		if err := hook.Validate(); err != nil {
			return structs.NewErrRPCCodedf(http.StatusBadRequest, "invalid webhook %q: %v", hook.Name, err)
		}
		if names[hook.Name] {
			return structs.NewErrRPCCodedf(http.StatusBadRequest, "duplicate webhook name %q", hook.Name)
		}
		names[hook.Name] = true
	}
	if err := structs.ValidateAlertWebhookCount(existingCount); err != nil {
		return structs.NewErrRPCCodedf(http.StatusBadRequest, "%v", err)
	}

	_, index, err := a.srv.raftApply(structs.AlertWebhookUpsertRequestType|structs.IgnoreUnknownTypeFlag, args)
	if err != nil {
		return err
	}
	reply.Webhooks = make([]*structs.AlertWebhook, len(args.Webhooks))
	for i, hook := range args.Webhooks {
		reply.Webhooks[i] = hook.Redacted()
	}
	reply.Index = index
	return nil
}

// DeleteWebhooks deletes webhooks by ID.
func (a *Alerts) DeleteWebhooks(args *structs.AlertWebhookDeleteRequest, reply *structs.GenericResponse) error {
	authErr := a.srv.Authenticate(a.ctx, args)
	if done, err := a.srv.forward("Alerts.DeleteWebhooks", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricWrite, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "alerts", "delete_webhooks"}, time.Now())

	if aclObj, err := a.srv.ResolveACL(args); err != nil {
		return err
	} else if !aclObj.IsManagement() {
		return structs.ErrPermissionDenied
	}
	if len(args.WebhookIDs) == 0 {
		return structs.NewErrRPCCodedf(http.StatusBadRequest, "must specify at least one webhook")
	}
	store := a.srv.State()
	for i, id := range args.WebhookIDs {
		hook, err := store.AlertWebhookByID(nil, id)
		if err != nil {
			return err
		}
		if hook == nil {
			if hook, err = store.AlertWebhookByName(nil, id); err != nil {
				return err
			}
		}
		if hook == nil {
			return structs.NewErrRPCCodedf(http.StatusNotFound, "alert webhook %q not found", id)
		}
		args.WebhookIDs[i] = hook.ID
	}

	_, index, err := a.srv.raftApply(structs.AlertWebhookDeleteRequestType|structs.IgnoreUnknownTypeFlag, args)
	if err != nil {
		return err
	}
	reply.Index = index
	return nil
}

// TestWebhook sends a synthetic alert to one webhook and reports the result.
// The test alert is not recorded in the history.
func (a *Alerts) TestWebhook(args *structs.AlertWebhookTestRequest, reply *structs.AlertWebhookTestResponse) error {
	authErr := a.srv.Authenticate(a.ctx, args)
	if done, err := a.srv.forward("Alerts.TestWebhook", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricWrite, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "alerts", "test_webhook"}, time.Now())

	if aclObj, err := a.srv.ResolveACL(args); err != nil {
		return err
	} else if !aclObj.IsManagement() {
		return structs.ErrPermissionDenied
	}

	store := a.srv.State()
	hook, err := store.AlertWebhookByID(nil, args.WebhookID)
	if err != nil {
		return err
	}
	if hook == nil {
		if hook, err = store.AlertWebhookByName(nil, args.WebhookID); err != nil {
			return err
		}
	}
	if hook == nil {
		return structs.NewErrRPCCodedf(http.StatusNotFound, "alert webhook %q not found", args.WebhookID)
	}

	ctx, cancel := context.WithTimeout(a.srv.shutdownCtx, alertDeliveryTimeout+5*time.Second)
	defer cancel()
	// A single attempt: the operator is waiting for the answer.
	d := &structs.AlertDelivery{WebhookID: hook.ID, WebhookName: hook.Name, Attempts: 1}
	body, err := alertPayload(hook.Format, testAlert(a.srv.Region()))
	if err != nil {
		return fmt.Errorf("failed to build test alert: %w", err)
	}
	d.StatusCode, err = a.srv.alertManager.post(ctx, hook, body)
	d.Success = err == nil
	if err != nil {
		d.Error = err.Error()
	}
	d.Time = time.Now().UnixNano()
	reply.Delivery = d
	return nil
}

// maxReportedDetail bounds each detail value of a reported alert. Honey token
// events carry attacker-supplied text.
const maxReportedDetail = 4096

// Record stores an alert reported by an agent, today honey token events, and
// sends it to the webhooks that ask for its type. Nodes may call it with
// their node secret; otherwise a management token is needed.
func (a *Alerts) Record(args *structs.AlertRecordRequest, reply *structs.AlertRecordResponse) error {
	authErr := a.srv.Authenticate(a.ctx, args)
	if done, err := a.srv.forward("Alerts.Record", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricWrite, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "alerts", "record"}, time.Now())

	aclObj, err := a.srv.ResolveACL(args)
	if err != nil {
		return err
	}
	if identity := args.GetIdentity(); (identity == nil || identity.ClientID == "") && !aclObj.IsManagement() {
		return structs.ErrPermissionDenied
	}
	return a.record(args, reply)
}

// RecordFromServer is Record for the servers themselves: a server agent that
// catches a honey token reports it here with its own identity (in process, or
// through mTLS when it is forwarded to the leader), so no management token has
// to be stored on the servers.
func (a *Alerts) RecordFromServer(args *structs.AlertRecordRequest, reply *structs.AlertRecordResponse) error {
	aclObj, err := a.srv.AuthenticateServerOnly(a.ctx, args)
	if err != nil || !aclObj.AllowServerOp() {
		return structs.ErrPermissionDenied
	}
	if done, err := a.srv.forward("Alerts.RecordFromServer", args, args, reply); done {
		return err
	}
	a.srv.MeasureRPCRate("alerts", structs.RateMetricWrite, args)
	defer metrics.MeasureSince([]string{"nomad", "alerts", "record_from_server"}, time.Now())
	return a.record(args, reply)
}

// honeyDedupeWindow is how long a repeated honey token detection is treated
// as the same incident. Every server of a cluster behind a load balancer sees
// its own first use of a token; only one alert should result.
const honeyDedupeWindow = 15 * time.Minute

// honeyRecordMu makes the duplicate check and the raft write one step.
var honeyRecordMu sync.Mutex

// findHoneyDuplicate returns a recent stored alert that reports the same
// detection or activity summary of the same honey token, or nil.
func (a *Alerts) findHoneyDuplicate(alert *structs.Alert) *structs.Alert {
	ev := alert.Details["event"]
	ref := alert.Details["token_ref"]
	if ref == "" || (ev != "detection" && ev != "activity") {
		return nil
	}
	iter, err := a.srv.State().Alerts(nil, state.SortReverse)
	if err != nil {
		return nil
	}
	cutoff := time.Now().Add(-honeyDedupeWindow).UnixNano()
	for raw := iter.Next(); raw != nil; raw = iter.Next() {
		old := raw.(*structs.Alert)
		if old.CreateTime < cutoff {
			return nil
		}
		if old.Type == structs.AlertTypeHoneytoken &&
			old.Details["event"] == ev && old.Details["token_ref"] == ref &&
			old.Details["first_use"] == alert.Details["first_use"] {
			return old
		}
	}
	return nil
}

func (a *Alerts) record(args *structs.AlertRecordRequest, reply *structs.AlertRecordResponse) error {
	alert := args.Alert
	if alert == nil {
		return structs.NewErrRPCCodedf(http.StatusBadRequest, "missing alert")
	}
	if alert.Type != structs.AlertTypeHoneytoken {
		return structs.NewErrRPCCodedf(http.StatusBadRequest,
			"only %q alerts can be reported, others are raised by the servers", structs.AlertTypeHoneytoken)
	}
	switch alert.Severity {
	case structs.AlertSeverityCritical, structs.AlertSeverityWarning:
	default:
		alert.Severity = structs.AlertSeverityCritical
	}
	alert.ID = uuid.Generate()
	alert.Region = a.srv.Region()
	alert.Deliveries = nil
	if alert.CreateTime == 0 {
		alert.CreateTime = time.Now().UnixNano()
	}
	alert.Message = clipDetail(alert.Message)
	for k, v := range alert.Details {
		alert.Details[k] = clipDetail(v)
	}

	honeyRecordMu.Lock()
	defer honeyRecordMu.Unlock()

	if dup := a.findHoneyDuplicate(alert); dup != nil {
		a.srv.logger.Named("alerts").Debug("honey token event already recorded", "alert_id", dup.ID)
		reply.AlertID = dup.ID
		reply.Duplicate = true
		reply.Webhooks = a.matchingWebhooks(dup)
		return nil
	}

	req := &structs.AlertUpsertRequest{
		Alerts:       []*structs.Alert{alert},
		WriteRequest: structs.WriteRequest{Region: a.srv.Region()},
	}
	_, index, err := a.srv.raftApply(structs.AlertUpsertRequestType|structs.IgnoreUnknownTypeFlag, req)
	if err != nil {
		return err
	}
	a.srv.logger.Named("alerts").Warn("honey token event recorded", "alert_id", alert.ID, "message", alert.Message)

	// Tell the agent whether anyone will be told, so it can fall back to
	// its own notifiers.
	reply.Webhooks = a.matchingWebhooks(alert)

	// Deliver in the background: the reporting agent should not wait on
	// slow webhooks.
	go a.srv.alertManager.deliverAndRecord(a.srv.shutdownCtx, []*structs.Alert{alert.Copy()})

	reply.AlertID = alert.ID
	reply.Index = index
	return nil
}

// matchingWebhooks counts the enabled webhooks that will send the alert.
func (a *Alerts) matchingWebhooks(alert *structs.Alert) int {
	n := 0
	if iter, err := a.srv.State().AlertWebhooks(nil); err == nil {
		for raw := iter.Next(); raw != nil; raw = iter.Next() {
			if raw.(*structs.AlertWebhook).Matches(alert) {
				n++
			}
		}
	}
	return n
}

func clipDetail(s string) string {
	if len(s) <= maxReportedDetail {
		return s
	}
	return s[:maxReportedDetail] + "…"
}
