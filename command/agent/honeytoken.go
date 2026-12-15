// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/nomad/honeytoken"
	"github.com/hashicorp/nomad/honeytoken/event"
	"github.com/hashicorp/nomad/nomad"
	"github.com/hashicorp/nomad/nomad/structs"
)

// newHoneyGuard builds the honey NOMAD_TOKEN detector for the agent's HTTP
// servers. It returns nil (a pass-through) when honey tokens are disabled.
func newHoneyGuard(agent *Agent, config *Config) (*honeytoken.Guard, error) {
	if !config.Honeytoken.IsEnabled() {
		return nil, nil
	}
	ht := config.Honeytoken.Copy()
	if err := ht.Finalize(); err != nil {
		return nil, err
	}
	self := ""
	if len(config.normalizedAddrs.HTTP) > 0 {
		scheme := "http://"
		if config.TLSConfig != nil && config.TLSConfig.EnableHTTP {
			scheme = "https://"
		}
		self = scheme + config.normalizedAddrs.HTTP[0]
	}
	g, err := honeytoken.NewGuard(ht, self, agent.httpLogger)
	if err != nil {
		return nil, err
	}
	g.SetRecorder(func(ctx context.Context, e event.Event) (bool, error) {
		n, err := recordHoneyEvent(agent, ht, e)
		return n > 0, err
	})
	if srv := agent.Server(); srv != nil {
		g.SetResolver(func(ctx context.Context, prefix string) (event.Workload, error) {
			return resolveAllocPrefixInState(srv, prefix)
		})
	}
	return g, nil
}

// resolveAllocPrefixInState finds the workload of an allocation ID prefix in
// the server's own state, so no ACL token is needed to name the service.
func resolveAllocPrefixInState(srv *nomad.Server, prefix string) (event.Workload, error) {
	iter, err := srv.State().AllocsByIDPrefixAllNSs(nil, prefix)
	if err != nil {
		return event.Workload{}, err
	}
	raw := iter.Next()
	if raw == nil {
		return event.Workload{}, fmt.Errorf("no allocation with prefix %s", prefix)
	}
	a := raw.(*structs.Allocation)
	return event.Workload{Namespace: a.Namespace, Job: a.JobID, Group: a.TaskGroup, AllocationID: a.ID}, nil
}

// recordHoneyEvent stores a honey token event in the alert history. A client
// agent reports as its node; a server reports with its own identity (no token
// is stored on it). It returns how many alert webhooks will send the event, and
// honeytoken.ErrDuplicate when another server had already recorded it.
func recordHoneyEvent(agent RPCer, cfg *honeytoken.Config, e event.Event) (int, error) {
	args := &structs.AlertRecordRequest{
		Alert: honeyEventAlert(e),
		WriteRequest: structs.WriteRequest{
			Region: agent.GetConfig().Region,
		},
	}
	var reply structs.AlertRecordResponse
	var err error
	switch {
	case agent.Client() != nil:
		args.AuthToken = agent.Client().NodeAuthToken()
		err = agent.Client().RPC("Alerts.Record", args, &reply)
	case agent.Server() != nil:
		err = agent.Server().RPC("Alerts.RecordFromServer", args, &reply)
	default:
		err = errors.New("agent has neither a client nor a server")
	}
	if err != nil {
		return 0, err
	}
	if reply.Duplicate {
		return reply.Webhooks, honeytoken.ErrDuplicate
	}
	return reply.Webhooks, nil
}

// honeyEventAlert turns a honey token event into an alert. Every text field
// may be attacker-supplied; it is stored and shown as plain text.
func honeyEventAlert(e event.Event) *structs.Alert {
	a := &structs.Alert{
		Type:      structs.AlertTypeHoneytoken,
		Severity:  structs.AlertSeverityCritical,
		Namespace: e.Workload.Namespace,
		JobID:     e.Workload.Job,
		TaskGroup: e.Workload.Group,
		AllocID:   e.Workload.AllocationID,
		Message:   e.Summary(),
		Details:   map[string]string{},
	}
	if e.Type == event.TypeActivity {
		a.Severity = structs.AlertSeverityWarning
	}
	if !e.Time.IsZero() {
		a.CreateTime = e.Time.UnixNano()
	}
	eventType := e.Type
	if eventType == event.TypeDetection {
		eventType = "detection"
	}
	set := func(k, v string) {
		if v != "" {
			a.Details[k] = v
		}
	}
	set("event", eventType)
	set("token_kind", e.Kind)
	set("detector", e.Detector)
	set("task", e.Workload.Task)
	set("token_ref", e.TokenRef)
	set("method", e.Method)
	set("path", e.Path)
	set("remote_addr", e.RemoteAddr)
	set("proxy_addr", e.Source.Proxy)
	set("user_agent", e.Source.UserAgent)
	set("forwarded_for", strings.Join(e.Source.ForwardedFor, ", "))
	set("reverse_dns", strings.Join(e.Source.ReverseDNS, ", "))
	set("action", e.Action)
	set("action_error", e.ActionErr)
	set("payload", e.Payload)
	if e.Type == event.TypeDetection {
		a.Details["first_use"] = strconv.FormatBool(e.FirstUse)
	}
	keys := make([]string, 0, len(e.SelfReport))
	for k := range e.SelfReport {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		set("self_report."+k, e.SelfReport[k])
	}
	if len(e.Activity) > 0 {
		var b strings.Builder
		for _, acc := range e.Activity {
			fmt.Fprintf(&b, "%s %s %s %s\n", acc.Time.UTC().Format(time.RFC3339), acc.Method, acc.Path, acc.RemoteAddr)
		}
		a.Details["activity"] = strings.TrimSpace(b.String())
		a.Details["activity_count"] = strconv.Itoa(len(e.Activity))
	}
	return a
}

// maxHoneyEventBody bounds the event body accepted from other detectors.
const maxHoneyEventBody = 1 << 20

// HoneytokenEventRequest handles POST /v1/honeytoken/event: honey token events
// from the Vault plugin and the audit responder, signed with
// honeytoken.event_secret in X-Honeytoken-Signature ("sha256=<hex>").
func (s *HTTPServer) HoneytokenEventRequest(resp http.ResponseWriter, req *http.Request) (any, error) {
	if req.Method != http.MethodPost && req.Method != http.MethodPut {
		return nil, CodedError(http.StatusMethodNotAllowed, ErrInvalidMethod)
	}
	cfg := s.agent.GetConfig().Honeytoken
	if !cfg.IsEnabled() || cfg.EventSecret == "" {
		return nil, CodedError(http.StatusNotFound, "honey token event endpoint is not enabled on this agent")
	}

	body, err := io.ReadAll(io.LimitReader(req.Body, maxHoneyEventBody+1))
	if err != nil {
		return nil, CodedError(http.StatusBadRequest, err.Error())
	}
	if len(body) > maxHoneyEventBody {
		return nil, CodedError(http.StatusRequestEntityTooLarge, "event too large")
	}
	if !validHoneySignature(cfg.EventSecret, body, req.Header.Get("X-Honeytoken-Signature")) {
		return nil, CodedError(http.StatusForbidden, "invalid or missing X-Honeytoken-Signature")
	}

	var e event.Event
	if err := json.Unmarshal(body, &e); err != nil {
		return nil, CodedError(http.StatusBadRequest, fmt.Sprintf("invalid event: %v", err))
	}
	if e.Kind == "" {
		return nil, CodedError(http.StatusBadRequest, "invalid event: missing kind")
	}
	n, err := recordHoneyEvent(s.agent, cfg, e)
	if err != nil && !errors.Is(err, honeytoken.ErrDuplicate) {
		return nil, err
	}
	// The sender (the Vault plugin or the audit responder) only sees the
	// status, but the count helps when debugging with curl.
	return map[string]int{"Webhooks": n}, nil
}

func validHoneySignature(secret string, body []byte, header string) bool {
	got, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	want, err := hex.DecodeString(got)
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return hmac.Equal(m.Sum(nil), want)
}
