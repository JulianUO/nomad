// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package nomad

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-memdb"
	metrics "github.com/hashicorp/go-metrics"
	"github.com/hashicorp/nomad/helper/uuid"
	"github.com/hashicorp/nomad/nomad/state"
	"github.com/hashicorp/nomad/nomad/structs"
)

const (
	// alertQueueSize bounds the transitions waiting to become alerts. When it
	// is full new transitions are dropped (and counted) rather than blocking
	// the FSM.
	alertQueueSize = 4096

	// alertBatchSize is the most alerts written in one Raft entry.
	alertBatchSize = 128

	// alertDeliveryAttempts is the number of tries per webhook.
	alertDeliveryAttempts = 3

	// alertDeliveryTimeout bounds one HTTP request to a webhook.
	alertDeliveryTimeout = 10 * time.Second

	// alertDeliveryConcurrency bounds parallel webhook requests.
	alertDeliveryConcurrency = 8
)

// alertCandidate is a state transition seen by the change observer. The
// leader turns it into an alert, or drops it (for example a batch job that
// finished successfully).
type alertCandidate struct {
	kind  string
	index uint64
	alloc *structs.Allocation
	node  *structs.Node
	job   *structs.Job
}

// alertManager watches state store transitions on the leader, records alerts
// in the replicated alert history and posts them to webhooks.
type alertManager struct {
	srv    *Server
	logger hclog.Logger

	enabled atomic.Bool
	queue   chan alertCandidate

	client *http.Client

	// backoff is the delay between delivery attempts; tests shorten it.
	backoff time.Duration
}

func newAlertManager(srv *Server) *alertManager {
	return &alertManager{
		srv:     srv,
		logger:  srv.logger.Named("alerts"),
		queue:   make(chan alertCandidate, alertQueueSize),
		client:  &http.Client{Timeout: alertDeliveryTimeout},
		backoff: time.Second,
	}
}

func (m *alertManager) setEnabled(enabled bool) {
	m.enabled.Store(enabled)
	if !enabled {
		// Drain stale candidates so a later leadership term starts clean.
		for {
			select {
			case <-m.queue:
			default:
				return
			}
		}
	}
}

// observe is the state store change observer. It runs on every server in the
// FSM apply path, so it only does cheap comparisons and never blocks.
func (m *alertManager) observe(changes state.Changes) {
	if m == nil || !m.enabled.Load() {
		return
	}
	for _, change := range changes.Changes {
		var c *alertCandidate
		switch change.Table {
		case state.TableAllocs:
			after, _ := change.After.(*structs.Allocation)
			if after == nil || after.ClientStatus != structs.AllocClientStatusFailed {
				continue
			}
			if before, _ := change.Before.(*structs.Allocation); before != nil &&
				before.ClientStatus == structs.AllocClientStatusFailed {
				continue
			}
			c = &alertCandidate{kind: structs.AlertTypeAllocFailed, alloc: after}

		case state.TableNodes:
			after, _ := change.After.(*structs.Node)
			if after == nil || after.Status != structs.NodeStatusDown {
				continue
			}
			if before, _ := change.Before.(*structs.Node); before != nil &&
				before.Status == structs.NodeStatusDown {
				continue
			}
			c = &alertCandidate{kind: structs.AlertTypeNodeDown, node: after}

		case "jobs":
			after, _ := change.After.(*structs.Job)
			before, _ := change.Before.(*structs.Job)
			if after == nil || before == nil || after.Status != structs.JobStatusDead ||
				before.Status == structs.JobStatusDead {
				continue
			}
			// Stopped jobs and the parents of periodic and parameterized
			// jobs die on purpose.
			if after.Stopped() || after.IsPeriodic() || after.IsParameterized() {
				continue
			}
			c = &alertCandidate{kind: structs.AlertTypeJobDead, job: after}

		default:
			continue
		}

		c.index = changes.Index
		select {
		case m.queue <- *c:
		default:
			metrics.IncrCounter([]string{"nomad", "alerts", "dropped"}, 1)
			m.logger.Warn("alert queue full, dropping alert", "type", c.kind)
		}
	}
}

// run is the leader loop. It stops when stopCh closes.
func (m *alertManager) run(stopCh <-chan struct{}) {
	m.setEnabled(true)
	defer m.setEnabled(false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	for {
		var batch []alertCandidate
		select {
		case <-ctx.Done():
			return
		case c := <-m.queue:
			batch = append(batch, c)
		}
	drain:
		for len(batch) < alertBatchSize {
			select {
			case c := <-m.queue:
				batch = append(batch, c)
			default:
				break drain
			}
		}

		alerts := m.buildAlerts(batch)
		if len(alerts) == 0 {
			continue
		}
		if err := m.record(alerts); err != nil {
			m.logger.Error("failed to record alerts", "error", err, "count", len(alerts))
			continue
		}
		for _, a := range alerts {
			m.logger.Info("alert raised", "type", a.Type, "alert_id", a.ID, "message", a.Message)
			metrics.IncrCounterWithLabels([]string{"nomad", "alerts", "raised"}, 1,
				[]metrics.Label{{Name: "type", Value: a.Type}})
		}

		m.deliverAndRecord(ctx, alerts)
	}
}

// deliverAndRecord sends alerts to their webhooks and stores the results.
func (m *alertManager) deliverAndRecord(ctx context.Context, alerts []*structs.Alert) {
	delivered := m.deliverAll(ctx, alerts)
	if len(delivered) > 0 {
		if err := m.record(delivered); err != nil {
			m.logger.Error("failed to record alert deliveries", "error", err)
		}
	}
}

func (m *alertManager) record(alerts []*structs.Alert) error {
	req := &structs.AlertUpsertRequest{
		Alerts:       alerts,
		WriteRequest: structs.WriteRequest{Region: m.srv.Region()},
	}
	_, _, err := m.srv.raftApply(structs.AlertUpsertRequestType|structs.IgnoreUnknownTypeFlag, req)
	return err
}

// buildAlerts turns candidates into alerts, dropping the ones that are not
// failures.
func (m *alertManager) buildAlerts(batch []alertCandidate) []*structs.Alert {
	snap := m.srv.State()
	now := time.Now().UnixNano()
	var out []*structs.Alert
	for _, c := range batch {
		var a *structs.Alert
		switch c.kind {
		case structs.AlertTypeAllocFailed:
			a = allocFailedAlert(snap, c.alloc)
		case structs.AlertTypeNodeDown:
			a = nodeDownAlert(c.node)
		case structs.AlertTypeJobDead:
			a = jobDeadAlert(snap, c.job)
		}
		if a == nil {
			continue
		}
		a.ID = uuid.Generate()
		a.Region = m.srv.Region()
		a.CreateTime = now
		out = append(out, a)
	}
	return out
}

func allocFailedAlert(snap *state.StateStore, alloc *structs.Allocation) *structs.Alert {
	a := &structs.Alert{
		Type:      structs.AlertTypeAllocFailed,
		Severity:  structs.AlertSeverityCritical,
		Namespace: alloc.Namespace,
		JobID:     alloc.JobID,
		TaskGroup: alloc.TaskGroup,
		AllocID:   alloc.ID,
		AllocName: alloc.Name,
		NodeID:    alloc.NodeID,
		NodeName:  alloc.NodeName,
		Details:   map[string]string{},
	}
	if alloc.Job != nil {
		a.JobType = alloc.Job.Type
	}
	if a.NodeName == "" && snap != nil {
		if node, _ := snap.NodeByID(nil, alloc.NodeID); node != nil {
			a.NodeName = node.Name
		}
	}
	if alloc.ClientDescription != "" {
		a.Details["client_description"] = alloc.ClientDescription
	}

	// Report the failed tasks and their last event.
	var reasons []string
	tasks := make([]string, 0, len(alloc.TaskStates))
	for name, ts := range alloc.TaskStates {
		if ts != nil && ts.Failed {
			tasks = append(tasks, name)
		}
	}
	sort.Strings(tasks)
	for _, name := range tasks {
		ts := alloc.TaskStates[name]
		reason := name
		if msg, code := taskFailureReason(ts); msg != "" {
			reason = fmt.Sprintf("%s: %s", name, msg)
			a.Details["task."+name+".event"] = msg
			if code != "" {
				a.Details["task."+name+".exit_code"] = code
			}
		}
		reasons = append(reasons, reason)
	}
	if len(tasks) > 0 {
		a.Details["failed_tasks"] = strings.Join(tasks, ",")
	}

	where := a.NodeName
	if where == "" {
		where = shortID(alloc.NodeID)
	}
	a.Message = fmt.Sprintf("Allocation %s (%s) of job %q failed on node %s",
		alloc.Name, shortID(alloc.ID), alloc.JobID, where)
	if len(reasons) > 0 {
		a.Message += ": " + strings.Join(reasons, "; ")
	}
	return a
}

// taskFailureReason describes why a task failed: the most recent event that
// is not about the restart policy giving up or the task being killed, plus
// the final event when it adds information, and the last exit code.
func taskFailureReason(ts *structs.TaskState) (string, string) {
	if ts == nil || len(ts.Events) == 0 {
		return "", ""
	}
	display := func(ev *structs.TaskEvent) string {
		if ev.DisplayMessage != "" {
			return ev.DisplayMessage
		}
		if ev.Message != "" {
			return ev.Type + ": " + ev.Message
		}
		return ev.Type
	}

	last := ts.Events[len(ts.Events)-1]
	var cause *structs.TaskEvent
	var code string
	for i := len(ts.Events) - 1; i >= 0; i-- {
		ev := ts.Events[i]
		if ev == nil {
			continue
		}
		if c, ok := ev.Details["exit_code"]; ok && code == "" {
			code = c
		}
		switch ev.Type {
		case structs.TaskNotRestarting, structs.TaskKilling, structs.TaskKilled:
			continue
		}
		if cause == nil {
			cause = ev
		}
	}
	if cause == nil || cause == last {
		return display(last), code
	}
	return fmt.Sprintf("%s (%s)", display(cause), display(last)), code
}

func nodeDownAlert(node *structs.Node) *structs.Alert {
	a := &structs.Alert{
		Type:     structs.AlertTypeNodeDown,
		Severity: structs.AlertSeverityCritical,
		NodeID:   node.ID,
		NodeName: node.Name,
		Details: map[string]string{
			"datacenter": node.Datacenter,
			"node_pool":  node.NodePool,
			"address":    node.HTTPAddr,
		},
	}
	if node.StatusDescription != "" {
		a.Details["status_description"] = node.StatusDescription
	}
	if n := len(node.Events); n > 0 && node.Events[n-1] != nil {
		a.Details["last_event"] = node.Events[n-1].Message
	}
	a.Message = fmt.Sprintf("Node %s (%s) in datacenter %s is down", node.Name, shortID(node.ID), node.Datacenter)
	return a
}

// jobDeadAlert reports a job that died on its own. A batch job that finished
// with every allocation complete is a success and returns nil.
func jobDeadAlert(snap *state.StateStore, job *structs.Job) *structs.Alert {
	a := &structs.Alert{
		Type:      structs.AlertTypeJobDead,
		Severity:  structs.AlertSeverityCritical,
		Namespace: job.Namespace,
		JobID:     job.ID,
		JobType:   job.Type,
		Details: map[string]string{
			"job_version": strconv.FormatUint(job.Version, 10),
		},
	}

	var failed, lost, complete int
	if snap != nil {
		allocs, _ := snap.AllocsByJob(nil, job.Namespace, job.ID, false)
		for _, alloc := range allocs {
			// Only count the latest attempt of each allocation.
			if alloc.NextAllocation != "" {
				continue
			}
			switch alloc.ClientStatus {
			case structs.AllocClientStatusFailed:
				failed++
			case structs.AllocClientStatusLost:
				lost++
			case structs.AllocClientStatusComplete:
				complete++
			}
		}
	}
	a.Details["failed_allocs"] = strconv.Itoa(failed)
	a.Details["lost_allocs"] = strconv.Itoa(lost)
	a.Details["complete_allocs"] = strconv.Itoa(complete)

	switch job.Type {
	case structs.JobTypeBatch, structs.JobTypeSysBatch:
		if failed == 0 && lost == 0 {
			return nil
		}
		a.Message = fmt.Sprintf("Job %q (%s) is dead: %d failed and %d lost allocations",
			job.ID, job.Type, failed, lost)
	default:
		a.Message = fmt.Sprintf("Job %q (%s) is dead without being stopped: %d failed, %d lost and %d complete allocations",
			job.ID, job.Type, failed, lost, complete)
	}
	return a
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// deliverAll posts every alert to its matching webhooks and returns copies of
// the alerts that were sent somewhere, with their delivery results.
func (m *alertManager) deliverAll(ctx context.Context, alerts []*structs.Alert) []*structs.Alert {
	iter, err := m.srv.State().AlertWebhooks(memdb.NewWatchSet())
	if err != nil {
		m.logger.Error("failed to read alert webhooks", "error", err)
		return nil
	}
	var hooks []*structs.AlertWebhook
	for raw := iter.Next(); raw != nil; raw = iter.Next() {
		hooks = append(hooks, raw.(*structs.AlertWebhook))
	}
	if len(hooks) == 0 {
		return nil
	}

	type job struct {
		alert *structs.Alert
		hook  *structs.AlertWebhook
		slot  int
	}
	var jobs []job
	out := make([]*structs.Alert, 0, len(alerts))
	for _, a := range alerts {
		c := a.Copy()
		for _, h := range hooks {
			if h.Matches(a) {
				c.Deliveries = append(c.Deliveries, nil)
				jobs = append(jobs, job{alert: c, hook: h, slot: len(c.Deliveries) - 1})
			}
		}
		if len(c.Deliveries) > 0 {
			out = append(out, c)
		}
	}

	sem := make(chan struct{}, alertDeliveryConcurrency)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			// Each goroutine owns one slot, so no lock is needed.
			j.alert.Deliveries[j.slot] = m.deliver(ctx, j.hook, j.alert)
		}()
	}
	wg.Wait()
	return out
}

// deliver posts one alert to one webhook, with retries.
func (m *alertManager) deliver(ctx context.Context, hook *structs.AlertWebhook, alert *structs.Alert) *structs.AlertDelivery {
	d := &structs.AlertDelivery{WebhookID: hook.ID, WebhookName: hook.Name}
	body, err := alertPayload(hook.Format, alert)
	if err != nil {
		d.Error = err.Error()
		d.Time = time.Now().UnixNano()
		return d
	}

	for attempt := 1; attempt <= alertDeliveryAttempts; attempt++ {
		d.Attempts = attempt
		d.StatusCode, err = m.post(ctx, hook, body)
		if err == nil {
			d.Success = true
			d.Error = ""
			break
		}
		d.Error = err.Error()
		if attempt == alertDeliveryAttempts {
			break
		}
		select {
		case <-ctx.Done():
			attempt = alertDeliveryAttempts
		case <-time.After(m.backoff * time.Duration(attempt)):
		}
	}
	d.Time = time.Now().UnixNano()

	status := "success"
	if !d.Success {
		status = "failure"
		m.logger.Warn("failed to deliver alert", "alert_id", alert.ID, "webhook", hook.Name, "error", d.Error)
	}
	metrics.IncrCounterWithLabels([]string{"nomad", "alerts", "delivery"}, 1,
		[]metrics.Label{{Name: "webhook", Value: hook.Name}, {Name: "status", Value: status}})
	return d
}

func (m *alertManager) post(ctx context.Context, hook *structs.AlertWebhook, body []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, alertDeliveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hook.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Nomad-Alerts")
	for k, v := range hook.Headers {
		req.Header.Set(k, v)
	}
	if hook.Secret != "" {
		mac := hmac.New(sha256.New, []byte(hook.Secret))
		mac.Write(body)
		req.Header.Set("X-Nomad-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Errorf("unexpected response status %s", resp.Status)
	}
	return resp.StatusCode, nil
}

// alertWebhookPayload is the JSON document posted to json webhooks.
type alertWebhookPayload struct {
	ID        string            `json:"id"`
	Type      string            `json:"type"`
	Severity  string            `json:"severity"`
	Region    string            `json:"region"`
	Namespace string            `json:"namespace,omitempty"`
	JobID     string            `json:"job_id,omitempty"`
	JobType   string            `json:"job_type,omitempty"`
	TaskGroup string            `json:"task_group,omitempty"`
	AllocID   string            `json:"alloc_id,omitempty"`
	AllocName string            `json:"alloc_name,omitempty"`
	NodeID    string            `json:"node_id,omitempty"`
	NodeName  string            `json:"node_name,omitempty"`
	Message   string            `json:"message"`
	Details   map[string]string `json:"details,omitempty"`
	Time      string            `json:"time"`
	Test      bool              `json:"test,omitempty"`

	// Text lets Slack-compatible receivers show the alert as is.
	Text string `json:"text"`
}

func alertPayload(format string, a *structs.Alert) ([]byte, error) {
	title := alertTitle(a)
	switch format {
	case structs.AlertWebhookFormatSlack:
		fields := []string{}
		add := func(k, v string) {
			if v != "" {
				fields = append(fields, fmt.Sprintf("*%s:* %s", k, v))
			}
		}
		add("Region", a.Region)
		add("Namespace", a.Namespace)
		add("Job", a.JobID)
		add("Allocation", a.AllocID)
		add("Node", a.NodeName)
		if a.Type == structs.AlertTypeHoneytoken {
			// Attacker-supplied values are shown as code so Slack does not
			// render links or mentions from them.
			code := func(k string) {
				if v := a.Details[k]; v != "" {
					v = strings.ReplaceAll(v, "`", "'")
					if len(v) > 300 {
						v = v[:300] + "…"
					}
					fields = append(fields, fmt.Sprintf("*%s:* `%s`", k, v))
				}
			}
			for _, k := range []string{"token_kind", "detector", "remote_addr", "reverse_dns",
				"user_agent", "method", "path", "action", "action_error"} {
				code(k)
			}
		}
		return json.Marshal(map[string]any{
			"text": title,
			"blocks": []map[string]any{
				{"type": "header", "text": map[string]any{"type": "plain_text", "text": title}},
				{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": a.Message}},
				{"type": "context", "elements": []map[string]any{
					{"type": "mrkdwn", "text": strings.Join(fields, "  |  ")},
				}},
			},
		})
	default:
		return json.Marshal(alertWebhookPayload{
			ID:        a.ID,
			Type:      a.Type,
			Severity:  a.Severity,
			Region:    a.Region,
			Namespace: a.Namespace,
			JobID:     a.JobID,
			JobType:   a.JobType,
			TaskGroup: a.TaskGroup,
			AllocID:   a.AllocID,
			AllocName: a.AllocName,
			NodeID:    a.NodeID,
			NodeName:  a.NodeName,
			Message:   a.Message,
			Details:   a.Details,
			Time:      time.Unix(0, a.CreateTime).UTC().Format(time.RFC3339),
			Test:      a.Details["test"] == "true",
			Text:      title + ": " + a.Message,
		})
	}
}

func alertTitle(a *structs.Alert) string {
	prefix := ""
	if a.Details["test"] == "true" {
		prefix = "[TEST] "
	}
	switch a.Type {
	case structs.AlertTypeAllocFailed:
		return prefix + "Nomad: allocation failed"
	case structs.AlertTypeNodeDown:
		return prefix + "Nomad: node down"
	case structs.AlertTypeJobDead:
		return prefix + "Nomad: job dead"
	case structs.AlertTypeHoneytoken:
		switch a.Details["event"] {
		case "self-report":
			return prefix + "Nomad: honey token attacker self-report"
		case "activity-summary":
			return prefix + "Nomad: honey token activity summary"
		}
		return prefix + "Nomad: honey token used"
	}
	return prefix + "Nomad alert"
}

// testAlert is the synthetic alert sent by the webhook test endpoint.
func testAlert(region string) *structs.Alert {
	return &structs.Alert{
		ID:         uuid.Generate(),
		Type:       structs.AlertTypeAllocFailed,
		Severity:   structs.AlertSeverityWarning,
		Region:     region,
		Namespace:  structs.DefaultNamespace,
		JobID:      "example",
		Message:    "This is a test alert sent from Nomad to check the webhook configuration",
		Details:    map[string]string{"test": "true"},
		CreateTime: time.Now().UnixNano(),
	}
}
