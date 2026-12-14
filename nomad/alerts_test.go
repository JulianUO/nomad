// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package nomad

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-memdb"
	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/helper/testlog"
	"github.com/hashicorp/nomad/helper/uuid"
	"github.com/hashicorp/nomad/nomad/mock"
	"github.com/hashicorp/nomad/nomad/state"
	"github.com/hashicorp/nomad/nomad/structs"
	"github.com/hashicorp/nomad/testutil"
	"github.com/shoenig/test/must"
	"github.com/shoenig/test/wait"
)

// webhookRecorder is a test webhook receiver.
type webhookRecorder struct {
	mu       sync.Mutex
	bodies   []map[string]any
	headers  []http.Header
	raw      [][]byte
	failures atomic.Int32 // respond 500 this many times first
}

func (r *webhookRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if r.failures.Add(-1) >= 0 {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	b, _ := io.ReadAll(req.Body)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, body)
	r.headers = append(r.headers, req.Header.Clone())
	r.raw = append(r.raw, b)
	w.WriteHeader(http.StatusOK)
}

func (r *webhookRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bodies)
}

func TestAlertManager_Observe(t *testing.T) {
	ci.Parallel(t)

	// A standalone manager: observe does not touch the server, and nothing
	// consumes the queue.
	m := &alertManager{logger: testlog.HCLogger(t), queue: make(chan alertCandidate, 16)}
	m.enabled.Store(true)

	running := mock.Alloc()
	running.ClientStatus = structs.AllocClientStatusRunning
	failed := running.Copy()
	failed.ClientStatus = structs.AllocClientStatusFailed

	up := mock.Node()
	down := up.Copy()
	down.Status = structs.NodeStatusDown

	job := mock.Job()
	job.Status = structs.JobStatusRunning
	dead := job.Copy()
	dead.Status = structs.JobStatusDead
	stopped := dead.Copy()
	stopped.Stop = true

	m.observe(state.Changes{Index: 5, Changes: memdb.Changes{
		{Table: state.TableAllocs, Before: running, After: failed},       // alert
		{Table: state.TableAllocs, Before: failed, After: failed},        // already failed
		{Table: state.TableAllocs, Before: nil, After: running},          // not failed
		{Table: state.TableNodes, Before: up, After: down},               // alert
		{Table: state.TableNodes, Before: down, After: down},             // already down
		{Table: "jobs", Before: job, After: dead},                        // alert
		{Table: "jobs", Before: job, After: stopped},                     // stopped on purpose
		{Table: "jobs", Before: nil, After: dead},                        // registered dead
		{Table: state.TableAlerts, Before: nil, After: &structs.Alert{}}, // ignored
	}})

	must.Eq(t, 3, len(m.queue))
	kinds := []string{(<-m.queue).kind, (<-m.queue).kind, (<-m.queue).kind}
	must.Eq(t, []string{structs.AlertTypeAllocFailed, structs.AlertTypeNodeDown, structs.AlertTypeJobDead}, kinds)
}

func TestAlertManager_BuildAlerts(t *testing.T) {
	ci.Parallel(t)

	store := state.TestStateStore(t)

	// A batch job whose only allocation completed is not an alert.
	job := mock.BatchJob()
	job.Status = structs.JobStatusDead
	must.NoError(t, store.UpsertJob(structs.MsgTypeTestSetup, 10, nil, job))
	alloc := mock.Alloc()
	alloc.Job = job
	alloc.JobID = job.ID
	alloc.Namespace = job.Namespace
	alloc.ClientStatus = structs.AllocClientStatusComplete
	must.NoError(t, store.UpsertAllocs(structs.MsgTypeTestSetup, 11, []*structs.Allocation{alloc}))
	must.Nil(t, jobDeadAlert(store, job))

	// Once it has a failed allocation it is.
	failed := alloc.Copy()
	failed.ID = uuid.Generate()
	failed.ClientStatus = structs.AllocClientStatusFailed
	failed.TaskStates = map[string]*structs.TaskState{
		"web": {
			Failed: true,
			Events: []*structs.TaskEvent{
				{Type: structs.TaskTerminated, DisplayMessage: "Exit Code: 3", Details: map[string]string{"exit_code": "3"}},
				{Type: structs.TaskNotRestarting, DisplayMessage: "Policy allows no restarts"},
			},
		},
	}
	must.NoError(t, store.UpsertAllocs(structs.MsgTypeTestSetup, 12, []*structs.Allocation{failed}))
	a := jobDeadAlert(store, job)
	must.NotNil(t, a)
	must.Eq(t, "1", a.Details["failed_allocs"])

	// The allocation alert names the failing task and its exit code.
	a = allocFailedAlert(store, failed)
	must.StrContains(t, a.Message, "web: Exit Code: 3 (Policy allows no restarts)")
	must.Eq(t, "3", a.Details["task.web.exit_code"])
	must.Eq(t, structs.JobTypeBatch, a.JobType)

	// A service job dying on its own is always an alert.
	svc := mock.Job()
	must.NotNil(t, jobDeadAlert(store, svc))
}

func TestAlertManager_RecordsAndDelivers(t *testing.T) {
	ci.Parallel(t)

	recorder := &webhookRecorder{}
	recorder.failures.Store(1) // the first attempt fails, the retry succeeds
	srv := httptest.NewServer(recorder)
	defer srv.Close()

	s, cleanup := TestServer(t, func(c *Config) { c.NumSchedulers = 0 })
	defer cleanup()
	testutil.WaitForLeader(t, s.RPC)
	s.alertManager.backoff = 10 * time.Millisecond

	store := s.fsm.State()
	hook := &structs.AlertWebhook{
		ID: uuid.Generate(), Name: "rec", URL: srv.URL, Enabled: true,
		Format:  structs.AlertWebhookFormatJSON,
		Headers: map[string]string{"Authorization": "Bearer t"},
		Secret:  "k",
	}
	ignored := &structs.AlertWebhook{
		ID: uuid.Generate(), Name: "jobs-only", URL: srv.URL, Enabled: true,
		Types: []string{structs.AlertTypeJobDead},
	}
	must.NoError(t, store.UpsertAlertWebhooks(structs.MsgTypeTestSetup, 900, []*structs.AlertWebhook{hook, ignored}))

	node := mock.Node()
	must.NoError(t, store.UpsertNode(structs.MsgTypeTestSetup, 1000, node))
	must.NoError(t, store.UpdateNodeStatus(structs.MsgTypeTestSetup, 1001, &structs.NodeUpdateStatusRequest{
		NodeID: node.ID, Status: structs.NodeStatusDown, UpdatedAt: time.Now().UnixNano(),
	}))

	var alert *structs.Alert
	must.Wait(t, wait.InitialSuccess(wait.TestFunc(func() (bool, error) {
		iter, err := s.State().Alerts(nil, state.SortDefault)
		if err != nil {
			return false, err
		}
		raw := iter.Next()
		if raw == nil {
			return false, nil
		}
		alert = raw.(*structs.Alert)
		return len(alert.Deliveries) == 1, nil
	}), wait.Timeout(10*time.Second), wait.Gap(50*time.Millisecond)))

	must.Eq(t, structs.AlertTypeNodeDown, alert.Type)
	must.Eq(t, node.ID, alert.NodeID)
	must.StrContains(t, alert.Message, node.Name)

	d := alert.Deliveries[0]
	must.True(t, d.Success)
	must.Eq(t, "rec", d.WebhookName)
	must.Eq(t, 2, d.Attempts)

	must.Eq(t, 1, recorder.count())
	recorder.mu.Lock()
	body, header, raw := recorder.bodies[0], recorder.headers[0], recorder.raw[0]
	recorder.mu.Unlock()
	must.Eq[any](t, structs.AlertTypeNodeDown, body["type"])
	must.Eq[any](t, alert.ID, body["id"])
	must.StrContains(t, body["text"].(string), "node down")
	must.Eq(t, "Bearer t", header.Get("Authorization"))
	mac := hmac.New(sha256.New, []byte("k"))
	mac.Write(raw)
	must.Eq(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), header.Get("X-Nomad-Signature"))
}

func TestAlertPayload_Slack(t *testing.T) {
	ci.Parallel(t)
	a := testAlert("global")
	b, err := alertPayload(structs.AlertWebhookFormatSlack, a)
	must.NoError(t, err)
	var out map[string]any
	must.NoError(t, json.Unmarshal(b, &out))
	must.StrContains(t, out["text"].(string), "[TEST]")
	must.SliceLen(t, 3, out["blocks"].([]any))
}
