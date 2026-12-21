// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package nomad

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	msgpackrpc "github.com/hashicorp/net-rpc-msgpackrpc/v2"
	"github.com/hashicorp/nomad/acl"
	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/helper/uuid"
	"github.com/hashicorp/nomad/nomad/mock"
	"github.com/hashicorp/nomad/nomad/state"
	"github.com/hashicorp/nomad/nomad/structs"
	"github.com/hashicorp/nomad/testutil"
	"github.com/shoenig/test/must"
	"github.com/shoenig/test/wait"
)

func TestAlertsEndpoint_Webhooks(t *testing.T) {
	ci.Parallel(t)

	s, root, cleanup := TestACLServer(t, nil)
	defer cleanup()
	codec := rpcClient(t, s)
	testutil.WaitForLeader(t, s.RPC)

	readToken := mock.CreatePolicyAndToken(t, s.fsm.State(), 1001, "op-read",
		`operator { policy = "read" }`)
	writeToken := mock.CreatePolicyAndToken(t, s.fsm.State(), 1002, "op-write",
		`operator { policy = "write" }`)

	upsert := &structs.AlertWebhookUpsertRequest{
		Webhooks: []*structs.AlertWebhook{{
			Name: "pager", URL: "https://example.com/hook", Enabled: true,
			Headers: map[string]string{"Authorization": "Bearer x"},
		}},
		WriteRequest: structs.WriteRequest{Region: "global"},
	}

	// Only management tokens may change webhooks, not even operator:write.
	var upResp structs.AlertWebhookUpsertResponse
	for _, tok := range []string{readToken.SecretID, writeToken.SecretID} {
		upsert.AuthToken = tok
		err := msgpackrpc.CallWithCodec(codec, "Alerts.UpsertWebhooks", upsert, &upResp)
		must.EqError(t, err, structs.ErrPermissionDenied.Error())
	}

	upsert.AuthToken = root.SecretID
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.UpsertWebhooks", upsert, &upResp))
	must.Len(t, 1, upResp.Webhooks)
	id := upResp.Webhooks[0].ID
	must.NotEq(t, "", id)
	must.Eq(t, structs.AlertWebhookRedacted, upResp.Webhooks[0].Headers["Authorization"])

	// Invalid webhooks are rejected.
	bad := &structs.AlertWebhookUpsertRequest{
		Webhooks:     []*structs.AlertWebhook{{Name: "bad", URL: "ftp://x"}},
		WriteRequest: structs.WriteRequest{Region: "global", AuthToken: root.SecretID},
	}
	must.ErrorContains(t, msgpackrpc.CallWithCodec(codec, "Alerts.UpsertWebhooks", bad, &upResp), "scheme")

	// Listing needs a management token too, and is redacted.
	list := &structs.AlertWebhookListRequest{QueryOptions: structs.QueryOptions{Region: "global", AuthToken: writeToken.SecretID}}
	var listResp structs.AlertWebhookListResponse
	must.EqError(t, msgpackrpc.CallWithCodec(codec, "Alerts.ListWebhooks", list, &listResp), structs.ErrPermissionDenied.Error())
	list.AuthToken = root.SecretID
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.ListWebhooks", list, &listResp))
	must.Len(t, 1, listResp.Webhooks)
	must.Eq(t, structs.AlertWebhookRedacted, listResp.Webhooks[0].Headers["Authorization"])

	// Updating by name with the redacted header keeps the real value.
	update := &structs.AlertWebhookUpsertRequest{
		Webhooks:     []*structs.AlertWebhook{listResp.Webhooks[0].Copy()},
		WriteRequest: structs.WriteRequest{Region: "global", AuthToken: root.SecretID},
	}
	update.Webhooks[0].ID = ""
	update.Webhooks[0].URL = "https://example.com/other"
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.UpsertWebhooks", update, &upResp))
	stored, err := s.fsm.State().AlertWebhookByID(nil, id)
	must.NoError(t, err)
	must.Eq(t, "https://example.com/other", stored.URL)
	must.Eq(t, "Bearer x", stored.Headers["Authorization"])

	// Get by name.
	get := &structs.AlertWebhookSpecificRequest{WebhookID: "pager",
		QueryOptions: structs.QueryOptions{Region: "global", AuthToken: readToken.SecretID}}
	var getResp structs.SingleAlertWebhookResponse
	must.EqError(t, msgpackrpc.CallWithCodec(codec, "Alerts.GetWebhook", get, &getResp), structs.ErrPermissionDenied.Error())
	get.AuthToken = root.SecretID
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.GetWebhook", get, &getResp))
	must.Eq(t, id, getResp.Webhook.ID)

	// Test delivery against a local receiver.
	recorder := &webhookRecorder{}
	srv := httptest.NewServer(recorder)
	defer srv.Close()
	stored = stored.Copy()
	stored.URL = srv.URL
	must.NoError(t, s.fsm.State().UpsertAlertWebhooks(structs.MsgTypeTestSetup, 2000, []*structs.AlertWebhook{stored}))
	testReq := &structs.AlertWebhookTestRequest{WebhookID: "pager",
		WriteRequest: structs.WriteRequest{Region: "global", AuthToken: writeToken.SecretID}}
	var testResp structs.AlertWebhookTestResponse
	must.EqError(t, msgpackrpc.CallWithCodec(codec, "Alerts.TestWebhook", testReq, &testResp), structs.ErrPermissionDenied.Error())
	testReq.AuthToken = root.SecretID
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.TestWebhook", testReq, &testResp))
	must.True(t, testResp.Delivery.Success)
	must.Eq(t, 1, recorder.count())
	must.Eq[any](t, true, recorder.bodies[0]["test"])

	// Delete by name.
	del := &structs.AlertWebhookDeleteRequest{WebhookIDs: []string{"pager"},
		WriteRequest: structs.WriteRequest{Region: "global", AuthToken: writeToken.SecretID}}
	var delResp structs.GenericResponse
	must.EqError(t, msgpackrpc.CallWithCodec(codec, "Alerts.DeleteWebhooks", del, &delResp), structs.ErrPermissionDenied.Error())
	del.AuthToken = root.SecretID
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.DeleteWebhooks", del, &delResp))
	stored, err = s.fsm.State().AlertWebhookByID(nil, id)
	must.NoError(t, err)
	must.Nil(t, stored)
}

func TestAlertsEndpoint_List(t *testing.T) {
	ci.Parallel(t)

	s, root, cleanup := TestACLServer(t, nil)
	defer cleanup()
	codec := rpcClient(t, s)
	testutil.WaitForLeader(t, s.RPC)

	store := s.fsm.State()
	ns := mock.Namespace()
	ns.Name = "prod"
	must.NoError(t, store.UpsertNamespaces(1000, []*structs.Namespace{ns}))

	nodeAlert := &structs.Alert{ID: uuid.Generate(), Type: structs.AlertTypeNodeDown}
	defaultAlert := &structs.Alert{ID: uuid.Generate(), Type: structs.AlertTypeAllocFailed, Namespace: "default"}
	prodAlert := &structs.Alert{ID: uuid.Generate(), Type: structs.AlertTypeJobDead, Namespace: "prod"}
	must.NoError(t, store.UpsertAlerts(structs.MsgTypeTestSetup, 1001, []*structs.Alert{nodeAlert}))
	must.NoError(t, store.UpsertAlerts(structs.MsgTypeTestSetup, 1002, []*structs.Alert{defaultAlert}))
	must.NoError(t, store.UpsertAlerts(structs.MsgTypeTestSetup, 1003, []*structs.Alert{prodAlert}))

	list := func(token, namespace, alertType string, perPage int32) []*structs.Alert {
		t.Helper()
		req := &structs.AlertListRequest{Type: alertType, QueryOptions: structs.QueryOptions{
			Region: "global", AuthToken: token, Namespace: namespace, PerPage: perPage}}
		var resp structs.AlertListResponse
		must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.List", req, &resp))
		return resp.Alerts
	}
	ids := func(alerts []*structs.Alert) []string {
		out := []string{}
		for _, a := range alerts {
			out = append(out, a.ID)
		}
		return out
	}

	// Management sees everything, newest first.
	must.Eq(t, []string{prodAlert.ID, defaultAlert.ID, nodeAlert.ID}, ids(list(root.SecretID, "*", "", 0)))
	must.Eq(t, []string{prodAlert.ID}, ids(list(root.SecretID, "*", "", 1)))
	must.Eq(t, []string{nodeAlert.ID}, ids(list(root.SecretID, "*", structs.AlertTypeNodeDown, 0)))
	// A namespace narrows job alerts but keeps node alerts.
	must.Eq(t, []string{defaultAlert.ID, nodeAlert.ID}, ids(list(root.SecretID, "default", "", 0)))

	// read-job on default only, no node:read.
	nsToken := mock.CreatePolicyAndToken(t, store, 1004, "ns-default",
		mock.NamespacePolicy("default", "", []string{acl.NamespaceCapabilityReadJob}))
	must.Eq(t, []string{defaultAlert.ID}, ids(list(nsToken.SecretID, "*", "", 0)))

	// node:read only.
	nodeToken := mock.CreatePolicyAndToken(t, store, 1005, "node-read", mock.NodePolicy(acl.PolicyRead))
	must.Eq(t, []string{nodeAlert.ID}, ids(list(nodeToken.SecretID, "*", "", 0)))

	// GetAlert enforces the same rules.
	get := &structs.AlertSpecificRequest{AlertID: prodAlert.ID,
		QueryOptions: structs.QueryOptions{Region: "global", AuthToken: nsToken.SecretID}}
	var getResp structs.SingleAlertResponse
	must.EqError(t, msgpackrpc.CallWithCodec(codec, "Alerts.GetAlert", get, &getResp), structs.ErrPermissionDenied.Error())
	get.AuthToken = root.SecretID
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.GetAlert", get, &getResp))
	must.Eq(t, prodAlert.ID, getResp.Alert.ID)
}

func TestAlertsEndpoint_Record(t *testing.T) {
	ci.Parallel(t)

	s, root, cleanup := TestACLServer(t, nil)
	defer cleanup()
	codec := rpcClient(t, s)
	testutil.WaitForLeader(t, s.RPC)
	store := s.fsm.State()

	recorder := &webhookRecorder{}
	srv := httptest.NewServer(recorder)
	defer srv.Close()
	// One webhook asks for honey token events; the other takes the default
	// (everything else) and must not receive them.
	must.NoError(t, store.UpsertAlertWebhooks(structs.MsgTypeTestSetup, 900, []*structs.AlertWebhook{
		{ID: uuid.Generate(), Name: "honey", URL: srv.URL, Enabled: true, Types: []string{structs.AlertTypeHoneytoken}},
		{ID: uuid.Generate(), Name: "default", URL: srv.URL + "/default", Enabled: true},
	}))

	node := mock.Node()
	must.NoError(t, store.UpsertNode(structs.MsgTypeTestSetup, 1000, node))

	req := func(token string, alert *structs.Alert) error {
		args := &structs.AlertRecordRequest{Alert: alert,
			WriteRequest: structs.WriteRequest{Region: "global", AuthToken: token}}
		var reply structs.AlertRecordResponse
		return msgpackrpc.CallWithCodec(codec, "Alerts.Record", args, &reply)
	}
	honey := func() *structs.Alert {
		return &structs.Alert{Type: structs.AlertTypeHoneytoken, Message: "honey used",
			Details: map[string]string{"payload": strings.Repeat("x", 10000)}}
	}

	// Anonymous and read-only tokens are refused.
	must.EqError(t, req("", honey()), structs.ErrPermissionDenied.Error())
	readToken := mock.CreatePolicyAndToken(t, store, 1001, "op-read", `operator { policy = "read" }`)
	must.EqError(t, req(readToken.SecretID, honey()), structs.ErrPermissionDenied.Error())
	writeToken := mock.CreatePolicyAndToken(t, store, 1002, "op-write", `operator { policy = "write" }`)
	must.EqError(t, req(writeToken.SecretID, honey()), structs.ErrPermissionDenied.Error())

	// Only honey token alerts can be reported.
	must.ErrorContains(t, req(root.SecretID, &structs.Alert{Type: structs.AlertTypeNodeDown}), "only")

	// A node may report with its secret; one webhook takes the event.
	args := &structs.AlertRecordRequest{Alert: honey(),
		WriteRequest: structs.WriteRequest{Region: "global", AuthToken: node.SecretID}}
	var reply structs.AlertRecordResponse
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.Record", args, &reply))
	must.Eq(t, 1, reply.Webhooks)

	must.Wait(t, wait.InitialSuccess(wait.TestFunc(func() (bool, error) {
		iter, err := s.State().Alerts(nil, state.SortDefault)
		if err != nil {
			return false, err
		}
		raw := iter.Next()
		if raw == nil {
			return false, nil
		}
		return len(raw.(*structs.Alert).Deliveries) == 1, nil
	}), wait.Timeout(10*time.Second), wait.Gap(50*time.Millisecond)))

	iter, err := s.State().Alerts(nil, state.SortDefault)
	must.NoError(t, err)
	got := iter.Next().(*structs.Alert)
	must.Eq(t, structs.AlertSeverityCritical, got.Severity)
	must.Eq(t, "global", got.Region)
	must.Eq(t, "honey", got.Deliveries[0].WebhookName)
	must.True(t, len(got.Details["payload"]) <= maxReportedDetail+len("…"))
	must.Eq(t, 1, recorder.count())
}

func TestAlertsEndpoint_RecordFromServer(t *testing.T) {
	ci.Parallel(t)

	s, cleanup := TestServer(t, nil)
	defer cleanup()
	testutil.WaitForLeader(t, s.RPC)

	record := func(a *structs.Alert) structs.AlertRecordResponse {
		args := &structs.AlertRecordRequest{Alert: a, WriteRequest: structs.WriteRequest{Region: "global"}}
		var reply structs.AlertRecordResponse
		must.NoError(t, s.RPC("Alerts.RecordFromServer", args, &reply))
		return reply
	}
	detection := func(ref string) *structs.Alert {
		return &structs.Alert{Type: structs.AlertTypeHoneytoken, Message: "honey used",
			Details: map[string]string{"event": "detection", "token_ref": ref, "first_use": "true"}}
	}
	count := func() int {
		iter, err := s.State().Alerts(nil, state.SortDefault)
		must.NoError(t, err)
		n := 0
		for iter.Next() != nil {
			n++
		}
		return n
	}

	// A server reports with its own identity, no token.
	first := record(detection("alloc-prefix:aaaa"))
	must.False(t, first.Duplicate)
	must.NotEq(t, "", first.AlertID)
	must.Eq(t, 1, count())

	// The same detection reported by another server is not stored again.
	again := record(detection("alloc-prefix:aaaa"))
	must.True(t, again.Duplicate)
	must.Eq(t, first.AlertID, again.AlertID)
	must.Eq(t, 1, count())

	// Another token is another incident.
	must.False(t, record(detection("alloc-prefix:bbbb")).Duplicate)
	must.Eq(t, 2, count())

	// Self-reports are never deduplicated.
	report := func() *structs.Alert {
		return &structs.Alert{Type: structs.AlertTypeHoneytoken,
			Details: map[string]string{"event": "self_report", "token_ref": "alloc-prefix:aaaa"}}
	}
	must.False(t, record(report()).Duplicate)
	must.False(t, record(report()).Duplicate)
	must.Eq(t, 4, count())

	// Only honey token alerts, as with Record.
	args := &structs.AlertRecordRequest{Alert: &structs.Alert{Type: structs.AlertTypeNodeDown},
		WriteRequest: structs.WriteRequest{Region: "global"}}
	var reply structs.AlertRecordResponse
	must.ErrorContains(t, s.RPC("Alerts.RecordFromServer", args, &reply), "only")
}
