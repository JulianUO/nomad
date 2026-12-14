// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package nomad

import (
	"net/http/httptest"
	"testing"

	msgpackrpc "github.com/hashicorp/net-rpc-msgpackrpc/v2"
	"github.com/hashicorp/nomad/acl"
	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/helper/uuid"
	"github.com/hashicorp/nomad/nomad/mock"
	"github.com/hashicorp/nomad/nomad/structs"
	"github.com/hashicorp/nomad/testutil"
	"github.com/shoenig/test/must"
)

func TestAlertsEndpoint_Webhooks(t *testing.T) {
	ci.Parallel(t)

	s, root, cleanup := TestACLServer(t, nil)
	defer cleanup()
	codec := rpcClient(t, s)
	testutil.WaitForLeader(t, s.RPC)

	readToken := mock.CreatePolicyAndToken(t, s.fsm.State(), 1001, "op-read",
		`operator { policy = "read" }`)

	upsert := &structs.AlertWebhookUpsertRequest{
		Webhooks: []*structs.AlertWebhook{{
			Name: "pager", URL: "https://example.com/hook", Enabled: true,
			Headers: map[string]string{"Authorization": "Bearer x"},
		}},
		WriteRequest: structs.WriteRequest{Region: "global"},
	}

	// operator:read cannot write.
	upsert.AuthToken = readToken.SecretID
	var upResp structs.AlertWebhookUpsertResponse
	err := msgpackrpc.CallWithCodec(codec, "Alerts.UpsertWebhooks", upsert, &upResp)
	must.EqError(t, err, structs.ErrPermissionDenied.Error())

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

	// List is redacted and allowed with operator:read.
	list := &structs.AlertWebhookListRequest{QueryOptions: structs.QueryOptions{Region: "global", AuthToken: readToken.SecretID}}
	var listResp structs.AlertWebhookListResponse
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
		WriteRequest: structs.WriteRequest{Region: "global", AuthToken: root.SecretID}}
	var testResp structs.AlertWebhookTestResponse
	must.NoError(t, msgpackrpc.CallWithCodec(codec, "Alerts.TestWebhook", testReq, &testResp))
	must.True(t, testResp.Delivery.Success)
	must.Eq(t, 1, recorder.count())
	must.Eq[any](t, true, recorder.bodies[0]["test"])

	// Delete by name.
	del := &structs.AlertWebhookDeleteRequest{WebhookIDs: []string{"pager"},
		WriteRequest: structs.WriteRequest{Region: "global", AuthToken: root.SecretID}}
	var delResp structs.GenericResponse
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
