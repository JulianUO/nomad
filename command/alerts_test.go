// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package command

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/cli"
	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/helper/uuid"
	"github.com/hashicorp/nomad/nomad/structs"
	"github.com/shoenig/test/must"
)

func TestAlertsCommands(t *testing.T) {
	ci.Parallel(t)

	srv, _, url := testServer(t, false, nil)
	defer srv.Shutdown()
	state := srv.Agent.Server().State()

	// No alerts yet.
	ui := cli.NewMockUi()
	cmd := &AlertsCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, cmd.Run([]string{"-address=" + url}))
	must.StrContains(t, ui.OutputWriter.String(), "No alerts found")

	nodeAlert := &structs.Alert{ID: uuid.Generate(), Type: structs.AlertTypeNodeDown,
		NodeName: "worker-1", Message: "Node worker-1 is down"}
	jobAlert := &structs.Alert{ID: uuid.Generate(), Type: structs.AlertTypeJobDead,
		Namespace: "default", JobID: "etl", Message: "Job etl is dead",
		Deliveries: []*structs.AlertDelivery{{WebhookName: "pager", Success: false, Error: "boom", Attempts: 3}}}
	must.NoError(t, state.UpsertAlerts(structs.MsgTypeTestSetup, 1000, []*structs.Alert{nodeAlert}))
	must.NoError(t, state.UpsertAlerts(structs.MsgTypeTestSetup, 1001, []*structs.Alert{jobAlert}))

	ui = cli.NewMockUi()
	cmd = &AlertsCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, cmd.Run([]string{"-address=" + url}))
	out := ui.OutputWriter.String()
	must.StrContains(t, out, "node-down")
	must.StrContains(t, out, "job-dead")
	must.StrContains(t, out, "0/1")

	ui = cli.NewMockUi()
	cmd = &AlertsCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, cmd.Run([]string{"-address=" + url, "-type", "node-down"}))
	must.StrNotContains(t, ui.OutputWriter.String(), "job-dead")

	ui = cli.NewMockUi()
	cmd = &AlertsCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.One(t, cmd.Run([]string{"-address=" + url, "-type", "bogus"}))

	// Status by prefix shows the delivery error.
	ui = cli.NewMockUi()
	status := &AlertsStatusCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, status.Run([]string{"-address=" + url, jobAlert.ID[:8]}))
	out = ui.OutputWriter.String()
	must.StrContains(t, out, "Job etl is dead")
	must.StrContains(t, out, "boom")

	// Webhook apply, list, test and delete.
	hits := make(chan string, 4)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- r.Header.Get("Authorization")
	}))
	defer receiver.Close()

	ui = cli.NewMockUi()
	apply := &AlertsWebhookApplyCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, apply.Run([]string{"-address=" + url, "-name", "pager", "-url", receiver.URL,
		"-header", "Authorization=Bearer x", "-type", "job-dead"}))

	// Updating the URL only keeps the header.
	ui = cli.NewMockUi()
	apply = &AlertsWebhookApplyCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, apply.Run([]string{"-address=" + url, "-name", "pager", "-url", receiver.URL + "/v2"}))

	hook, err := state.AlertWebhookByName(nil, "pager")
	must.NoError(t, err)
	must.Eq(t, receiver.URL+"/v2", hook.URL)
	must.Eq(t, "Bearer x", hook.Headers["Authorization"])
	must.Eq(t, []string{"job-dead"}, hook.Types)

	ui = cli.NewMockUi()
	list := &AlertsWebhookListCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, list.Run([]string{"-address=" + url}))
	must.StrContains(t, ui.OutputWriter.String(), "pager")

	ui = cli.NewMockUi()
	test := &AlertsWebhookTestCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, test.Run([]string{"-address=" + url, "pager"}))
	must.Eq(t, "Bearer x", <-hits)

	ui = cli.NewMockUi()
	del := &AlertsWebhookDeleteCommand{Meta: Meta{Ui: ui, flagAddress: url}}
	must.Zero(t, del.Run([]string{"-address=" + url, "pager"}))
	hook, err = state.AlertWebhookByName(nil, "pager")
	must.NoError(t, err)
	must.Nil(t, hook)
}
