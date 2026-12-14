// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package state

import (
	"testing"

	"github.com/hashicorp/go-memdb"
	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/helper/uuid"
	"github.com/hashicorp/nomad/nomad/structs"
	"github.com/shoenig/test/must"
)

func TestStateStore_Alerts(t *testing.T) {
	ci.Parallel(t)
	store := testStateStore(t)

	a1 := &structs.Alert{ID: uuid.Generate(), Type: structs.AlertTypeNodeDown}
	a2 := &structs.Alert{ID: uuid.Generate(), Type: structs.AlertTypeJobDead}
	must.NoError(t, store.UpsertAlerts(structs.MsgTypeTestSetup, 10, []*structs.Alert{a1}))
	must.NoError(t, store.UpsertAlerts(structs.MsgTypeTestSetup, 11, []*structs.Alert{a2}))

	// Newest first with SortReverse.
	iter, err := store.Alerts(memdb.NewWatchSet(), SortReverse)
	must.NoError(t, err)
	must.Eq(t, a2.ID, iter.Next().(*structs.Alert).ID)
	must.Eq(t, a1.ID, iter.Next().(*structs.Alert).ID)
	must.Nil(t, iter.Next())

	// Updating delivery results keeps the create index.
	update := a1.Copy()
	update.Deliveries = []*structs.AlertDelivery{{WebhookName: "w", Success: true}}
	must.NoError(t, store.UpsertAlerts(structs.MsgTypeTestSetup, 12, []*structs.Alert{update}))
	got, err := store.AlertByID(nil, a1.ID)
	must.NoError(t, err)
	must.Eq(t, 10, got.CreateIndex)
	must.Eq(t, 12, got.ModifyIndex)
	must.Len(t, 1, got.Deliveries)

	idx, err := store.Index(TableAlerts)
	must.NoError(t, err)
	must.Eq(t, 12, idx)

	// Unknown IDs are not an error.
	missing, err := store.AlertByID(nil, "not-a-uuid")
	must.NoError(t, err)
	must.Nil(t, missing)
}

func TestStateStore_AlertsPrune(t *testing.T) {
	ci.Parallel(t)
	store := testStateStore(t)

	var alerts []*structs.Alert
	for range structs.AlertHistoryLimit + 5 {
		alerts = append(alerts, &structs.Alert{ID: uuid.Generate(), Type: structs.AlertTypeNodeDown})
	}
	// Insert in two batches so they have different create indexes.
	must.NoError(t, store.UpsertAlerts(structs.MsgTypeTestSetup, 10, alerts[:5]))
	must.NoError(t, store.UpsertAlerts(structs.MsgTypeTestSetup, 11, alerts[5:]))

	iter, err := store.Alerts(nil, SortDefault)
	must.NoError(t, err)
	n := 0
	for raw := iter.Next(); raw != nil; raw = iter.Next() {
		must.Eq(t, 11, raw.(*structs.Alert).CreateIndex, must.Sprint("oldest alerts are pruned first"))
		n++
	}
	must.Eq(t, structs.AlertHistoryLimit, n)
}

func TestStateStore_AlertWebhooks(t *testing.T) {
	ci.Parallel(t)
	store := testStateStore(t)

	h1 := &structs.AlertWebhook{ID: uuid.Generate(), Name: "b-pager", URL: "https://a"}
	h2 := &structs.AlertWebhook{ID: uuid.Generate(), Name: "a-chat", URL: "https://b"}
	must.NoError(t, store.UpsertAlertWebhooks(structs.MsgTypeTestSetup, 10, []*structs.AlertWebhook{h1, h2}))

	iter, err := store.AlertWebhooks(nil)
	must.NoError(t, err)
	must.Eq(t, "a-chat", iter.Next().(*structs.AlertWebhook).Name, must.Sprint("ordered by name"))

	byName, err := store.AlertWebhookByName(nil, "b-pager")
	must.NoError(t, err)
	must.Eq(t, h1.ID, byName.ID)

	// A second webhook cannot take an existing name.
	dup := &structs.AlertWebhook{ID: uuid.Generate(), Name: "b-pager", URL: "https://c"}
	must.ErrorContains(t, store.UpsertAlertWebhooks(structs.MsgTypeTestSetup, 11, []*structs.AlertWebhook{dup}), "already exists")

	// Renaming in place works and keeps the create index.
	rename := h1.Copy()
	rename.Name = "c-pager"
	must.NoError(t, store.UpsertAlertWebhooks(structs.MsgTypeTestSetup, 12, []*structs.AlertWebhook{rename}))
	got, err := store.AlertWebhookByID(nil, h1.ID)
	must.NoError(t, err)
	must.Eq(t, "c-pager", got.Name)
	must.Eq(t, 10, got.CreateIndex)

	must.NoError(t, store.DeleteAlertWebhooks(structs.MsgTypeTestSetup, 13, []string{h1.ID}))
	got, err = store.AlertWebhookByID(nil, h1.ID)
	must.NoError(t, err)
	must.Nil(t, got)
	must.Error(t, store.DeleteAlertWebhooks(structs.MsgTypeTestSetup, 14, []string{h1.ID}))
}

func TestStateStore_ChangeObserver(t *testing.T) {
	ci.Parallel(t)

	var seen []Changes
	config := TestStateStorePublisher(t)
	config.ChangeObserver = func(c Changes) { seen = append(seen, c) }
	store, err := NewStateStore(config)
	must.NoError(t, err)
	seen = nil // ignore the initialization writes

	hook := &structs.AlertWebhook{ID: uuid.Generate(), Name: "x", URL: "https://a"}
	must.NoError(t, store.UpsertAlertWebhooks(structs.MsgTypeTestSetup, 10, []*structs.AlertWebhook{hook}))
	must.Len(t, 1, seen)
	must.Eq(t, 10, seen[0].Index)

	// Aborted transactions are not observed.
	must.Error(t, store.DeleteAlertWebhooks(structs.MsgTypeTestSetup, 11, []string{"missing"}))
	must.Len(t, 1, seen)
}
