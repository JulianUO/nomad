// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package state

import (
	"fmt"

	"github.com/hashicorp/go-memdb"
	"github.com/hashicorp/nomad/nomad/structs"
)

// Alerts returns an iterator over the alert history in creation order. Use
// SortReverse for newest first.
func (s *StateStore) Alerts(ws memdb.WatchSet, sort SortOption) (memdb.ResultIterator, error) {
	txn := s.db.ReadTxn()

	var iter memdb.ResultIterator
	var err error
	switch sort {
	case SortReverse:
		iter, err = txn.GetReverse(TableAlerts, "create")
	default:
		iter, err = txn.Get(TableAlerts, "create")
	}
	if err != nil {
		return nil, fmt.Errorf("alerts lookup failed: %w", err)
	}
	ws.Add(iter.WatchCh())
	return iter, nil
}

// AlertsByIDPrefix returns an iterator over alerts whose ID starts with the
// prefix.
func (s *StateStore) AlertsByIDPrefix(ws memdb.WatchSet, prefix string) (memdb.ResultIterator, error) {
	txn := s.db.ReadTxn()
	iter, err := txn.Get(TableAlerts, indexID+"_prefix", prefix)
	if err != nil {
		return nil, fmt.Errorf("alerts lookup failed: %w", err)
	}
	ws.Add(iter.WatchCh())
	return iter, nil
}

// AlertByID returns the alert with the given ID, or nil.
func (s *StateStore) AlertByID(ws memdb.WatchSet, id string) (*structs.Alert, error) {
	txn := s.db.ReadTxn()
	watchCh, raw, err := txn.FirstWatch(TableAlerts, indexID, id)
	if err != nil {
		return nil, fmt.Errorf("alert lookup failed: %w", err)
	}
	ws.Add(watchCh)
	if raw == nil {
		return nil, nil
	}
	return raw.(*structs.Alert), nil
}

// UpsertAlerts records new alerts or replaces existing ones (to store
// delivery results), then trims the history to structs.AlertHistoryLimit.
func (s *StateStore) UpsertAlerts(msgType structs.MessageType, index uint64, alerts []*structs.Alert) error {
	txn := s.db.WriteTxnMsgT(msgType, index)
	defer txn.Abort()

	for _, alert := range alerts {
		if alert == nil || alert.ID == "" {
			continue
		}
		existing, err := txn.First(TableAlerts, indexID, alert.ID)
		if err != nil {
			return fmt.Errorf("alert lookup failed: %w", err)
		}
		if existing != nil {
			alert.CreateIndex = existing.(*structs.Alert).CreateIndex
		} else {
			alert.CreateIndex = index
		}
		alert.ModifyIndex = index
		if err := txn.Insert(TableAlerts, alert); err != nil {
			return fmt.Errorf("alert insert failed: %w", err)
		}
	}

	if err := pruneAlertsTxn(txn, structs.AlertHistoryLimit); err != nil {
		return err
	}

	if err := txn.Insert("index", &IndexEntry{TableAlerts, index}); err != nil {
		return fmt.Errorf("index update failed: %w", err)
	}
	return txn.Commit()
}

// pruneAlertsTxn deletes the oldest alerts beyond limit.
func pruneAlertsTxn(txn *txn, limit int) error {
	iter, err := txn.GetReverse(TableAlerts, "create")
	if err != nil {
		return fmt.Errorf("alerts lookup failed: %w", err)
	}
	var stale []any
	n := 0
	for raw := iter.Next(); raw != nil; raw = iter.Next() {
		n++
		if n > limit {
			stale = append(stale, raw)
		}
	}
	for _, raw := range stale {
		if err := txn.Delete(TableAlerts, raw); err != nil {
			return fmt.Errorf("alert delete failed: %w", err)
		}
	}
	return nil
}

// AlertWebhooks returns an iterator over all webhooks, ordered by name.
func (s *StateStore) AlertWebhooks(ws memdb.WatchSet) (memdb.ResultIterator, error) {
	txn := s.db.ReadTxn()
	iter, err := txn.Get(TableAlertWebhooks, indexName)
	if err != nil {
		return nil, fmt.Errorf("alert webhooks lookup failed: %w", err)
	}
	ws.Add(iter.WatchCh())
	return iter, nil
}

// AlertWebhookByID returns the webhook with the given ID, or nil.
func (s *StateStore) AlertWebhookByID(ws memdb.WatchSet, id string) (*structs.AlertWebhook, error) {
	txn := s.db.ReadTxn()
	watchCh, raw, err := txn.FirstWatch(TableAlertWebhooks, indexID, id)
	if err != nil {
		return nil, fmt.Errorf("alert webhook lookup failed: %w", err)
	}
	ws.Add(watchCh)
	if raw == nil {
		return nil, nil
	}
	return raw.(*structs.AlertWebhook), nil
}

// AlertWebhookByName returns the webhook with the given name, or nil.
func (s *StateStore) AlertWebhookByName(ws memdb.WatchSet, name string) (*structs.AlertWebhook, error) {
	txn := s.db.ReadTxn()
	watchCh, raw, err := txn.FirstWatch(TableAlertWebhooks, indexName, name)
	if err != nil {
		return nil, fmt.Errorf("alert webhook lookup failed: %w", err)
	}
	ws.Add(watchCh)
	if raw == nil {
		return nil, nil
	}
	return raw.(*structs.AlertWebhook), nil
}

// UpsertAlertWebhooks creates or updates webhooks. Names must be unique.
func (s *StateStore) UpsertAlertWebhooks(msgType structs.MessageType, index uint64, hooks []*structs.AlertWebhook) error {
	txn := s.db.WriteTxnMsgT(msgType, index)
	defer txn.Abort()

	for _, hook := range hooks {
		if hook == nil {
			continue
		}
		existing, err := txn.First(TableAlertWebhooks, indexID, hook.ID)
		if err != nil {
			return fmt.Errorf("alert webhook lookup failed: %w", err)
		}
		sameName, err := txn.First(TableAlertWebhooks, indexName, hook.Name)
		if err != nil {
			return fmt.Errorf("alert webhook lookup failed: %w", err)
		}
		if sameName != nil && sameName.(*structs.AlertWebhook).ID != hook.ID {
			return fmt.Errorf("alert webhook named %q already exists", hook.Name)
		}
		if existing != nil {
			hook.CreateIndex = existing.(*structs.AlertWebhook).CreateIndex
		} else {
			hook.CreateIndex = index
		}
		hook.ModifyIndex = index
		if err := txn.Insert(TableAlertWebhooks, hook); err != nil {
			return fmt.Errorf("alert webhook insert failed: %w", err)
		}
	}

	if err := txn.Insert("index", &IndexEntry{TableAlertWebhooks, index}); err != nil {
		return fmt.Errorf("index update failed: %w", err)
	}
	return txn.Commit()
}

// DeleteAlertWebhooks deletes webhooks by ID. Unknown IDs are an error.
func (s *StateStore) DeleteAlertWebhooks(msgType structs.MessageType, index uint64, ids []string) error {
	txn := s.db.WriteTxnMsgT(msgType, index)
	defer txn.Abort()

	for _, id := range ids {
		existing, err := txn.First(TableAlertWebhooks, indexID, id)
		if err != nil {
			return fmt.Errorf("alert webhook lookup failed: %w", err)
		}
		if existing == nil {
			return fmt.Errorf("alert webhook %q not found", id)
		}
		if err := txn.Delete(TableAlertWebhooks, existing); err != nil {
			return fmt.Errorf("alert webhook delete failed: %w", err)
		}
	}

	if err := txn.Insert("index", &IndexEntry{TableAlertWebhooks, index}); err != nil {
		return fmt.Errorf("index update failed: %w", err)
	}
	return txn.Commit()
}

// AlertRestore restores an alert from a snapshot.
func (r *StateRestore) AlertRestore(alert *structs.Alert) error {
	if err := r.txn.Insert(TableAlerts, alert); err != nil {
		return fmt.Errorf("alert insert failed: %w", err)
	}
	return nil
}

// AlertWebhookRestore restores a webhook from a snapshot.
func (r *StateRestore) AlertWebhookRestore(hook *structs.AlertWebhook) error {
	if err := r.txn.Insert(TableAlertWebhooks, hook); err != nil {
		return fmt.Errorf("alert webhook insert failed: %w", err)
	}
	return nil
}
