// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package state

import (
	"fmt"

	"github.com/hashicorp/go-memdb"
	"github.com/hashicorp/nomad/nomad/structs"
)

// OriginPolicy returns the origin policy, or nil when none was ever set.
func (s *StateStore) OriginPolicy(ws memdb.WatchSet) (*structs.OriginPolicy, error) {
	txn := s.db.ReadTxn()
	watchCh, raw, err := txn.FirstWatch(TableOriginPolicy, indexID, structs.OriginPolicyID)
	if err != nil {
		return nil, fmt.Errorf("origin policy lookup failed: %w", err)
	}
	ws.Add(watchCh)
	if raw == nil {
		return nil, nil
	}
	return raw.(*structs.OriginPolicy), nil
}

// UpsertOriginPolicy replaces the origin policy.
func (s *StateStore) UpsertOriginPolicy(msgType structs.MessageType, index uint64, policy *structs.OriginPolicy) error {
	txn := s.db.WriteTxnMsgT(msgType, index)
	defer txn.Abort()

	existing, err := txn.First(TableOriginPolicy, indexID, structs.OriginPolicyID)
	if err != nil {
		return fmt.Errorf("origin policy lookup failed: %w", err)
	}
	policy = policy.Copy()
	policy.Canonicalize()
	if existing != nil {
		policy.CreateIndex = existing.(*structs.OriginPolicy).CreateIndex
	} else {
		policy.CreateIndex = index
	}
	policy.ModifyIndex = index
	if err := txn.Insert(TableOriginPolicy, policy); err != nil {
		return fmt.Errorf("origin policy insert failed: %w", err)
	}
	if err := txn.Insert("index", &IndexEntry{TableOriginPolicy, index}); err != nil {
		return fmt.Errorf("index update failed: %w", err)
	}
	return txn.Commit()
}

// OriginPolicyRestore restores the policy from a snapshot.
func (r *StateRestore) OriginPolicyRestore(policy *structs.OriginPolicy) error {
	if err := r.txn.Insert(TableOriginPolicy, policy); err != nil {
		return fmt.Errorf("origin policy insert failed: %w", err)
	}
	return nil
}
