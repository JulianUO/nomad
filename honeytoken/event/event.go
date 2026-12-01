// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package event defines the record every detector emits when a honey token is used.
package event

import (
	"fmt"
	"time"
)

// Token kinds.
const (
	KindVault = "VAULT_TOKEN"
	KindNomad = "NOMAD_TOKEN"
)

// Workload identifies the Nomad allocation a honey token was issued to.
type Workload struct {
	Namespace    string `json:"namespace"`
	Job          string `json:"job"`
	Group        string `json:"group"`
	Task         string `json:"task"`
	AllocationID string `json:"allocation_id"`
}

// Service returns a short human name for the workload.
func (w Workload) Service() string {
	if w.Job == "" {
		return "unknown service"
	}
	s := fmt.Sprintf("%s/%s", w.Namespace, w.Job)
	if w.Group != "" {
		s += "/" + w.Group
	}
	if w.Task != "" {
		s += "/" + w.Task
	}
	return s
}

// Event is one detected use of a honey token.
type Event struct {
	Kind       string    `json:"kind"`        // VAULT_TOKEN or NOMAD_TOKEN
	Detector   string    `json:"detector"`    // vault-plugin, vault-audit, nomad-http
	Workload   Workload  `json:"workload"`    // who the token belonged to
	TokenRef   string    `json:"token_ref"`   // accessor or token fingerprint, never the secret
	Method     string    `json:"method"`      // HTTP method or Vault operation
	Path       string    `json:"path"`        // requested path
	RemoteAddr string    `json:"remote_addr"` // attacker address as seen by the detector
	Time       time.Time `json:"time"`
	FirstUse   bool      `json:"first_use"` // true only for the use that raised the alarm
	Action     string    `json:"action"`    // response action applied (alert, stop-alloc, stop-job)
	ActionErr  string    `json:"action_error,omitempty"`
}

// Summary is a one-line description used by notifiers.
func (e Event) Summary() string {
	return fmt.Sprintf("Honey %s used for %s: %s %s from %s",
		e.Kind, e.Workload.Service(), e.Method, e.Path, e.RemoteAddr)
}
