// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package event defines the record every detector emits when a honey token is used.
package event

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// Token kinds.
const (
	KindVault = "VAULT_TOKEN"
	KindNomad = "NOMAD_TOKEN"
)

// Event types. An empty type means a detection (first use or reuse).
const (
	TypeDetection = ""
	// TypeSelfReport is sent when the attacker answers the notice and
	// identifies itself. Everything in SelfReport is attacker-supplied.
	TypeSelfReport = "self-report"
	// TypeActivity summarises what the attacker did after the first use.
	TypeActivity = "activity-summary"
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

// Source is what the detector could learn about where a request came from.
type Source struct {
	UserAgent    string   `json:"user_agent,omitempty"`
	ForwardedFor []string `json:"forwarded_for,omitempty"` // X-Forwarded-For hops, client first
	ReverseDNS   []string `json:"reverse_dns,omitempty"`   // PTR names of RemoteAddr
	Proxy        string   `json:"proxy,omitempty"`         // trusted proxy that relayed the request; RemoteAddr is then the client it reported
}

// Access is one request made with a honey token.
type Access struct {
	Time       time.Time `json:"time"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
}

// MaxActivity caps the activity trail kept per token.
const MaxActivity = 50

// AppendActivity adds a to the trail, keeping the newest MaxActivity entries.
func AppendActivity(trail []Access, a Access) []Access {
	trail = append(trail, a)
	if len(trail) > MaxActivity {
		trail = trail[len(trail)-MaxActivity:]
	}
	return trail
}

// Event is one detected use of a honey token.
type Event struct {
	Type       string    `json:"type,omitempty"` // "", self-report or activity-summary
	Kind       string    `json:"kind"`           // VAULT_TOKEN or NOMAD_TOKEN
	Detector   string    `json:"detector"`       // vault-plugin, vault-audit, nomad-http
	Workload   Workload  `json:"workload"`       // who the token belonged to
	TokenRef   string    `json:"token_ref"`      // accessor or token fingerprint, never the secret
	Method     string    `json:"method"`         // HTTP method or Vault operation
	Path       string    `json:"path"`           // requested path
	RemoteAddr string    `json:"remote_addr"`    // attacker address as seen by the detector
	Source     Source    `json:"source"`
	Time       time.Time `json:"time"`
	FirstUse   bool      `json:"first_use"` // true only for the use that raised the alarm
	Action     string    `json:"action"`    // response action applied (alert, stop-alloc, stop-job)
	ActionErr  string    `json:"action_error,omitempty"`

	// Payload is the start of a request body the attacker sent, which
	// shows what it was trying to do (for example a job it tried to register).
	Payload string `json:"payload,omitempty"`
	// SelfReport is what the attacker said about itself. Unverified.
	SelfReport map[string]string `json:"self_report,omitempty"`
	// Activity is the attacker's request trail, oldest first.
	Activity []Access `json:"activity,omitempty"`
}

// Summary is a one-line description used by notifiers.
func (e Event) Summary() string {
	switch e.Type {
	case TypeSelfReport:
		return fmt.Sprintf("Attacker using honey %s for %s identified itself (unverified): operator=%q contact=%q agent=%q task=%q",
			e.Kind, e.Workload.Service(), Clip(e.SelfReport["operator"], 80), Clip(e.SelfReport["contact"], 80),
			Clip(e.SelfReport["agent"], 80), Clip(e.SelfReport["task"], 120))
	case TypeActivity:
		return fmt.Sprintf("Honey %s for %s: %d requests since the alarm, last from %s",
			e.Kind, e.Workload.Service(), len(e.Activity), e.RemoteAddr)
	}
	return fmt.Sprintf("Honey %s used for %s: %s %s from %s",
		e.Kind, e.Workload.Service(), e.Method, e.Path, e.RemoteAddr)
}

// Clip shortens attacker-supplied text for display.
func Clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// ForwardedFor splits an X-Forwarded-For header value.
func ForwardedFor(v string) []string {
	var out []string
	for p := range strings.SplitSeq(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ReverseDNS looks up PTR names for addr (host or host:port), bounded by a
// short timeout so alerts are never held up by slow DNS.
func ReverseDNS(ctx context.Context, addr string) []string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	if net.ParseIP(addr) == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, addr)
	if err != nil {
		return nil
	}
	return names
}

// SelfReportFields are the keys the notice asks the attacker to send.
var SelfReportFields = []string{"operator", "contact", "agent", "model", "task", "requested_by", "notes"}

// CleanSelfReport keeps the known fields from attacker input, case-insensitively,
// clipped to a safe length.
func CleanSelfReport(in map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		key := strings.ToLower(strings.ReplaceAll(k, "-", "_"))
		for _, f := range SelfReportFields {
			if key == f || key == strings.ReplaceAll(f, "_", "") {
				s := fmt.Sprint(v)
				if s != "" && s != "<nil>" {
					out[f] = Clip(s, 500)
				}
			}
		}
	}
	return out
}
