// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package honeytoken

import (
	"context"
	"errors"
	"testing"

	log "github.com/hashicorp/go-hclog"
	"github.com/hashicorp/nomad/honeytoken/event"
	"github.com/hashicorp/nomad/honeytoken/notify"
	"github.com/shoenig/test/must"
)

type countingNotifier struct{ n int }

func (c *countingNotifier) Name() string { return "counting" }
func (c *countingNotifier) Notify(context.Context, event.Event) error {
	c.n++
	return nil
}

func TestGuard_RecordAndNotifyMode(t *testing.T) {
	cases := []struct {
		name       string
		mode       string
		routed     bool
		recordErr  error
		wantNotify int
	}{
		{"always notifies even when routed", NotifyModeAlways, true, nil, 1},
		{"fallback skips notifiers when a webhook takes it", NotifyModeFallback, true, nil, 0},
		{"fallback notifies when no webhook takes it", NotifyModeFallback, false, nil, 1},
		{"fallback notifies when recording fails", NotifyModeFallback, true, errors.New("no servers"), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			on := true
			cfg := &Config{Enabled: &on, ClusterKey: testKey, NotifyMode: tc.mode}
			must.NoError(t, cfg.Finalize())
			g, err := NewGuard(cfg, "http://127.0.0.1:1", log.NewNullLogger())
			must.NoError(t, err)
			n := &countingNotifier{}
			g.notifiers = []notify.Notifier{n}
			var recorded []event.Event
			g.SetRecorder(func(_ context.Context, e event.Event) (bool, error) {
				recorded = append(recorded, e)
				return tc.routed && tc.recordErr == nil, tc.recordErr
			})

			g.handle("tok", testAlloc[:18], event.Event{Kind: event.KindNomad, FirstUse: true})
			must.Len(t, 1, recorded)
			must.Eq(t, tc.wantNotify, n.n)
		})
	}
}

func TestConfig_NotifyMode(t *testing.T) {
	on := true
	cfg := &Config{Enabled: &on, ClusterKey: testKey}
	must.NoError(t, cfg.Finalize())
	must.Eq(t, NotifyModeAlways, cfg.NotifyMode)

	cfg = &Config{Enabled: &on, ClusterKey: testKey, NotifyMode: "sometimes"}
	must.ErrorContains(t, cfg.Finalize(), "notify_mode")

	cfg = &Config{Enabled: &on, ClusterKey: testKey, EventSecret: "short"}
	must.ErrorContains(t, cfg.Finalize(), "event_secret")
}

func TestGuard_ClientBehindProxy(t *testing.T) {
	on := true
	cfg := &Config{Enabled: &on, ClusterKey: testKey, TrustedProxies: []string{"203.0.113.128/25", "192.0.2.7"}}
	must.NoError(t, cfg.Finalize())
	g, err := NewGuard(cfg, "http://127.0.0.1:1", log.NewNullLogger())
	must.NoError(t, err)

	cases := []struct {
		name string
		peer string
		xff  []string
		want string
	}{
		{"trusted proxy relays the client", "203.0.113.130", []string{"203.0.113.9"}, "203.0.113.9"},
		{"chain of trusted hops, rightmost untrusted wins", "203.0.113.130", []string{"198.51.100.1", "203.0.113.9", "192.0.2.7"}, "203.0.113.9"},
		{"a client cannot forge its own source", "203.0.113.50", []string{"198.51.100.1"}, ""},
		{"no header, nothing to say", "203.0.113.130", nil, ""},
		{"every hop is a proxy", "203.0.113.130", []string{"192.0.2.7"}, ""},
		{"garbage in the header is not trusted", "203.0.113.130", []string{"not-an-ip"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			must.Eq(t, tc.want, g.clientBehindProxy(tc.peer, tc.xff))
		})
	}

	bad := &Config{Enabled: &on, ClusterKey: testKey, TrustedProxies: []string{"10.0.0.0/99"}}
	must.Error(t, bad.Finalize())
}

func TestGuard_DuplicateAndResolver(t *testing.T) {
	on := true
	cfg := &Config{Enabled: &on, ClusterKey: testKey}
	must.NoError(t, cfg.Finalize())
	g, err := NewGuard(cfg, "http://127.0.0.1:1", log.NewNullLogger())
	must.NoError(t, err)
	n := &countingNotifier{}
	g.notifiers = []notify.Notifier{n}

	g.SetResolver(func(_ context.Context, prefix string) (event.Workload, error) {
		return event.Workload{Namespace: "plataforma", Job: "api", AllocationID: prefix}, nil
	})
	var seen event.Event
	g.SetRecorder(func(_ context.Context, e event.Event) (bool, error) {
		seen = e
		return false, ErrDuplicate
	})

	g.handle("tok", testAlloc[:18], event.Event{Kind: event.KindNomad, FirstUse: true})
	// The workload came from the resolver, not from the HTTP fallback.
	must.Eq(t, "plataforma/api", seen.Workload.Service())
	// Another server already announced it: no second notification.
	must.Eq(t, 0, n.n)
}
