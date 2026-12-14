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
