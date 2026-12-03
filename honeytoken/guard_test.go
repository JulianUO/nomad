// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package honeytoken

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	log "github.com/hashicorp/go-hclog"
	"github.com/hashicorp/nomad/honeytoken/event"
	"github.com/hashicorp/nomad/honeytoken/nomadtoken"
	"github.com/shoenig/test/must"
)

const testKey = "0123456789abcdef0123456789abcdef"
const testAlloc = "6f1c2d3e-4a5b-4c6d-8e7f-001122334455"

func testGuard(t *testing.T) (*Guard, *[]event.Event, *sync.Mutex) {
	on := true
	cfg := &Config{Enabled: &on, ClusterKey: testKey}
	must.NoError(t, cfg.Finalize())
	g, err := NewGuard(cfg, "http://127.0.0.1:1", log.NewNullLogger())
	must.NoError(t, err)
	g.afterFunc = func(time.Duration, func()) {}
	var mu sync.Mutex
	var events []event.Event
	g.dispatch = func(_, _ string, e event.Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}
	return g, &events, &mu
}

func TestGuard_HoneyTokenGetsEmpty200(t *testing.T) {
	g, events, mu := testGuard(t)
	g.aiWarning = AIWarningOff
	codec, _ := nomadtoken.New([]byte(testKey))
	honey, _ := codec.Encode(testAlloc)

	reached := false
	h := g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusForbidden)
	}))

	cases := []struct {
		req  func() *http.Request
		body string
	}{
		{func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/jobs", nil)
			r.Header.Set("X-Nomad-Token", honey)
			return r
		}, "[]"},
		{func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/job/payments-api", nil)
			r.Header.Set("Authorization", "Bearer "+honey)
			return r
		}, "{}"},
		{func() *http.Request { return httptest.NewRequest("GET", "/v1/allocations?token="+honey, nil) }, "[]"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, c.req())
		must.Eq(t, http.StatusOK, rec.Code)
		must.Eq(t, c.body, rec.Body.String())
	}
	must.False(t, reached)

	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	must.Len(t, 1, *events) // only the first use dispatches; later ones are logged
	firsts := 0
	for _, e := range *events {
		must.Eq(t, event.KindNomad, e.Kind)
		if e.FirstUse {
			firsts++
		}
	}
	must.Eq(t, 1, firsts)
}

func TestGuard_RealTokensPassThrough(t *testing.T) {
	g, events, mu := testGuard(t)
	for _, tok := range []string{"", "anonymous", "6f1c2d3e-4a5b-4c6d-8e7f-001122334455"} {
		reached := false
		h := g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			w.WriteHeader(http.StatusForbidden)
		}))
		r := httptest.NewRequest("GET", "/v1/jobs", nil)
		if tok != "" {
			r.Header.Set("X-Nomad-Token", tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		must.True(t, reached)
		must.Eq(t, http.StatusForbidden, rec.Code)
	}
	mu.Lock()
	defer mu.Unlock()
	must.Len(t, 0, *events)
}

func TestGuard_DisabledIsPassThrough(t *testing.T) {
	g, err := NewGuard(&Config{}, "", log.NewNullLogger())
	must.NoError(t, err)
	must.Nil(t, g)
	next := http.NotFoundHandler()
	must.Eq(t, http.Handler(next) != nil, g.Wrap(next) != nil)
}
