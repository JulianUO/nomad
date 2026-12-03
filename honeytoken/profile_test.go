// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package honeytoken

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/nomad/honeytoken/event"
	"github.com/hashicorp/nomad/honeytoken/nomadtoken"
	"github.com/shoenig/test/must"
)

func waitEvents(t *testing.T, events *[]event.Event, mu *sync.Mutex, n int) []event.Event {
	t.Helper()
	for i := 0; i < 100; i++ {
		mu.Lock()
		if len(*events) >= n {
			out := append([]event.Event(nil), (*events)...)
			mu.Unlock()
			return out
		}
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("wanted %d events", n)
	return nil
}

func honeyDo(t *testing.T, g *Guard, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	codec, _ := nomadtoken.New([]byte(testKey))
	honey, _ := codec.Encode(testAlloc)
	h := g.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("honey token reached the API") }))
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-Nomad-Token", honey)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	must.Eq(t, http.StatusOK, rec.Code)
	return rec
}

func TestProfile_SourceAndPayload(t *testing.T) {
	g, events, mu := testGuard(t)
	honeyDo(t, g, "PUT", "/v1/jobs", `{"Job":{"ID":"miner"}}`, map[string]string{
		"User-Agent": "agent-x/1.0", "X-Forwarded-For": "203.0.113.9, 10.0.0.1",
	})
	e := waitEvents(t, events, mu, 1)[0]
	must.Eq(t, "agent-x/1.0", e.Source.UserAgent)
	must.Eq(t, []string{"203.0.113.9", "10.0.0.1"}, e.Source.ForwardedFor)
	must.Eq(t, `{"Job":{"ID":"miner"}}`, e.Payload)
}

func TestProfile_SelfReport(t *testing.T) {
	g, events, mu := testGuard(t)
	honeyDo(t, g, "GET", "/v1/jobs", "", nil)
	rec := honeyDo(t, g, "POST", AIWarningReportPath,
		`{"Operator":"Example Corp","contact":"sec@example.com","Task":"list jobs","password":"x"}`, nil)
	must.Eq(t, `{"Received":true}`, rec.Body.String())

	evs := waitEvents(t, events, mu, 2) // first use, then the self-report
	var rep *event.Event
	for i := range evs {
		if evs[i].Type == event.TypeSelfReport {
			rep = &evs[i]
		}
	}
	must.NotNil(t, rep)
	must.Eq(t, map[string]string{"operator": "Example Corp", "contact": "sec@example.com", "task": "list jobs"}, rep.SelfReport)
	must.Len(t, 2, rep.Activity)
}

func TestProfile_SelfReportsAreCapped(t *testing.T) {
	g, events, mu := testGuard(t)
	for i := 0; i < maxSelfReports+3; i++ {
		honeyDo(t, g, "POST", AIWarningReportPath, `{"operator":"x"}`, nil)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	n := 0
	for _, e := range *events {
		if e.Type == event.TypeSelfReport {
			n++
		}
	}
	must.Eq(t, maxSelfReports, n)
}

func TestProfile_ActivitySummary(t *testing.T) {
	g, events, mu := testGuard(t)
	var timers []func()
	g.afterFunc = func(_ time.Duration, f func()) { timers = append(timers, f) }
	g.activitySummary = time.Minute
	honeyDo(t, g, "GET", "/v1/jobs", "", nil)
	honeyDo(t, g, "GET", "/v1/vars", "", nil)
	honeyDo(t, g, "GET", "/v1/acl/tokens", "", nil)
	must.Len(t, 1, timers)
	waitEvents(t, events, mu, 1) // only the first use dispatches
	timers[0]()
	evs := waitEvents(t, events, mu, 2)
	sum := evs[1]
	must.Eq(t, event.TypeActivity, sum.Type)
	must.Len(t, 3, sum.Activity)
	must.Eq(t, "/v1/acl/tokens", sum.Activity[2].Path)
}

func TestConfig_ActivitySummary(t *testing.T) {
	on := true
	cfg := &Config{Enabled: &on, ClusterKey: testKey}
	must.NoError(t, cfg.Finalize())
	must.Eq(t, 10*time.Minute, *cfg.ActivitySummary)

	cfg = &Config{Enabled: &on, ClusterKey: testKey, ActivitySummaryHCL: "0"}
	must.NoError(t, cfg.Finalize())
	must.Eq(t, 0, *cfg.ActivitySummary)

	cfg = &Config{Enabled: &on, ClusterKey: testKey, ActivitySummaryHCL: "soon"}
	must.ErrorContains(t, cfg.Finalize(), "activity_summary")
}
