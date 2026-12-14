// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/honeytoken"
	"github.com/hashicorp/nomad/honeytoken/event"
	"github.com/hashicorp/nomad/nomad/state"
	"github.com/hashicorp/nomad/nomad/structs"
	"github.com/hashicorp/nomad/testutil"
	"github.com/shoenig/test/must"
)

func TestHoneyEventAlert(t *testing.T) {
	ci.Parallel(t)

	now := time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
	a := honeyEventAlert(event.Event{
		Kind:       event.KindVault,
		Detector:   "vault-plugin",
		Workload:   event.Workload{Namespace: "prod", Job: "api", Group: "web", Task: "app", AllocationID: "a1"},
		Method:     "read",
		Path:       "nomad-prd-token/creds",
		RemoteAddr: "10.0.0.9",
		Source:     event.Source{UserAgent: "curl", ReverseDNS: []string{"x.example."}},
		Time:       now,
		FirstUse:   true,
		Action:     "stop-job",
	})
	must.Eq(t, structs.AlertTypeHoneytoken, a.Type)
	must.Eq(t, structs.AlertSeverityCritical, a.Severity)
	must.Eq(t, "prod", a.Namespace)
	must.Eq(t, "api", a.JobID)
	must.Eq(t, "a1", a.AllocID)
	must.Eq(t, now.UnixNano(), a.CreateTime)
	must.Eq(t, "detection", a.Details["event"])
	must.Eq(t, "VAULT_TOKEN", a.Details["token_kind"])
	must.Eq(t, "app", a.Details["task"])
	must.Eq(t, "x.example.", a.Details["reverse_dns"])
	must.Eq(t, "true", a.Details["first_use"])
	must.StrContains(t, a.Message, "Honey VAULT_TOKEN used for prod/api/web/app")

	summary := honeyEventAlert(event.Event{
		Type: event.TypeActivity, Kind: event.KindNomad,
		Activity: []event.Access{{Time: now, Method: "GET", Path: "/v1/jobs"}},
	})
	must.Eq(t, structs.AlertSeverityWarning, summary.Severity)
	must.Eq(t, "1", summary.Details["activity_count"])
	must.StrContains(t, summary.Details["activity"], "GET /v1/jobs")
	must.MapNotContainsKey(t, summary.Details, "first_use")

	report := honeyEventAlert(event.Event{
		Type: event.TypeSelfReport, Kind: event.KindNomad,
		SelfReport: map[string]string{"operator": "red team"},
	})
	must.Eq(t, "red team", report.Details["self_report.operator"])
}

func TestHTTP_HoneytokenEvent(t *testing.T) {
	ci.Parallel(t)

	const secret = "event-secret-0123456789"
	httpTest(t, func(c *Config) {
		enabled := true
		c.Honeytoken = &honeytoken.Config{
			Enabled:     &enabled,
			ClusterKey:  "0123456789abcdef0123456789abcdef",
			EventSecret: secret,
		}
	}, func(s *TestAgent) {
		testutil.WaitForLeader(t, s.Agent.RPC)

		body, err := json.Marshal(event.Event{
			Kind: event.KindVault, Detector: "vault-audit",
			Workload: event.Workload{Namespace: "default", Job: "web"},
			Method:   "read", Path: "sys/mounts", RemoteAddr: "10.0.0.1", FirstUse: true,
		})
		must.NoError(t, err)
		post := func(sig string) *httptest.ResponseRecorder {
			req, err := http.NewRequest(http.MethodPost, "/v1/honeytoken/event", bytes.NewReader(body))
			must.NoError(t, err)
			if sig != "" {
				req.Header.Set("X-Honeytoken-Signature", sig)
			}
			resp := httptest.NewRecorder()
			_, err = s.Server.HoneytokenEventRequest(resp, req)
			if err != nil {
				resp.Code = err.(HTTPCodedError).Code()
			}
			return resp
		}

		must.Eq(t, http.StatusForbidden, post("").Code)
		must.Eq(t, http.StatusForbidden, post("sha256=00").Code)

		m := hmac.New(sha256.New, []byte(secret))
		m.Write(body)
		must.Eq(t, http.StatusOK, post("sha256="+hex.EncodeToString(m.Sum(nil))).Code)

		iter, err := s.Agent.Server().State().Alerts(nil, state.SortDefault)
		must.NoError(t, err)
		raw := iter.Next()
		must.NotNil(t, raw)
		alert := raw.(*structs.Alert)
		must.Eq(t, structs.AlertTypeHoneytoken, alert.Type)
		must.Eq(t, "vault-audit", alert.Details["detector"])
		must.Eq(t, "sys/mounts", alert.Details["path"])
	})
}

func TestHTTP_HoneytokenEvent_Disabled(t *testing.T) {
	ci.Parallel(t)
	httpTest(t, nil, func(s *TestAgent) {
		req, err := http.NewRequest(http.MethodPost, "/v1/honeytoken/event", bytes.NewReader([]byte("{}")))
		must.NoError(t, err)
		_, err = s.Server.HoneytokenEventRequest(httptest.NewRecorder(), req)
		must.Error(t, err)
		must.Eq(t, http.StatusNotFound, err.(HTTPCodedError).Code())
	})
}
