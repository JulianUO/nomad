// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/honeytoken"
	"github.com/hashicorp/nomad/honeytoken/event"
	"github.com/hashicorp/nomad/honeytoken/nomadtoken"
	"github.com/hashicorp/nomad/nomad/mock"
	"github.com/hashicorp/nomad/nomad/structs"
	"github.com/shoenig/test/must"
)

func TestHTTP_OriginPolicy(t *testing.T) {
	ci.Parallel(t)

	httpACLTest(t, nil, func(s *TestAgent) {
		root := s.RootToken.SecretID

		// A token that may submit jobs, but is not a management token.
		policy := mock.ACLPolicy()
		policy.Rules = `namespace "default" { capabilities = ["submit-job", "read-job", "list-jobs"] }`
		var pout structs.GenericResponse
		must.NoError(t, s.Agent.RPC("ACL.UpsertPolicies", &structs.ACLPolicyUpsertRequest{
			Policies:     []*structs.ACLPolicy{policy},
			WriteRequest: structs.WriteRequest{Region: "global", AuthToken: root},
		}, &pout))
		tok := mock.ACLToken()
		tok.Type = structs.ACLClientToken
		tok.Policies = []string{policy.Name}
		var tout structs.ACLTokenUpsertResponse
		must.NoError(t, s.Agent.RPC("ACL.UpsertTokens", &structs.ACLTokenUpsertRequest{
			Tokens:       []*structs.ACLToken{tok},
			WriteRequest: structs.WriteRequest{Region: "global", AuthToken: root},
		}, &tout))
		runnerTok := tout.Tokens[0].SecretID

		handler := s.Server.originGuard.Wrap(s.Server.mux)
		do := func(from, method, path, token string, body any) *httptest.ResponseRecorder {
			var buf bytes.Buffer
			if body != nil {
				must.NoError(t, json.NewEncoder(&buf).Encode(body))
			}
			req := httptest.NewRequest(method, path, &buf)
			req.RemoteAddr = from + ":4444"
			req.Header.Set("X-Nomad-Token", token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		}

		// Without a policy nothing is restricted.
		must.Eq(t, 200, do("203.0.113.99", "GET", "/v1/jobs", root, nil).Code)

		pol := map[string]any{
			"Enabled":         true,
			"AdminCIDRs":      []string{"192.0.2.0/24"},
			"BreakglassCIDRs": []string{"203.0.113.7/32"},
			"RunnerCIDRs":     []string{"198.51.100.0/24"},
		}

		// The first policy may not lock out the person who sets it.
		rec := do("203.0.113.99", "PUT", "/v1/operator/origin-policy", root, pol)
		must.Eq(t, 400, rec.Code, must.Sprintf("body: %s", rec.Body))
		must.Eq(t, 200, do("192.0.2.11", "PUT", "/v1/operator/origin-policy", root, pol).Code)

		// Management tokens work from the admin and breakglass ranges only.
		must.Eq(t, 200, do("192.0.2.99", "GET", "/v1/jobs", root, nil).Code)
		must.Eq(t, 200, do("203.0.113.7", "GET", "/v1/jobs", root, nil).Code)
		must.Eq(t, 403, do("203.0.113.99", "GET", "/v1/jobs", root, nil).Code)
		must.Eq(t, 403, do("198.51.100.5", "GET", "/v1/jobs", root, nil).Code)

		// The policy can be read and changed only from those places.
		must.Eq(t, 403, do("203.0.113.99", "GET", "/v1/operator/origin-policy", root, nil).Code)
		must.Eq(t, 403, do("203.0.113.99", "PUT", "/v1/operator/origin-policy", root, pol).Code)
		rec = do("203.0.113.7", "GET", "/v1/operator/origin-policy", root, nil)
		must.Eq(t, 200, rec.Code)
		must.StrContains(t, rec.Body.String(), "192.0.2.0/24")

		// Other tokens may submit only from the runners, and read from anywhere.
		job := map[string]any{"Job": map[string]any{"ID": "x"}}
		must.Eq(t, 403, do("203.0.113.99", "PUT", "/v1/jobs", runnerTok, job).Code)
		must.Eq(t, 403, do("192.0.2.99", "PUT", "/v1/jobs", runnerTok, job).Code)
		must.NotEq(t, 403, do("198.51.100.5", "PUT", "/v1/jobs", runnerTok, job).Code)
		must.Eq(t, 200, do("203.0.113.99", "GET", "/v1/jobs", runnerTok, nil).Code)

		// A non-management token cannot change the policy even from an admin address.
		must.Eq(t, 403, do("192.0.2.99", "PUT", "/v1/operator/origin-policy", runnerTok, pol).Code)

		// Turning the policy off from an admin address lifts every restriction.
		pol["Enabled"] = false
		must.Eq(t, 200, do("192.0.2.11", "PUT", "/v1/operator/origin-policy", root, pol).Code)
		must.Eq(t, 200, do("203.0.113.99", "GET", "/v1/jobs", root, nil).Code)
		_ = http.StatusOK
	})
}

// Honey tokens must keep getting their empty 200 with the origin policy on,
// from any address, so an attacker never learns that the token is a decoy.
func TestHTTP_OriginPolicy_HoneyTokenStillAnswers(t *testing.T) {
	ci.Parallel(t)

	httpACLTest(t, nil, func(s *TestAgent) {
		root := s.RootToken.SecretID

		on := true
		cfg := &honeytoken.Config{Enabled: &on, ClusterKey: "0123456789abcdef0123456789abcdef"}
		must.NoError(t, cfg.Finalize())
		g, err := honeytoken.NewGuard(cfg, "http://127.0.0.1:1", hclog.NewNullLogger())
		must.NoError(t, err)
		g.SetRecorder(func(context.Context, event.Event) (bool, error) { return false, nil })
		codec, err := nomadtoken.New([]byte(cfg.ClusterKey))
		must.NoError(t, err)
		honey, err := codec.Encode("6f1c2d3e-4a5b-4c6d-8e7f-001122334455")
		must.NoError(t, err)

		// Same order as the agent: origin policy outside, honey token guard inside.
		handler := s.Server.originGuard.Wrap(g.Wrap(s.Server.mux))
		do := func(from, method, path, token string, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.RemoteAddr = from + ":4444"
			req.Header.Set("X-Nomad-Token", token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		}

		pol := map[string]any{
			"Enabled":     true,
			"AdminCIDRs":  []string{"192.0.2.0/24"},
			"RunnerCIDRs": []string{"198.51.100.0/24"},
		}
		var buf bytes.Buffer
		must.NoError(t, json.NewEncoder(&buf).Encode(pol))
		must.Eq(t, 200, do("192.0.2.11", "PUT", "/v1/operator/origin-policy", root, buf.String()).Code)

		// The real token is refused from outside, the honey token is not.
		must.Eq(t, 403, do("203.0.113.99", "GET", "/v1/jobs", root, "").Code)
		for _, from := range []string{"203.0.113.99", "192.0.2.99", "198.51.100.5"} {
			rec := do(from, "GET", "/v1/jobs", honey, "")
			must.Eq(t, 200, rec.Code, must.Sprintf("from %s: %s", from, rec.Body))
			rec = do(from, "PUT", "/v1/jobs", honey, `{"Job":{"ID":"x"}}`)
			must.Eq(t, 200, rec.Code, must.Sprintf("submit from %s: %s", from, rec.Body))
		}
	})
}
