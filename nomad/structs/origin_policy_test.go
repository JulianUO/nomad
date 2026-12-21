// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package structs

import (
	"net"
	"net/http"
	"testing"

	"github.com/hashicorp/nomad/ci"
	"github.com/shoenig/test/must"
)

func TestOriginPolicy_Check(t *testing.T) {
	ci.Parallel(t)

	p := &OriginPolicy{
		Enabled:         true,
		AdminCIDRs:      []string{"192.0.2.0/24"},
		BreakglassCIDRs: []string{"203.0.113.7"},
		RunnerCIDRs:     []string{"198.51.100.0/24"},
	}
	p.Canonicalize()
	must.NoError(t, p.Validate())
	m, err := p.Matcher()
	must.NoError(t, err)

	admin, breakglass := net.ParseIP("192.0.2.34"), net.ParseIP("203.0.113.7")
	runner, other := net.ParseIP("198.51.100.5"), net.ParseIP("203.0.113.99")

	cases := []struct {
		name   string
		ip     net.IP
		class  OriginTokenClass
		method string
		path   string
		ws     bool
		want   bool
	}{
		{"mgmt from admin", admin, OriginTokenManagement, "GET", "/v1/jobs", false, true},
		{"mgmt from breakglass", breakglass, OriginTokenManagement, "PUT", "/v1/jobs", false, true},
		{"mgmt from runner", runner, OriginTokenManagement, "GET", "/v1/jobs", false, false},
		{"mgmt from internet", other, OriginTokenManagement, "GET", "/v1/nodes", false, false},
		{"mgmt over unix socket", nil, OriginTokenManagement, "GET", "/v1/nodes", false, true},
		{"submit from runner", runner, OriginTokenOther, "POST", "/v1/jobs", false, true},
		{"submit from admin with non-mgmt token", admin, OriginTokenOther, "POST", "/v1/jobs", false, false},
		{"submit from internet", other, OriginTokenOther, "PUT", "/v1/job/web", false, false},
		{"stop from internet", other, OriginTokenOther, "DELETE", "/v1/job/web", false, false},
		{"plan from anywhere", other, OriginTokenOther, "POST", "/v1/job/web/plan", false, true},
		{"parse from anywhere", other, OriginTokenOther, "POST", "/v1/jobs/parse", false, true},
		{"validate from anywhere", other, OriginTokenOther, "POST", "/v1/validate/job", false, true},
		{"dispatch from internet", other, OriginTokenOther, "POST", "/v1/job/web/dispatch", false, false},
		{"stop alloc from internet", other, OriginTokenOther, "POST", "/v1/allocation/abc/stop", false, false},
		{"promote deployment from internet", other, OriginTokenOther, "POST", "/v1/deployment/promote/abc", false, false},
		{"drain node from internet", other, OriginTokenOther, "POST", "/v1/node/abc/drain", false, false},
		{"read from anywhere", other, OriginTokenOther, "GET", "/v1/jobs", false, true},
		{"unrelated write", other, OriginTokenOther, "PUT", "/v1/var/x", false, true},
		{"no token", other, OriginTokenNone, "GET", "/v1/jobs", false, true},
		{"websocket without token from internet", other, OriginTokenNone, "GET", "/v1/client/allocation/x/exec", true, false},
		{"websocket without token from admin", admin, OriginTokenNone, "GET", "/v1/client/allocation/x/exec", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := m.Check(tc.ip, tc.class, tc.method, tc.path, tc.ws)
			must.Eq(t, tc.want, got, must.Sprintf("reason: %s", reason))
		})
	}

	// A disabled or missing policy allows everything.
	var none *OriginPolicy
	m, err = none.Matcher()
	must.NoError(t, err)
	ok, _ := m.Check(other, OriginTokenManagement, http.MethodGet, "/v1/jobs", false)
	must.True(t, ok)
}

func TestOriginPolicy_Validate(t *testing.T) {
	ci.Parallel(t)

	must.Error(t, (&OriginPolicy{Enabled: true}).Validate())
	must.Error(t, (&OriginPolicy{AdminCIDRs: []string{"not-a-cidr"}}).Validate())
	must.Error(t, (&OriginPolicy{RunnerPaths: []string{"v1/jobs"}}).Validate())
	must.Error(t, (&OriginPolicy{RunnerMethods: []string{"BREW"}}).Validate())
	must.NoError(t, (&OriginPolicy{Enabled: false}).Validate())
	must.NoError(t, (&OriginPolicy{Enabled: true, AdminCIDRs: []string{"192.0.2.0/24", "::1"}}).Validate())
}
