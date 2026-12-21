// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package structs

import (
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
)

// OriginPolicyID is the ID of the one origin policy of a region.
const OriginPolicyID = "origin-policy"

// OriginTokenClass tells the origin policy what kind of credential a request
// carries.
type OriginTokenClass int

const (
	// OriginTokenNone is a request without a usable token. Whatever it asks
	// for is refused by the ACL system itself.
	OriginTokenNone OriginTokenClass = iota
	// OriginTokenManagement is a management (root/admin) token.
	OriginTokenManagement
	// OriginTokenOther is any other valid token: client, workload identity.
	OriginTokenOther
)

// DefaultRunnerPaths are the API prefixes that submit or change workloads.
var DefaultRunnerPaths = []string{
	"/v1/jobs", "/v1/job/", "/v1/service/",
	"/v1/deployment/", "/v1/allocation/", "/v1/client/allocation/", "/v1/node/",
}

// DefaultRunnerMethods are the HTTP methods that change state.
var DefaultRunnerMethods = []string{
	http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch,
}

// OriginPolicy limits where in the network a token may be used from. It is
// replicated through Raft and enforced by the HTTP API of every agent, where
// the address of the caller is known.
//
//   - Management tokens only work from AdminCIDRs (the admin network) or
//     BreakglassCIDRs (a public host, normally switched off).
//   - Tokens that are not management tokens can only submit or change
//     workloads (RunnerPaths with RunnerMethods) from RunnerCIDRs.
//   - The policy itself can only be changed with a management token coming
//     from AdminCIDRs or BreakglassCIDRs.
type OriginPolicy struct {
	ID string

	// Enabled switches the whole policy. A stored but disabled policy keeps
	// its content so it can be turned on again.
	Enabled bool

	AdminCIDRs      []string
	BreakglassCIDRs []string
	RunnerCIDRs     []string

	// RunnerPaths and RunnerMethods select the requests that RunnerCIDRs
	// protect. Paths are prefixes. Empty means the defaults.
	RunnerPaths   []string
	RunnerMethods []string

	// TrustedProxies are load balancers whose X-Forwarded-For header is
	// believed to find the real caller. Empty means the connection address is
	// always used.
	TrustedProxies []string

	CreateIndex uint64
	ModifyIndex uint64
}

// Canonicalize fills defaults.
func (p *OriginPolicy) Canonicalize() {
	p.ID = OriginPolicyID
	if len(p.RunnerPaths) == 0 {
		p.RunnerPaths = slices.Clone(DefaultRunnerPaths)
	}
	if len(p.RunnerMethods) == 0 {
		p.RunnerMethods = slices.Clone(DefaultRunnerMethods)
	}
	for i, m := range p.RunnerMethods {
		p.RunnerMethods[i] = strings.ToUpper(m)
	}
}

// Copy returns a deep copy.
func (p *OriginPolicy) Copy() *OriginPolicy {
	if p == nil {
		return nil
	}
	c := *p
	c.AdminCIDRs = slices.Clone(p.AdminCIDRs)
	c.BreakglassCIDRs = slices.Clone(p.BreakglassCIDRs)
	c.RunnerCIDRs = slices.Clone(p.RunnerCIDRs)
	c.RunnerPaths = slices.Clone(p.RunnerPaths)
	c.RunnerMethods = slices.Clone(p.RunnerMethods)
	c.TrustedProxies = slices.Clone(p.TrustedProxies)
	return &c
}

func parseCIDRs(field string, in []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if !strings.Contains(s, "/") {
			// A bare address is a single host.
			if ip := net.ParseIP(s); ip != nil {
				if ip.To4() != nil {
					s += "/32"
				} else {
					s += "/128"
				}
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a CIDR or IP address", field, s)
		}
		out = append(out, n)
	}
	return out, nil
}

func cidrsContain(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Validate checks the policy. An enabled policy needs at least one admin or
// breakglass range, or nobody could ever change it again.
func (p *OriginPolicy) Validate() error {
	for field, v := range map[string][]string{
		"admin_cidrs": p.AdminCIDRs, "breakglass_cidrs": p.BreakglassCIDRs,
		"runner_cidrs": p.RunnerCIDRs, "trusted_proxies": p.TrustedProxies,
	} {
		if _, err := parseCIDRs(field, v); err != nil {
			return err
		}
	}
	for _, path := range p.RunnerPaths {
		if !strings.HasPrefix(path, "/") {
			return fmt.Errorf("runner_paths: %q must start with /", path)
		}
	}
	for _, m := range p.RunnerMethods {
		switch strings.ToUpper(m) {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
			http.MethodDelete, http.MethodPatch:
		default:
			return fmt.Errorf("runner_methods: unknown method %q", m)
		}
	}
	if p.Enabled && len(p.AdminCIDRs)+len(p.BreakglassCIDRs) == 0 {
		return fmt.Errorf("an enabled policy needs admin_cidrs or breakglass_cidrs, or no one could change it")
	}
	return nil
}

// Matcher is a policy with its CIDRs parsed, ready to judge requests.
type OriginMatcher struct {
	policy                                 *OriginPolicy
	admin, breakglass, runner, trustedProx []*net.IPNet
}

// Matcher parses the policy. It returns nil for a nil or disabled policy,
// which allows everything.
func (p *OriginPolicy) Matcher() (*OriginMatcher, error) {
	if p == nil || !p.Enabled {
		return nil, nil
	}
	p = p.Copy()
	p.Canonicalize()
	m := &OriginMatcher{policy: p}
	var err error
	if m.admin, err = parseCIDRs("admin_cidrs", p.AdminCIDRs); err != nil {
		return nil, err
	}
	if m.breakglass, err = parseCIDRs("breakglass_cidrs", p.BreakglassCIDRs); err != nil {
		return nil, err
	}
	if m.runner, err = parseCIDRs("runner_cidrs", p.RunnerCIDRs); err != nil {
		return nil, err
	}
	if m.trustedProx, err = parseCIDRs("trusted_proxies", p.TrustedProxies); err != nil {
		return nil, err
	}
	return m, nil
}

// IsTrustedProxy reports whether ip is a configured load balancer.
func (m *OriginMatcher) IsTrustedProxy(ip net.IP) bool {
	return m != nil && cidrsContain(m.trustedProx, ip)
}

// IsAdminOrigin reports whether ip may use management tokens: the admin network or
// the breakglass host.
func (m *OriginMatcher) IsAdminOrigin(ip net.IP) bool {
	return m == nil || cidrsContain(m.admin, ip) || cidrsContain(m.breakglass, ip)
}

// readOnlyWrite reports requests that are the requests that use a write method but change
// nothing: parsing, validating and planning a job. They are never restricted,
// so the UI and the CLI can check a job from anywhere.
func readOnlyWrite(path string) bool {
	switch {
	case path == "/v1/jobs/parse", strings.HasPrefix(path, "/v1/validate/"):
		return true
	case strings.HasPrefix(path, "/v1/job/") && strings.HasSuffix(path, "/plan"):
		return true
	}
	return false
}

// restricted reports whether the request is one that RunnerCIDRs protect.
func (m *OriginMatcher) restricted(method, path string) bool {
	if !slices.Contains(m.policy.RunnerMethods, strings.ToUpper(method)) || readOnlyWrite(path) {
		return false
	}
	for _, prefix := range m.policy.RunnerPaths {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// Check judges one request. A nil ip is a local transport such as a unix
// socket, which is always allowed. websocketNoToken marks a websocket upgrade
// whose token is only sent after the upgrade: the strictest sources are
// required for it.
func (m *OriginMatcher) Check(ip net.IP, class OriginTokenClass, method, path string, websocketNoToken bool) (bool, string) {
	if m == nil || ip == nil {
		return true, ""
	}
	if websocketNoToken {
		if m.IsAdminOrigin(ip) || cidrsContain(m.runner, ip) {
			return true, ""
		}
		return false, fmt.Sprintf("websocket requests are not allowed from %s", ip)
	}
	switch class {
	case OriginTokenManagement:
		if m.IsAdminOrigin(ip) {
			return true, ""
		}
		return false, fmt.Sprintf("management tokens cannot be used from %s", ip)
	case OriginTokenOther:
		if m.restricted(method, path) && !cidrsContain(m.runner, ip) {
			return false, fmt.Sprintf("tokens cannot submit or change workloads from %s", ip)
		}
	}
	return true, ""
}

// OriginPolicyGetRequest reads the policy.
type OriginPolicyGetRequest struct {
	QueryOptions
}

// OriginPolicyGetResponse is the reply. Policy is nil when none is set.
type OriginPolicyGetResponse struct {
	Policy *OriginPolicy
	QueryMeta
}

// OriginPolicySetRequest replaces the policy. OriginIP is the address the
// HTTP API saw; servers do not trust it for security, only to refuse a policy
// that would lock the caller out.
type OriginPolicySetRequest struct {
	Policy *OriginPolicy
	WriteRequest
}

// OriginPolicySetResponse is the reply.
type OriginPolicySetResponse struct {
	Policy *OriginPolicy
	WriteMeta
}

// OriginPolicyUpsertRequest is the Raft message.
type OriginPolicyUpsertRequest struct {
	Policy *OriginPolicy
	WriteRequest
}
