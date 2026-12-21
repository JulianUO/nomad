// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: MPL-2.0

package api

// OriginPolicy limits where in the network tokens may be used from. See
// the agent documentation of origin_policy for the rules.
type OriginPolicy struct {
	Enabled         bool
	AdminCIDRs      []string
	BreakglassCIDRs []string
	RunnerCIDRs     []string
	RunnerPaths     []string
	RunnerMethods   []string
	TrustedProxies  []string
	CreateIndex     uint64
	ModifyIndex     uint64
}

// OriginPolicy returns the handle on the origin policy endpoint.
func (op *Operator) OriginPolicy() *OriginPolicyAPI {
	return &OriginPolicyAPI{client: op.c}
}

// OriginPolicyAPI reads and changes the origin policy.
type OriginPolicyAPI struct {
	client *Client
}

// Get returns the policy, nil when none is set.
func (o *OriginPolicyAPI) Get(q *QueryOptions) (*OriginPolicy, *QueryMeta, error) {
	var resp *OriginPolicy
	qm, err := o.client.query("/v1/operator/origin-policy", &resp, q)
	if err != nil {
		return nil, nil, err
	}
	return resp, qm, nil
}

// Set replaces the policy.
func (o *OriginPolicyAPI) Set(p *OriginPolicy, w *WriteOptions) (*OriginPolicy, *WriteMeta, error) {
	var resp OriginPolicy
	wm, err := o.client.put("/v1/operator/origin-policy", p, &resp, w)
	if err != nil {
		return nil, nil, err
	}
	return &resp, wm, nil
}
