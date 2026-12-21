// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package nomad

import (
	"net/http"
	"time"

	"github.com/hashicorp/go-memdb"
	metrics "github.com/hashicorp/go-metrics"
	"github.com/hashicorp/nomad/nomad/state"
	"github.com/hashicorp/nomad/nomad/structs"
)

// OriginPolicy is the endpoint for the origin policy: where in the network
// tokens may be used from. The agents' HTTP APIs enforce it, because only
// they know the address of the caller. This endpoint only stores it.
//
// Reading and changing need a management token. Agents read it with their
// node secret (clients) or from the local state (servers).
type OriginPolicy struct {
	srv *Server
	ctx *RPCContext
}

func NewOriginPolicyEndpoint(srv *Server, ctx *RPCContext) *OriginPolicy {
	return &OriginPolicy{srv: srv, ctx: ctx}
}

// Get returns the policy, nil when none is set.
func (o *OriginPolicy) Get(args *structs.OriginPolicyGetRequest, reply *structs.OriginPolicyGetResponse) error {
	authErr := o.srv.Authenticate(o.ctx, args)
	if done, err := o.srv.forward("OriginPolicy.Get", args, args, reply); done {
		return err
	}
	o.srv.MeasureRPCRate("origin_policy", structs.RateMetricRead, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "origin_policy", "get"}, time.Now())

	if identity := args.GetIdentity(); identity == nil || identity.ClientID == "" {
		aclObj, err := o.srv.ResolveACL(args)
		if err != nil {
			return err
		}
		if !aclObj.IsManagement() {
			return structs.ErrPermissionDenied
		}
	}

	opts := blockingOptions{
		queryOpts: &args.QueryOptions,
		queryMeta: &reply.QueryMeta,
		run: func(ws memdb.WatchSet, store *state.StateStore) error {
			policy, err := store.OriginPolicy(ws)
			if err != nil {
				return err
			}
			reply.Policy = policy
			index, err := store.Index(state.TableOriginPolicy)
			if err != nil {
				return err
			}
			reply.Index = max(1, index)
			return nil
		},
	}
	return o.srv.blockingRPC(&opts)
}

// Set replaces the policy. Only a management token may do it. The HTTP API
// has already required that the call comes from the admin or breakglass
// ranges and that the new policy keeps the caller in.
func (o *OriginPolicy) Set(args *structs.OriginPolicySetRequest, reply *structs.OriginPolicySetResponse) error {
	authErr := o.srv.Authenticate(o.ctx, args)
	if done, err := o.srv.forward("OriginPolicy.Set", args, args, reply); done {
		return err
	}
	o.srv.MeasureRPCRate("origin_policy", structs.RateMetricWrite, args)
	if authErr != nil {
		return structs.ErrPermissionDenied
	}
	defer metrics.MeasureSince([]string{"nomad", "origin_policy", "set"}, time.Now())

	if aclObj, err := o.srv.ResolveACL(args); err != nil {
		return err
	} else if !aclObj.IsManagement() {
		return structs.ErrPermissionDenied
	}

	if args.Policy == nil {
		return structs.NewErrRPCCodedf(http.StatusBadRequest, "missing policy")
	}
	args.Policy.Canonicalize()
	if err := args.Policy.Validate(); err != nil {
		return structs.NewErrRPCCodedf(http.StatusBadRequest, "invalid origin policy: %v", err)
	}

	_, index, err := o.srv.raftApply(structs.OriginPolicyUpsertRequestType|structs.IgnoreUnknownTypeFlag,
		&structs.OriginPolicyUpsertRequest{Policy: args.Policy, WriteRequest: args.WriteRequest})
	if err != nil {
		return err
	}
	reply.Policy = args.Policy
	reply.Index = index
	return nil
}
