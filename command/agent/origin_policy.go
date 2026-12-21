// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/nomad/nomad/structs"
)

// originPolicyRefresh is how long a client agent trusts the policy it has
// before asking the servers again. Servers read their own state every time.
const originPolicyRefresh = 10 * time.Second

// originGuard enforces the origin policy on the agent's HTTP API, the one
// place where the address of the caller is known. Requests that break the
// policy get a 403 before any handler runs.
type originGuard struct {
	srv    *HTTPServer
	logger hclog.Logger

	mu        sync.Mutex
	matcher   *structs.OriginMatcher
	index     uint64
	loaded    bool
	fetchedAt time.Time
}

func newOriginGuard(srv *HTTPServer) *originGuard {
	return &originGuard{srv: srv, logger: srv.logger.Named("origin_policy")}
}

// current returns the matcher of the stored policy, nil when there is no
// policy or it is disabled. When a client agent cannot reach the servers it
// keeps enforcing the last policy it saw.
func (g *originGuard) current() *structs.OriginMatcher {
	if server := g.srv.agent.Server(); server != nil {
		policy, err := server.State().OriginPolicy(nil)
		if err != nil {
			g.logger.Error("reading origin policy failed", "error", err)
			g.mu.Lock()
			defer g.mu.Unlock()
			return g.matcher
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		g.store(policy)
		return g.matcher
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.loaded && time.Since(g.fetchedAt) < originPolicyRefresh {
		return g.matcher
	}
	client := g.srv.agent.Client()
	if client == nil {
		return g.matcher
	}
	args := &structs.OriginPolicyGetRequest{}
	args.Region = g.srv.agent.GetConfig().Region
	args.AuthToken = client.NodeAuthToken()
	args.AllowStale = true
	var reply structs.OriginPolicyGetResponse
	// Do not retry on every request while the servers are away.
	g.fetchedAt = time.Now()
	if err := client.RPC("OriginPolicy.Get", args, &reply); err != nil {
		g.logger.Warn("fetching origin policy failed, keeping the last one", "error", err)
		return g.matcher
	}
	g.store(reply.Policy)
	g.loaded = true
	return g.matcher
}

// store parses a policy into the cached matcher. Caller holds g.mu.
func (g *originGuard) store(policy *structs.OriginPolicy) {
	var modify uint64
	if policy != nil {
		modify = policy.ModifyIndex
	}
	if g.loaded && modify == g.index {
		return
	}
	m, err := policy.Matcher()
	if err != nil {
		// A stored policy is validated, so this is a bug. Keep the old one.
		g.logger.Error("origin policy is invalid", "error", err)
		return
	}
	g.matcher, g.index, g.loaded = m, modify, true
}

// clientIP returns the address of the caller, nil for non-IP transports such
// as unix sockets. X-Forwarded-For is only believed from trusted proxies.
func (g *originGuard) clientIP(req *http.Request, m *structs.OriginMatcher) net.IP {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || m == nil || !m.IsTrustedProxy(ip) {
		return ip
	}
	// Walk the chain from the nearest hop: the first address that is not one
	// of our proxies is the caller. Anything further left can be forged.
	hops := strings.Split(strings.Join(req.Header.Values("X-Forwarded-For"), ","), ",")
	for _, h := range slices.Backward(hops) {
		hop := net.ParseIP(strings.TrimSpace(h))
		if hop == nil {
			// Garbage in the chain: do not guess.
			return ip
		}
		if !m.IsTrustedProxy(hop) {
			return hop
		}
	}
	return ip
}

// tokenClass tells what kind of token the request carries.
func (g *originGuard) tokenClass(req *http.Request) structs.OriginTokenClass {
	aclObj, err := g.srv.ResolveToken(req)
	switch {
	case err != nil || aclObj == nil:
		return structs.OriginTokenNone
	case aclObj.IsManagement():
		return structs.OriginTokenManagement
	default:
		return structs.OriginTokenOther
	}
}

// Wrap enforces the policy in front of next. A nil guard passes through.
func (g *originGuard) Wrap(next http.Handler) http.Handler {
	if g == nil {
		return next
	}
	return http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		if !g.srv.agent.GetConfig().ACL.Enabled {
			next.ServeHTTP(resp, req)
			return
		}
		m := g.current()
		if m == nil {
			next.ServeHTTP(resp, req)
			return
		}
		ip := g.clientIP(req, m)
		if ip == nil {
			next.ServeHTTP(resp, req)
			return
		}

		var class structs.OriginTokenClass
		wsNoToken := false
		if isWebsocketUpgrade(req) {
			// The token comes after the upgrade, in the first message.
			var secret string
			g.srv.parseToken(req, &secret)
			wsNoToken = secret == ""
		}
		if !wsNoToken {
			class = g.tokenClass(req)
		}
		if ok, reason := m.Check(ip, class, req.Method, req.URL.Path, wsNoToken); !ok {
			g.logger.Warn("request refused by origin policy",
				"remote", ip.String(), "method", req.Method, "path", req.URL.Path, "reason", reason)
			resp.Header().Set(contentTypeHeader, plainContentType)
			resp.WriteHeader(http.StatusForbidden)
			resp.Write([]byte("Permission denied: " + reason))
			return
		}
		next.ServeHTTP(resp, req)
	})
}

// OriginPolicyRequest handles /v1/operator/origin-policy: GET reads it, PUT
// replaces it. Both need a management token, which the policy itself only
// lets in from the admin or breakglass ranges.
func (s *HTTPServer) OriginPolicyRequest(resp http.ResponseWriter, req *http.Request) (any, error) {
	switch req.Method {
	case http.MethodGet:
		args := structs.OriginPolicyGetRequest{}
		if s.parse(resp, req, &args.Region, &args.QueryOptions) {
			return nil, nil
		}
		var out structs.OriginPolicyGetResponse
		if err := s.agent.RPC("OriginPolicy.Get", &args, &out); err != nil {
			return nil, err
		}
		setMeta(resp, &out.QueryMeta)
		return out.Policy, nil
	case http.MethodPut, http.MethodPost:
		var policy structs.OriginPolicy
		if err := decodeBody(req, &policy); err != nil {
			return nil, CodedError(http.StatusBadRequest, err.Error())
		}
		policy.Canonicalize()
		if err := policy.Validate(); err != nil {
			return nil, CodedError(http.StatusBadRequest, "invalid origin policy: "+err.Error())
		}
		// Do not let a policy lock out whoever sets it.
		if m, err := policy.Matcher(); err == nil && m != nil {
			if ip := s.originGuard.clientIP(req, m); ip != nil && !m.IsAdminOrigin(ip) {
				return nil, CodedError(http.StatusBadRequest,
					"the new policy would not allow management tokens from your address "+ip.String())
			}
		}
		args := structs.OriginPolicySetRequest{Policy: &policy}
		s.parseWriteRequest(req, &args.WriteRequest)
		var out structs.OriginPolicySetResponse
		if err := s.agent.RPC("OriginPolicy.Set", &args, &out); err != nil {
			return nil, err
		}
		setIndex(resp, out.Index)
		return out.Policy, nil
	default:
		return nil, CodedError(http.StatusMethodNotAllowed, ErrInvalidMethod)
	}
}
