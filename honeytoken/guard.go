// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package honeytoken

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	log "github.com/hashicorp/go-hclog"

	"github.com/hashicorp/nomad/honeytoken/event"
	"github.com/hashicorp/nomad/honeytoken/nomadtoken"
	"github.com/hashicorp/nomad/honeytoken/notify"
	"github.com/hashicorp/nomad/honeytoken/respond"
)

// Guard recognises honey NOMAD_TOKEN values on the agent HTTP API. A honey
// token never reaches ACL resolution: it gets an empty 200, and its first
// use raises the alarm and applies the configured action.
type Guard struct {
	codec     *nomadtoken.Codec
	notifiers []notify.Notifier
	responder *respond.Responder
	logger    log.Logger

	aiWarning     string
	aiWarningText string

	mu   sync.Mutex
	seen map[string]bool

	// dispatch handles an event; replaced in tests.
	dispatch func(token, allocPrefix string, e event.Event)
}

// NewGuard returns nil when honey tokens are disabled. selfAddr is the
// agent's own HTTP address, used when action_nomad_addr is not set.
func NewGuard(cfg *Config, selfAddr string, logger log.Logger) (*Guard, error) {
	if !cfg.IsEnabled() {
		return nil, nil
	}
	codec, err := nomadtoken.New([]byte(cfg.ClusterKey))
	if err != nil {
		return nil, err
	}
	rc := cfg.respondConfig()
	if rc.NomadAddr == "" {
		rc.NomadAddr = selfAddr
	}
	g := &Guard{
		codec:     codec,
		notifiers: notify.FromConfig(cfg.notifyConfig()),
		responder: respond.New(rc),
		logger:    logger.Named("honeytoken"),
		seen:      map[string]bool{},

		aiWarning:     cfg.AIWarning,
		aiWarningText: cfg.AIWarningText,
	}
	g.dispatch = g.handle
	return g, nil
}

// Wrap returns next unchanged when g is nil.
func (g *Guard) Wrap(next http.Handler) http.Handler {
	if g == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := RequestToken(r)
		if tok == "" {
			next.ServeHTTP(w, r)
			return
		}
		prefix, ok := g.codec.Decode(tok)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}

		g.mu.Lock()
		first := !g.seen[tok]
		g.seen[tok] = true
		g.mu.Unlock()

		remote := r.RemoteAddr
		if host, _, err := net.SplitHostPort(remote); err == nil {
			remote = host
		}
		e := event.Event{
			Kind:       event.KindNomad,
			Detector:   "nomad-http",
			TokenRef:   "alloc-prefix:" + prefix,
			Method:     r.Method,
			Path:       r.URL.Path,
			RemoteAddr: remote,
			Time:       time.Now().UTC(),
			FirstUse:   first,
		}
		g.logger.Warn("honey NOMAD_TOKEN used", "alloc_prefix", prefix, "method", r.Method, "path", r.URL.Path, "remote", remote, "first", first)
		go g.dispatch(tok, prefix, e)

		body := decoyBody(w, IsListPath(r.URL.Path), g.aiWarning, g.aiWarningText)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(body)
	})
}

func (g *Guard) handle(_ string, prefix string, e event.Event) {
	if !e.FirstUse {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	w, err := g.responder.ResolveAllocPrefix(ctx, prefix)
	if err != nil {
		g.logger.Error("could not resolve allocation for honey token", "alloc_prefix", prefix, "error", err)
		w = event.Workload{AllocationID: prefix}
	}
	e.Workload = w
	action, err := g.responder.Apply(ctx, w)
	e.Action = action
	if err != nil {
		e.ActionErr = err.Error()
		g.logger.Error("honey token response action failed", "action", action, "error", err)
	}
	if err := notify.All(ctx, g.notifiers, e); err != nil {
		g.logger.Error("honey token notification failed", "error", err)
	}
}

// RequestToken extracts the ACL token the same places Nomad reads it from.
func RequestToken(r *http.Request) string {
	if t := r.Header.Get("X-Nomad-Token"); t != "" {
		return strings.TrimSpace(t)
	}
	if a := r.Header.Get("Authorization"); a != "" {
		if len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
			return strings.TrimSpace(a[7:])
		}
	}
	return r.URL.Query().Get("token")
}

// listPaths are endpoints that return a JSON array.
var listPaths = map[string]bool{
	"/v1/jobs": true, "/v1/allocations": true, "/v1/nodes": true, "/v1/evaluations": true,
	"/v1/deployments": true, "/v1/volumes": true, "/v1/plugins": true, "/v1/namespaces": true,
	"/v1/node/pools": true, "/v1/vars": true, "/v1/services": true, "/v1/acl/tokens": true,
	"/v1/acl/policies": true, "/v1/acl/roles": true, "/v1/acl/auth-methods": true,
	"/v1/acl/binding-rules": true, "/v1/quotas": true, "/v1/sentinel/policies": true,
	"/v1/regions": true, "/v1/status/peers": true, "/v1/recommendations": true,
	"/v1/scaling/policies": true, "/v1/jobs/statuses": true,
}

// IsListPath reports whether an endpoint returns a list. Per-job and
// per-node sub-resources such as /v1/job/x/allocations are lists too.
func IsListPath(p string) bool {
	p = strings.TrimRight(p, "/")
	if listPaths[p] {
		return true
	}
	for _, suffix := range []string{"/allocations", "/evaluations", "/deployments", "/services"} {
		if strings.HasSuffix(p, suffix) {
			return true
		}
	}
	return false
}
