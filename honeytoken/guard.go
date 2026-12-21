// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package honeytoken

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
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

	activitySummary time.Duration

	mu      sync.Mutex
	seen    map[string]bool
	trails  map[string][]event.Access // per token, in memory only
	reports map[string]int            // self-reports per token

	// afterFunc schedules the activity summary; replaced in tests.
	afterFunc func(time.Duration, func())

	// dispatch handles an event; replaced in tests.
	dispatch func(token, allocPrefix string, e event.Event)

	// recorder, when set, stores each event in the Nomad alert history.
	recorder Recorder

	// resolver, when set, finds the workload of an allocation ID prefix
	// without going through the HTTP API (a server reads its own state).
	resolver Resolver

	// trustedProxies are the networks whose X-Forwarded-For is believed.
	trustedProxies []*net.IPNet

	// notifyFallback sends to the notifiers only when the event could not be
	// handed to an alert webhook (notify_mode = "fallback").
	notifyFallback bool
}

// Recorder stores a honey token event in the Nomad alert history. It reports
// whether at least one alert webhook will send the event on.
type Recorder func(ctx context.Context, e event.Event) (routed bool, err error)

// ErrDuplicate is returned by a Recorder when the same event had already been
// recorded by another server: nothing new was stored, and the notifiers must
// not send it a second time.
var ErrDuplicate = errors.New("honey token event already recorded")

// Resolver finds the workload that owns an allocation ID prefix.
type Resolver func(ctx context.Context, prefix string) (event.Workload, error)

// SetResolver sets how the allocation of a honey token is looked up. The
// HTTP lookup with action_nomad_token is the fallback.
func (g *Guard) SetResolver(r Resolver) {
	if g != nil {
		g.resolver = r
	}
}

// SetRecorder sets where events are recorded besides the notifiers.
func (g *Guard) SetRecorder(r Recorder) {
	if g != nil {
		g.recorder = r
	}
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
	proxies, err := ParseProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	g := &Guard{
		trustedProxies: proxies,
		codec:          codec,
		notifiers:      notify.FromConfig(cfg.notifyConfig()),
		responder:      respond.New(rc),
		logger:         logger.Named("honeytoken"),
		seen:           map[string]bool{},
		trails:         map[string][]event.Access{},
		reports:        map[string]int{},
		afterFunc:      func(d time.Duration, f func()) { time.AfterFunc(d, f) },

		notifyFallback: cfg.NotifyMode == NotifyModeFallback,

		aiWarning:     cfg.AIWarning,
		aiWarningText: cfg.AIWarningText,
	}
	if cfg.ActivitySummary != nil {
		g.activitySummary = *cfg.ActivitySummary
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

		remote := r.RemoteAddr
		if host, _, err := net.SplitHostPort(remote); err == nil {
			remote = host
		}
		now := time.Now().UTC()
		src := event.Source{
			UserAgent:    r.Header.Get("User-Agent"),
			ForwardedFor: event.ForwardedFor(strings.Join(r.Header.Values("X-Forwarded-For"), ",")),
		}
		if client := g.clientBehindProxy(remote, src.ForwardedFor); client != "" {
			src.Proxy = remote
			remote = client
		}
		payload := readPayload(r)
		isReport := strings.TrimRight(r.URL.Path, "/") == AIWarningReportPath &&
			(r.Method == http.MethodPost || r.Method == http.MethodPut)

		g.mu.Lock()
		first := !g.seen[tok]
		g.seen[tok] = true
		g.trails[tok] = event.AppendActivity(g.trails[tok], event.Access{
			Time: now, Method: r.Method, Path: r.URL.Path, RemoteAddr: remote, UserAgent: src.UserAgent,
		})
		reports := 0
		if isReport {
			g.reports[tok]++
			reports = g.reports[tok]
		}
		g.mu.Unlock()

		e := event.Event{
			Kind:       event.KindNomad,
			Detector:   "nomad-http",
			TokenRef:   "alloc-prefix:" + prefix,
			Method:     r.Method,
			Path:       r.URL.Path,
			RemoteAddr: remote,
			Source:     src,
			Time:       now,
			FirstUse:   first,
			Payload:    payload,
		}
		g.logger.Warn("honey NOMAD_TOKEN used", "alloc_prefix", prefix, "method", r.Method, "path", r.URL.Path,
			"remote", remote, "user_agent", src.UserAgent, "first", first)
		if first {
			// Later uses are only logged and trailed; dispatching each one
			// would let an attacker pile up goroutines by hammering the API.
			go g.dispatch(tok, prefix, e)
			if g.activitySummary > 0 {
				g.afterFunc(g.activitySummary, func() { g.sendSummary(tok, prefix, e) })
			}
		}

		if isReport {
			g.selfReport(tok, prefix, e, payload, reports)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Received":true}`))
			return
		}

		body := decoyBody(w, IsListPath(r.URL.Path), g.aiWarning, g.aiWarningText)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

// maxPayload caps how much of an attacker's request body is kept.
const maxPayload = 8 << 10

// readPayload returns the start of a write request's body, which shows what
// the attacker was trying to do (a job spec, a variable, a policy...).
func readPayload(r *http.Request) string {
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxPayload))
	return string(b)
}

// maxSelfReports caps self-report alerts per token.
const maxSelfReports = 5

// selfReport turns an answer to the notice into an unverified alert.
func (g *Guard) selfReport(tok, prefix string, e event.Event, payload string, n int) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(payload), &raw); err != nil {
		return
	}
	report := event.CleanSelfReport(raw)
	g.logger.Warn("honey NOMAD_TOKEN self-report", "alloc_prefix", prefix, "report", report)
	if len(report) == 0 || n > maxSelfReports {
		return
	}
	e.Type = event.TypeSelfReport
	e.FirstUse = false
	e.Payload = ""
	e.SelfReport = report
	e.Activity = g.trail(tok)
	go g.dispatch(tok, prefix, e)
}

func (g *Guard) trail(tok string) []event.Access {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]event.Access(nil), g.trails[tok]...)
}

// sendSummary sends the token's request trail, if there is more than the
// request that raised the alarm.
func (g *Guard) sendSummary(tok, prefix string, first event.Event) {
	trail := g.trail(tok)
	if len(trail) <= 1 {
		return
	}
	e := first
	e.Type = event.TypeActivity
	e.FirstUse = false
	e.Payload = ""
	e.Activity = trail
	last := trail[len(trail)-1]
	e.Method, e.Path, e.RemoteAddr, e.Time = last.Method, last.Path, last.RemoteAddr, time.Now().UTC()
	g.dispatch(tok, prefix, e)
}

func (g *Guard) handle(_ string, prefix string, e event.Event) {
	if e.Type == event.TypeDetection && !e.FirstUse {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var w event.Workload
	var err error
	if g.resolver != nil {
		w, err = g.resolver(ctx, prefix)
	}
	if g.resolver == nil || err != nil {
		w, err = g.responder.ResolveAllocPrefix(ctx, prefix)
	}
	if err != nil {
		g.logger.Error("could not resolve allocation for honey token", "alloc_prefix", prefix, "error", err)
		w = event.Workload{AllocationID: prefix}
	}
	e.Workload = w
	if e.RemoteAddr != "" {
		e.Source.ReverseDNS = event.ReverseDNS(ctx, e.RemoteAddr)
	}
	if e.Type == event.TypeDetection {
		action, err := g.responder.Apply(ctx, w)
		e.Action = action
		if err != nil {
			e.ActionErr = err.Error()
			g.logger.Error("honey token response action failed", "action", action, "error", err)
		}
	}
	routed := false
	if g.recorder != nil {
		var err error
		routed, err = g.recorder(ctx, e)
		if errors.Is(err, ErrDuplicate) {
			// Another server already told everyone about this one.
			g.logger.Debug("honey token event already reported by another server", "alloc_prefix", prefix)
			return
		}
		if err != nil {
			g.logger.Error("could not record honey token event in the alert history", "error", err)
		}
	}
	if g.notifyFallback && routed {
		// The alert webhooks deliver it; the notifiers are only a fallback.
		return
	}
	if g.notifyFallback && len(g.notifiers) > 0 {
		g.logger.Warn("no alert webhook took the honey token event, using the honeytoken notifiers")
	}
	if err := notify.All(ctx, g.notifiers, e); err != nil {
		g.logger.Error("honey token notification failed", "error", err)
	}
}

// clientBehindProxy returns the real client address when the request came from
// a trusted proxy: the right-most X-Forwarded-For entry that is not itself a
// trusted proxy. It returns "" when the peer is not trusted or nothing usable
// is found (the peer address stays the source).
func (g *Guard) clientBehindProxy(peer string, hops []string) string {
	if len(g.trustedProxies) == 0 || !g.isTrusted(peer) {
		return ""
	}
	for _, hop := range slices.Backward(hops) {
		h := strings.TrimSpace(hop)
		if net.ParseIP(h) == nil {
			return "" // garbage from a client: do not guess
		}
		if !g.isTrusted(h) {
			return h
		}
	}
	return ""
}

func (g *Guard) isTrusted(addr string) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	for _, n := range g.trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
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
