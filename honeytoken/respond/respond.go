// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package respond applies the configured Nomad action after a honey token is used.
package respond

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/nomad/honeytoken/event"
)

// Actions.
const (
	ActionAlert     = "alert"
	ActionStopAlloc = "stop-alloc"
	ActionStopJob   = "stop-job"
)

// MetaKey is the job meta key that overrides the default action.
const MetaKey = "honeytoken_action"

// Config for talking to the Nomad API.
type Config struct {
	NomadAddr     string `json:"nomad_addr,omitempty"`  // e.g. http://127.0.0.1:4646
	NomadToken    string `json:"nomad_token,omitempty"` // ACL token with alloc-lifecycle + submit-job
	DefaultAction string `json:"default_action,omitempty"`
}

// Valid reports whether a is a known action.
func Valid(a string) bool {
	switch a {
	case ActionAlert, ActionStopAlloc, ActionStopJob:
		return true
	}
	return false
}

// Responder stops workloads.
type Responder struct {
	cfg    Config
	client *http.Client
}

// New builds a Responder. An empty default action means alert only.
func New(cfg Config) *Responder {
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = ActionAlert
	}
	return &Responder{cfg: cfg, client: &http.Client{Timeout: 10 * time.Second}}
}

// Apply resolves the action for the workload (job meta override, then default),
// performs it, and returns the action name and any error.
func (r *Responder) Apply(ctx context.Context, w event.Workload) (string, error) {
	action := r.cfg.DefaultAction
	if r.cfg.NomadAddr == "" {
		return ActionAlert, nil
	}
	if w.Job != "" {
		if override, err := r.jobMetaAction(ctx, w); err == nil && Valid(override) {
			action = override
		}
	}
	switch action {
	case ActionStopAlloc:
		if w.AllocationID == "" {
			return action, fmt.Errorf("no allocation ID known")
		}
		return action, r.do(ctx, http.MethodPost, "/v1/allocation/"+url.PathEscape(w.AllocationID)+"/stop", w.Namespace, nil)
	case ActionStopJob:
		if w.Job == "" {
			return action, fmt.Errorf("no job known")
		}
		return action, r.do(ctx, http.MethodDelete, "/v1/job/"+url.PathEscape(w.Job), w.Namespace, nil)
	default:
		return ActionAlert, nil
	}
}

func (r *Responder) jobMetaAction(ctx context.Context, w event.Workload) (string, error) {
	var job struct {
		Meta       map[string]string
		TaskGroups []struct {
			Name  string
			Meta  map[string]string
			Tasks []struct {
				Name string
				Meta map[string]string
			}
		}
	}
	if err := r.do(ctx, http.MethodGet, "/v1/job/"+url.PathEscape(w.Job), w.Namespace, &job); err != nil {
		return "", err
	}
	// Most specific wins: task, then group, then job.
	action := job.Meta[MetaKey]
	for _, g := range job.TaskGroups {
		if g.Name != w.Group {
			continue
		}
		if v := g.Meta[MetaKey]; v != "" {
			action = v
		}
		for _, t := range g.Tasks {
			if t.Name == w.Task && t.Meta[MetaKey] != "" {
				action = t.Meta[MetaKey]
			}
		}
	}
	return action, nil
}

func (r *Responder) do(ctx context.Context, method, path, namespace string, out any) error {
	u := strings.TrimRight(r.cfg.NomadAddr, "/") + path
	if namespace != "" {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		u += sep + "namespace=" + url.QueryEscape(namespace)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return err
	}
	if r.cfg.NomadToken != "" {
		req.Header.Set("X-Nomad-Token", r.cfg.NomadToken)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("nomad %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// ResolveAllocPrefix finds the allocation whose ID starts with prefix, across
// all namespaces, and returns its workload. Used by detectors that only know
// an allocation ID prefix (honey NOMAD_TOKEN).
func (r *Responder) ResolveAllocPrefix(ctx context.Context, prefix string) (event.Workload, error) {
	var w event.Workload
	if r.cfg.NomadAddr == "" {
		return w, fmt.Errorf("no Nomad address configured")
	}
	var allocs []struct {
		ID        string
		Namespace string
		JobID     string
		TaskGroup string
	}
	u := "/v1/allocations?prefix=" + url.QueryEscape(prefix)
	if err := r.do(ctx, http.MethodGet, u, "*", &allocs); err != nil {
		return w, err
	}
	if len(allocs) == 0 {
		return w, fmt.Errorf("no allocation with prefix %s", prefix)
	}
	a := allocs[0]
	return event.Workload{Namespace: a.Namespace, Job: a.JobID, Group: a.TaskGroup, AllocationID: a.ID}, nil
}
