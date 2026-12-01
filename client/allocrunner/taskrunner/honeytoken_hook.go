// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package taskrunner

import (
	"context"

	log "github.com/hashicorp/go-hclog"

	"github.com/hashicorp/nomad/client/allocrunner/interfaces"
	"github.com/hashicorp/nomad/honeytoken"
	"github.com/hashicorp/nomad/honeytoken/nomadtoken"
	"github.com/hashicorp/nomad/nomad/structs"
)

const honeyStateVaultToken = "honey_vault_token"

// honeytokenHook puts honey VAULT_TOKEN and NOMAD_TOKEN values into the task
// environment. It runs after the identity and Vault hooks so the honey Vault
// token overrides the real VAULT_TOKEN env var; the real token stays in
// secrets/vault_token for templates and deploy-time secret fetching.
type honeytokenHook struct {
	cfg    *honeytoken.Config
	alloc  *structs.Allocation
	task   *structs.Task
	issue  func(ctx context.Context, vaultAddr, mount, jwt string) (string, error)
	logger log.Logger
}

func newHoneytokenHook(cfg *honeytoken.Config, alloc *structs.Allocation, task *structs.Task, logger log.Logger) *honeytokenHook {
	h := &honeytokenHook{cfg: cfg, alloc: alloc, task: task, issue: honeytoken.IssueVaultToken}
	h.logger = logger.Named(h.Name())
	return h
}

func (*honeytokenHook) Name() string { return "honeytoken" }

func (h *honeytokenHook) Prestart(ctx context.Context, req *interfaces.TaskPrestartRequest, resp *interfaces.TaskPrestartResponse) error {
	var groupMeta map[string]string
	if tg := h.alloc.Job.LookupTaskGroup(h.alloc.TaskGroup); tg != nil {
		groupMeta = tg.Meta
	}
	if honeytoken.OptedOut(h.alloc.Job.Meta, groupMeta, h.task.Meta) {
		h.logger.Debug("honey tokens disabled by meta")
		return nil
	}

	env := map[string]string{}
	resp.State = map[string]string{}

	// NOMAD_TOKEN: derived from the allocation ID, no network call. If the
	// job explicitly asks for its workload identity in the env, leave the
	// real JWT in place so the workload keeps working.
	if id := h.task.Identity; id != nil && id.Env && h.cfg.NomadEnv == "NOMAD_TOKEN" {
		h.logger.Warn("task exports its workload identity as NOMAD_TOKEN; not overriding it with a honey token")
	} else if codec, err := nomadtoken.New([]byte(h.cfg.ClusterKey)); err != nil {
		h.logger.Error("honey NOMAD_TOKEN disabled", "error", err)
	} else if tok, err := codec.Encode(h.alloc.ID); err != nil {
		h.logger.Error("could not derive honey NOMAD_TOKEN", "error", err)
	} else {
		env[h.cfg.NomadEnv] = tok
	}

	// VAULT_TOKEN: reuse the one minted on a previous run of this task, so
	// restarts don't mint a new token each time.
	vaultTok := req.PreviousState[honeyStateVaultToken]
	if vaultTok == "" {
		jwt := h.alloc.SignedIdentities[h.task.Name]
		tok, err := h.issue(ctx, h.cfg.VaultAddr, h.cfg.VaultMount, jwt)
		if err != nil {
			// Never block a deployment on the decoy.
			h.logger.Error("could not issue honey Vault token; task starts without it", "error", err)
		}
		vaultTok = tok
	}
	if vaultTok != "" {
		env[h.cfg.VaultEnv] = vaultTok
		resp.State[honeyStateVaultToken] = vaultTok
	}

	resp.Env = env
	return nil
}
