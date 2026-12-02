// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package taskrunner

import (
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/client/allocrunner/interfaces"
	"github.com/hashicorp/nomad/client/taskenv"
	"github.com/hashicorp/nomad/helper/testlog"
	"github.com/hashicorp/nomad/honeytoken"
	"github.com/hashicorp/nomad/honeytoken/nomadtoken"
	"github.com/hashicorp/nomad/nomad/mock"
	"github.com/hashicorp/nomad/nomad/structs"
	"github.com/shoenig/test/must"
)

func testHoneyConfig(t *testing.T) *honeytoken.Config {
	enabled := true
	c := &honeytoken.Config{Enabled: &enabled, ClusterKey: "0123456789abcdef0123456789abcdef", VaultAddr: "http://vault.invalid"}
	must.NoError(t, c.Finalize())
	return c
}

func testHoneyHook(t *testing.T, issue func(context.Context, string, string, string) (string, error)) (*honeytokenHook, *structs.Allocation) {
	alloc := mock.Alloc()
	task := alloc.Job.TaskGroups[0].Tasks[0]
	alloc.SignedIdentities = map[string]string{task.Name: "jwt-for-task"}
	h := newHoneytokenHook(testHoneyConfig(t), alloc, task, testlog.HCLogger(t))
	h.issue = issue
	return h, alloc
}

func TestHoneytokenHook_SetsEnv(t *testing.T) {
	ci.Parallel(t)
	var gotJWT, gotMount string
	h, alloc := testHoneyHook(t, func(_ context.Context, _, mount, jwt string) (string, error) {
		gotJWT, gotMount = jwt, mount
		return "hvs.honey", nil
	})
	resp := &interfaces.TaskPrestartResponse{}
	must.NoError(t, h.Prestart(context.Background(), &interfaces.TaskPrestartRequest{}, resp))

	must.Eq(t, "hvs.honey", resp.Env["VAULT_TOKEN"])
	must.Eq(t, "hvs.honey", resp.State[honeyStateVaultToken])
	must.Eq(t, "jwt-for-task", gotJWT)
	must.Eq(t, "nomad-prd-token", gotMount)

	codec, _ := nomadtoken.New([]byte("0123456789abcdef0123456789abcdef"))
	prefix, ok := codec.Decode(resp.Env["NOMAD_TOKEN"])
	must.True(t, ok)
	must.Eq(t, alloc.ID[:18], prefix)
}

func TestHoneytokenHook_ReusesPreviousToken(t *testing.T) {
	ci.Parallel(t)
	h, _ := testHoneyHook(t, func(context.Context, string, string, string) (string, error) {
		t.Fatal("must not mint again on restart")
		return "", nil
	})
	resp := &interfaces.TaskPrestartResponse{}
	req := &interfaces.TaskPrestartRequest{PreviousState: map[string]string{honeyStateVaultToken: "hvs.previous"}}
	must.NoError(t, h.Prestart(context.Background(), req, resp))
	must.Eq(t, "hvs.previous", resp.Env["VAULT_TOKEN"])
}

func TestHoneytokenHook_OptOut(t *testing.T) {
	ci.Parallel(t)
	h, alloc := testHoneyHook(t, func(context.Context, string, string, string) (string, error) {
		t.Fatal("must not mint for opted-out task")
		return "", nil
	})
	alloc.Job.TaskGroups[0].Meta = map[string]string{"honeytoken": "off"}
	resp := &interfaces.TaskPrestartResponse{}
	must.NoError(t, h.Prestart(context.Background(), &interfaces.TaskPrestartRequest{}, resp))
	must.MapEmpty(t, resp.Env)
}

func TestHoneytokenHook_IssueFailureIsNotFatal(t *testing.T) {
	ci.Parallel(t)
	h, _ := testHoneyHook(t, func(context.Context, string, string, string) (string, error) {
		return "", errors.New("vault down")
	})
	resp := &interfaces.TaskPrestartResponse{}
	must.NoError(t, h.Prestart(context.Background(), &interfaces.TaskPrestartRequest{}, resp))
	_, hasVault := resp.Env["VAULT_TOKEN"]
	must.False(t, hasVault)
	must.NotEq(t, "", resp.Env["NOMAD_TOKEN"])
}

func TestHoneytokenHook_KeepsExplicitIdentityEnv(t *testing.T) {
	ci.Parallel(t)
	h, _ := testHoneyHook(t, func(context.Context, string, string, string) (string, error) { return "hvs.honey", nil })
	h.task.Identity = &structs.WorkloadIdentity{Name: "default", Env: true}
	resp := &interfaces.TaskPrestartResponse{}
	must.NoError(t, h.Prestart(context.Background(), &interfaces.TaskPrestartRequest{}, resp))
	_, hasNomad := resp.Env["NOMAD_TOKEN"]
	must.False(t, hasNomad)
	must.Eq(t, "hvs.honey", resp.Env["VAULT_TOKEN"])
}

// The honey VAULT_TOKEN set by the hook must win over the real token the
// Vault hook injects into the env.
func TestHoneytokenHook_OverridesVaultHookEnv(t *testing.T) {
	ci.Parallel(t)
	alloc := mock.Alloc()
	task := alloc.Job.TaskGroups[0].Tasks[0]
	b := taskenv.NewBuilder(mock.Node(), alloc, task, "global")
	b.SetVaultToken("hvs.REAL", "", true)
	b.SetHookEnv("honeytoken", map[string]string{"VAULT_TOKEN": "hvs.honey"})
	must.Eq(t, "hvs.honey", b.Build().Map()["VAULT_TOKEN"])
}
