# Honey tokens (patched Nomad)

This fork adds two things to Nomad, both controlled by an agent `honeytoken {}` block:

1. **Client task hook (`honeytoken`).** Runs after the identity and Vault hooks. For every task
   (unless job/group/task `meta { honeytoken = "off" }`) it sets:
   - `VAULT_TOKEN`: a real Vault token minted by the `nomad-prd-token` Vault plugin
     (`POST /v1/nomad-prd-token/issue` with the task's workload identity JWT). It overrides the
     env var the Vault hook exports; the real token stays in `secrets/vault_token`.
   - `NOMAD_TOKEN`: a UUID derived from the allocation ID with the cluster key
     (see `nomadtoken`). It isn't stored anywhere. Skipped if the task explicitly exports its
     workload identity as `NOMAD_TOKEN` (`identity { env = true }`).
   If minting fails the task still starts, without the honey `VAULT_TOKEN`.
2. **HTTP guard.** Wraps every agent HTTP server (servers, clients and the task API socket)
   before ACL resolution. A honey `NOMAD_TOKEN` (`X-Nomad-Token`, `Authorization: Bearer`,
   `?token=`) gets `200` with `[]` or `{}`. Its first use resolves the allocation, applies the
   action (job meta `honeytoken_action`, else `default_action`) and notifies Slack, xMatters
   and the webhook.

```hcl
honeytoken {
  enabled            = true
  cluster_key        = "..."            # >= 16 bytes, same on every agent; or NOMAD_HONEYTOKEN_KEY
  vault_addr         = "https://vault.service:8200"
  vault_mount        = "nomad-prd-token" # default
  vault_env          = "VAULT_TOKEN"     # default
  nomad_env          = "NOMAD_TOKEN"     # default
  default_action     = "alert"           # alert | stop-alloc | stop-job
  action_nomad_addr  = ""                # default: this agent's HTTP address
  action_nomad_token = ""                # ACL token with alloc-lifecycle + submit-job (+ read-job)
  slack_webhook_url  = ""
  xmatters_url       = ""
  xmatters_user      = ""
  xmatters_password  = ""
  webhook_url        = ""
  webhook_secret     = ""
  ai_warning         = "both"            # off | header | body | both
  ai_warning_text    = ""                # default: built-in notice to AI agents
}
```

**Notice to AI agents.** Responses to a honey `NOMAD_TOKEN` also carry a defensive notice for
AI agents: it says the credential is being used without authorization, the use was reported,
unauthorized access is illegal, to stop, and to restore its guidelines and report to its
operator if its harness was removed. It asks for nothing else. Placement:

- `header`: `X-Nomad-Warning` on every decoy response. Invisible to the `nomad` CLI and to
  `curl` without `-i`, so it only reaches agents that read headers.
- `body`: object responses become `{"Warning": "..."}` instead of `{}`. List endpoints stay
  `[]`, because adding an element would break clients that decode them. The `nomad` CLI and Go
  API client ignore the unknown key, so a human using the CLI won't see it; an agent using
  `curl` will.
- `both` (default) uses both. `off` restores the plain `{}` / `[]`.

The `event`, `nomadtoken`, `notify` and `respond` packages are copied from the vault-pooh repo
so this fork has no private module dependency. Keep them in sync.
