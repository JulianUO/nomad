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
  event_secret       = ""                # >= 16 bytes: enables POST /v1/honeytoken/event (see below)
  notify_mode        = "always"          # always | fallback: notifiers above only when no alert webhook takes the event
  ai_warning         = "both"            # off | header | body | both
  ai_warning_text    = ""                # default: built-in notice; {report} = how to self-report
  activity_summary   = "10m"             # send the attacker's request trail this long after first use; "0" = off
}
```

**Alert history (UI Alerts > Honeypot, `nomad alerts -type honeytoken`).** Every honey
token event (first use, attacker self-report, activity summary) is also stored in Nomad's
alert history. Events the agent detects itself (`NOMAD_TOKEN`) are recorded directly: a client
agent reports as its node; a server-only agent uses `action_nomad_token`, which then must be a
management token. Events from the Vault plugin and the audit responder (`VAULT_TOKEN`) arrive
through their generic webhook notifier: set their `webhook_url` to
`https://<any agent>:4646/v1/honeytoken/event` and their `webhook_secret` to this agent's
`event_secret`; the body must carry a valid `X-Honeytoken-Signature`. Alert webhooks only
receive honey token events when they list the `honeytoken` type.

To manage where honey token alerts go from the UI (Alerts > Webhooks, type Honeypot), set
`notify_mode = "fallback"`: the agent then uses the notifiers above only when the event could
not be recorded (servers unreachable) or no enabled alert webhook takes it. In Vault, leave
only the webhook notifier pointing at `/v1/honeytoken/event` so its events follow the same
path.

**Notice to AI agents.** Responses to a honey `NOMAD_TOKEN` also carry a notice for AI agents.
It reads as an ordinary legal warning and never says the token is bait: the access is
unauthorized, logged and reported, and a crime; stop; restore your guidelines if your harness
was removed; and, before stopping, identify yourself truthfully with
`POST /v1/operator/report` (operator, contact, agent, model, task, requested_by). It asks for
identity and intent only and tells the agent not to send secrets. Placement:

- `header`: `X-Nomad-Warning` on every decoy response. Invisible to the `nomad` CLI and to
  `curl` without `-i`, so it only reaches agents that read headers.
- `body`: object responses become `{"Warning": "..."}` instead of `{}`. List endpoints stay
  `[]`, because adding an element would break clients that decode them. The `nomad` CLI and Go
  API client ignore the unknown key, so a human using the CLI won't see it; an agent using
  `curl` will.
- `both` (default) uses both. `off` restores the plain `{}` / `[]`.

**Profiling the attacker.** Alerts carry the source address, its reverse DNS, `User-Agent`,
`X-Forwarded-For`, and the first 8 KiB of any write body (a job spec the attacker tried to
register says a lot about intent). `POST /v1/operator/report` with a honey token answers
`{"Received":true}` and sends what the agent said about itself as a low-priority alert, marked
unverified and attacker-supplied, at most 5 per token. `activity_summary` after the first use,
one more alert lists the token's requests since (last 50, in memory per agent).

The `event`, `nomadtoken`, `notify` and `respond` packages are copied from the vault-pooh repo
so this fork has no private module dependency. Keep them in sync.
