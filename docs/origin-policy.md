# Origin policy

Limits where in the network a token can be used from. It is stored in Raft
(message type 103, snapshot type 102, fork-only) and enforced by the HTTP API
of every agent, because only the agent sees the address of the caller.

| Token | Where it works |
|-------|----------------|
| Management | `admin_cidrs` (admin network, e.g. `192.0.2.0/24`) and `breakglass_cidrs` (a public host, normally off) |
| Any other | Reads from anywhere. Requests with `runner_methods` on `runner_paths` (submit, dispatch, scale, revert or stop jobs, delete services, deployments, allocation stop/restart, node drain; plan, parse and validate are never restricted) only from `runner_cidrs` |

Editing the policy (`nomad operator origin-policy set`, `PUT
/v1/operator/origin-policy`) needs a management token, so it also has to come
from the admin or breakglass ranges. A policy that would not allow the
caller's own address is refused, and an enabled policy needs at least one
admin or breakglass range.

Notes:

* Without ACLs, or without a stored policy, or with `Enabled=false`, nothing
  is restricted.
* Unix sockets (task API) are not restricted.
* A websocket upgrade without a token (the token arrives afterwards) is only
  accepted from admin, breakglass or runner ranges.
* Behind a load balancer, list it in `trusted_proxies` so `X-Forwarded-For`
  is believed; otherwise every caller looks like the balancer.
* The RPC port (4647) is not covered: callers that go through an agent look
  like that agent. Keep it closed to everything but cluster members (mTLS).
* Client agents refresh the policy every 10 seconds and keep the last one if
  the servers are unreachable.
* Do not put loopback in `breakglass_cidrs`: anyone who controls a client
  host could then use a stolen management token against the local agent.
  Use a host with its own address.
* Keep `trusted_proxies` to exact load balancer addresses (/32), since any
  other host in their subnet could forge `X-Forwarded-For`.
* The policy only ever refuses requests. What a token may do is still decided
  by its ACL policies and roles.
