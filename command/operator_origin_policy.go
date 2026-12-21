// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package command

import (
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"github.com/hashicorp/cli"
	"github.com/hashicorp/nomad/api"
	"github.com/posener/complete"
)

// OperatorOriginPolicyCommand groups the origin policy subcommands.
type OperatorOriginPolicyCommand struct {
	Meta
}

func (c *OperatorOriginPolicyCommand) Name() string { return "operator origin-policy" }

func (c *OperatorOriginPolicyCommand) Run(args []string) int { return cli.RunResultHelp }

func (c *OperatorOriginPolicyCommand) Synopsis() string {
	return "Restrict where in the network ACL tokens can be used from"
}

func (c *OperatorOriginPolicyCommand) Help() string {
	return strings.TrimSpace(`
Usage: nomad operator origin-policy <subcommand> [options]

  The origin policy limits where tokens may be used from, judged by the
  address that reaches the HTTP API of an agent:

    * Management tokens only work from the admin ranges (the admin network) or the
      breakglass ranges (a host that is normally switched off).
    * Other tokens can only submit or change workloads from the runner ranges.
    * The policy can only be read or changed with a management token coming
      from the admin or breakglass ranges.

  Show the policy:

      $ nomad operator origin-policy get

  Set it:

      $ nomad operator origin-policy set -admin 192.0.2.0/24 \
          -breakglass 203.0.113.7/32 -runner 198.51.100.0/24

  Nomad's RPC port (4647) is not covered, since callers that go through an
  agent look like the agent. Keep it closed to everything but cluster members.
`)
}

// OperatorOriginPolicyGetCommand shows the policy.
type OperatorOriginPolicyGetCommand struct {
	Meta
}

func (c *OperatorOriginPolicyGetCommand) Name() string { return "operator origin-policy get" }

func (c *OperatorOriginPolicyGetCommand) Synopsis() string { return "Show the origin policy" }

func (c *OperatorOriginPolicyGetCommand) Help() string {
	return strings.TrimSpace(`
Usage: nomad operator origin-policy get [options]

  Prints the origin policy as JSON. Needs a management token used from an
  admin or breakglass address.

General Options:

  ` + generalOptionsUsage(usageOptsDefault|usageOptsNoNamespace))
}

func (c *OperatorOriginPolicyGetCommand) AutocompleteFlags() complete.Flags {
	return c.Meta.AutocompleteFlags(FlagSetClient)
}

func (c *OperatorOriginPolicyGetCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func (c *OperatorOriginPolicyGetCommand) Run(args []string) int {
	flags := c.Meta.FlagSet(c.Name(), FlagSetClient)
	flags.Usage = func() { c.Ui.Output(c.Help()) }
	if err := flags.Parse(args); err != nil {
		return 1
	}
	if len(flags.Args()) != 0 {
		c.Ui.Error(uiMessageNoArguments)
		return 1
	}
	client, err := c.Meta.Client()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error initializing client: %s", err))
		return 1
	}
	policy, _, err := client.Operator().OriginPolicy().Get(nil)
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error reading origin policy: %s", err))
		return 1
	}
	if policy == nil {
		c.Ui.Output("No origin policy is set.")
		return 0
	}
	out, _ := json.MarshalIndent(policy, "", "  ")
	c.Ui.Output(string(out))
	return 0
}

// OperatorOriginPolicySetCommand changes the policy.
type OperatorOriginPolicySetCommand struct {
	Meta
}

func (c *OperatorOriginPolicySetCommand) Name() string { return "operator origin-policy set" }

func (c *OperatorOriginPolicySetCommand) Synopsis() string { return "Change the origin policy" }

func (c *OperatorOriginPolicySetCommand) Help() string {
	return strings.TrimSpace(`
Usage: nomad operator origin-policy set [options]

  Changes the origin policy. Options that are not given keep their current
  value. Needs a management token used from an admin or breakglass address,
  and the new policy must still allow the address you are calling from.

General Options:

  ` + generalOptionsUsage(usageOptsDefault|usageOptsNoNamespace) + `

Origin Policy Set Options:

  -enabled=<bool>
    Turns the policy on or off. The ranges are kept while it is off.

  -admin <cidr,cidr>
    Ranges management tokens can be used from (the admin network).

  -breakglass <cidr,cidr>
    Ranges of the breakglass host, also allowed for management tokens.

  -runner <cidr,cidr>
    Ranges other tokens can submit or change workloads from.

  -runner-paths <prefix,prefix>
    API path prefixes that count as submitting or changing workloads.
    Defaults to /v1/jobs, /v1/job/, /v1/service/, /v1/deployment/,
    /v1/allocation/, /v1/client/allocation/ and /v1/node/. Parsing, validating
    and planning jobs are never restricted.

  -runner-methods <method,method>
    HTTP methods that count as changes. Defaults to POST, PUT, DELETE, PATCH.

  -trusted-proxies <cidr,cidr>
    Load balancers whose X-Forwarded-For header is believed.

  An empty value, such as -breakglass "", clears that list.
`)
}

func (c *OperatorOriginPolicySetCommand) AutocompleteFlags() complete.Flags {
	return mergeAutocompleteFlags(c.Meta.AutocompleteFlags(FlagSetClient),
		complete.Flags{
			"-enabled":         complete.PredictSet("true", "false"),
			"-admin":           complete.PredictAnything,
			"-breakglass":      complete.PredictAnything,
			"-runner":          complete.PredictAnything,
			"-runner-paths":    complete.PredictAnything,
			"-runner-methods":  complete.PredictAnything,
			"-trusted-proxies": complete.PredictAnything,
		})
}

func (c *OperatorOriginPolicySetCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func splitList(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (c *OperatorOriginPolicySetCommand) Run(args []string) int {
	var enabled bool
	var admin, breakglass, runner, paths, methods, proxies string
	flags := c.Meta.FlagSet(c.Name(), FlagSetClient)
	flags.Usage = func() { c.Ui.Output(c.Help()) }
	flags.BoolVar(&enabled, "enabled", true, "")
	flags.StringVar(&admin, "admin", "", "")
	flags.StringVar(&breakglass, "breakglass", "", "")
	flags.StringVar(&runner, "runner", "", "")
	flags.StringVar(&paths, "runner-paths", "", "")
	flags.StringVar(&methods, "runner-methods", "", "")
	flags.StringVar(&proxies, "trusted-proxies", "", "")
	if err := flags.Parse(args); err != nil {
		return 1
	}
	if len(flags.Args()) != 0 {
		c.Ui.Error(uiMessageNoArguments)
		return 1
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })

	client, err := c.Meta.Client()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error initializing client: %s", err))
		return 1
	}
	policy, _, err := client.Operator().OriginPolicy().Get(nil)
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error reading origin policy: %s", err))
		return 1
	}
	if policy == nil {
		policy = &api.OriginPolicy{Enabled: true}
	}
	if set["enabled"] {
		policy.Enabled = enabled
	}
	if set["admin"] {
		policy.AdminCIDRs = splitList(admin)
	}
	if set["breakglass"] {
		policy.BreakglassCIDRs = splitList(breakglass)
	}
	if set["runner"] {
		policy.RunnerCIDRs = splitList(runner)
	}
	if set["runner-paths"] {
		policy.RunnerPaths = splitList(paths)
	}
	if set["runner-methods"] {
		policy.RunnerMethods = splitList(methods)
	}
	if set["trusted-proxies"] {
		policy.TrustedProxies = splitList(proxies)
	}

	if _, _, err := client.Operator().OriginPolicy().Set(policy, nil); err != nil {
		c.Ui.Error(fmt.Sprintf("Error setting origin policy: %s", err))
		return 1
	}
	c.Ui.Output("Origin policy updated.")
	return 0
}
