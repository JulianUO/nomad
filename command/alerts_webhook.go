// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package command

import (
	"flag"
	"fmt"
	"strings"

	"github.com/hashicorp/cli"
	"github.com/hashicorp/nomad/api"
	flaghelper "github.com/hashicorp/nomad/helper/flags"
	"github.com/posener/complete"
)

// AlertsWebhookCommand is the parent of the webhook subcommands.
type AlertsWebhookCommand struct {
	Meta
}

func (c *AlertsWebhookCommand) Help() string {
	helpText := `
Usage: nomad alerts webhook <subcommand> [options] [args]

  Manage the webhooks that Nomad alerts are posted to. Any HTTP(S) endpoint
  works: a paging system, a chat incoming webhook, or a custom receiver.
  Managing webhooks needs operator:write; listing them needs operator:read.

  Create or update a webhook:

      $ nomad alerts webhook apply -name pager -url https://example.com/hook \
          -header "Authorization=Bearer s3cr3t" -type alloc-failed -type node-down

  List webhooks:

      $ nomad alerts webhook list

  Send a test alert:

      $ nomad alerts webhook test pager

  Delete a webhook:

      $ nomad alerts webhook delete pager

  Please see the individual subcommand help for detailed usage information.
`
	return strings.TrimSpace(helpText)
}

func (c *AlertsWebhookCommand) Synopsis() string {
	return "Manage alert webhooks"
}

func (c *AlertsWebhookCommand) Name() string { return "alerts webhook" }

func (c *AlertsWebhookCommand) Run(args []string) int {
	return cli.RunResultHelp
}

// AlertsWebhookListCommand lists webhooks.
type AlertsWebhookListCommand struct {
	Meta
}

func (c *AlertsWebhookListCommand) Help() string {
	helpText := `
Usage: nomad alerts webhook list [options]

  Lists the alert webhooks. Header values and secrets are redacted.

General Options:

  ` + generalOptionsUsage(usageOptsDefault|usageOptsNoNamespace) + `

Alerts Webhook List Options:

  -json
    Output the webhooks in JSON format.

  -t
    Format and display the webhooks using a Go template.
`
	return strings.TrimSpace(helpText)
}

func (c *AlertsWebhookListCommand) Synopsis() string { return "List alert webhooks" }

func (c *AlertsWebhookListCommand) AutocompleteFlags() complete.Flags {
	return mergeAutocompleteFlags(c.Meta.AutocompleteFlags(FlagSetClient),
		complete.Flags{"-json": complete.PredictNothing, "-t": complete.PredictAnything})
}

func (c *AlertsWebhookListCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func (c *AlertsWebhookListCommand) Name() string { return "alerts webhook list" }

func (c *AlertsWebhookListCommand) Run(args []string) int {
	var json bool
	var tmpl string
	flags := c.Meta.FlagSet(c.Name(), FlagSetClient)
	flags.Usage = func() { c.Ui.Output(c.Help()) }
	flags.BoolVar(&json, "json", false, "")
	flags.StringVar(&tmpl, "t", "", "")
	if err := flags.Parse(args); err != nil {
		return 1
	}
	if len(flags.Args()) != 0 {
		c.Ui.Error(uiMessageNoArguments)
		c.Ui.Error(commandErrorText(c))
		return 1
	}
	client, err := c.Meta.Client()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error initializing client: %s", err))
		return 1
	}
	hooks, _, err := client.Alerts().Webhooks(nil)
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error querying alert webhooks: %s", err))
		return 1
	}
	if json || tmpl != "" {
		out, err := Format(json, tmpl, hooks)
		if err != nil {
			c.Ui.Error(err.Error())
			return 1
		}
		c.Ui.Output(out)
		return 0
	}
	if len(hooks) == 0 {
		c.Ui.Output("No alert webhooks configured")
		return 0
	}
	rows := []string{"ID|Name|Enabled|Format|Types|Namespaces|URL"}
	for _, h := range hooks {
		rows = append(rows, fmt.Sprintf("%s|%s|%t|%s|%s|%s|%s",
			limit(h.ID, shortId), h.Name, h.Enabled, h.Format,
			allIfEmpty(h.Types), allIfEmpty(h.Namespaces), h.URL))
	}
	c.Ui.Output(formatList(rows))
	return 0
}

func allIfEmpty(s []string) string {
	if len(s) == 0 {
		return "<all>"
	}
	return strings.Join(s, ",")
}

// AlertsWebhookApplyCommand creates or updates a webhook.
type AlertsWebhookApplyCommand struct {
	Meta
}

func (c *AlertsWebhookApplyCommand) Help() string {
	helpText := `
Usage: nomad alerts webhook apply [options]

  Creates a webhook, or updates the webhook with the same name. On update,
  options that are not given keep their current value.

General Options:

  ` + generalOptionsUsage(usageOptsDefault|usageOptsNoNamespace) + `

Alerts Webhook Apply Options:

  -name <name>
    Name of the webhook. Required.

  -url <url>
    HTTP or HTTPS URL that alerts are posted to. Required on create.

  -format <json|slack>
    Payload format. "json" (default) posts the alert as a JSON document that
    also carries a "text" field. "slack" posts a Slack incoming webhook
    message.

  -header <name=value>
    Header added to every request, for example an API key. May be repeated.
    Replaces all the current headers when given.

  -secret <secret>
    Signs each request body with HMAC-SHA256; the hex digest is sent in the
    X-Nomad-Signature header as "sha256=<digest>".

  -type <type>
    Only send alerts of this type (alloc-failed, node-down, job-dead,
    honeytoken). May be repeated. Defaults to all types except honeytoken,
    which is only sent when listed (honey token events already go to the
    honeytoken notifiers). Use -type "" to reset to the default.

  -namespaces <ns1,ns2>
    Only send job and allocation alerts from these namespaces. Node alerts
    are always sent. Defaults to all namespaces.

  -enabled=<bool>
    Whether alerts are sent to the webhook. Defaults to true.
`
	return strings.TrimSpace(helpText)
}

func (c *AlertsWebhookApplyCommand) Synopsis() string { return "Create or update an alert webhook" }

func (c *AlertsWebhookApplyCommand) AutocompleteFlags() complete.Flags {
	return mergeAutocompleteFlags(c.Meta.AutocompleteFlags(FlagSetClient),
		complete.Flags{
			"-name":       complete.PredictAnything,
			"-url":        complete.PredictAnything,
			"-format":     complete.PredictSet(api.AlertWebhookFormatJSON, api.AlertWebhookFormatSlack),
			"-header":     complete.PredictAnything,
			"-secret":     complete.PredictAnything,
			"-type":       complete.PredictSet(api.AlertTypeAllocFailed, api.AlertTypeNodeDown, api.AlertTypeJobDead, api.AlertTypeHoneytoken),
			"-namespaces": complete.PredictAnything,
			"-enabled":    complete.PredictSet("true", "false"),
		})
}

func (c *AlertsWebhookApplyCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func (c *AlertsWebhookApplyCommand) Name() string { return "alerts webhook apply" }

func (c *AlertsWebhookApplyCommand) Run(args []string) int {
	var name, url, format, secret, namespaces string
	var headers, types []string
	var enabled bool
	flags := c.Meta.FlagSet(c.Name(), FlagSetClient)
	flags.Usage = func() { c.Ui.Output(c.Help()) }
	flags.StringVar(&name, "name", "", "")
	flags.StringVar(&url, "url", "", "")
	flags.StringVar(&format, "format", "", "")
	flags.StringVar(&secret, "secret", "", "")
	flags.StringVar(&namespaces, "namespaces", "", "")
	flags.Var((*flaghelper.StringFlag)(&headers), "header", "")
	flags.Var((*flaghelper.StringFlag)(&types), "type", "")
	flags.BoolVar(&enabled, "enabled", true, "")
	if err := flags.Parse(args); err != nil {
		return 1
	}
	if len(flags.Args()) != 0 {
		c.Ui.Error(uiMessageNoArguments)
		c.Ui.Error(commandErrorText(c))
		return 1
	}
	if name == "" {
		c.Ui.Error("-name is required")
		return 1
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })

	client, err := c.Meta.Client()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error initializing client: %s", err))
		return 1
	}

	// Start from the current webhook so unset options keep their value.
	hook, _, err := client.Alerts().Webhook(name, nil)
	if err != nil {
		if !strings.Contains(err.Error(), "404") {
			c.Ui.Error(fmt.Sprintf("Error querying alert webhook: %s", err))
			return 1
		}
		hook = &api.AlertWebhook{Name: name, Enabled: true}
	}

	if set["url"] {
		hook.URL = url
	}
	if set["format"] {
		hook.Format = format
	}
	if set["secret"] {
		hook.Secret = secret
	}
	if set["enabled"] {
		hook.Enabled = enabled
	}
	if set["header"] {
		hook.Headers = map[string]string{}
		for _, h := range headers {
			k, v, ok := strings.Cut(h, "=")
			if !ok || strings.TrimSpace(k) == "" {
				c.Ui.Error(fmt.Sprintf("Invalid -header %q: must be name=value", h))
				return 1
			}
			hook.Headers[strings.TrimSpace(k)] = v
		}
	}
	if set["type"] {
		hook.Types = nil
		for _, t := range types {
			if t != "" {
				hook.Types = append(hook.Types, t)
			}
		}
	}
	if set["namespaces"] {
		hook.Namespaces = nil
		for _, ns := range strings.Split(namespaces, ",") {
			if ns = strings.TrimSpace(ns); ns != "" {
				hook.Namespaces = append(hook.Namespaces, ns)
			}
		}
	}

	out, _, err := client.Alerts().UpsertWebhook(hook, nil)
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error applying alert webhook: %s", err))
		return 1
	}
	c.Ui.Output(fmt.Sprintf("Successfully applied alert webhook %q (%s)", out.Name, out.ID))
	return 0
}

// AlertsWebhookDeleteCommand deletes a webhook.
type AlertsWebhookDeleteCommand struct {
	Meta
}

func (c *AlertsWebhookDeleteCommand) Help() string {
	helpText := `
Usage: nomad alerts webhook delete [options] <id or name>

  Deletes an alert webhook.

General Options:

  ` + generalOptionsUsage(usageOptsDefault|usageOptsNoNamespace)
	return strings.TrimSpace(helpText)
}

func (c *AlertsWebhookDeleteCommand) Synopsis() string { return "Delete an alert webhook" }

func (c *AlertsWebhookDeleteCommand) AutocompleteFlags() complete.Flags {
	return c.Meta.AutocompleteFlags(FlagSetClient)
}

func (c *AlertsWebhookDeleteCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func (c *AlertsWebhookDeleteCommand) Name() string { return "alerts webhook delete" }

func (c *AlertsWebhookDeleteCommand) Run(args []string) int {
	flags := c.Meta.FlagSet(c.Name(), FlagSetClient)
	flags.Usage = func() { c.Ui.Output(c.Help()) }
	if err := flags.Parse(args); err != nil {
		return 1
	}
	args = flags.Args()
	if len(args) != 1 {
		c.Ui.Error("This command takes one argument: <id or name>")
		c.Ui.Error(commandErrorText(c))
		return 1
	}
	client, err := c.Meta.Client()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error initializing client: %s", err))
		return 1
	}
	if _, err := client.Alerts().DeleteWebhook(args[0], nil); err != nil {
		c.Ui.Error(fmt.Sprintf("Error deleting alert webhook: %s", err))
		return 1
	}
	c.Ui.Output(fmt.Sprintf("Successfully deleted alert webhook %q", args[0]))
	return 0
}

// AlertsWebhookTestCommand sends a test alert.
type AlertsWebhookTestCommand struct {
	Meta
}

func (c *AlertsWebhookTestCommand) Help() string {
	helpText := `
Usage: nomad alerts webhook test [options] <id or name>

  Sends a test alert to a webhook and shows the response. The test alert is
  marked as a test and is not recorded in the alert history.

General Options:

  ` + generalOptionsUsage(usageOptsDefault|usageOptsNoNamespace)
	return strings.TrimSpace(helpText)
}

func (c *AlertsWebhookTestCommand) Synopsis() string { return "Send a test alert to a webhook" }

func (c *AlertsWebhookTestCommand) AutocompleteFlags() complete.Flags {
	return c.Meta.AutocompleteFlags(FlagSetClient)
}

func (c *AlertsWebhookTestCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func (c *AlertsWebhookTestCommand) Name() string { return "alerts webhook test" }

func (c *AlertsWebhookTestCommand) Run(args []string) int {
	flags := c.Meta.FlagSet(c.Name(), FlagSetClient)
	flags.Usage = func() { c.Ui.Output(c.Help()) }
	if err := flags.Parse(args); err != nil {
		return 1
	}
	args = flags.Args()
	if len(args) != 1 {
		c.Ui.Error("This command takes one argument: <id or name>")
		c.Ui.Error(commandErrorText(c))
		return 1
	}
	client, err := c.Meta.Client()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error initializing client: %s", err))
		return 1
	}
	d, _, err := client.Alerts().TestWebhook(args[0], nil)
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error testing alert webhook: %s", err))
		return 1
	}
	if !d.Success {
		c.Ui.Error(fmt.Sprintf("Test alert to %q failed (status %d): %s", d.WebhookName, d.StatusCode, d.Error))
		return 1
	}
	c.Ui.Output(fmt.Sprintf("Test alert delivered to %q (status %d)", d.WebhookName, d.StatusCode))
	return 0
}
