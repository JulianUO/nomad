// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package command

import (
	"fmt"
	"os"
	"strings"

	"github.com/hashicorp/nomad/api"
	"github.com/posener/complete"
)

// AlertsCommand lists the most recent alerts. Its subcommands show one alert
// and manage the webhooks alerts are sent to.
type AlertsCommand struct {
	Meta
}

func (c *AlertsCommand) Help() string {
	helpText := `
Usage: nomad alerts [options]

  Lists the most recent alerts recorded by the Nomad servers, newest first.
  Nomad raises an alert when an allocation fails, when a node goes down and
  when a job dies without being stopped (batch jobs that finish successfully
  are not alerts). Each alert is sent to the configured webhooks.

  Honey token events (a honey NOMAD_TOKEN or VAULT_TOKEN was used, the
  attacker identified itself, or an activity summary) are listed too, with
  type honeytoken.

  Job and allocation alerts are listed from all namespaces the token can read
  unless -namespace is set. Node alerts need node:read.

  Other subcommands:

    nomad alerts status <id>           Show one alert and its deliveries
    nomad alerts webhook list          List webhook destinations
    nomad alerts webhook apply         Create or update a webhook
    nomad alerts webhook delete <id>   Delete a webhook
    nomad alerts webhook test <id>     Send a test alert to a webhook

General Options:

  ` + generalOptionsUsage(usageOptsDefault) + `

Alerts Options:

  -type <type>
    Only show alerts of this type: alloc-failed, node-down, job-dead or
    honeytoken.

  -n <count>
    How many alerts to show. Defaults to 20.

  -page-token
    Where to start pagination.

  -filter
    Specifies an expression used to filter query results.

  -verbose
    Show full IDs and delivery results.

  -json
    Output the alerts in JSON format.

  -t
    Format and display alerts using a Go template.

  -ui
    Open the alerts page in the browser.
`
	return strings.TrimSpace(helpText)
}

func (c *AlertsCommand) Synopsis() string {
	return "List recent alerts and manage alert webhooks"
}

func (c *AlertsCommand) AutocompleteFlags() complete.Flags {
	return mergeAutocompleteFlags(c.Meta.AutocompleteFlags(FlagSetClient),
		complete.Flags{
			"-type":       complete.PredictSet(api.AlertTypeAllocFailed, api.AlertTypeNodeDown, api.AlertTypeJobDead, api.AlertTypeHoneytoken),
			"-n":          complete.PredictAnything,
			"-page-token": complete.PredictAnything,
			"-filter":     complete.PredictAnything,
			"-verbose":    complete.PredictNothing,
			"-json":       complete.PredictNothing,
			"-t":          complete.PredictAnything,
			"-ui":         complete.PredictNothing,
		})
}

func (c *AlertsCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func (c *AlertsCommand) Name() string { return "alerts" }

func (c *AlertsCommand) Run(args []string) int {
	var verbose, json, openURL bool
	var count int
	var tmpl, pageToken, filter, alertType string

	flags := c.Meta.FlagSet(c.Name(), FlagSetClient)
	flags.Usage = func() { c.Ui.Output(c.Help()) }
	flags.BoolVar(&verbose, "verbose", false, "")
	flags.BoolVar(&json, "json", false, "")
	flags.StringVar(&tmpl, "t", "", "")
	flags.BoolVar(&openURL, "ui", false, "")
	flags.IntVar(&count, "n", 20, "")
	flags.StringVar(&pageToken, "page-token", "", "")
	flags.StringVar(&filter, "filter", "", "")
	flags.StringVar(&alertType, "type", "", "")
	if err := flags.Parse(args); err != nil {
		return 1
	}
	if len(flags.Args()) != 0 {
		c.Ui.Error(uiMessageNoArguments)
		c.Ui.Error(commandErrorText(c))
		return 1
	}
	switch alertType {
	case "", api.AlertTypeAllocFailed, api.AlertTypeNodeDown, api.AlertTypeJobDead, api.AlertTypeHoneytoken:
	default:
		c.Ui.Error(fmt.Sprintf("Invalid -type %q: must be alloc-failed, node-down, job-dead or honeytoken", alertType))
		return 1
	}

	client, err := c.Meta.Client()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error initializing client: %s", err))
		return 1
	}

	opts := &api.QueryOptions{
		Filter:    filter,
		PerPage:   int32(count),
		NextToken: pageToken,
		Params:    map[string]string{},
	}
	// Alerts span namespaces; only narrow them when asked to.
	if c.Meta.namespace == "" && os.Getenv("NOMAD_NAMESPACE") == "" {
		opts.Namespace = api.AllNamespacesNamespace
	}
	if alertType != "" {
		opts.Params["type"] = alertType
	}

	alerts, qm, err := client.Alerts().List(opts)
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error querying alerts: %s", err))
		return 1
	}

	if json || tmpl != "" {
		out, err := Format(json, tmpl, alerts)
		if err != nil {
			c.Ui.Error(err.Error())
			return 1
		}
		c.Ui.Output(out)
		return 0
	}

	if len(alerts) == 0 {
		c.Ui.Output("No alerts found")
	} else {
		c.Ui.Output(formatAlertList(alerts, verbose))
	}

	if qm.NextToken != "" {
		c.Ui.Output(fmt.Sprintf(`
Results have been paginated. To get the next page run:

%s -page-token %s`, argsWithoutPageToken(os.Args), qm.NextToken))
	}

	hint, _ := c.Meta.showUIPath(UIHintContext{
		Command: "alerts",
		OpenURL: openURL,
	})
	if hint != "" {
		c.Ui.Warn(hint)
	}
	return 0
}

func formatAlertList(alerts []*api.Alert, verbose bool) string {
	length := shortId
	if verbose {
		length = fullId
	}
	out := make([]string, 0, len(alerts)+1)
	out = append(out, "ID|Time|Type|Namespace|Job|Node|Delivered|Message")
	for _, a := range alerts {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s",
			limit(a.ID, length),
			formatUnixNanoTime(a.CreateTime),
			a.Type,
			dashIfEmpty(a.Namespace),
			dashIfEmpty(a.JobID),
			dashIfEmpty(a.NodeName),
			formatAlertDeliveries(a.Deliveries),
			alertMessageCell(a.Message, verbose),
		))
	}
	return formatList(out)
}

// formatAlertDeliveries summarises delivery results as "ok/total".
func formatAlertDeliveries(ds []*api.AlertDelivery) string {
	if len(ds) == 0 {
		return "-"
	}
	ok := 0
	for _, d := range ds {
		if d != nil && d.Success {
			ok++
		}
	}
	return fmt.Sprintf("%d/%d", ok, len(ds))
}

func alertMessageCell(msg string, verbose bool) string {
	// formatList splits on "|".
	msg = strings.ReplaceAll(msg, "|", "/")
	if !verbose && len(msg) > 100 {
		return msg[:97] + "..."
	}
	return msg
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
