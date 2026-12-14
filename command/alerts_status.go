// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package command

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/nomad/api"
	"github.com/posener/complete"
)

// AlertsStatusCommand shows one alert.
type AlertsStatusCommand struct {
	Meta
}

func (c *AlertsStatusCommand) Help() string {
	helpText := `
Usage: nomad alerts status [options] <alert id>

  Shows one alert, its details and the result of sending it to each webhook.
  The ID may be a prefix.

General Options:

  ` + generalOptionsUsage(usageOptsDefault) + `

Alerts Status Options:

  -json
    Output the alert in JSON format.

  -t
    Format and display the alert using a Go template.
`
	return strings.TrimSpace(helpText)
}

func (c *AlertsStatusCommand) Synopsis() string {
	return "Show one alert"
}

func (c *AlertsStatusCommand) AutocompleteFlags() complete.Flags {
	return mergeAutocompleteFlags(c.Meta.AutocompleteFlags(FlagSetClient),
		complete.Flags{
			"-json": complete.PredictNothing,
			"-t":    complete.PredictAnything,
		})
}

func (c *AlertsStatusCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

func (c *AlertsStatusCommand) Name() string { return "alerts status" }

func (c *AlertsStatusCommand) Run(args []string) int {
	var json bool
	var tmpl string
	flags := c.Meta.FlagSet(c.Name(), FlagSetClient)
	flags.Usage = func() { c.Ui.Output(c.Help()) }
	flags.BoolVar(&json, "json", false, "")
	flags.StringVar(&tmpl, "t", "", "")
	if err := flags.Parse(args); err != nil {
		return 1
	}
	args = flags.Args()
	if len(args) != 1 {
		c.Ui.Error("This command takes one argument: <alert id>")
		c.Ui.Error(commandErrorText(c))
		return 1
	}

	client, err := c.Meta.Client()
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error initializing client: %s", err))
		return 1
	}

	id := args[0]
	q := &api.QueryOptions{Namespace: api.AllNamespacesNamespace}
	if len(id) < 36 {
		matches, _, err := client.Alerts().PrefixList(id, q)
		if err != nil {
			c.Ui.Error(fmt.Sprintf("Error querying alerts: %s", err))
			return 1
		}
		switch len(matches) {
		case 0:
			c.Ui.Error(fmt.Sprintf("No alert with prefix %q found", id))
			return 1
		case 1:
			id = matches[0].ID
		default:
			c.Ui.Error(fmt.Sprintf("Prefix matched multiple alerts\n\n%s", formatAlertList(matches, true)))
			return 1
		}
	}

	alert, _, err := client.Alerts().Info(id, q)
	if err != nil {
		c.Ui.Error(fmt.Sprintf("Error querying alert: %s", err))
		return 1
	}

	if json || tmpl != "" {
		out, err := Format(json, tmpl, alert)
		if err != nil {
			c.Ui.Error(err.Error())
			return 1
		}
		c.Ui.Output(out)
		return 0
	}

	basic := []string{
		fmt.Sprintf("ID|%s", alert.ID),
		fmt.Sprintf("Time|%s", formatUnixNanoTime(alert.CreateTime)),
		fmt.Sprintf("Type|%s", alert.Type),
		fmt.Sprintf("Severity|%s", alert.Severity),
		fmt.Sprintf("Region|%s", alert.Region),
	}
	add := func(k, v string) {
		if v != "" {
			basic = append(basic, fmt.Sprintf("%s|%s", k, v))
		}
	}
	add("Namespace", alert.Namespace)
	add("Job ID", alert.JobID)
	add("Job Type", alert.JobType)
	add("Task Group", alert.TaskGroup)
	add("Allocation ID", alert.AllocID)
	add("Allocation Name", alert.AllocName)
	add("Node ID", alert.NodeID)
	add("Node Name", alert.NodeName)
	basic = append(basic, fmt.Sprintf("Message|%s", strings.ReplaceAll(alert.Message, "|", "/")))
	c.Ui.Output(formatKV(basic))

	if len(alert.Details) > 0 {
		keys := make([]string, 0, len(alert.Details))
		for k := range alert.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		rows := make([]string, 0, len(keys))
		for _, k := range keys {
			rows = append(rows, fmt.Sprintf("%s|%s", k, strings.ReplaceAll(alert.Details[k], "|", "/")))
		}
		c.Ui.Output(c.Colorize().Color("\n[bold]Details[reset]"))
		c.Ui.Output(formatKV(rows))
	}

	c.Ui.Output(c.Colorize().Color("\n[bold]Deliveries[reset]"))
	if len(alert.Deliveries) == 0 {
		c.Ui.Output("No webhook matched this alert")
		return 0
	}
	rows := []string{"Webhook|Success|Status Code|Attempts|Time|Error"}
	for _, d := range alert.Deliveries {
		if d == nil {
			continue
		}
		code := "-"
		if d.StatusCode != 0 {
			code = fmt.Sprint(d.StatusCode)
		}
		rows = append(rows, fmt.Sprintf("%s|%t|%s|%d|%s|%s",
			d.WebhookName, d.Success, code, d.Attempts, formatUnixNanoTime(d.Time),
			dashIfEmpty(strings.ReplaceAll(d.Error, "|", "/"))))
	}
	c.Ui.Output(formatList(rows))
	return 0
}
