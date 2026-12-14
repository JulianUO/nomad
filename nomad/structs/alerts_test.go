// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package structs

import (
	"testing"

	"github.com/hashicorp/nomad/ci"
	"github.com/shoenig/test/must"
)

func TestAlertWebhook_Validate(t *testing.T) {
	ci.Parallel(t)

	valid := &AlertWebhook{Name: "pager", URL: "https://example.com/hook", Enabled: true}
	valid.Canonicalize()
	must.NoError(t, valid.Validate())
	must.Eq(t, AlertWebhookFormatJSON, valid.Format)

	cases := map[string]*AlertWebhook{
		"bad name":   {Name: "has space", URL: "https://example.com"},
		"no url":     {Name: "a"},
		"bad scheme": {Name: "a", URL: "ftp://example.com"},
		"no host":    {Name: "a", URL: "https://"},
		"bad format": {Name: "a", URL: "https://example.com", Format: "xml"},
		"bad type":   {Name: "a", URL: "https://example.com", Types: []string{"nope"}},
	}
	for name, hook := range cases {
		t.Run(name, func(t *testing.T) {
			must.Error(t, hook.Validate())
		})
	}
}

func TestAlertWebhook_Matches(t *testing.T) {
	ci.Parallel(t)

	allocAlert := &Alert{Type: AlertTypeAllocFailed, Namespace: "prod"}
	nodeAlert := &Alert{Type: AlertTypeNodeDown}

	hook := &AlertWebhook{Enabled: true}
	must.True(t, hook.Matches(allocAlert))
	must.True(t, hook.Matches(nodeAlert))

	hook.Enabled = false
	must.False(t, hook.Matches(allocAlert))

	hook = &AlertWebhook{Enabled: true, Types: []string{AlertTypeNodeDown}}
	must.False(t, hook.Matches(allocAlert))
	must.True(t, hook.Matches(nodeAlert))

	hook = &AlertWebhook{Enabled: true, Namespaces: []string{"dev"}}
	must.False(t, hook.Matches(allocAlert))
	must.True(t, hook.Matches(nodeAlert), must.Sprint("node alerts ignore namespaces"))

	hook.Namespaces = []string{"dev", "prod"}
	must.True(t, hook.Matches(allocAlert))

	// Honey token events only go to webhooks that list them.
	honey := &Alert{Type: AlertTypeHoneytoken, Namespace: "prod"}
	must.False(t, (&AlertWebhook{Enabled: true}).Matches(honey))
	must.True(t, (&AlertWebhook{Enabled: true, Types: []string{AlertTypeHoneytoken}}).Matches(honey))
}

func TestAlertWebhook_Redaction(t *testing.T) {
	ci.Parallel(t)

	stored := &AlertWebhook{
		Name:    "pager",
		Headers: map[string]string{"Authorization": "Bearer real", "X-Other": "x"},
		Secret:  "s3cr3t",
	}
	red := stored.Redacted()
	must.Eq(t, AlertWebhookRedacted, red.Headers["Authorization"])
	must.Eq(t, AlertWebhookRedacted, red.Secret)
	must.Eq(t, "Bearer real", stored.Headers["Authorization"], must.Sprint("original untouched"))

	// Sending the redacted copy back keeps the stored secrets, while new
	// values replace them and unknown redacted headers are dropped.
	red.Headers["X-Other"] = "changed"
	red.Headers["X-Ghost"] = AlertWebhookRedacted
	red.MergeRedacted(stored)
	must.Eq(t, "Bearer real", red.Headers["Authorization"])
	must.Eq(t, "changed", red.Headers["X-Other"])
	must.MapNotContainsKey(t, red.Headers, "X-Ghost")
	must.Eq(t, "s3cr3t", red.Secret)
}
