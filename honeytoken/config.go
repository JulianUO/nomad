// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package honeytoken injects honey VAULT_TOKEN / NOMAD_TOKEN values into
// tasks and detects their use on the agent HTTP API.
package honeytoken

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/nomad/honeytoken/notify"
	"github.com/hashicorp/nomad/honeytoken/respond"
)

// KeyEnv is the environment variable that can supply the cluster key.
const KeyEnv = "NOMAD_HONEYTOKEN_KEY"

// MetaOptOut is the job/group/task meta key that disables injection.
const MetaOptOut = "honeytoken"

// Config is the agent `honeytoken {}` block.
// Notify modes.
const (
	NotifyModeAlways   = "always"
	NotifyModeFallback = "fallback"
)

type Config struct {
	Enabled    *bool  `hcl:"enabled"`
	ClusterKey string `hcl:"cluster_key" json:"-"`

	VaultAddr  string `hcl:"vault_addr"`
	VaultMount string `hcl:"vault_mount"`
	VaultEnv   string `hcl:"vault_env"`
	NomadEnv   string `hcl:"nomad_env"`

	DefaultAction    string `hcl:"default_action"`
	ActionNomadAddr  string `hcl:"action_nomad_addr"`
	ActionNomadToken string `hcl:"action_nomad_token" json:"-"`

	SlackWebhookURL  string `hcl:"slack_webhook_url" json:"-"`
	XMattersURL      string `hcl:"xmatters_url" json:"-"`
	XMattersUser     string `hcl:"xmatters_user"`
	XMattersPassword string `hcl:"xmatters_password" json:"-"`
	WebhookURL       string `hcl:"webhook_url"`
	WebhookSecret    string `hcl:"webhook_secret" json:"-"`

	// EventSecret enables POST /v1/honeytoken/event on this agent, which
	// records honey token events from other detectors (the Vault plugin and
	// the audit responder) in the Nomad alert history. They send them with
	// their webhook notifier: webhook_url pointing at this endpoint and
	// webhook_secret set to this value, which signs the body.
	EventSecret string `hcl:"event_secret" json:"-"`

	// NotifyMode chooses when the notifiers above are used. "always"
	// (default) sends every event to them. "fallback" lets the Nomad alert
	// webhooks (UI Alerts > Webhooks, type Honeypot) deliver it, and uses
	// the notifiers only when the event could not be recorded or no enabled
	// webhook takes the honeytoken type.
	NotifyMode string `hcl:"notify_mode"`

	// AIWarning places a defensive notice to AI agents in responses to a
	// honey NOMAD_TOKEN: off, header, body or both (default).
	AIWarning     string `hcl:"ai_warning"`
	AIWarningText string `hcl:"ai_warning_text"`

	// ActivitySummary is how long after the first use the attacker's request
	// trail is sent as one more alert. Default 10m; 0 disables it.
	ActivitySummary    *time.Duration `hcl:"-"`
	ActivitySummaryHCL string         `hcl:"activity_summary" json:"-"`

	// TrustedProxies are the addresses or CIDRs of load balancers and
	// ingress proxies in front of this agent. A request that comes from one
	// of them is attributed to the client address in its X-Forwarded-For.
	TrustedProxies []string `hcl:"trusted_proxies"`

	ExtraKeysHCL []string `hcl:",unusedKeys" json:"-"`
}

// IsEnabled reports whether honey tokens are on.
func (c *Config) IsEnabled() bool {
	return c != nil && c.Enabled != nil && *c.Enabled
}

// Copy returns a copy of the config.
func (c *Config) Copy() *Config {
	if c == nil {
		return nil
	}
	n := *c
	if c.Enabled != nil {
		e := *c.Enabled
		n.Enabled = &e
	}
	if c.ActivitySummary != nil {
		d := *c.ActivitySummary
		n.ActivitySummary = &d
	}
	n.TrustedProxies = append([]string(nil), c.TrustedProxies...)
	n.ExtraKeysHCL = nil
	return &n
}

// Merge overlays non-empty fields of b onto a copy of c.
func (c *Config) Merge(b *Config) *Config {
	if c == nil {
		return b.Copy()
	}
	r := c.Copy()
	if b == nil {
		return r
	}
	if b.Enabled != nil {
		e := *b.Enabled
		r.Enabled = &e
	}
	str := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	str(&r.ClusterKey, b.ClusterKey)
	str(&r.VaultAddr, b.VaultAddr)
	str(&r.VaultMount, b.VaultMount)
	str(&r.VaultEnv, b.VaultEnv)
	str(&r.NomadEnv, b.NomadEnv)
	str(&r.DefaultAction, b.DefaultAction)
	str(&r.ActionNomadAddr, b.ActionNomadAddr)
	str(&r.ActionNomadToken, b.ActionNomadToken)
	str(&r.SlackWebhookURL, b.SlackWebhookURL)
	str(&r.XMattersURL, b.XMattersURL)
	str(&r.XMattersUser, b.XMattersUser)
	str(&r.XMattersPassword, b.XMattersPassword)
	str(&r.WebhookURL, b.WebhookURL)
	str(&r.WebhookSecret, b.WebhookSecret)
	str(&r.EventSecret, b.EventSecret)
	str(&r.NotifyMode, b.NotifyMode)
	str(&r.AIWarning, b.AIWarning)
	str(&r.AIWarningText, b.AIWarningText)
	str(&r.ActivitySummaryHCL, b.ActivitySummaryHCL)
	if b.ActivitySummary != nil {
		d := *b.ActivitySummary
		r.ActivitySummary = &d
	}
	if len(b.TrustedProxies) > 0 {
		r.TrustedProxies = append([]string(nil), b.TrustedProxies...)
	}
	return r
}

// Finalize fills defaults and the key from the environment, and validates.
func (c *Config) Finalize() error {
	if !c.IsEnabled() {
		return nil
	}
	if c.ActivitySummaryHCL != "" {
		d, err := time.ParseDuration(c.ActivitySummaryHCL)
		if err != nil || d < 0 {
			return fmt.Errorf("honeytoken: activity_summary must be a duration such as 10m or 0, got %q", c.ActivitySummaryHCL)
		}
		c.ActivitySummary = &d
	}
	if c.ClusterKey == "" {
		c.ClusterKey = os.Getenv(KeyEnv)
	}
	if len(c.ClusterKey) < 16 {
		return fmt.Errorf("honeytoken: cluster_key (or %s) must be at least 16 bytes", KeyEnv)
	}
	if c.EventSecret != "" && len(c.EventSecret) < 16 {
		return fmt.Errorf("honeytoken: event_secret must be at least 16 bytes")
	}
	if _, err := ParseProxies(c.TrustedProxies); err != nil {
		return err
	}
	switch c.NotifyMode {
	case "":
		c.NotifyMode = NotifyModeAlways
	case NotifyModeAlways, NotifyModeFallback:
	default:
		return fmt.Errorf("honeytoken: notify_mode must be %q or %q, got %q", NotifyModeAlways, NotifyModeFallback, c.NotifyMode)
	}
	if c.VaultMount == "" {
		c.VaultMount = "nomad-prd-token"
	}
	if c.VaultEnv == "" {
		c.VaultEnv = "VAULT_TOKEN"
	}
	if c.NomadEnv == "" {
		c.NomadEnv = "NOMAD_TOKEN"
	}
	if c.DefaultAction == "" {
		c.DefaultAction = respond.ActionAlert
	}
	if c.AIWarning == "" {
		c.AIWarning = AIWarningBoth
	}
	if err := checkAIWarning(c.AIWarning); err != nil {
		return err
	}
	if strings.TrimSpace(c.AIWarningText) == "" {
		c.AIWarningText = DefaultAIWarningText
	}
	c.AIWarningText = oneLine(strings.ReplaceAll(c.AIWarningText, AIWarningReportPlaceholder, aiWarningReportHint))
	if c.ActivitySummary == nil {
		d := 10 * time.Minute
		c.ActivitySummary = &d
	}
	if !respond.Valid(c.DefaultAction) {
		return fmt.Errorf("honeytoken: default_action must be alert, stop-alloc or stop-job, got %q", c.DefaultAction)
	}
	return nil
}

func (c *Config) notifyConfig() notify.Config {
	return notify.Config{
		SlackWebhookURL:  c.SlackWebhookURL,
		XMattersURL:      c.XMattersURL,
		XMattersUser:     c.XMattersUser,
		XMattersPassword: c.XMattersPassword,
		WebhookURL:       c.WebhookURL,
		WebhookSecret:    c.WebhookSecret,
	}
}

func (c *Config) respondConfig() respond.Config {
	return respond.Config{
		NomadAddr:     c.ActionNomadAddr,
		NomadToken:    c.ActionNomadToken,
		DefaultAction: c.DefaultAction,
	}
}

// ParseProxies turns trusted_proxies entries (an IP or a CIDR) into networks.
func ParseProxies(entries []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !strings.Contains(e, "/") {
			ip := net.ParseIP(e)
			if ip == nil {
				return nil, fmt.Errorf("honeytoken: trusted_proxies entry %q is not an IP address or CIDR", e)
			}
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(e)
		if err != nil {
			return nil, fmt.Errorf("honeytoken: trusted_proxies entry %q: %w", e, err)
		}
		nets = append(nets, n)
	}
	return nets, nil
}
