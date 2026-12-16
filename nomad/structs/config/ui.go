// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"
	"slices"
	"strings"
)

// UIConfig contains the operator configuration of the web UI
// Note:
// before extending this configuration, consider reviewing NMD-125
type UIConfig struct {

	// Enabled is used to enable the web UI
	Enabled bool `hcl:"enabled"`

	// ContentSecurityPolicy is used to configure the CSP header
	ContentSecurityPolicy *ContentSecurityPolicy `hcl:"content_security_policy"`

	// Consul configures deep links for Consul UI
	Consul *ConsulUIConfig `hcl:"consul"`

	// Vault configures deep links for Vault UI
	Vault *VaultUIConfig `hcl:"vault"`

	// Label configures UI label styles
	Label *LabelUIConfig `hcl:"label"`

	// ShowCLIHints controls whether CLI commands that return URLs will output that url as a hint
	ShowCLIHints *bool `hcl:"show_cli_hints"`

	// Theme customizes the UI brand colors, logo and favicon. It is applied
	// through a stylesheet the agent generates at startup, so changing it
	// only needs an agent restart, not a UI rebuild.
	Theme *ThemeUIConfig `hcl:"theme"`
}

// ThemeUIConfig customizes the look of the web UI.
type ThemeUIConfig struct {
	// PrimaryColor is the brand color used by the top navigation bar and
	// other branded surfaces, as a hex color (#rgb or #rrggbb). Darker and
	// paler shades are derived from it.
	PrimaryColor string `hcl:"primary_color"`

	// AccentColor is used for links, the active sidebar item and the active
	// tab, as a hex color.
	AccentColor string `hcl:"accent_color"`

	// HeaderTextColor overrides the text color on the navigation bar. By
	// default white or a dark color is picked for contrast with PrimaryColor.
	HeaderTextColor string `hcl:"header_text_color"`

	// LogoFile is a local image (svg, png, jpg, gif or webp) shown instead of
	// the Nomad logo. The agent reads it at startup and serves it itself.
	LogoFile string `hcl:"logo_file"`

	// LogoURL is an http(s) URL of an image shown instead of the Nomad logo.
	// Its origin is added to the UI's img-src policy. LogoFile wins if both
	// are set.
	LogoURL string `hcl:"logo_url"`

	// LogoBackground is a hex color drawn behind the logo, like a badge. Use
	// it when the logo has dark parts that would vanish on the header.
	LogoBackground string `hcl:"logo_background"`

	// LogoWidth is the CSS width of the logo in the navigation bar, such as
	// "140px". The logo keeps its aspect ratio inside that box.
	LogoWidth string `hcl:"logo_width"`

	// FaviconFile is a local icon (ico, png or svg) served as the UI favicon.
	FaviconFile string `hcl:"favicon_file"`

	// FaviconURL is an http(s) URL of the favicon. FaviconFile wins if both
	// are set.
	FaviconURL string `hcl:"favicon_url"`
}

// IsEmpty returns true when no theme option is set.
func (t *ThemeUIConfig) IsEmpty() bool {
	return t == nil || *t == ThemeUIConfig{}
}

// Copy returns a copy of this theme config.
func (t *ThemeUIConfig) Copy() *ThemeUIConfig {
	if t == nil {
		return nil
	}
	nt := *t
	return &nt
}

// Merge returns a new theme config with the fields set in other overriding
// the ones in this config.
func (t *ThemeUIConfig) Merge(other *ThemeUIConfig) *ThemeUIConfig {
	result := t.Copy()
	if result == nil {
		result = &ThemeUIConfig{}
	}
	if other == nil {
		return result
	}
	merge := func(dst *string, src string) {
		if src != "" {
			*dst = src
		}
	}
	merge(&result.PrimaryColor, other.PrimaryColor)
	merge(&result.AccentColor, other.AccentColor)
	merge(&result.HeaderTextColor, other.HeaderTextColor)
	merge(&result.LogoFile, other.LogoFile)
	merge(&result.LogoURL, other.LogoURL)
	merge(&result.LogoBackground, other.LogoBackground)
	merge(&result.LogoWidth, other.LogoWidth)
	merge(&result.FaviconFile, other.FaviconFile)
	merge(&result.FaviconURL, other.FaviconURL)
	return result
}

// only covers the elements of
// https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP we need or care about
type ContentSecurityPolicy struct {
	ConnectSrc     []string `hcl:"connect_src"`
	DefaultSrc     []string `hcl:"default_src"`
	FormAction     []string `hcl:"form_action"`
	FrameAncestors []string `hcl:"frame_ancestors"`
	ImgSrc         []string `hcl:"img_src"`
	ScriptSrc      []string `hcl:"script_src"`
	StyleSrc       []string `hcl:"style_src"`
}

// Copy returns a copy of this Vault UI config.
func (csp *ContentSecurityPolicy) Copy() *ContentSecurityPolicy {
	if csp == nil {
		return nil
	}

	nc := new(ContentSecurityPolicy)
	*nc = *csp
	nc.ConnectSrc = slices.Clone(csp.ConnectSrc)
	nc.DefaultSrc = slices.Clone(csp.DefaultSrc)
	nc.FormAction = slices.Clone(csp.FormAction)
	nc.FrameAncestors = slices.Clone(csp.FrameAncestors)
	nc.ImgSrc = slices.Clone(csp.ImgSrc)
	nc.ScriptSrc = slices.Clone(csp.ScriptSrc)
	nc.StyleSrc = slices.Clone(csp.StyleSrc)
	return nc
}

func (csp *ContentSecurityPolicy) String() string {
	return fmt.Sprintf("default-src %s; connect-src %s; img-src %s; script-src %s; style-src %s; form-action %s; frame-ancestors %s", strings.Join(csp.DefaultSrc, " "), strings.Join(csp.ConnectSrc, " "), strings.Join(csp.ImgSrc, " "), strings.Join(csp.ScriptSrc, " "), strings.Join(csp.StyleSrc, " "), strings.Join(csp.FormAction, " "), strings.Join(csp.FrameAncestors, " "))
}

func (csp *ContentSecurityPolicy) Merge(other *ContentSecurityPolicy) *ContentSecurityPolicy {
	result := csp.Copy()
	if result == nil {
		result = &ContentSecurityPolicy{}
	}
	if other == nil {
		return result
	}

	if len(other.ConnectSrc) > 0 {
		result.ConnectSrc = other.ConnectSrc
	}
	if len(other.DefaultSrc) > 0 {
		result.DefaultSrc = other.DefaultSrc
	}
	if len(other.FormAction) > 0 {
		result.FormAction = other.FormAction
	}
	if len(other.FrameAncestors) > 0 {
		result.FrameAncestors = other.FrameAncestors
	}
	if len(other.ImgSrc) > 0 {
		result.ImgSrc = other.ImgSrc
	}
	if len(other.ScriptSrc) > 0 {
		result.ScriptSrc = other.ScriptSrc
	}
	if len(other.StyleSrc) > 0 {
		result.StyleSrc = other.StyleSrc
	}

	return result

}

func DefaultCSPConfig() *ContentSecurityPolicy {
	return &ContentSecurityPolicy{
		ConnectSrc:     []string{"*"},
		DefaultSrc:     []string{"'none'"},
		FormAction:     []string{"'none'"},
		FrameAncestors: []string{"'none'"},
		ImgSrc:         []string{"'self'", "data:"},
		ScriptSrc:      []string{"'self'"},
		StyleSrc:       []string{"'self'", "'unsafe-inline'"},
	}
}

// ConsulUIConfig configures deep links to this cluster's Consul
type ConsulUIConfig struct {

	// BaseUIURL provides the full base URL to the UI, ex:
	// https://consul.example.com:8500/ui/
	BaseUIURL string `hcl:"ui_url"`
}

// VaultUIConfig configures deep links to this cluster's Vault
type VaultUIConfig struct {
	// BaseUIURL provides the full base URL to the UI, ex:
	// https://vault.example.com:8200/ui/
	BaseUIURL string `hcl:"ui_url"`
}

// Label configures UI label styles
type LabelUIConfig struct {
	Text            string `hcl:"text"`
	BackgroundColor string `hcl:"background_color"`
	TextColor       string `hcl:"text_color"`
}

// DefaultUIConfig returns the canonical defaults for the Nomad
// `ui` configuration.
func DefaultUIConfig() *UIConfig {
	return &UIConfig{
		Enabled:               true,
		Consul:                &ConsulUIConfig{},
		Vault:                 &VaultUIConfig{},
		Label:                 &LabelUIConfig{},
		ContentSecurityPolicy: DefaultCSPConfig(),
		ShowCLIHints:          new(true),
	}
}

// Copy returns a copy of this UI config.
func (old *UIConfig) Copy() *UIConfig {
	if old == nil {
		return nil
	}

	nc := new(UIConfig)
	*nc = *old

	if old.Consul != nil {
		nc.Consul = old.Consul.Copy()
	}
	if old.Vault != nil {
		nc.Vault = old.Vault.Copy()
	}
	nc.Label = old.Label.Copy()
	nc.Theme = old.Theme.Copy()
	nc.ContentSecurityPolicy = old.ContentSecurityPolicy.Copy()
	return nc
}

// Merge returns a new UI configuration by merging another UI
// configuration into this one
func (old *UIConfig) Merge(other *UIConfig) *UIConfig {
	result := old.Copy()
	if other == nil {
		return result
	}

	result.Enabled = other.Enabled
	result.Consul = result.Consul.Merge(other.Consul)
	result.Vault = result.Vault.Merge(other.Vault)
	result.Label = result.Label.Merge(other.Label)
	if other.Theme != nil {
		result.Theme = result.Theme.Merge(other.Theme)
	}
	result.ContentSecurityPolicy = result.ContentSecurityPolicy.Merge(other.ContentSecurityPolicy)

	if other.ShowCLIHints != nil {
		result.ShowCLIHints = other.ShowCLIHints
	}

	return result
}

// Copy returns a copy of this Consul UI config.
func (old *ConsulUIConfig) Copy() *ConsulUIConfig {
	if old == nil {
		return nil
	}

	nc := new(ConsulUIConfig)
	*nc = *old
	return nc
}

// Merge returns a new Consul UI configuration by merging another Consul UI
// configuration into this one
func (old *ConsulUIConfig) Merge(other *ConsulUIConfig) *ConsulUIConfig {
	result := old.Copy()
	if result == nil {
		result = &ConsulUIConfig{}
	}
	if other == nil {
		return result
	}

	if other.BaseUIURL != "" {
		result.BaseUIURL = other.BaseUIURL
	}
	return result
}

// Copy returns a copy of this Vault UI config.
func (old *VaultUIConfig) Copy() *VaultUIConfig {
	if old == nil {
		return nil
	}

	nc := new(VaultUIConfig)
	*nc = *old
	return nc
}

// Merge returns a new Vault UI configuration by merging another Vault UI
// configuration into this one
func (old *VaultUIConfig) Merge(other *VaultUIConfig) *VaultUIConfig {
	result := old.Copy()
	if result == nil {
		result = &VaultUIConfig{}
	}
	if other == nil {
		return result
	}

	if other.BaseUIURL != "" {
		result.BaseUIURL = other.BaseUIURL
	}
	return result
}

// Copy returns a copy of this Label UI config.
func (old *LabelUIConfig) Copy() *LabelUIConfig {
	if old == nil {
		return nil
	}

	nc := new(LabelUIConfig)
	*nc = *old
	return nc
}

// Merge returns a new Label UI configuration by merging another Label UI
// configuration into this one
func (old *LabelUIConfig) Merge(other *LabelUIConfig) *LabelUIConfig {
	result := old.Copy()
	if result == nil {
		result = &LabelUIConfig{}
	}
	if other == nil {
		return result
	}

	if other.Text != "" {
		result.Text = other.Text
	}
	if other.BackgroundColor != "" {
		result.BackgroundColor = other.BackgroundColor
	}
	if other.TextColor != "" {
		result.TextColor = other.TextColor
	}
	return result
}
