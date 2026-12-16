// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/nomad/ci"
	"github.com/hashicorp/nomad/nomad/structs/config"
	"github.com/shoenig/test/must"
)

func TestUITheme_Empty(t *testing.T) {
	ci.Parallel(t)

	theme, err := newUITheme(nil)
	must.NoError(t, err)
	must.Nil(t, theme)

	theme, err = newUITheme(&config.ThemeUIConfig{})
	must.NoError(t, err)
	must.Nil(t, theme)

	// A nil theme serves nothing and keeps the policy as is.
	rec := httptest.NewRecorder()
	must.False(t, theme.serve(rec, httptest.NewRequest("GET", "/theme.css", nil)))
	policy := config.DefaultCSPConfig()
	must.Eq(t, policy, theme.contentSecurityPolicy(policy))
}

func TestUITheme_Colors(t *testing.T) {
	ci.Parallel(t)

	theme, err := newUITheme(&config.ThemeUIConfig{
		PrimaryColor: "#5b3fd1",
		AccentColor:  "#f5a623",
	})
	must.NoError(t, err)

	css := string(theme.css)
	must.StrContains(t, css, "--nomad-color-primary: #5b3fd1;")
	must.StrContains(t, css, "--nomad-color-primary-dark: #4932a7;")
	must.StrContains(t, css, "--nomad-color-primary-darker: #37267d;")
	must.StrContains(t, css, "--nomad-color-header-text: #ffffff;")
	must.StrContains(t, css, "--nomad-color-accent: #f5a623;")
	must.StrContains(t, css, "--token-color-foreground-action: #f5a623;")
	// Dark text on the light orange accent buttons.
	must.StrContains(t, css, "color: #112233;")
	must.StrNotContains(t, css, "nomad-logo")
}

func TestUITheme_LightPrimaryGetsDarkHeaderText(t *testing.T) {
	ci.Parallel(t)

	theme, err := newUITheme(&config.ThemeUIConfig{PrimaryColor: "#fff"})
	must.NoError(t, err)
	must.StrContains(t, string(theme.css), "--nomad-color-header-text: #112233;")

	theme, err = newUITheme(&config.ThemeUIConfig{PrimaryColor: "#fff", HeaderTextColor: "#ff0000"})
	must.NoError(t, err)
	must.StrContains(t, string(theme.css), "--nomad-color-header-text: #ff0000;")
	must.StrNotContains(t, string(theme.css), "--nomad-color-header-text: #112233;")
}

func TestUITheme_Files(t *testing.T) {
	ci.Parallel(t)

	dir := t.TempDir()
	logo := filepath.Join(dir, "logo.svg")
	icon := filepath.Join(dir, "icon.png")
	must.NoError(t, os.WriteFile(logo, []byte("<svg/>"), 0o644))
	must.NoError(t, os.WriteFile(icon, []byte("png"), 0o644))

	theme, err := newUITheme(&config.ThemeUIConfig{
		LogoFile:    logo,
		LogoWidth:   "180px",
		FaviconFile: icon,
	})
	must.NoError(t, err)
	must.StrContains(t, string(theme.css), `url("theme/logo")`)
	must.StrContains(t, string(theme.css), "width: 180px;")

	rec := httptest.NewRecorder()
	must.True(t, theme.serve(rec, httptest.NewRequest("GET", "/theme/logo", nil)))
	must.Eq(t, "image/svg+xml", rec.Header().Get("Content-Type"))
	must.Eq(t, "<svg/>", rec.Body.String())

	rec = httptest.NewRecorder()
	must.True(t, theme.serve(rec, httptest.NewRequest("GET", "/favicon.ico", nil)))
	must.Eq(t, "image/png", rec.Header().Get("Content-Type"))

	rec = httptest.NewRecorder()
	must.True(t, theme.serve(rec, httptest.NewRequest("GET", "/theme.css", nil)))
	must.Eq(t, "text/css; charset=utf-8", rec.Header().Get("Content-Type"))

	rec = httptest.NewRecorder()
	must.False(t, theme.serve(rec, httptest.NewRequest("GET", "/index.html", nil)))

	// Local files need no CSP change.
	policy := config.DefaultCSPConfig()
	must.Eq(t, policy, theme.contentSecurityPolicy(policy))
}

func TestUITheme_URLs(t *testing.T) {
	ci.Parallel(t)

	theme, err := newUITheme(&config.ThemeUIConfig{
		LogoURL:    "https://cdn.example.com/brand/logo.svg",
		FaviconURL: "https://static.example.com/favicon.ico",
	})
	must.NoError(t, err)
	must.StrContains(t, string(theme.css), `url("https://cdn.example.com/brand/logo.svg")`)

	policy := theme.contentSecurityPolicy(config.DefaultCSPConfig())
	must.Eq(t, []string{"'self'", "data:", "https://cdn.example.com", "https://static.example.com"}, policy.ImgSrc)
	// The configured policy itself is not modified.
	must.Eq(t, []string{"'self'", "data:"}, config.DefaultCSPConfig().ImgSrc)

	rec := httptest.NewRecorder()
	must.True(t, theme.serve(rec, httptest.NewRequest("GET", "/favicon.ico", nil)))
	must.Eq(t, http.StatusFound, rec.Code)
	must.Eq(t, "https://static.example.com/favicon.ico", rec.Header().Get("Location"))

	// No local logo to serve.
	rec = httptest.NewRecorder()
	must.False(t, theme.serve(rec, httptest.NewRequest("GET", "/theme/logo", nil)))
}

func TestUITheme_LogoBackground(t *testing.T) {
	ci.Parallel(t)

	theme, err := newUITheme(&config.ThemeUIConfig{
		LogoURL:        "https://cdn.example.com/logo.svg",
		LogoBackground: "#fff",
	})
	must.NoError(t, err)
	must.StrContains(t, string(theme.css), "background-color: #ffffff;")

	theme, err = newUITheme(&config.ThemeUIConfig{LogoURL: "https://cdn.example.com/logo.svg"})
	must.NoError(t, err)
	must.StrNotContains(t, string(theme.css), "background-color: #")
}

func TestUITheme_Invalid(t *testing.T) {
	ci.Parallel(t)

	dir := t.TempDir()
	txt := filepath.Join(dir, "logo.txt")
	must.NoError(t, os.WriteFile(txt, []byte("x"), 0o644))

	cases := map[string]*config.ThemeUIConfig{
		"named color":        {PrimaryColor: "purple"},
		"css injection":      {AccentColor: "#fff;}body{display:none"},
		"bad header text":    {HeaderTextColor: "#12"},
		"missing logo":       {LogoFile: filepath.Join(dir, "nope.svg")},
		"wrong logo type":    {LogoFile: txt},
		"relative logo url":  {LogoURL: "/logo.svg"},
		"javascript url":     {LogoURL: "javascript:alert(1)"},
		"quote in url":       {LogoURL: `https://x.example.com/a").b{`},
		"bad width":          {LogoURL: "https://x.example.com/l.svg", LogoWidth: "100px;color:red"},
		"width without logo": {LogoWidth: "100px"},
		"plate without logo": {LogoBackground: "#fff"},
		"bad plate color":    {LogoURL: "https://x.example.com/l.svg", LogoBackground: "white"},
		"bad favicon url":    {FaviconURL: "ftp://x.example.com/f.ico"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newUITheme(cfg)
			must.Error(t, err)
		})
	}
}

func TestUIConfig_ThemeParse(t *testing.T) {
	ci.Parallel(t)

	path := filepath.Join(t.TempDir(), "ui.hcl")
	must.NoError(t, os.WriteFile(path, []byte(`
ui {
  enabled = true
  theme {
    primary_color = "#5b3fd1"
    accent_color  = "#f5a623"
    logo_url      = "https://cdn.example.com/logo.svg"
    logo_width    = "160px"
  }
}
`), 0o644))

	cfg, err := ParseConfigFile(path)
	must.NoError(t, err)
	must.Eq(t, &config.ThemeUIConfig{
		PrimaryColor: "#5b3fd1",
		AccentColor:  "#f5a623",
		LogoURL:      "https://cdn.example.com/logo.svg",
		LogoWidth:    "160px",
	}, cfg.UI.Theme)

	merged := DefaultConfig().Merge(cfg)
	must.Eq(t, "#5b3fd1", merged.UI.Theme.PrimaryColor)
}
