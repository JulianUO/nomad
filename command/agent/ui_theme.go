// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/nomad/nomad/structs/config"
)

const (
	// uiThemeCSSPath is the path, relative to /ui/, of the stylesheet the
	// UI's index.html always links after its own styles.
	uiThemeCSSPath = "theme.css"
	// uiThemeLogoPath serves the logo_file image.
	uiThemeLogoPath = "theme/logo"
	// uiFaviconPath is the favicon index.html links.
	uiFaviconPath = "favicon.ico"

	// uiThemeMaxImageBytes bounds the logo and favicon files read into
	// memory at startup.
	uiThemeMaxImageBytes = 2 << 20
)

var (
	hexColorRe = regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)
	// cssLengthRe accepts a plain CSS length such as 140px, 10rem or 12em.
	cssLengthRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(px|rem|em|vw|%)$`)
)

var uiImageTypes = map[string]string{
	".svg":  "image/svg+xml",
	".png":  "image/png",
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".gif":  "image/gif",
	".webp": "image/webp",
	".ico":  "image/x-icon",
}

// uiTheme is the parsed `ui { theme {} }` block, ready to be served.
type uiTheme struct {
	css []byte

	logo     []byte
	logoType string

	favicon     []byte
	faviconType string
	faviconURL  string

	// imgSrc holds origins that must be allowed by the UI's CSP for the
	// configured logo_url and favicon_url.
	imgSrc []string
}

// newUITheme validates the theme config and builds what the agent serves.
// A nil or empty config returns a nil theme.
func newUITheme(cfg *config.ThemeUIConfig) (*uiTheme, error) {
	if cfg.IsEmpty() {
		return nil, nil
	}

	t := &uiTheme{}
	var vars []string
	var rules []string

	if cfg.PrimaryColor != "" {
		p, err := parseHexColor(cfg.PrimaryColor)
		if err != nil {
			return nil, fmt.Errorf("ui.theme.primary_color: %w", err)
		}
		vars = append(vars,
			cssVar("primary", p),
			cssVar("primary-dark", p.scale(0.8)),
			cssVar("primary-darker", p.scale(0.6)),
			cssVar("primary-deep", p.scale(0.45)),
			cssVar("primary-shadow", p.scale(0.3)),
			cssVar("primary-pale", p.mix(rgb{255, 255, 255}, 0.8)),
			cssVar("primary-muted", p.mix(rgb{255, 255, 255}, 0.4)),
			// The page title bar under the header is primary-dark.
			cssVar("subheader-text", p.scale(0.8).contrastText()),
			cssVar("breadcrumb-separator", p.mix(rgb{255, 255, 255}, 0.4)),
		)
		if cfg.HeaderTextColor == "" {
			// The header gradient goes from primary-darker to primary-dark,
			// so pick the text color for contrast with its middle.
			vars = append(vars, cssVar("header-text", p.scale(0.7).contrastText()))
		}
	}

	if cfg.HeaderTextColor != "" {
		c, err := parseHexColor(cfg.HeaderTextColor)
		if err != nil {
			return nil, fmt.Errorf("ui.theme.header_text_color: %w", err)
		}
		vars = append(vars, cssVar("header-text", c))
	}

	if cfg.AccentColor != "" {
		a, err := parseHexColor(cfg.AccentColor)
		if err != nil {
			return nil, fmt.Errorf("ui.theme.accent_color: %w", err)
		}
		vars = append(vars, cssVar("accent", a))
		hover, active := a.scale(0.85), a.scale(0.7)
		text := a.contrastText()
		// Design-system links and primary buttons follow the accent too.
		vars = append(vars,
			"  --token-color-foreground-action: "+a.hex()+";",
			"  --token-color-foreground-action-hover: "+hover.hex()+";",
			"  --token-color-foreground-action-active: "+active.hex()+";",
		)
		rules = append(rules, fmt.Sprintf(`.hds-button--color-primary,
.hds-button--color-primary:focus {
  color: %[1]s;
  background-color: %[2]s;
  border-color: %[3]s;
}
.hds-button--color-primary:hover {
  color: %[1]s;
  background-color: %[3]s;
  border-color: %[4]s;
}
.hds-button--color-primary:active {
  color: %[1]s;
  background-color: %[4]s;
  border-color: %[4]s;
}`, text.hex(), a.hex(), hover.hex(), active.hex()))
	}

	logoSrc := ""
	switch {
	case cfg.LogoFile != "":
		data, ctype, err := readUIImage(cfg.LogoFile)
		if err != nil {
			return nil, fmt.Errorf("ui.theme.logo_file: %w", err)
		}
		t.logo, t.logoType = data, ctype
		logoSrc = uiThemeLogoPath // relative to /ui/theme.css
	case cfg.LogoURL != "":
		origin, err := imageURLOrigin(cfg.LogoURL)
		if err != nil {
			return nil, fmt.Errorf("ui.theme.logo_url: %w", err)
		}
		t.imgSrc = append(t.imgSrc, origin)
		logoSrc = cfg.LogoURL
	}

	if logoSrc != "" {
		width := "140px"
		if cfg.LogoWidth != "" {
			if !cssLengthRe.MatchString(cfg.LogoWidth) {
				return nil, fmt.Errorf("ui.theme.logo_width: %q is not a CSS length such as 140px", cfg.LogoWidth)
			}
			width = cfg.LogoWidth
		}
		plate := ""
		if cfg.LogoBackground != "" {
			bg, err := parseHexColor(cfg.LogoBackground)
			if err != nil {
				return nil, fmt.Errorf("ui.theme.logo_background: %w", err)
			}
			plate = fmt.Sprintf(`
.navbar .is-logo::after,
.gutter .logo-container::after {
  box-sizing: content-box;
  padding: 0.35rem 0.75rem;
  background-color: %s;
  background-origin: content-box;
  background-clip: border-box;
  border-radius: 6px;
}`, bg.hex())
		}
		rules = append(rules, fmt.Sprintf(`.navbar .is-logo .nomad-logo,
.gutter .logo-container .nomad-logo {
  display: none;
}
.navbar .is-logo::after,
.gutter .logo-container::after {
  content: "";
  display: block;
  width: %s;
  height: 2rem;
  background: url("%s") left center / contain no-repeat;
}
.gutter .logo-container::after {
  height: 1.75rem;
}%s`, width, logoSrc, plate))
	} else if cfg.LogoWidth != "" || cfg.LogoBackground != "" {
		return nil, fmt.Errorf("ui.theme.logo_width and logo_background need logo_file or logo_url")
	}

	switch {
	case cfg.FaviconFile != "":
		data, ctype, err := readUIImage(cfg.FaviconFile)
		if err != nil {
			return nil, fmt.Errorf("ui.theme.favicon_file: %w", err)
		}
		t.favicon, t.faviconType = data, ctype
	case cfg.FaviconURL != "":
		origin, err := imageURLOrigin(cfg.FaviconURL)
		if err != nil {
			return nil, fmt.Errorf("ui.theme.favicon_url: %w", err)
		}
		t.imgSrc = append(t.imgSrc, origin)
		t.faviconURL = cfg.FaviconURL
	}

	var b strings.Builder
	b.WriteString("/* Generated by the Nomad agent from ui.theme */\n")
	if len(vars) > 0 {
		b.WriteString(":root {\n")
		b.WriteString(strings.Join(vars, "\n"))
		b.WriteString("\n}\n")
	}
	for _, r := range rules {
		b.WriteString(r)
		b.WriteString("\n")
	}
	t.css = []byte(b.String())
	return t, nil
}

// contentSecurityPolicy returns the UI's policy with the theme's image
// origins allowed.
func (t *uiTheme) contentSecurityPolicy(policy *config.ContentSecurityPolicy) *config.ContentSecurityPolicy {
	if t == nil || len(t.imgSrc) == 0 {
		return policy
	}
	p := policy.Copy()
	for _, o := range t.imgSrc {
		if !containsString(p.ImgSrc, o) && !containsString(p.ImgSrc, "*") {
			p.ImgSrc = append(p.ImgSrc, o)
		}
	}
	return p
}

// serve handles the theme's paths, which are relative to /ui/. It returns
// false for any other path, so the embedded UI assets serve it.
func (t *uiTheme) serve(w http.ResponseWriter, req *http.Request) bool {
	if t == nil {
		return false
	}
	// Paths arrive with /ui/ stripped.
	switch strings.TrimPrefix(req.URL.Path, "/") {
	case uiThemeCSSPath:
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(t.css)
		return true
	case uiThemeLogoPath:
		if t.logo == nil {
			return false
		}
		writeUIImage(w, t.logoType, t.logo)
		return true
	case uiFaviconPath:
		if t.favicon != nil {
			writeUIImage(w, t.faviconType, t.favicon)
			return true
		}
		if t.faviconURL != "" {
			http.Redirect(w, req, t.faviconURL, http.StatusFound)
			return true
		}
	}
	return false
}

func writeUIImage(w http.ResponseWriter, ctype string, data []byte) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-cache")
	// An SVG opened directly must not run scripts from our origin.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

func readUIImage(path string) ([]byte, string, error) {
	ctype, ok := uiImageTypes[strings.ToLower(filepath.Ext(path))]
	if !ok {
		return nil, "", fmt.Errorf("%q must be an .svg, .png, .jpg, .gif, .webp or .ico file", path)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, "", err
	}
	if fi.Size() > uiThemeMaxImageBytes {
		return nil, "", fmt.Errorf("%q is larger than %d bytes", path, uiThemeMaxImageBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	return data, ctype, nil
}

// imageURLOrigin checks that raw is an absolute http(s) URL that is safe to
// put in a CSS url("...") and returns its origin for the CSP.
func imageURLOrigin(raw string) (string, error) {
	if strings.ContainsAny(raw, "\"'()\\ \n\r\t<>") {
		return "", fmt.Errorf("%q contains characters that are not allowed", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("%q must be an absolute http or https URL", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

type rgb struct{ r, g, b float64 }

func parseHexColor(s string) (rgb, error) {
	if !hexColorRe.MatchString(s) {
		return rgb{}, fmt.Errorf("%q is not a hex color such as #5b3fd1", s)
	}
	h := s[1:]
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	v, _ := strconv.ParseUint(h, 16, 32)
	return rgb{float64(v >> 16 & 0xff), float64(v >> 8 & 0xff), float64(v & 0xff)}, nil
}

// scale multiplies each channel, so 0.8 gives a 20% darker shade. The stock
// Nomad greens follow this ratio.
func (c rgb) scale(f float64) rgb {
	return rgb{c.r * f, c.g * f, c.b * f}
}

// mix blends c towards o; weight 1 returns o.
func (c rgb) mix(o rgb, weight float64) rgb {
	return rgb{
		c.r + (o.r-c.r)*weight,
		c.g + (o.g-c.g)*weight,
		c.b + (o.b-c.b)*weight,
	}
}

func (c rgb) luminance() float64 {
	ch := func(v float64) float64 {
		v /= 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(c.r) + 0.7152*ch(c.g) + 0.0722*ch(c.b)
}

// contrastText returns white or a near-black, whichever reads better on c.
func (c rgb) contrastText() rgb {
	white, dark := rgb{255, 255, 255}, rgb{17, 34, 51}
	l := c.luminance()
	if (1.05)/(l+0.05) >= (l+0.05)/(dark.luminance()+0.05) {
		return white
	}
	return dark
}

func (c rgb) hex() string {
	clamp := func(v float64) int {
		return int(math.Max(0, math.Min(255, math.Round(v))))
	}
	return fmt.Sprintf("#%02x%02x%02x", clamp(c.r), clamp(c.g), clamp(c.b))
}

func cssVar(name string, c rgb) string {
	return "  --nomad-color-" + name + ": " + c.hex() + ";"
}
