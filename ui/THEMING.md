# Custom UI theme

The agent can restyle the web UI from its config: brand colors, logo and
favicon. The UI links `/ui/theme.css` after its own styles, and the agent
builds that stylesheet from the `ui { theme {} }` block at startup. Changing
the theme needs only an agent restart, never a UI rebuild. The UI is served by
servers, so rolling the servers is enough; clients don't need it.

```hcl
ui {
  # A ui block without "enabled = true" turns the UI off (upstream behaviour).
  enabled = true

  theme {
    primary_color = "#3b2a8f"            # header and title bar
    accent_color  = "#f5a623"            # links, active menu item and tab, primary buttons
    # header_text_color = "#ffffff"      # default: white or dark, by contrast

    logo_file  = "/etc/nomad.d/logo.svg" # or logo_url = "https://..."
    logo_width = "170px"                 # default 140px; height is fixed at 2rem
    # logo_background = "#ffffff"        # badge behind the logo, for logos with dark parts

    favicon_file = "/etc/nomad.d/favicon.png" # or favicon_url = "https://..."
  }
}
```

- Colors are hex (`#rgb` or `#rrggbb`). Darker and paler shades of
  `primary_color` are derived the same way as the stock Nomad greens.
- `logo_file` and `favicon_file` (svg, png, jpg, gif, webp or ico, up to 2 MiB)
  are read once at startup and served by the agent at `/ui/theme/logo` and
  `/ui/favicon.ico`. A `*_file` setting wins over its `*_url`.
- `logo_url` and `favicon_url` must be absolute http(s) URLs. Their origins are
  added to the UI's `img-src` Content Security Policy automatically.
- `/ui/theme.css` and the images need no ACL token, so the theme also shows on
  the sign-in page.
- An invalid theme (bad color, missing file) stops the agent at startup with
  the reason, like any other config error.
- Status colors (running, failed, etc.) keep their meaning and are not themed.

For UI developers: the themed colors are the `--nomad-color-*` custom
properties in `app/styles/core/theme.scss`, available in Sass as `$theme-*`.
Use those instead of `$nomad-green*` for branded surfaces.
