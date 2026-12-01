# Example custom provisioning portal

A starting point for a branded wifi provisioning page. The full contract between templates and
viam-agent (data fields, form fields, security rules, fallback behavior) is in
[`subsystems/networking/templates/PORTAL_TEMPLATES.md`](../../subsystems/networking/templates/PORTAL_TEMPLATES.md).

| File | Purpose |
|---|---|
| `base.html` | The page entrypoint the agent renders. |
| `styles.html` | Defines the `styles` template that `base.html` includes in `<head>`, showing how to split a page across files. |
| `manifest.json` | Declares the template contract version the templates were written for. |
| `viam-defaults.json` | Example `/etc/viam-defaults.json` pointing the agent at the templates. |

## Install on a device

Templates are only used if nothing but root can modify them, so copy them as root and lock down
the permissions:

```sh
sudo install -d -o root -g root -m 0755 /etc/viam/portal
sudo install -o root -g root -m 0644 base.html styles.html manifest.json /etc/viam/portal/
```

Then set `network_configuration.portal_templates_dir` to `/etc/viam/portal`, normally in
`/etc/viam-defaults.json` (see `viam-defaults.json` here) so it applies on first boot. The
`manufacturer` and `model` there are what the page shows as `{{.Manufacturer}}` and `{{.Model}}`.

Templates are loaded when provisioning starts. If they are unusable, the agent logs a warning
with the reason and serves the built-in page instead.

## Developing

When viam-agent runs from outside `/opt/viam` (e.g. `go run ./cmd/viam-agent`), it re-reads
templates on every page load, so edits show up on refresh. If `portal_templates_dir` is unset or
unusable, it also looks in `<viam dir>/tmp/templates` (`/opt/viam/tmp/templates` by default),
without the ownership and manifest checks. Copy these files there to iterate on them.
