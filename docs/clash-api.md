# Clash API

Cheese Box serves the Clash REST API and WebSocket streams through the
`cheese-control` crate. The compatibility tests use sing-box v1.14.6.

## Enable the controller

```json
{
  "inbounds": [
    {"type": "socks", "tag": "entry", "listen": "127.0.0.1", "listen_port": 1080}
  ],
  "outbounds": [
    {"type": "selector", "tag": "select", "outbounds": ["direct", "auto"], "default": "direct"},
    {"type": "direct", "tag": "direct"},
    {"type": "urltest", "tag": "auto", "outbounds": ["direct"], "interval": "3m"}
  ],
  "route": {"final": "select"},
  "experimental": {
    "cache_file": {"enabled": true, "path": "cheese-cache.db"},
    "clash_api": {
      "external_controller": "127.0.0.1:9090",
      "secret": "replace-with-your-secret",
      "default_mode": "Rule",
      "external_ui": "dashboard"
    }
  }
}
```

An empty `external_controller` disables the API listener. API clients send
`Authorization: Bearer <secret>`. Browser WebSocket clients can pass the same
secret with `?token=`. Use `access_control_allow_origin` and
`access_control_allow_private_network` when the Dashboard is hosted on a
different origin. Leaving `external_ui` unset disables static Dashboard hosting.

`external_ui_download_url` selects the ZIP to fetch when the Dashboard directory is
empty or the upgrade API is called. The default is Yacd-meta. Downloads use the
default outbound or `external_ui_download_detour`. An update leaves the currently
served files available until the archive has been validated and extracted.

## Runtime behavior

Rule predicates using `clash_mode` determine which traffic a mode affects. Mode
changes apply to new route and DNS decisions and clear the DNS response cache.
With `experimental.cache_file.enabled`, mode and manual group selections survive
restart. The stores are namespaced by `cache_id` in the `.control` file next to
the configured cache path.

`selector` uses the configured default member or the first member until a
choice is restored or changed through the API. `urltest` measures an HTTP HEAD
response, maintains recent delays, and selects members according to the
configured interval and tolerance. Proxy groups may reference other groups.
`interrupt_exist_connections` closes active flows using a changed selection.
A UDP entry in the Dashboard represents a logical flow. An existing SOCKS
association can begin a new flow after one is closed through the API.

## Endpoints

| Area | Endpoints |
| --- | --- |
| Identity and configuration | `GET /`, `GET /version`, `GET /configs`, `PATCH /configs` |
| Connections | `GET /connections` with optional WebSocket upgrade, `DELETE /connections`, `DELETE /connections/{id}` |
| Telemetry | `/traffic`, `/logs`, `/memory` over streaming HTTP or WebSocket |
| Proxies and groups | `/proxies`, `/proxies/{name}`, `PUT /proxies/{name}`, `/proxies/{name}/delay`, `/group`, `/group/{name}`, `/group/{name}/delay` |
| Rule and DNS tools | `GET /rules`, `GET /dns/query`, `POST /cache/dns/flush`, `POST /cache/fakeip/flush` |
| Dashboard | `/ui/`, `POST /upgrade/ui` |
| Other v1.14.6 responses | `/providers/proxies`, `/providers/rules`, `/script`, `/profile/tracing`, `PUT /configs` follow upstream status and response behavior. |

Memory statistics use process resident memory on macOS and Linux. Traffic
counters report application payload bytes on routed TCP streams and UDP flows.
The API version field reports the Cheese Box build version.

Run the local controller tests with `cargo test -p cheese-box --test clash`.
Run `just test-compat` for the reference comparison.
