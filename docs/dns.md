# DNS

Configure upstreams under `dns.servers`, select them with `dns.rules`, and expose the same
policy with a `dns` inbound or the `hijack-dns` route action.

```json
{
  "inbounds": [
    {
      "type": "dns",
      "tag": "loopback-dns",
      "listen": "127.0.0.1",
      "listen_port": 5354
    }
  ],
  "dns": {
    "servers": [
      {
        "type": "hosts",
        "tag": "hosts",
        "predefined": {"service.test": ["192.0.2.10", "2001:db8::10"]}
      },
      {
        "type": "https",
        "tag": "remote",
        "server": "1.1.1.1",
        "tls": {"server_name": "cloudflare-dns.com"}
      }
    ],
    "rules": [{"preferred_by": "hosts", "server": "hosts"}],
    "final": "remote",
    "timeout": "10s",
    "optimistic": {"enabled": true, "timeout": "3d"}
  }
}
```

## Listeners

A `dns` inbound listens on UDP and TCP when `transport` is omitted. The supported values
are `udp`, `tcp`, `tls` (DoT), `https` (DoH over HTTP/1.1 or HTTP/2), `h3` (DoH over
HTTP/3), and `quic` (DoQ). A single inbound can select one TCP-based protocol and one
UDP-based protocol. To serve several protocols that share the same carrier, create an
inbound for each with a distinct address or port.

For encrypted listeners, set `tls.certificate_path` and `tls.key_path`, or provide their
PEM contents as `tls.certificate` and `tls.key`. DoH and DoH3 accept GET and POST on
`path`, which defaults to `/dns-query`.

## Upstreams

| Type | Configuration |
| --- | --- |
| `udp`, `tcp` | Set `server` and optionally `server_port` (default 53). UDP retries over TCP on truncation. |
| `tls`, `quic` | Set `server`, an optional `server_port` (default 853), and TLS trust settings as needed. |
| `https`, `h3` | Set `server`, an optional `server_port` (default 443), and optional TLS settings, `path`, `method`, and `headers`. The default is POST to `/dns-query`. |
| `local` | Resolve through the local system. Set `prefer_go` to send wire queries to the configured system name servers. Use `detour` to send system name-server traffic through a configured outbound. Set `neighbor_domain` to match single-label device names against DHCP lease files. |
| `hosts` | Read `path` (a path or list of paths), or the system hosts file by default. `predefined` entries take precedence. |
| `dhcp` | Discover IPv4 DNS servers from DHCP. Optionally select `interface` and set a `detour` for DNS queries. DHCP discovery uses the selected link and requires permission to bind UDP port 68. |
| `mdns` | Query link-local multicast DNS. `interface` can restrict discovery to one or more interfaces. |
| `fakeip` | Allocate synthetic addresses from `inet4_range` and `inet6_range`. Select this server through a rule. |
| `resolved` | Use per-link DNS settings received by the Linux service tagged by `service`. Set `accept_default_resolvers` to allow using links as fallback. |

A remote upstream accepts a `detour` outbound. Use `domain_resolver` to bootstrap a remote
server specified by hostname. An explicit `tls.server_name` controls the TLS identity
while the configured server keeps its connection address and HTTP authority.

On Linux, a `{"type":"resolved","tag":"resolve1"}` entry under `services` registers
`org.freedesktop.resolve1` on the system D-Bus and binds UDP and TCP on `127.0.0.53:53`
by default. Its `listen` and `listen_port` fields override these defaults. Point a
`resolved` upstream at that tag to use the received per-link settings.

## Rules and cache

To resolve proxy destinations through a specific DNS server, add a `resolve` action to
`route.rules` before the terminal routing rule for those requests. Match the tag of the
SOCKS, HTTP, or Mixed inbound in `inbound`. Use the DNS server tag in `server`.
These inbounds reject nonempty `domain_resolver` settings.

```json
{"inbound": ["local-proxy"], "action": "resolve", "server": "remote"}
```

DNS and route rules share the same `route.rule_set` declarations. Set a local `path` or
remote `url` to load a JSON source or binary SRS rule set. The runtime reloads local files
and checks remote sources at their `update_interval` (one day by default). It keeps the
previous policy when a reload fails. A remote declaration can supply an `initial_path`.

DNS responses are cached in memory by default. `cache_capacity`, `disable_cache`,
`disable_expire`, and `optimistic` control retention and refresh. A rule can override
`timeout`, `rewrite_ttl`, `client_subnet`, `disable_cache`, and `disable_optimistic_cache`.
Use `remove_client_subnet` to strip incoming or globally configured EDNS Client Subnet.

Set `experimental.cache_file.enabled` to keep downloaded rule sets for offline startup.
The same section enables response persistence with `store_dns`, FakeIP mapping
persistence with `store_fakeip`, and legacy address-filter rejection persistence with
`store_rdrc`. The base `path` defaults to `cheese-cache.db`. The rule-set, FakeIP, and
legacy rejection stores use the suffixes `.rules`, `.fakeip`, and `.rdrc` respectively.
Use `cache_id` to distinguish configurations sharing the same location.
