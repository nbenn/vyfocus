# vyfocus

Shows what a VyOS config does: who may reach what, why, and what changes when you edit it. Read-only: it never talks to the router.

![Table of zones](docs/access.png)

- **Who may reach what**: one table of all firewall zones, or of the interfaces if there are no zones, for IPv4 and IPv6. It is computed from the whole path of a packet (state policy, base chains, zone rule sets, jumps), not only looked up by rule set name.
- **The rules behind each cell**, with group members and host names filled in.
- **A map of the network**: internet, router, zones, networks and VPNs. Click a zone to see what it may reach.
- **Everything else in the config**: networks, NAT, DHCP, DNS, VPNs, routing and its policies, VRRP, load balancing, users, containers and more. Settings that vyfocus doesn't know are listed as they are, never dropped.
- **Search** in the whole config. An IPv4 address also finds the networks and ranges it is in.
- **Compare two configs** and get the effect: `newly allows: things -> lan, tcp 445`.
- **Live numbers and history** in the web version: load, memory, connections, traffic and BGP state from your Prometheus, and every config since the start.
- **What the router is doing**, if it sends that: packets per firewall rule, devices with a DHCP lease, WireGuard, IPsec and OpenVPN connections, VRRP, disk.
- **What has happened there**: blocked packets and the rule behind each, logins, config changes, connections going up and down, new devices, failed services.
- **Service health**: every service in the config, and whether it works, with a few numbers: DNS, DHCP ranges, time, VPNs, BGP, OSPF and BFD neighbours, HAProxy, certificates, containers and more. It also tells when a change of the config is not saved.
- **Devices**: for each one what it may reach, what may reach it, port forwarding to it, and what was blocked.
- **Suricata and blocklists**: alerts with the names of your devices, whether Suricata has current rules, and for each address list from the internet (`remote-group`) its size, its age and how much it blocks.
- **Hints for cleaning up**: rules that never apply or had no packet for a while, unused rule sets and groups, port forwarding that the firewall blocks.
- **Questions from an LLM** through MCP, answered by the same evaluation of the firewall.
- **Several routers** in one place: a start page with all of them, and two routers can be compared with each other.

Secrets (passwords, keys, tokens) are removed as the first step, before anything is shown or stored.

| | |
|---|---|
| ![Overview](docs/overview.png) | ![Rules behind a cell](docs/rules.jpg) |
| ![Network map](docs/map.jpg) | ![Events](docs/events.jpg) |
| ![Service health](docs/health.jpg) | ![One device](docs/device.jpg) |

## Report as a file

Download `vyfocus.pyz` from the [releases](https://github.com/nbenn/vyfocus/releases). It needs Python 3.11 or newer and nothing else.

```bash
python3 vyfocus.pyz report config.boot -o report.html
```

The result is one HTML file that works without a server and loads nothing from the network. `-f md` writes Markdown, `-f json` the data.

A config can be the output of `show configuration json` (best, because VyOS itself does the parsing), the `config.boot` file, or `set` commands. To try it, use [examples/home.set](examples/home.set), or [examples/no-zones.set](examples/no-zones.set) for a firewall without zones.

## Compare

```console
$ python3 vyfocus.pyz compare examples/home.set examples/home-changed.set
newly allows: things -> lan, tcp 445, from all but 192.0.2.80 (scanner), to 192.0.2.10 (nas)
newly allows: guest -> lan, tcp 631, from any, to 192.0.2.12
no longer allows: lan, vpn, guest -> servers, tcp 22, from 192.0.2.192, ...

changed settings:
  - firewall group network-group TRUSTED network 192.0.2.192/27
  ...
```

The exit code is 0 if nothing changed, 1 if something did and 2 on errors. With `--access`, only a change of who may reach what counts, so a CI job can ask for a second look at exactly those changes.

## Is this allowed?

```console
$ python3 vyfocus.pyz check examples/home.set 192.0.2.80 192.0.2.10 445
accept: 192.0.2.80 (scanner), things -> 192.0.2.10 (nas), lan, tcp 445
  accept by rule 10 of THINGS-LAN
```

`-p udp` or `-p ping` for something other than TCP. The exit code is 0 if it is allowed.

## Web version

One container, no database. [deploy/kubernetes.yaml](deploy/kubernetes.yaml) is an example for k3s; with Docker:

```bash
docker run -p 127.0.0.1:8080:8080 -v vyfocus:/data -e VYFOCUS_TOKEN=change-me ghcr.io/nbenn/vyfocus
```

| Variable | |
|---|---|
| `VYFOCUS_TOKEN` | needed to send configs; without it, uploads are off |
| `VYFOCUS_MCP_TOKEN` | needed for LLMs to ask at `/mcp`; without it, that is off |
| `VYFOCUS_PROMETHEUS` | address of a Prometheus, for the live numbers (optional) |
| `VYFOCUS_PROMETHEUS_LABELS` | what selects the router there, such as `node="{router}"`; `{router}` becomes the name of the router |
| `VYFOCUS_DATA` | folder for the configs, `/data` in the container |

**Login.** Without one, everybody who can open the page sees your firewall rules. There are two ways:

1. vyfocus asks your identity provider: Authentik, Keycloak, Authelia, Google or anything else with OpenID Connect. Create a client there with the redirect address `https://vyfocus.home.example/login/callback`, and set:

   | Variable | |
   |---|---|
   | `VYFOCUS_URL` | address of vyfocus in the browser, `https://vyfocus.home.example` |
   | `VYFOCUS_OIDC_ISSUER` | address of the provider; with `/.well-known/openid-configuration` after it, it has to answer. For Authentik `https://auth.home.example/application/o/vyfocus/` |
   | `VYFOCUS_OIDC_CLIENT_ID`, `VYFOCUS_OIDC_CLIENT_SECRET` | from the provider |
   | `VYFOCUS_OIDC_ALLOW` | groups and mail addresses that may enter, with commas between them. Without it, everybody whom the provider lets in; with Google, that is everybody with a Google account |
   | `VYFOCUS_OIDC_SCOPE` | usually not needed; `openid profile email groups` if the provider only names the groups when asked, as Authelia does |

   A login lasts 12 hours. Somebody who loses access at the provider can still read until then; a new client secret ends all logins at once.

2. The proxy in front asks, as it may do for your other pages. Then leave out `/api/config/`, `/api/status/` and `/mcp`, which have their own tokens: routers and LLMs can't log in.

Everybody who gets in sees all routers.

**Send it a config** whenever it changes, under a name for the router (here `gateway`). Unchanged configs are not stored again.

```bash
python3 vyfocus.pyz strip config.boot | curl -H "Authorization: Bearer $TOKEN" --data-binary @- https://vyfocus.home.example/api/config/gateway
```

**Several routers**: send each config under its own name. A new name needs no setup; to remove a router, delete its folder in `/data`. For the live numbers, use the same names as in the labels of your Prometheus. Each router is looked at on its own: vyfocus doesn't follow traffic from one router to the next.

![Start page with two routers](docs/routers.jpg)

`strip` is optional, since the server removes secrets too, but with it they don't leave the machine. This fits into the job that deploys your config, or into a hook on the router: [deploy/vyos-post-commit.sh](deploy/vyos-post-commit.sh).

**Live numbers** come from the exporters that VyOS includes. Your Prometheus has to collect them:

```
set service monitoring prometheus node-exporter listen-address 192.0.2.1
set service monitoring prometheus frr-exporter listen-address 192.0.2.1
```

**What the router is doing**, and whether its services work, is not in those exporters, so the router sends it itself: `vyfocus.pyz status` collects it with the scripts behind the `show` commands and `nft`, and [deploy/vyos-status.sh](deploy/vyos-status.sh) sends it every few minutes. vyfocus never logs in to the router. The rule counters start again at 0 with every change of the firewall, so "no packets yet" is a hint, not a proof that a rule is useless.

**Events** come with the same report. The router reads its own journal and sends sentences such as "failed login as admin from 203.0.113.99" and the addresses and ports of blocked packets, never lines of the log. vyfocus keeps them for 7 days.

- VyOS only logs blocked packets if the rule has `log` or the rule set has `default-log`. The page lists the places that don't.
- Accepted connections are left out, even if they are logged.
- For each hour, the 100 most frequent kinds of blocked packets have details; the chart counts all of them, up to 50,000 lines of the log in one report.
- A device is new if its MAC address had no DHCP lease before. Phones that change their address show up again.
- Anyone who can open the page sees who logged in and which device was blocked where.
- Many services log little. So vyfocus also compares each report with the one before and notes what changed: a WireGuard peer that connects or goes quiet (no contact for 5 minutes, which is normal for an idle one), a HAProxy server that is down, an address range that is nearly full.
- Alerts come from the EVE log of Suricata, 100 kinds per hour, the most severe first. Only the name of the alert, the addresses and the service leave the router. If Suricata listens on the interface to the internet, it sees the address of the router instead of the device, so let it listen on the inner ones. It has no rules until you run `update suricata` on the router.
- Whatever else a program logs as an error is counted by program, without the text.

For whole logs, use Loki or a similar tool.

This follows the source code of VyOS, and for the events the usual messages of OpenSSH, FRR, strongSwan and others. The integration tests check much of it on a real VyOS, but not containers, OpenVPN, HAProxy, several uplinks, certificates and alerts of Suricata. A part that can't be read is left out.

## Ask an LLM

vyfocus is also an MCP server, so that an LLM can answer questions such as "can the TV reach the NAS?" or "what did the last change do?". It gets tools to look up who may reach what, check a single connection, search and read the config, compare versions, see the router's last status, events and service health, and look up a device. All of them only read, and secrets are already removed. Everything else in the config, such as addresses and names, does go to the LLM you connect.

With config files on your computer, for example in Claude Code (needs `pip install "vyfocus[web] @ git+https://github.com/nbenn/vyfocus"`):

```bash
claude mcp add vyfocus -- vyfocus mcp /path/to/gateway.boot
```

With the web version, after setting `VYFOCUS_MCP_TOKEN`:

```bash
claude mcp add --transport http vyfocus https://vyfocus.home.example/mcp --header "Authorization: Bearer $MCP_TOKEN"
```

## What it understands

- VyOS 1.5 and the 2026 Stream releases, with zones under `firewall zone` or rules directly in `firewall ipv4 forward filter` and its neighbours. Older syntax is not supported.
- The results follow the nftables rules that VyOS generates, checked against its source code. They are not measured on a router.
- Without zones, interfaces that all rules treat alike share a row. The router has its own, as with zones.
- The table is about new connections. If the replies to an allowed connection would be blocked, the cell has a warning.
- What depends on more than the packet (domain groups, GeoIP, time, rate limits) is shown as a condition.
- What vyfocus does not understand in a rule makes the cell *unclear*. It never guesses.
- NAT is listed, not computed into the table: the firewall sees the translated addresses.

- `check` and the page about a device find the interface behind an address by the addresses and static routes in the config. It doesn't know routes learned from BGP, OSPF or DHCP.

## Development

```bash
python3 -m unittest discover -s test -t .
```

These tests use invented answers of a router. The workflow [Integration](.github/workflows/integration.yml) boots the newest nightly image of VyOS in a virtual machine instead, loads the example configs, and lets invented devices try about a thousand connections, to compare what the firewall does with what vyfocus says. It also checks the scripts in `deploy/`, the status and the events. It runs every week and after changes, and keeps every answer of VyOS as an artifact. With Linux, KVM and QEMU it also runs on your computer: `python3 -m test.integration.run vyos.iso home`.

The core uses only the Python standard library; the server needs `pip install -e '.[test]'`. The web page is in `frontend/`. To work on it, start a Prometheus with invented numbers and the server, and then Vite:

```bash
python3 -m test.fake_prometheus
```

```bash
VYFOCUS_TOKEN=dev VYFOCUS_PROMETHEUS=http://127.0.0.1:9099 VYFOCUS_PROMETHEUS_LABELS='node="{router}"' vyfocus serve
```

This sends an invented status for an example config, with events of three days:

```bash
python3 -m test.fake_router examples/home.set | curl -H 'Authorization: Bearer dev' --data-binary @- http://127.0.0.1:8080/api/status/gateway
```

```bash
cd frontend && npm ci && npm run dev
```

`npm run build` writes the page to `vyfocus/web/`, where the report and the server take it from. `scripts/build.sh` builds `vyfocus.pyz`.

## Licence and credits

GPL-3.0. The look and some components of the web page come from [VyManager](https://github.com/Community-VyProjects/VyManager) (GPL-3.0), which can also edit the config; those are based on [shadcn/ui](https://ui.shadcn.com) (MIT). The idea comes from [pfFocus](https://github.com/TKCERT/pfFocus).
