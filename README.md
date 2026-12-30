# vyfocus

Shows what a VyOS config does: who may reach what, why, and what changes when you edit it. Read-only: it never talks to the router.

![Table of zones](docs/access.png)

- **Who may reach what**: one table of all firewall zones, or of the interfaces if there are no zones, for IPv4 and IPv6. It is computed from the whole path of a packet (state policy, base chains, zone rule sets, jumps), not only looked up by rule set name.
- **The rules behind each cell**, with group members and host names filled in.
- **A map of the network**: internet, router, zones, networks and VPNs. Click a zone to see what it may reach.
- **Everything else in the config**: networks, NAT, DHCP, DNS, VPNs, routing and its policies, VRRP, load balancing, users, containers and more. Settings that vyfocus doesn't know are listed as they are, never dropped.
- **Search** in the whole config. An IPv4 address also finds the networks and ranges it is in.
- **Compare two configs** and get the effect: `newly allows: things -> lan, tcp 445`.
- **Live numbers and history** in the web version: traffic, processor, memory and the busiest rules, every config since the start, and graphs of the last hours and days if you have a Prometheus.
- **What the router is doing**, if it sends that: packets per firewall rule, devices with a DHCP lease, WireGuard, IPsec and OpenVPN connections, VRRP, processor, memory, disk.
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

## What to install

| | for | needs |
|---|---|---|
| Container `ghcr.io/olmplane/vyfocus` | the [web version](#web-version) | Docker, k3s or similar |
| `vyfocus-<version>-py3-none-any.whl` | the web version without containers, and [LLMs](#ask-an-llm) | Python 3.11 or newer |
| `vyfocus.pyz` | [reports](#report-as-a-file), [comparisons](#compare) and [checks](#is-this-allowed) on the command line, not the web version | Python 3.11 or newer |
| `vyfocus-exporter.pyz` | the [exporter](#the-exporter) on the router | nothing, VyOS has Python |

The files are on the page of each [release](https://github.com/olmplane/vyfocus/releases), with checksums.

## Report as a file

Download `vyfocus.pyz` from the [releases](https://github.com/olmplane/vyfocus/releases). It needs Python 3.11 or newer and nothing else.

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
docker run -p 127.0.0.1:8080:8080 -v vyfocus:/data -e VYFOCUS_TOKEN=change-me ghcr.io/olmplane/vyfocus
```

Without a container, install the Python package from the [releases](https://github.com/olmplane/vyfocus/releases). Installed straight from the git repository, the web page would be missing.

```bash
python3 -m venv vyfocus && vyfocus/bin/pip install './vyfocus-<version>-py3-none-any.whl[web]'
```

```bash
VYFOCUS_DATA=/var/lib/vyfocus VYFOCUS_TOKEN=change-me vyfocus/bin/vyfocus serve
```

It listens on 127.0.0.1:8080; `--host` and `--port` change that.

| Variable | |
|---|---|
| `VYFOCUS_TOKEN` | needed to send anything to vyfocus; without it, uploads are off |
| `VYFOCUS_MCP_TOKEN` | needed for LLMs to ask at `/mcp`; without it, that is off |
| `VYFOCUS_PROMETHEUS` | address of a Prometheus, for graphs of the last hours and days (optional) |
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

2. The proxy in front asks, as it may do for your other pages. Then leave out `/api/config/`, `/metrics/job/`, `/loki/api/v1/push` and `/mcp`, which have their own tokens: routers and LLMs can't log in.

Everybody who gets in sees all routers.

**Send it a config.** The exporter in the next chapter does that. Without it, send the config whenever it changes, under a name for the router (here `gateway`), for example from the job that deploys it. Unchanged configs are not stored again.

```bash
python3 vyfocus.pyz strip config.boot | curl -H "Authorization: Bearer $TOKEN" --data-binary @- https://vyfocus.home.example/api/config/gateway
```

`strip` is optional, since the server removes secrets too, but with it they don't leave the machine.

**Several routers**: send each config under its own name. A new name needs no setup; to remove a router, delete its folder in `/data`. If you use Prometheus, take the same names as in its labels. Each router is looked at on its own: vyfocus doesn't follow traffic from one router to the next.

![Start page with two routers](docs/routers.jpg)

**Live traffic**, the load of the processor and the busiest firewall rules are on the overview as soon as the exporter in the next chapter runs. While somebody has that page open, it sends these every 2 seconds instead of every 10.

**Graphs of the last hours and days** come from the exporters that VyOS includes, by way of your Prometheus:

```
set service monitoring prometheus node-exporter listen-address 192.0.2.1
set service monitoring prometheus frr-exporter listen-address 192.0.2.1
```

## The exporter

`vyfocus-exporter.pyz` runs on the router. It is one file from the [releases](https://github.com/olmplane/vyfocus/releases), and only reads. Every 10 seconds it sends

- the **config** without its secrets, after each commit, and again if vyfocus missed it,
- **numbers**: rule counters, leases, VPNs, services, processor, memory, disk and more,
- **events**, from the journal of the router: sentences such as "failed login as admin from 203.0.113.99" and the addresses and ports of blocked packets, never lines of the log.

It uses the formats of Prometheus and Loki, so the same data can go to vyfocus, to your Grafana, or to both:

```
                     ┌─ all three ─────────────────────> vyfocus
router ── exporter ──┤
                     ├─ numbers ─> node-exporter ─> Prometheus ─┐
                     └─ events ───────────────────> Loki ───────┴─> Grafana
```

vyfocus needs neither Prometheus nor Loki. It keeps the newest numbers and the events of 7 days itself. If vyfocus or Loki can't be reached, the exporter sends the events later, for up to 7 days and as far back as the journal of the router goes. Loki itself can take half an hour or more until it shows events that are older than 3 hours.

**Set it up** on the router. Put the file at `/config/vyfocus/vyfocus-exporter.pyz` and make it executable, and write `/config/vyfocus/exporter.toml`:

```toml
# name = "gateway"         # otherwise the host name
# interval = 10            # seconds, from 1 to 60

[vyfocus]
url = "https://vyfocus.home.example"
token = "..."              # VYFOCUS_TOKEN

# [loki]                   # optional
# url = "https://loki.home.example"
# user = "..."             # or token, or neither
# password = "..."
# tenant = "..."
```

The file has a token in it, so only root and the group of the commit hook should read it:

```bash
sudo chown root:vyattacfg /config/vyfocus/exporter.toml && sudo chmod 640 /config/vyfocus/exporter.toml
```

`sudo /config/vyfocus/vyfocus-exporter.pyz show` prints what it would send. Then let the task scheduler start it:

```
set system task-scheduler task vyfocus executable path /config/vyfocus/vyfocus-exporter.pyz
set system task-scheduler task vyfocus interval 1m
```

It stays running. The scheduler only looks every minute whether it is still there, so leave the interval at `1m`. After an update of the file or its settings it starts again by itself, and it ends when you delete the task.

**What it costs:** rule counters, leases, WireGuard, DNS, load, BGP and OSPF are cheap to read. The scripts behind the `show` commands of VyOS are not, so everything that needs them (services, IPsec, OpenVPN, VRRP, certificates, containers and so on) is read every 5 minutes, and within about a minute after an event that may have changed it. While somebody looks at the overview, it reads traffic, processor, memory and rule counters every 2 seconds, and nothing else more often. `vyos_exporter_cpu_seconds_total` tells how much CPU time it takes.

Problems are in `journalctl -t vyfocus-exporter`. With [deploy/vyos-post-commit.sh](deploy/vyos-post-commit.sh) as commit hook, a new config arrives at once instead of a few seconds later.

**For Prometheus**, let node-exporter pick up the numbers. The names of devices and their addresses are left out there, only vyfocus gets them.

```
set service monitoring prometheus node-exporter collectors textfile
```

The names of the metrics are those of [vyos-exporter](https://github.com/shedrachokonofua/vyos-exporter) where it has the same ones.

**Other senders** work too: vyfocus takes numbers like a Pushgateway (`PUT /metrics/job/<job>/instance/<router>`) and events like Loki (`POST /loki/api/v1/push`, only as JSON, with the labels `host`, `kind` and `level`). It is not a database for them, so Grafana can't read from it.

Good to know:

- The rule counters start again at 0 with every change of the firewall, so "no packets yet" is a hint, not a proof that a rule is useless.
- VyOS only logs blocked packets if the rule has `log` or the rule set has `default-log`. The page lists the places that don't.
- Accepted connections are left out, even if they are logged.
- For each hour, the 100 most frequent kinds of blocked packets have details; the chart counts all of them, up to 50,000 lines of the log in one hour.
- A device is new if its MAC address had no DHCP lease before. Phones that change their address show up again.
- Anyone who can open the page sees who logged in and which device was blocked where.
- Many services log little. So vyfocus also compares the numbers with those before and notes what changed: a WireGuard peer that connects or goes quiet (no contact for 5 minutes, which is normal for an idle one), a HAProxy server that is down, an address range that is nearly full.
- Alerts come from the EVE log of Suricata, 100 kinds per hour, the most severe first. Only the name of the alert, the addresses and the service leave the router. If Suricata listens on the interface to the internet, it sees the address of the router instead of the device, so let it listen on the inner ones. It has no rules until you run `update suricata` on the router.
- Whatever else a program logs as an error is counted by program, without the text.

For whole logs, `system syslog remote` of VyOS sends them to Loki or a similar tool.

This follows the source code of VyOS, and for the events the usual messages of OpenSSH, FRR, strongSwan and others. The integration tests check much of it on a real VyOS, but not containers, OpenVPN, HAProxy, several uplinks, certificates and alerts of Suricata. A part that can't be read is left out.

## Ask an LLM

vyfocus is also an MCP server, so that an LLM can answer questions such as "can the TV reach the NAS?" or "what did the last change do?". It gets tools to look up who may reach what, check a single connection, search and read the config, compare versions, see the router's last status, events and service health, and look up a device. All of them only read, and secrets are already removed. Everything else in the config, such as addresses and names, does go to the LLM you connect.

With config files on your computer, for example in Claude Code (needs `pip install "vyfocus[web] @ git+https://github.com/olmplane/vyfocus"`):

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

These tests use invented answers of a router. The workflow [Integration](.github/workflows/integration.yml) boots the newest nightly image of VyOS in a virtual machine instead, loads the example configs, and lets invented devices try about a thousand connections, to compare what the firewall does with what vyfocus says. It also checks the exporter with a real Prometheus and Loki: its numbers and events, what happens if vyfocus is down for a while, whether node-exporter accepts the file, and how much CPU time a run takes. It runs every week and after changes, and keeps every answer of VyOS as an artifact. With Linux, KVM, QEMU and Docker it also runs on your computer: `python3 -m test.integration.run vyos.iso home`. A quicker test, `python3 -m unittest test.integration.stack_test`, uses Prometheus, Loki and node-exporter with an invented router. It runs on every push.

The core uses only the Python standard library; the server needs `pip install -e '.[test]'`. The web page is in `frontend/`. To work on it, start a Prometheus with invented numbers and the server, and then Vite:

```bash
python3 -m test.fake_prometheus
```

```bash
VYFOCUS_TOKEN=dev VYFOCUS_PROMETHEUS=http://127.0.0.1:9099 VYFOCUS_PROMETHEUS_LABELS='node="{router}"' vyfocus serve
```

This plays a router with an example config, and sends its config, numbers and the events of three days:

```bash
python3 -m test.fake_router examples/home.set http://127.0.0.1:8080 dev
```

```bash
cd frontend && npm ci && npm run dev
```

`npm run build` writes the page to `vyfocus/web/`, where the report and the server take it from. `scripts/build.sh` builds the files of a release in `dist/`: `vyfocus.pyz`, the exporter and the Python package.

## Licence and credits

GPL-3.0. The look and some components of the web page come from [VyManager](https://github.com/Community-VyProjects/VyManager) (GPL-3.0), which can also edit the config; those are based on [shadcn/ui](https://ui.shadcn.com) (MIT). The logo is that of [olmplane](https://github.com/olmplane). The idea comes from [pfFocus](https://github.com/TKCERT/pfFocus).
