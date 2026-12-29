/** All pages except the access table and the overview */
import { ArrowRight, ArrowRightLeft, Boxes, Clock, Globe, KeyRound, ListTree, Network as NetworkIcon, Route, Server, Tags } from "lucide-react"
import { RuleSetView } from "./access"
import { bits, duration, type Family, type Model, type Nat, type Stats, when, zoned } from "./data"
import { Address, DataTable, DeviceLink, Entries, List, Mono, Nothing, Off, Section } from "./parts"
import { ago, Handshake, useStatus } from "./status"
import { Tables } from "./tables"
import { Badge } from "./ui/badge"

type Props = { model: Model; stats: Stats | null }

export function NetworksPage({ model, stats }: Props) {
  return (
    <Section title="Interfaces and networks" icon={<NetworkIcon />}>
      <DataTable rows={model.networks} empty="No interfaces." dim={(n) => n.disabled}
        columns={[
          { title: "Interface", cell: (n) => <><Mono className="font-semibold">{n.interface}</Mono><Off when={n.disabled} />{n.vlan && <div className="text-xs text-muted-foreground">VLAN {n.vlan}</div>}</> },
          { title: "Description", cell: (n) => n.description || "–" },
          { title: "Zone", cell: (n) => n.zone ? <Badge variant="secondary">{n.zone}</Badge> : n.filtered && zoned(model) ? <Badge variant="outline" className="text-warning">no zone</Badge> : "–" },
          { title: "Addresses", cell: (n) => <List items={n.addresses.map((a) => <Mono>{a}</Mono>)} /> },
          { title: "DHCP range", cell: (n) => <List items={n.dhcp.map((a) => <Mono>{a}</Mono>)} /> },
          { title: "DNS server handed out", cell: (n) => <List items={n.dns.map((a) => <Mono>{a}</Mono>)} /> },
          ...(stats ? [{ title: "Now", cell: (n: Model["networks"][0]) => n.interface in stats.rx
            ? <span className="whitespace-nowrap tabular-nums text-xs">↓ {bits(stats.rx[n.interface])}<br />↑ {bits(stats.tx[n.interface])}{!!stats.errors[n.interface] && <div className="text-critical">{Math.round(stats.errors[n.interface]!)} errors in 1 h</div>}</span> : "–" }] : []),
        ]} />
    </Section>
  )
}

export function NatPage({ model }: Props) {
  const table = (rows: Nat[], empty: string, label: string) => (
    <DataTable rows={rows} empty={empty} dim={(r) => r.disabled}
      columns={[
        { title: "Rule", cell: (r) => <Mono>{r.number}</Mono> },
        { title: "Description", cell: (r) => <>{r.description || "–"}<Off when={r.disabled} /></> },
        { title: label, cell: (r) => <Mono>{r.interface || "any"}</Mono> },
        { title: "From", cell: (r) => <><Entries entries={r.source} />{r.source_ports.length > 0 && <div>port <Entries entries={r.source_ports} /></div>}</> },
        { title: "To", cell: (r) => <><Entries entries={r.destination} />{(r.protocol || r.ports.length > 0) && <div className="flex gap-1.5"><span className="font-mono text-[0.8rem]">{r.protocol.replace("tcp_udp", "tcp/udp")}</span>{r.ports.length > 0 && <Entries entries={r.ports} />}</div>}{r.conditions.map((c) => <div key={c} className="text-warning">{c}</div>)}</> },
        { title: "Becomes", cell: (r) => r.exclude ? "not translated" : <span className="flex items-center gap-1.5"><ArrowRight className="size-3.5 shrink-0 text-muted-foreground" />{r.address?.text === "masquerade" ? "the router's address" : r.address && <Address item={r.address} />}{r.port && <Mono>port {r.port}</Mono>}</span> },
      ]} />
  )
  const of = (d: Nat["direction"]) => model.nat.filter((r) => r.direction === d)
  return (
    <div className="space-y-6">
      <Section title="Port forwarding" icon={<ArrowRightLeft />} text="Destination NAT: the firewall sees the translated address, and still has to allow the connection.">{table(of("destination"), "No port forwarding.", "Arrives at")}</Section>
      <Section title="Outgoing" icon={<ArrowRightLeft />} text="Source NAT">{table(of("source"), "No source NAT.", "Leaves through")}</Section>
      <Tables model={model} page="nat" />
      {of("static").length > 0 && <Section title="One to one" icon={<ArrowRightLeft />}>{table(of("static"), "", "Interface")}</Section>}
    </div>
  )
}

/** Who has an address right now */
function Leases({ model }: { model: Model }) {
  const leases = useStatus()?.leases
  if (!leases) return null
  const fixed = new Map(model.dhcp.flatMap((d) => d.subnets.flatMap((s) => s.hosts.map((h) => [h.address, h.name] as const))))
  return (
    <Section title="Devices right now" icon={<Server />} text="Addresses that the DHCP server has given out">
      <DataTable rows={leases} empty="No leases." search={(l) => `${l.address} ${l.name} ${l.mac} ${fixed.get(l.address) ?? ""}`} columns={[
        { title: "Address", cell: (l) => <DeviceLink address={l.address}><Mono>{l.address}</Mono></DeviceLink> },
        { title: "Name", cell: (l) => <>{fixed.get(l.address) ?? (l.name || "–")} {fixed.has(l.address) && <Badge variant="outline">fixed</Badge>}</> },
        { title: "MAC", cell: (l) => <Mono>{l.mac || "–"}</Mono> },
        { title: "Until", cell: (l) => l.end ? when(l.end) : "–" }]} />
    </Section>
  )
}

export function DhcpPage({ model }: Props) {
  if (!model.dhcp.length) return <Section title="DHCP" icon={<Server />}><Nothing>The router has no DHCP server.</Nothing></Section>
  return (
    <div className="space-y-6">
      <Leases model={model} />
      {model.dhcp.map((n) => n.subnets.map((s) => (
        <Section key={n.name + s.subnet} title={<>{n.name} <Mono className="font-normal text-muted-foreground">{s.subnet}</Mono><Off when={n.disabled || s.disabled} /></>} icon={<Server />} text={n.description}>
          <dl className="mb-4 flex flex-wrap gap-x-8 gap-y-2 text-sm [&_dt]:text-xs [&_dt]:text-muted-foreground">
            {([["Range", s.ranges.join(", ")], ["Gateway", s.router], ["DNS server", s.dns.join(", ")], ["Domain", s.domain], ["Lease", s.lease && duration(Number(s.lease))]] as const).map(([k, v]) => v && <div key={k}><dt>{k}</dt><dd className="font-mono text-[0.8rem]">{v}</dd></div>)}
          </dl>
          <DataTable rows={s.hosts} empty="No fixed addresses." search={(h) => `${h.name} ${h.address} ${h.mac} ${h.description}`} dim={(h) => h.disabled}
            columns={[
              { title: "Host", cell: (h) => <><span className="font-medium">{h.name}</span><Off when={h.disabled} /></> },
              { title: "Address", cell: (h) => <Mono>{h.address || "–"}</Mono> },
              { title: "MAC", cell: (h) => <Mono>{h.mac || "–"}</Mono> },
              ...(s.hosts.some((h) => h.description) ? [{ title: "Description", cell: (h: (typeof s.hosts)[0]) => h.description }] : []),
            ]} />
        </Section>
      )))}
    </div>
  )
}

export function DnsPage({ model }: Props) {
  const { forwarding: f, dynamic, hosts, router } = model.dns
  const facts = (rows: [string, React.ReactNode][]) => (
    <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr] [&_dt]:text-muted-foreground">{rows.map(([k, v]) => <div key={k} className="contents"><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
  )
  return (
    <div className="space-y-6">
      <Section title="DNS forwarding" icon={<Globe />}>
        {!f ? <Nothing>The router does not answer DNS queries.</Nothing> : <div className="space-y-5">
          {facts([
            ["Answers on", <List items={f.listen.map((i) => <Address item={i} />)} />],
            ["Answers to", <List items={f.allow.map((i) => <Address item={i} />)} />],
            ["Asks", <List items={[...f.servers.map((s) => <Mono>{s}</Mono>), ...(f.system ? ["the router's own DNS servers"] : []), ...f.dhcp.map((i) => `servers learned on ${i}`)]} none="the root servers" />],
            ...(f.dnssec ? [["DNSSEC", f.dnssec] as [string, string]] : []),
          ])}
          {f.domains.length > 0 && <DataTable rows={f.domains} empty="" columns={[{ title: "Domain", cell: (d) => <Mono>{d.name}</Mono> }, { title: "Asked at", cell: (d) => <List items={d.servers.map((i) => <Address item={i} />)} /> }]} />}
        </div>}
      </Section>
      {hosts.length > 0 && <Section title="Fixed names" icon={<Tags />}><DataTable rows={hosts} empty="" columns={[{ title: "Name", cell: (h) => [h.name, ...h.aliases].join(", ") }, { title: "Address", cell: (h) => <Mono>{h.addresses.join(", ")}</Mono> }]} /></Section>}
      {dynamic.length > 0 && <Section title="Dynamic DNS" icon={<Globe />}><DataTable rows={dynamic} empty="" columns={[{ title: "Name", cell: (d) => d.name }, { title: "Host names", cell: (d) => <Mono>{d.hosts.join(", ")}</Mono> }, { title: "Service", cell: (d) => d.service }, { title: "Address of", cell: (d) => <Mono>{d.interface || "–"}</Mono> }]} /></Section>}
      <Section title="Time" icon={<Clock />}>{facts([
        ["Time zone", model.timezone || "–"],
        ["Servers", <List items={model.ntp.servers.map((s) => <><Mono>{s.name}</Mono> {s.options.map((o) => <Badge key={o} variant="outline">{o}</Badge>)}</>)} />],
        ["Serves time to", <List items={model.ntp.allow.map((i) => <Address item={i} />)} />],
        ["Router's own DNS", <List items={router.map((x) => <Mono>{x}</Mono>)} />],
      ])}</Section>
    </div>
  )
}

export function VpnPage({ model }: Props) {
  const status = useStatus()
  if (!model.wireguard.length && !model.tables.some((t) => t.page === "vpn")) return <Section title="VPN" icon={<KeyRound />}><Nothing>The config has no VPN.</Nothing></Section>
  return <div className="space-y-6">{model.wireguard.map((w) => (
    <Section key={w.name} title={<>WireGuard <Mono className="text-base">{w.name}</Mono></>} icon={<KeyRound />} text={[w.description, w.addresses.join(", "), w.port && `port ${w.port}`].filter(Boolean).join(" · ")}>
      <DataTable rows={w.peers} empty="No peers." dim={(p) => p.disabled} search={(p) => `${p.name} ${p.description} ${p.allowed}`}
        columns={[
          { title: "Peer", cell: (p) => <><span className="font-medium">{p.name}</span><Off when={p.disabled} /><div className="text-xs text-muted-foreground">{p.description}</div></> },
          { title: "Addresses", cell: (p) => <List items={p.allowed.map((a) => <Mono>{a}</Mono>)} /> },
          ...(status?.wireguard ? [{ title: "Last contact", cell: (p: { public_key: string }) => <Handshake peer={p.public_key} /> }] : []),
          { title: "Endpoint", cell: (p) => p.endpoint ? <Mono>{p.endpoint}</Mono> : <span className="text-muted-foreground">connects to the router</span> },
          { title: "Public key", cell: (p) => <Mono className="text-xs break-all text-muted-foreground">{p.public_key}</Mono> },
          { title: "", cell: (p) => <span className="space-x-1">{p.preshared_key && <Badge variant="outline">preshared key</Badge>}{p.keepalive && <Badge variant="outline">keepalive {p.keepalive} s</Badge>}</span> },
        ]} />
    </Section>
  ))}<Tables model={model} page="vpn" /></div>
}

export function RoutingPage({ model, stats }: Props) {
  const { static: routes, bgp } = model.routing
  return (
    <div className="space-y-6">
      <Section title="Static routes" icon={<Route />}>
        <DataTable rows={routes} empty="No static routes." columns={[
          { title: "Network", cell: (r) => <Mono>{r.network}</Mono> },
          { title: "Via", cell: (r) => <List items={r.via.map((v) => <><Address item={v} />{v.distance && <span className="text-muted-foreground"> distance {v.distance}</span>}<Off when={v.disabled} /></>)} /> },
          { title: "Description", cell: (r) => r.description || "–" }]} />
      </Section>
      <Section title="BGP" icon={<Route />} text={bgp && `AS ${bgp.as}${bgp.router_id && `, router ID ${bgp.router_id}`}`}>
        {!bgp ? <Nothing>BGP is not configured.</Nothing> : <DataTable rows={bgp.neighbors} empty="No neighbours." dim={(n) => n.disabled} columns={[
          { title: "Neighbour", cell: (n) => <>{n.description || "–"}<Off when={n.disabled} /></> },
          { title: "Address", cell: (n) => <Mono>{n.address}</Mono> },
          { title: "AS", cell: (n) => <Mono>{n.as || (n.peer_group && `group ${n.peer_group}`) || "–"}</Mono> },
          { title: "Families", cell: (n) => n.families.join(", ") || "–" },
          ...(stats && Object.keys(stats.bgp_up).length ? [{ title: "Now", cell: (n: { address: string }) => <BgpState address={n.address} stats={stats} /> }] : [])]} />}
      </Section>
      <Tables model={model} page="routing" />
    </div>
  )
}

export function BgpState({ address, stats }: { address: string; stats: Stats }) {
  if (!(address in stats.bgp_up)) return <span className="text-muted-foreground">no data</span>
  const up = stats.bgp_up[address] === 1
  return <span className="flex items-center gap-2 whitespace-nowrap"><span className={`size-2 rounded-full ${up ? "bg-good" : "bg-critical"}`} />{up ? <>up {duration(stats.bgp_uptime[address])}, {stats.bgp_prefixes[address] ?? 0} routes</> : "down"}</span>
}

export function RulesPage({ model }: Props) {
  const lists = useStatus()?.lists
  const loaded = (name: string) => lists?.find((l) => l.name === name)
  return (
    <div className="space-y-6">
      <Section title="Groups" icon={<Boxes />}>
        <DataTable rows={model.groups} empty="No groups." search={(g) => `${g.name} ${g.description} ${g.members.map((m) => m.text + m.name)}`} columns={[
          { title: "Name", cell: (g) => <><Mono className="font-semibold">{g.name}</Mono><div className="text-xs text-muted-foreground">{g.kind}</div></> },
          { title: "Members", cell: (g) => g.members.length ? <><List items={g.members.map((m) => <Address item={m} />)} />{g.kind === "remote-group" && loaded(g.name) && <div className="text-xs text-muted-foreground">{loaded(g.name)!.entries.toLocaleString()} entries{loaded(g.name)!.updated && `, updated ${ago(loaded(g.name)!.updated!)}`}</div>}</> : <span className="text-warning">{g.note}</span> },
          { title: "Description", cell: (g) => <>{g.description || "–"}{g.includes.length > 0 && <div className="text-xs text-muted-foreground">includes {g.includes.join(", ")}</div>}</> }]} />
      </Section>
      {(["ipv4", "ipv6"] as Family[]).map((f) => (
        <Section key={f} title={`${f === "ipv4" ? "IPv4" : "IPv6"} rule sets`} icon={<ListTree />}>
          <div className="space-y-8">{!Object.keys(model.access[f].rulesets).length && <Nothing>No rules.</Nothing>}{Object.values(model.access[f].rulesets).map((s) => <RuleSetView key={s.name} family={f} set={s} />)}</div>
        </Section>
      ))}
    </div>
  )
}

/** By the first two words, which are left out of the lines: "service ssh" -> "port 22" */
function grouped(lines: string[]) {
  const out = new Map<string, string[]>()
  for (const line of lines) {
    const words = line.split(" "), title = words.slice(0, words.length > 2 ? 2 : 1).join(" ")
    out.set(title, [...(out.get(title) ?? []), line.slice(title.length + 1) || "set"])
  }
  return [...out]
}

export function RestPage({ model }: Props) {
  return (
    <Section title="Everything else" icon={<ListTree />} text="Settings that have no place on the other pages, as they are in the config. Nothing is left out. Secrets are replaced by (removed).">
      {!model.rest.length ? <Nothing>Nothing: everything in this config is shown on the other pages.</Nothing> :
        <div className="space-y-5">{grouped(model.rest.flatMap((s) => s.lines)).map(([title, lines]) => (
          <div key={title}><h3 className="mb-1.5 font-semibold">{title}</h3>
            <div className="divide-y rounded-lg border bg-muted/40 font-mono text-xs">{lines.map((l) => <div key={l} className="px-3 py-1.5 break-all">{l}</div>)}</div></div>
        ))}</div>}
    </Section>
  )
}
