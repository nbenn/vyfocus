/** Start page: live numbers if there is a Prometheus, and what deserves a look */
import { Activity, AlertTriangle, ArrowDown, ArrowUp, Cpu, KeyRound, MemoryStick, Network, Route, Server, ShieldCheck, Timer, Waypoints, Siren } from "lucide-react"
import { type ReactNode, useEffect, useState } from "react"
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import { zoneTitle } from "./access"
import { bits, bytes, type Cell, duration, type Family, get, type Live, type Model, type Stats, type Traffic, useFetched, zoned } from "./data"
import { cn } from "./lib/utils"
import { BgpState } from "./pages"
import { EventLine, useEvents } from "./events"
import { ServiceProblems } from "./services"
import { ago, old, type Status, useStatus } from "./status"
import { Choice, Mono, Nothing, Section } from "./parts"

export function OverviewPage({ model, stats, router, error, changed }: { model: Model; stats: Stats | null; router: string; error: string; changed: number }) {
  const rules = Object.values(model.access).flatMap((a) => Object.values(a.rulesets)).reduce((n, s) => n + s.rules.length, 0)
  const share = (a: number | null, b: number | null) => (a != null && b ? (100 * a) / b : null)
  const memory = stats && share(stats.memory_used, stats.memory_total)
  const bgp = model.routing.bgp?.neighbors ?? []
  // While this asks, the router sends every 2 seconds. An older exporter doesn't have these numbers
  const able = !!useStatus()?.interfaces?.length
  const { data: live } = useFetched<Live | null>(able ? `/api/routers/${router}/live` : "", 2)
  return (
    <div className="space-y-6">
      {error && <p className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm">No live numbers: {error}</p>}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {stats ? <>
          <Tile icon={<Timer />} label="Running for" value={duration(stats.uptime)} />
          <Tile icon={<Cpu />} label="Processor" value={stats.cpu == null ? "–" : `${Math.round(stats.cpu)} %`} share={stats.cpu} text={stats.load != null ? `load ${stats.load.toFixed(2)}, ${stats.cores} cores` : ""} />
          <Tile icon={<MemoryStick />} label="Memory" value={memory == null ? "–" : `${Math.round(memory)} %`} share={memory} text={`${bytes(stats.memory_used)} of ${bytes(stats.memory_total)}`} />
          <Tile icon={<Waypoints />} label="Connections" value={stats.connections?.toLocaleString() ?? "–"} share={share(stats.connections, stats.connections_max)} text={stats.connections_max ? `of ${stats.connections_max.toLocaleString()}` : ""} />
        </> : <>
          {zoned(model) ? <Tile icon={<Network />} label="Zones" value={model.zones.filter((z) => z.real).length} href="#access" />
            : <Tile icon={<Network />} label="Networks" value={model.networks.filter((n) => n.filtered).length} href="#networks" />}
          <Tile icon={<ShieldCheck />} label="Firewall rules" value={rules} href="#rules" />
          <Tile icon={<Server />} label="Fixed addresses" value={model.dhcp.flatMap((d) => d.subnets).reduce((n, s) => n + s.hosts.length, 0)} href="#dhcp" />
          <Tile icon={<KeyRound />} label="WireGuard peers" value={model.wireguard.reduce((n, w) => n + w.peers.length, 0)} href="#vpn" />
        </>}
      </div>
      <StatusLine live={able ? live : null} />
      <ServiceProblems router={router} />
      <Problems router={router} />
      {(stats || able) && <TrafficCard model={model} stats={stats} live={live ?? null} able={able} router={router} />}
      {able && live && <BusyRules model={model} live={live} />}
      <div className="grid gap-6 xl:grid-cols-2">
        <Attention model={model} changed={changed} />
        {bgp.length > 0 && stats && Object.keys(stats.bgp_up).length > 0 ? (
          <Section title="BGP neighbours" icon={<Route />}>
            <div className="divide-y">{bgp.map((n) => <div key={n.address} className="flex items-center justify-between gap-4 py-2 text-sm"><span>{n.description || n.address} <Mono className="text-muted-foreground">{n.description && n.address}</Mono></span><BgpState address={n.address} stats={stats} /></div>)}</div>
          </Section>
        ) : <Zones model={model} />}
      </div>
    </div>
  )
}

/** What went wrong in the last day */
function Problems({ router }: { router: string }) {
  const { events } = useEvents(router, "1")
  if (!events) return null
  const bad = events.events.filter((e) => e.bad)
  const blocked = events.hours.reduce((n, h) => n + h.inside, 0)
  const severe = events.alerts.filter((a) => a.severity === 1)
  if (!bad.length && !blocked && !severe.length) return null
  return (
    <Section title="Problems in the last 24 hours" icon={<AlertTriangle />} action={<a href="#events" className="text-sm text-primary hover:underline">All events</a>}>
      {bad.length > 0 && <ul className="divide-y">{bad.slice(0, 5).map((e) => <EventLine key={e.text} event={e} />)}</ul>}
      {severe.length > 0 && <p className="flex items-start gap-3 border-t py-2 text-sm first:border-t-0"><Siren className="mt-0.5 size-4 shrink-0 text-warning" aria-label="problem" /><span className="min-w-0 break-words">Suricata: {severe[0].name}, {severe[0].source.name || severe[0].source.text} to {severe[0].target.name || severe[0].target.text}{severe.length > 1 && `, and ${severe.length - 1} more of high severity`}</span></p>}
      <p className="mt-2 text-sm text-muted-foreground">{bad.length > 5 && `And ${bad.length - 5} more. `}{blocked > 0 && `${blocked.toLocaleString()} packets from ${events.internet ? "your own devices" : "devices"} were blocked.`}</p>
    </Section>
  )
}

/** Short facts from the router's own report */
function StatusLine({ live }: { live?: Live | null }) {
  const s = useStatus()
  if (!s) return null
  const quiet = s.rules?.filter((r) => r.rule !== "default" && !r.packets).length
  const wireguard = s.wireguard?.filter((w) => Date.now() / 1000 - w.handshake < 480).length
  const used = s.disk && (100 * s.disk.used) / s.disk.size
  const down = s.ipsec?.filter((c) => !c.up || c.tunnels.some((t) => !t.up)).length
  const facts: [string, ReactNode, string?][] = [
    ["VyOS", s.version], ["Running for", s.uptime != null && duration(s.uptime)],
    ["Processor", live?.cpu != null && `${live.cpu < 10 ? live.cpu.toFixed(1) : Math.round(live.cpu)} %`],
    ["Memory", live?.memory && `${Math.round(100 * (1 - live.memory.available / live.memory.total))} % of ${bytes(live.memory.total)}`],
    ["Disk", used != null && <>{Math.round(used)} % of {bytes(s.disk!.size)}{used > 90 && <AlertTriangle className="ml-1 inline size-4 text-critical" aria-label="nearly full" />}</>],
    ["Devices with a lease", s.leases?.length, "#dhcp"],
    ["WireGuard peers active", s.wireguard?.length ? `${wireguard} of ${s.wireguard.length}` : null, "#vpn"],
    ["IPsec connections up", s.ipsec?.length ? <>{s.ipsec.length - down!} of {s.ipsec.length}{!!down && <AlertTriangle className="ml-1 inline size-4 text-warning" aria-label="some are down" />}</> : null, "#vpn"],
    ["VRRP", s.vrrp?.length ? s.vrrp.map((v) => `${v.group}: ${v.state}`).join(", ") : null, "#availability"],
    ["Rules without packets", s.rules && quiet, "#rules"],
  ]
  return (
    <Section title="On the router" icon={<Server />} text={<>Reported {ago(s.time)}{old(s) && <span className="text-warning"> – the router has stopped sending this</span>}</>}>
      <dl className="flex flex-wrap gap-x-10 gap-y-3 text-sm [&_dt]:text-xs [&_dt]:text-muted-foreground">{facts.map(([k, v, href]) => v != null && v !== false && <div key={k}><dt>{k}</dt><dd className="font-medium">{href ? <a href={href} className="hover:text-primary">{v}</a> : v}</dd></div>)}</dl>
    </Section>
  )
}

function Tile(props: { icon: ReactNode; label: string; value: ReactNode; text?: string; share?: number | null; href?: string }) {
  const Tag = props.href ? "a" : "div"
  const high = (props.share ?? 0) > 90
  return (
    <Tag href={props.href} className={cn("rounded-xl border border-border/50 bg-card p-5 shadow-sm transition-shadow", props.href && "hover:shadow-md")}>
      <div className="flex items-center gap-2 text-sm text-muted-foreground [&_svg]:size-4 [&_svg]:text-primary">{props.icon}{props.label}</div>
      <div className="mt-2 flex items-center gap-2 text-2xl font-semibold">{props.value}{high && <AlertTriangle className="size-5 text-critical" aria-label="high" />}</div>
      {props.share != null && <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-muted"><div className={cn("h-full rounded-full", high ? "bg-critical" : "bg-primary")} style={{ width: `${Math.min(100, Math.max(1, props.share))}%` }} /></div>}
      {props.text && <div className="mt-2 text-xs text-muted-foreground">{props.text}</div>}
    </Tag>
  )
}

/** What the firewall is busy with at the moment */
function BusyRules({ model, live }: { model: Model; live: Live }) {
  // VyOS adds chains of its own, which count every packet
  const rules = live.rules.filter((r) => model.access[r.family]?.rulesets[r.ruleset]).slice(0, 8)
  if (!rules.length) return null
  const most = rules[0].packets
  const rate = (n: number) => n < 10 ? n.toFixed(1) : Math.round(n).toLocaleString()
  return (
    <Section title="Busiest rules right now" icon={<ShieldCheck />} text="Packets per second in the last 10 seconds" action={<a href="#rules" className="text-sm text-primary hover:underline">All rules</a>}>
      <ul className="space-y-2 text-sm">{rules.map((r) => (
        <li key={`${r.family} ${r.ruleset} ${r.rule}`} className="grid grid-cols-[minmax(0,1fr)_4rem_5rem] items-center gap-3 sm:grid-cols-[minmax(0,1fr)_4rem_minmax(0,12rem)_5rem]">
          <span className="min-w-0 break-words"><Mono>{r.ruleset}</Mono> {r.rule === "default" ? "otherwise" : `rule ${r.rule}`}{r.family === "ipv6" && " (IPv6)"}</span>
          <span className="text-muted-foreground">{r.action}</span>
          <span className="hidden h-1.5 overflow-hidden rounded-full bg-muted sm:block"><span className="block h-full rounded-full bg-primary" style={{ width: `${Math.max(1, (100 * r.packets) / most)}%` }} /></span>
          <span className="text-right tabular-nums">{rate(r.packets)}</span>
        </li>))}</ul>
    </Section>
  )
}

const SPANS: [string, string][] = [["1h", "1 h"], ["6h", "6 h"], ["24h", "24 h"], ["7d", "7 d"]]

/** The last minutes from the exporter, longer spans from Prometheus */
function TrafficCard({ model, stats, live, able, router }: { model: Model; stats: Stats | null; live: Live | null; able: boolean; router: string }) {
  const known = model.networks.filter((n) => (able || n.interface in stats!.rx) && !n.disabled && n.type !== "loopback")
  const outside = model.zones.find((z) => z.internet)?.interfaces[0]
  const [name, setName] = useState(known.find((n) => n.interface === outside)?.interface ?? known[0]?.interface ?? "")
  const [chosen, setSpan] = useState("")
  const span = chosen || (able ? "live" : "1h"), now = span === "live"
  const [data, setData] = useState<Traffic | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState("")
  useEffect(() => {
    if (now) return
    let current = true
    const load = () => {
      setLoading(true)
      get<Traffic>(`/api/routers/${router}/traffic?span=${span}`).then((x) => current && (setData(x), setError("")), (e) => current && setError(e.message)).finally(() => current && setLoading(false))
    }
    load()
    const timer = setInterval(load, 60_000)
    return () => { current = false; clearInterval(timer) }
  }, [router, span, now])
  const shown = now ? live : data
  const series = shown?.interfaces[name]
  const points = shown?.times.map((t, i) => ({ t, rx: series?.rx?.[i] ?? null, tx: series?.tx?.[i] ?? null })) ?? []
  const long = span === "7d"
  const last = (key: "rx" | "tx") => bits(now ? series?.[key]?.at(-1) : stats?.[key][name])
  const time = (t: number) => new Date(t * 1000).toLocaleString(undefined, now ? { hour: "2-digit", minute: "2-digit", second: "2-digit" } : long ? { weekday: "short", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit" })
  return (
    <Section title={stats ? "Traffic" : "Live traffic"} icon={<Activity />} action={
      <div className="flex flex-wrap justify-end gap-2">
        {stats && <Choice label="Time span" value={span} options={able ? [["live", "Live"], ...SPANS] : SPANS} onChange={setSpan} />}
        <select aria-label="Interface" value={name} onChange={(e) => setName(e.target.value)} className="h-9 max-w-56 rounded-lg border bg-card px-2 text-sm">
          {known.map((n) => <option key={n.interface} value={n.interface}>{n.interface}{(n.description || n.zone) && ` · ${n.description || n.zone}`}</option>)}
        </select>
      </div>}>
      <div className="mb-3 flex flex-wrap gap-x-6 gap-y-1 text-sm whitespace-nowrap">
        <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded bg-series-1" /><ArrowDown className="size-4 text-muted-foreground" />received <b className="tabular-nums">{last("rx")}</b></span>
        <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded bg-series-2" /><ArrowUp className="size-4 text-muted-foreground" />sent <b className="tabular-nums">{last("tx")}</b></span>
      </div>
      {now && !live ? <Nothing>Waiting for the router. It sends its first numbers within a few seconds.</Nothing> : error && !now ? <Nothing>{error}</Nothing> : shown && !series ? <Nothing>No data for this interface.</Nothing> : (
        <div className={cn("h-64 transition-opacity", loading && !now && "opacity-60")}>
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={points} margin={{ top: 4, right: 8, left: 8, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="var(--border)" />
              <XAxis dataKey="t" type="number" domain={["dataMin", "dataMax"]} scale="time" tickFormatter={time} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} axisLine={false} tickLine={false} minTickGap={50} />
              <YAxis tickFormatter={bits} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} axisLine={false} tickLine={false} width={80} domain={[0, "auto"]} />
              <Tooltip cursor={{ stroke: "var(--muted-foreground)", strokeWidth: 1 }} content={({ active, payload, label }) => !active || !payload?.length ? null : (
                <div className="rounded-lg border bg-card p-2.5 text-xs shadow-md">
                  <div className="mb-1 text-muted-foreground">{time(Number(label))}</div>
                  {payload.map((p) => <div key={String(p.dataKey)} className="flex items-center gap-2"><span className="h-0.5 w-3" style={{ background: p.color }} /><b className="tabular-nums">{bits(p.value as number)}</b><span className="text-muted-foreground">{p.dataKey === "rx" ? "received" : "sent"}</span></div>)}
                </div>)} />
              <Line dataKey="rx" stroke="var(--series-1)" strokeWidth={2} dot={false} isAnimationActive={false} />
              <Line dataKey="tx" stroke="var(--series-2)" strokeWidth={2} dot={false} isAnimationActive={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </Section>
  )
}

function Zones({ model }: { model: Model }) {
  return (
    <Section title={zoned(model) ? "Zones" : "Interfaces"} icon={<ShieldCheck />}>
      <div className="divide-y">{model.zones.map((z) => <a key={z.name} href="#access" className="flex justify-between gap-4 py-2 text-sm hover:text-primary"><span className="font-medium">{zoneTitle(z, z.name)}</span><Mono className="text-right text-muted-foreground">{z.real || z.name === "(no zone)" ? z.interfaces.join(", ") : z.description}</Mono></a>)}</div>
    </Section>
  )
}

/** Things in the config that are probably not intended */
function notes(model: Model) {
  const out: { text: ReactNode; href: string }[] = []
  const free = model.networks.filter((n) => n.filtered && !n.zone).map((n) => n.interface)
  if (zoned(model) && free.length) out.push({ text: <>In no zone: <Mono>{free.join(", ")}</Mono>. Every zone may send there unfiltered.</>, href: "#access" })
  if (zoned(model) && !model.zones.some((z) => z.local && z.real)) out.push({ text: "There is no local zone, so the zones don't protect the router itself.", href: "#access" })
  for (const family of ["ipv4", "ipv6"] as Family[]) {
    const access = model.access[family]
    const v = family === "ipv4" ? "" : " (IPv6)"
    if (!zoned(model)) {
      const missing = [["forward", "between the networks"], ["input", "to the router itself"]].filter(([chain]) => !(`${chain} filter` in access.rulesets)).map((x) => x[1])
      if (missing.length) out.push({ text: `Nothing filters traffic ${missing.join(" or ")}${v}.`, href: "#access" })
    }
    const count = (test: (c: Cell) => boolean) => access.cells.filter(test).length
    const unclear = count((c) => c.kind === "unclear"), lost = count((c) => c.replies_blocked.length > 0), cautions = count((c) => c.cautions.length > 0)
    if (unclear) out.push({ text: `${unclear} pairs of ${zoned(model) ? "zones" : "interfaces"} are unclear${v}: the config has something there that vyfocus does not interpret.`, href: "#access" })
    if (cautions) out.push({ text: `${cautions} pairs of ${zoned(model) ? "zones" : "interfaces"} have a caution${v}.`, href: "#access" })
    if (lost) out.push({ text: `${lost} pairs of ${zoned(model) ? "zones" : "interfaces"} lose the replies to allowed connections${v}.`, href: "#access" })
    for (const set of Object.values(access.rulesets)) {
      if (!set.used) { out.push({ text: <>Rule set <Mono>{set.name}</Mono>{v} is not used.</>, href: "#rules" }); continue }
      const reached = new Set(access.cells.flatMap((c) => c.reached[set.name] ?? []))
      const idle = set.rules.filter((r) => !r.disabled && !reached.has(r.number) && (!r.states.length || r.states.includes("new"))).map((r) => r.number)
      if (idle.length) out.push({ text: <>Rule {idle.join(", ")} of <Mono>{set.name}</Mono>{v} never applies: earlier rules already decide.</>, href: "#rules" })
    }
  }
  for (const f of model.lost_forwards) out.push({ text: <>Port forwarding rule {f.number} to {f.target} has no effect: the firewall blocks it ({f.decided_by}).</>, href: "#nat" })
  if (model.unused_groups.length) out.push({ text: <>Nothing uses {model.unused_groups.length === 1 ? "group" : "the groups"} <Mono>{model.unused_groups.join(", ")}</Mono>.</>, href: "#rules" })
  for (const g of model.groups.filter((g) => !g.members.length && g.note.startsWith("empty"))) out.push({ text: <>Group <Mono>{g.name}</Mono> is empty.</>, href: "#rules" })
  return out
}

const DAY = 86400

/** What nobody has needed for a while. The counters start again with every change of the firewall and every restart */
function idle(model: Model, status: Status, changed: number) {
  const out: { text: ReactNode; href: string }[] = []
  const now = Date.now() / 1000, up = status.uptime ?? 0
  const counted = Math.floor(Math.min(now - changed, up) / DAY)
  const quiet = (status.rules ?? []).filter((r) => {
    const set = model.access[r.family]?.rulesets[r.ruleset]
    return !r.packets && set?.used && set.rules.some((x) => x.number === r.rule && !x.disabled)
  })
  if (counted >= 7 && quiet.length) out.push({ text: <>No packet in {counted} days for {quiet.slice(0, 6).map((r, i) => <span key={i}>{i > 0 && ", "}rule {r.rule} of <Mono>{r.ruleset}</Mono>{r.family === "ipv6" && " (IPv6)"}</span>)}{quiet.length > 6 && ` and ${quiet.length - 6} more`}.</>, href: "#rules" })
  const names = (status.wireguard ?? []).filter((w) => w.handshake ? now - w.handshake > 30 * DAY : up > 30 * DAY)
    .map((w) => model.wireguard.flatMap((x) => x.peers).find((p) => p.public_key === w.public_key && !p.disabled)).filter((p) => !!p).map((p) => p.description || p.name)
  if (names.length) out.push({ text: `Not connected in the last 30 days: WireGuard peer ${names.join(", ")}.`, href: "#vpn" })
  return out
}

function Attention({ model, changed }: { model: Model; changed: number }) {
  const status = useStatus()
  const found = [...notes(model), ...(status && !old(status) ? idle(model, status, changed) : [])]
  return (
    <Section title="Worth a look" icon={<AlertTriangle />}>
      {!found.length ? <Nothing>Nothing unusual found in the config.</Nothing> :
        <ul className="divide-y">{found.map((n, i) => <li key={i}><a href={n.href} className="block py-2 text-sm hover:text-primary">{n.text}</a></li>)}</ul>}
    </Section>
  )
}
