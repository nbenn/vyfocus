/** What has happened on the router: see vyfocus/events.py */
import { AlertTriangle, Ban, Bug, Cable, GitCompareArrows, HeartPulse, History, Laptop, LogIn, type LucideIcon, ShieldAlert, Siren } from "lucide-react"
import { type ReactNode, useState } from "react"
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import { type Family, type Item, type Model, useFetched, when } from "./data"
import { cn } from "./lib/utils"
import { Address, Choice, DataTable, List, Mono, Nothing, Section } from "./parts"
import { ago } from "./status"
import { Badge } from "./ui/badge"

type Top = { count: number; last: number; others: string[]; different: number }
export type RuleOf = { family: Family; ruleset: string; rule: string }
export type Event = { kind: Kind; bad: boolean; text: string; count: number; first: number; last: number }
type Kind = "login" | "config" | "connection" | "device" | "health" | "error"
export type Events = {
  time: number; since: number; internet: boolean; events: Event[]; alerts: Alert[]
  hours: { hour: number; internet: number; inside: number }[]
  blocked: {
    sources: (Top & { source: Item })[]; ports: (Top & { service: string })[]; rules: (Top & RuleOf)[]
    inside: (Top & RuleOf & { source: Item; target: Item; service: string; from: string; to: string })[]
  }
}
/** Of Suricata. Severity 1 is the most severe */
export type Alert = Top & { name: string; id: number; category: string; severity: number; interface: string; source: Item; target: Item; service: string }
type Days = "1" | "7"

/** undefined: not there yet, null: the router has never sent any */
export function useEvents(router: string, days: Days) {
  const { data, error } = useFetched<Events | null>(router && `/api/routers/${router}/events?days=${days}`)
  return { events: data, error }
}

export const KINDS: Record<Kind, [string, LucideIcon]> = {
  login: ["Logins", LogIn], config: ["Config", GitCompareArrows], connection: ["Connections", Cable], device: ["Devices", Laptop], health: ["Health", HeartPulse], error: ["Logged errors", Bug],
}

export function EventsPage({ model, router }: { model: Model; router: string }) {
  const [days, setDays] = useState<Days>("1")
  const { events, error } = useEvents(router, days)
  if (error && !events) return <Section title="Events" icon={<History />}><Nothing>{error}</Nothing></Section>
  if (events === undefined) return <Nothing>Loading</Nothing>
  if (events === null) return <Section title="Events" icon={<History />}><Nothing>The router has not sent any events. It does that together with its status; the README shows how.</Nothing></Section>
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div><h1 className="text-xl font-semibold">Events</h1><p className="text-sm text-muted-foreground">Reported {ago(events.time)}{Date.now() / 1000 - events.time > 1200 && <span className="text-warning"> – the router has stopped sending this</span>}</p></div>
        <Choice label="Time span" value={days} onChange={setDays} options={[["1", "24 hours"], ["7", "7 days"]]} />
      </div>
      <Happened events={events.events} />
      {(events.alerts.length > 0 || model.lines.some((l) => l.startsWith("service suricata"))) && (
        <Section title="Alerts from Suricata" icon={<Siren />} text="What it recognized in the traffic. It only watches and blocks nothing, and false alarms are common.">
          <Alerts alerts={events.alerts} empty="None in this time. Service health shows whether Suricata runs and has rules." />
        </Section>)}
      <Blocked model={model} events={events} days={days} />
    </div>
  )
}

const SEVERITY: Record<number, [string, string]> = { 1: ["high", "border-warning/50 text-warning"], 2: ["medium", ""], 3: ["low", "text-muted-foreground"] }

export function Alerts({ alerts, empty }: { alerts: Alert[]; empty: string }) {
  return (
    <DataTable rows={alerts} empty={empty} search={(a) => JSON.stringify(a)} columns={[
      { title: "Alert", cell: (a) => <><span className="font-medium break-words">{a.name}</span><div className="text-xs text-muted-foreground">{a.category || "no category"}, rule {a.id}</div></> },
      { title: "Severity", cell: (a) => { const [word, style] = SEVERITY[a.severity] ?? [String(a.severity), "text-muted-foreground"]; return <Badge variant="outline" className={style}>{word}</Badge> } },
      { title: "From", cell: (a) => <Address item={a.source} link /> }, { title: "To", cell: (a) => <Address item={a.target} link /> },
      { title: "Service", cell: (a) => <><Mono className="whitespace-nowrap">{a.service}</Mono><div className="text-xs text-muted-foreground">{a.interface}</div></> },
      { title: "Count", cell: (a) => <span className="tabular-nums">{a.count.toLocaleString()}</span> },
      { title: "Last", cell: (a) => <span className="text-xs whitespace-nowrap text-muted-foreground">{when(a.last)}</span> },
    ]} />
  )
}

function Happened({ events }: { events: Event[] }) {
  const [kind, setKind] = useState<Kind | "all" | "bad">("all")
  const [all, setAll] = useState(false)
  const found = events.filter((e) => kind === "all" || (kind === "bad" ? e.bad : e.kind === kind))
  const kinds = (Object.keys(KINDS) as Kind[]).filter((k) => events.some((e) => e.kind === k))
  const chip = (id: typeof kind, text: string, count: number) => (
    <button key={id} aria-pressed={kind === id} onClick={() => setKind(id)} className={cn("rounded-full border px-3 py-1 text-xs transition-colors", kind === id ? "border-primary bg-accent font-medium" : "text-muted-foreground hover:text-foreground")}>{text} <span className="tabular-nums">{count}</span></button>)
  return (
    <Section title="What happened" icon={<History />}>
      {!events.length ? <Nothing>Nothing in this time.</Nothing> : <>
        <div className="mb-3 flex flex-wrap gap-2">{chip("all", "All", events.length)}{chip("bad", "Problems", events.filter((e) => e.bad).length)}{kinds.map((k) => chip(k, KINDS[k][0], events.filter((e) => e.kind === k).length))}</div>
        <ul className="divide-y">{found.slice(0, all ? undefined : 15).map((e) => <EventLine key={e.kind + e.text + e.first} event={e} />)}</ul>
        {found.length > 15 && !all && <button className="mt-2 text-sm text-primary hover:underline" onClick={() => setAll(true)}>Show all {found.length}</button>}
      </>}
    </Section>
  )
}

export function EventLine({ event: e }: { event: Event }) {
  const [label, Icon] = KINDS[e.kind] ?? ["", History]
  return (
    <li className="flex items-start gap-3 py-2 text-sm">
      {e.bad ? <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" aria-label="problem" /> : <Icon className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-label={label} />}
      <span className="min-w-0 flex-1 break-words">{e.kind === "config" ? <a href="#history" className="hover:text-primary">{e.text}</a> : e.text}{e.count > 1 && <span className="ml-2 text-xs whitespace-nowrap text-muted-foreground tabular-nums">{e.count.toLocaleString()} times</span>}</span>
      <time className="shrink-0 text-xs text-muted-foreground" title={e.count > 1 ? `first ${when(e.first)}` : undefined}>{when(e.last)}</time>
    </li>
  )
}

function Blocked({ model, events, days }: { model: Model; events: Events; days: Days }) {
  const { sources, ports, inside, rules } = events.blocked
  const last = (x: Top) => <span className="text-xs whitespace-nowrap text-muted-foreground">{when(x.last)}</span>
  const count = (x: Top) => <span className="tabular-nums">{x.count.toLocaleString()}</span>
  const others = (x: Top, what: string) => <><List items={x.others.map((o) => <Mono>{o}</Mono>)} />{x.different > x.others.length && <div className="text-xs text-muted-foreground">{x.different} {what}</div>}</>
  return (
    <>
      <Section title="Blocked packets" icon={<Ban />} text="One attempt to connect is often several packets.">
        {!events.hours.length ? <Nothing>None were logged in this time.</Nothing> : <Chart events={events} days={days} />}
        <Unlogged model={model} />
      </Section>
      {inside.length > 0 && <Section title={events.internet ? "Blocked from inside" : "Blocked"} icon={<ShieldAlert />} text="Your own devices. If something doesn't work, the reason is often here.">
        <DataTable rows={inside} empty="" search={(x) => JSON.stringify(x)} columns={[
          { title: "From", cell: (x) => <><Address item={x.source} link /><div className="text-xs text-muted-foreground">{x.from}</div></> },
          { title: "To", cell: (x) => <><Address item={x.target} link /><div className="text-xs text-muted-foreground">{x.to}</div></> },
          { title: "Service", cell: (x) => <Mono>{x.service}</Mono> },
          { title: "Blocked by", cell: (x) => <RuleName model={model} rule={x} /> },
          { title: "Packets", cell: count }, { title: "Last", cell: last },
        ]} />
      </Section>}
      {sources.length > 0 && <Section title="Blocked from the internet" icon={<Ban />} text="Mostly programs that try every address. Nothing to worry about as long as it is blocked.">
        <div className="grid gap-6 xl:grid-cols-2 [&>*]:min-w-0">
          <DataTable rows={sources} empty="" search={(x) => JSON.stringify(x)} columns={[
            { title: "From", cell: (x) => <Address item={x.source} /> }, { title: "Tried", cell: (x) => others(x, "services") },
            { title: "Packets", cell: count }, { title: "Last", cell: last }]} />
          <DataTable rows={ports} empty="" search={(x) => x.service} columns={[
            { title: "Service", cell: (x) => <Mono>{x.service}</Mono> }, { title: "Senders", cell: (x) => <span className="tabular-nums">{x.different.toLocaleString()}</span> },
            { title: "Packets", cell: count }, { title: "Last", cell: last }]} />
        </div>
      </Section>}
      {rules.length > 0 && <Section title="What blocked them" icon={<ShieldAlert />}>
        <DataTable rows={rules} empty="" columns={[{ title: "Rule", cell: (x) => <RuleName model={model} rule={x} /> }, { title: "Packets", cell: count }, { title: "Last", cell: last }]} />
      </Section>}
    </>
  )
}

export function RuleName({ model, rule }: { model: Model; rule: RuleOf }) {
  const found = model.access[rule.family]?.rulesets[rule.ruleset]?.rules.find((r) => r.number === rule.rule)
  if (rule.ruleset === "state-policy") return <>state policy, {rule.rule}<div className="text-xs text-muted-foreground">belongs to no known connection</div></>
  return <a href={rule.ruleset.startsWith("zone ") ? "#access" : "#rules"} className="hover:text-primary"><Mono>{rule.ruleset}</Mono> {rule.rule === "default" ? "default action" : `rule ${rule.rule}`}{rule.family === "ipv6" && " (IPv6)"}<div className="text-xs text-muted-foreground">{found?.description}</div></a>
}

/** What is blocked without a trace in the log, and so can't be here */
function Unlogged({ model }: { model: Model }) {
  const blocks = (action: string) => action === "drop" || action === "reject"
  const quiet = (["ipv4", "ipv6"] as Family[]).flatMap((family) => Object.values(model.access[family].rulesets).filter((s) => s.used).flatMap((s) => {
    const name = s.name.includes(" ") ? s.name : `name ${s.name}`
    return [...(blocks(s.default) && !s.default_log ? [`firewall ${family} ${name} default-log`] : []),
      ...s.rules.filter((r) => blocks(r.action) && !r.log && !r.disabled).map((r) => `firewall ${family} ${name} rule ${r.number} log`)]
  }))
  const zones = model.zones.filter((z) => z.real && blocks(z.default) && !z.default_log).map((z) => `firewall zone ${z.name} default-log`)
  const found: ReactNode[] = [...quiet, ...zones].map((x) => <Mono className="text-xs">set {x}</Mono>)
  if (!found.length) return null
  return <details className="mt-4 text-sm"><summary className="cursor-pointer text-muted-foreground">{found.length} places in the firewall block without logging, so they are missing here</summary>
    <p className="my-2 text-muted-foreground">These settings would log them. Busy ones fill the log quickly.</p><div className="space-y-0.5">{found.map((x, i) => <div key={i}>{x}</div>)}</div></details>
}

function Chart({ events, days }: { events: Events; days: Days }) {
  const step = days === "1" ? 1 : 6  // hours in a bar
  const known = new Map(events.hours.map((h) => [h.hour, h]))
  const points = Array.from({ length: (Number(days) * 24) / step }, (_, i) => {
    const t = events.since + i * step * 3600
    const hours = Array.from({ length: step }, (_, k) => known.get(t + k * 3600))
    return { t, internet: hours.reduce((n, h) => n + (h?.internet ?? 0), 0), inside: hours.reduce((n, h) => n + (h?.inside ?? 0), 0) }
  })
  const time = (t: number, long = false) => new Date(t * 1000).toLocaleString(undefined, long || days === "7" ? { weekday: "short", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit" })
  const series = ([["inside", "from inside", "var(--series-1)"], ["internet", "from the internet", "var(--series-2)"]] as const).filter(([k]) => k === "inside" || events.internet)
  const total = (k: "inside" | "internet") => points.reduce((n, p) => n + p[k], 0).toLocaleString()
  return (
    <>
      <div className="mb-3 flex flex-wrap gap-x-6 gap-y-1 text-sm">{series.map(([k, name, color]) => <span key={k} className="flex items-center gap-1.5"><span className="size-3 rounded-sm" style={{ background: color }} />{name} <b className="tabular-nums">{total(k)}</b></span>)}</div>
      <div className="h-48"><ResponsiveContainer width="100%" height="100%">
        <BarChart data={points} margin={{ top: 4, right: 8, left: 0, bottom: 0 }} barCategoryGap={2}>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis dataKey="t" tickFormatter={(t) => time(t)} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} axisLine={false} tickLine={false} minTickGap={40} />
          <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} axisLine={false} tickLine={false} width={48} />
          <Tooltip cursor={{ fill: "var(--muted)", opacity: 0.5 }} content={({ active, payload, label }) => !active || !payload?.length ? null : (
            <div className="rounded-lg border bg-card p-2.5 text-xs shadow-md"><div className="mb-1 text-muted-foreground">{time(Number(label), true)}, {step} h</div>
              {series.map(([k, name, color]) => <div key={k} className="flex items-center gap-2"><span className="size-2.5 rounded-sm" style={{ background: color }} /><b className="tabular-nums">{Number(payload[0].payload[k]).toLocaleString()}</b><span className="text-muted-foreground">{name}</span></div>)}</div>)} />
          {series.map(([k, , color], i) => <Bar key={k} dataKey={k} stackId="a" fill={color} stroke="var(--card)" strokeWidth={1} maxBarSize={24} radius={i === series.length - 1 ? [4, 4, 0, 0] : 0} isAnimationActive={false} />)}
        </BarChart></ResponsiveContainer></div>
    </>
  )
}
