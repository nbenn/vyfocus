/** All known devices, and everything about one of them. See vyfocus/device.py */
import { ArrowLeft, ArrowRightLeft, Ban, Laptop, LogIn, LogOut, Siren } from "lucide-react"
import { useState } from "react"
import { KINDS, zoneTitle } from "./access"
import { type Family, type Item, type Kind, type Model, type Nat, type Packets, useFetched, when } from "./data"
import { type Alert, Alerts, RuleName, type RuleOf } from "./events"
import { cn } from "./lib/utils"
import { Address, Addresses, DataTable, DeviceLink, Entries, Mono, Nothing, Section } from "./parts"
import { Badge } from "./ui/badge"

type Device = { address: string; name: string; mac: string; description: string; fixed: boolean; until: number; zone: string; interface: string }
type Side = { zone: string; kind: Kind; allowed: Packets[]; blocked: Packets[]; ruleset: string; reason: string }
type Details = Device & {
  note: string; family: Family; reaches: Side[]; reached_by: Side[]; groups: string[]; forwards: Nat[]
  alerts: Alert[]
  blocked: (RuleOf & { source: Item; target: Item; service: string; count: number; last: number })[]
}

export function DevicesPage({ model, router, address }: { model: Model; router: string; address: string }) {
  return address ? <OneDevice key={address} model={model} router={router} address={address} /> : <AllDevices model={model} router={router} />
}

const title = (model: Model, name: string) => zoneTitle(model.zones.find((z) => z.name === name), name)

function AllDevices({ model, router }: { model: Model; router: string }) {
  const { data, error } = useFetched<Device[]>(`/api/routers/${router}/devices`)
  const [text, setText] = useState("")
  if (!data) return <Nothing>{error || "Loading"}</Nothing>
  return (
    <Section title="Devices" icon={<Laptop />} text="Everything with a name in the config or an address from the DHCP server. Click one to see what it may reach."
      action={<form onSubmit={(e) => { e.preventDefault(); if (text.trim()) location.hash = `devices/${encodeURIComponent(text.trim())}` }}>
        <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Any other address" aria-label="Address of a device" className="h-9 w-40 rounded-md border bg-background px-3 text-sm" /></form>}>
      <DataTable rows={data} empty="No device has a name or a lease." search={(d) => `${d.address} ${d.name} ${d.mac} ${d.description} ${d.zone}`} columns={[
        { title: "Device", cell: (d) => <><DeviceLink address={d.address}><span className="font-medium">{d.name || "without a name"}</span></DeviceLink>{d.fixed && <Badge variant="outline" className="ml-2">fixed</Badge>}<div className="text-xs text-muted-foreground">{d.description}</div></> },
        { title: "Address", cell: (d) => <Mono>{d.address}</Mono> },
        { title: "Zone", cell: (d) => d.zone ? <Badge variant="secondary">{title(model, d.zone)}</Badge> : "–" },
        { title: "MAC", cell: (d) => <Mono>{d.mac || "–"}</Mono> },
        { title: "Lease until", cell: (d) => d.until ? when(d.until) : "–" },
      ]} />
    </Section>
  )
}

function OneDevice({ model, router, address }: { model: Model; router: string; address: string }) {
  const { data: d, error } = useFetched<Details>(`/api/routers/${router}/devices/${encodeURIComponent(address)}`)
  const back = <a href="#devices" className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"><ArrowLeft className="size-4" />All devices</a>
  if (!d) return <div className="space-y-4">{back}<Nothing>{error || "Loading"}</Nothing></div>
  const facts: [string, React.ReactNode][] = [["Address", <Mono>{d.address}</Mono>], ["Zone", title(model, d.zone)], ["Interface", <Mono>{d.interface || "–"}</Mono>], ["MAC", <Mono>{d.mac || "–"}</Mono>],
    ["DHCP", [d.fixed && "fixed address", d.until > 0 && `lease until ${when(d.until)}`].filter(Boolean).join(", ") || "–"], ["In groups", d.groups.length ? <Mono>{d.groups.join(", ")}</Mono> : "–"]]
  return (
    <div className="space-y-6">
      <div className="space-y-2">{back}<h1 className="text-xl font-semibold break-words">{d.name || d.address}</h1>{d.description && <p className="text-sm text-muted-foreground">{d.description}</p>}</div>
      <dl className="flex flex-wrap gap-x-10 gap-y-3 rounded-xl border border-border/50 bg-card p-5 text-sm shadow-sm [&_dt]:text-xs [&_dt]:text-muted-foreground">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      {d.note && <p className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm">{d.note[0].toUpperCase() + d.note.slice(1)}.</p>}
      <div className="grid gap-6 xl:grid-cols-2 [&>*]:min-w-0">
        <Section title="May reach" icon={<LogOut />} text="New connections that this device opens"><Sides sides={d.reaches} own={d.zone} model={model} other="destination" /></Section>
        <Section title="May be reached by" icon={<LogIn />} text="New connections that others open to this device"><Sides sides={d.reached_by} own={d.zone} model={model} other="source" /></Section>
      </div>
      {d.forwards.length > 0 && <Section title="Port forwarding to it" icon={<ArrowRightLeft />}>
        <DataTable rows={d.forwards} empty="" columns={[
          { title: "Rule", cell: (r) => <><a href="#nat" className="hover:text-primary"><Mono>{r.number}</Mono></a> {r.description}</> }, { title: "Arrives at", cell: (r) => <Mono>{r.interface || "any"}</Mono> },
          { title: "Service", cell: (r) => <span className="flex gap-1.5"><Mono>{r.protocol.replace("tcp_udp", "tcp/udp")}</Mono><Entries entries={r.ports} /></span> }, { title: "Its port", cell: (r) => r.port ? <Mono>{r.port}</Mono> : "the same" }]} />
      </Section>}
      {d.alerts.length > 0 && <Section title="Alerts from Suricata in the last 7 days" icon={<Siren />} text="False alarms are common."><Alerts alerts={d.alerts} empty="" /></Section>}
      <Section title="Blocked in the last 7 days" icon={<Ban />} text="Only rules and default actions that log appear here.">
        <DataTable rows={d.blocked} empty="Nothing from or to this device." search={(x) => JSON.stringify(x)} columns={[
          { title: "From", cell: (x) => <Address item={x.source} link /> }, { title: "To", cell: (x) => <Address item={x.target} link /> }, { title: "Service", cell: (x) => <Mono>{x.service}</Mono> },
          { title: "Blocked by", cell: (x) => <RuleName model={model} rule={x} /> }, { title: "Packets", cell: (x) => <span className="tabular-nums">{x.count.toLocaleString()}</span> }, { title: "Last", cell: (x) => <span className="text-xs whitespace-nowrap text-muted-foreground">{when(x.last)}</span> }]} />
      </Section>
    </div>
  )
}

function Sides({ sides, own, model, other }: { sides: Side[]; own: string; model: Model; other: "source" | "destination" }) {
  const some = sides.filter((s) => s.kind !== "none"), nothing = sides.filter((s) => s.kind === "none")
  return (
    <div className="space-y-3 text-sm">
      {some.map((s) => (
        <div key={s.zone} className="border-b pb-3 last:border-0">
          <div className="flex items-center gap-2"><b className="font-medium">{title(model, s.zone)}</b><span className={cn("rounded-md border px-2 py-0.5 text-xs font-semibold", KINDS[s.kind].style)}>{s.kind === "all" ? "everything" : s.kind === "except" ? "everything but" : KINDS[s.kind].word}</span></div>
          {(s.kind === "except" ? s.blocked : s.allowed).map((p, i) => (
            <div key={i} className="mt-1.5"><Badge variant="secondary" className="mr-2 font-mono whitespace-normal">{p.service}</Badge>
              {p[other].items.length > 0 && <><span className="text-muted-foreground">{other === "source" ? "from " : "to "}</span><Addresses side={p[other]} /></>}
              {p.conditions.map((c) => <div key={c} className="pl-1 text-warning">only if: {c}</div>)}{p.unclear.map((c) => <div key={c} className="pl-1 text-warning">not interpreted: {c}</div>)}</div>))}
          {s.zone === own && !model.zones.find((z) => z.name === own)?.local && <p className="mt-1 text-xs text-muted-foreground">Devices on the same network reach each other directly, without the firewall.</p>}
        </div>))}
      {nothing.length > 0 && <p className="text-muted-foreground">Nothing: {nothing.map((s) => title(model, s.zone)).join(", ")}{nothing.some((s) => s.zone === own) && ". On the same network, devices still reach each other directly, without the firewall"}.</p>}
    </div>
  )
}
