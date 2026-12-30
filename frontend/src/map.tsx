/** The network as a picture: the internet on the left, the router, and the zones with their networks on the right */
import { ArrowRight, Globe, KeyRound, Network as NetworkIcon, Router, Waypoints } from "lucide-react"
import { type ReactNode, useLayoutEffect, useRef, useState } from "react"
import { CellSheet, KINDS, zoneTitle } from "./access"
import { bits, type Cell, type Family, inside, type Kind, type Model, type Network, type Stats, type Zone, zoned } from "./data"
import { cn } from "./lib/utils"
import { Choice, Mono } from "./parts"
import { useStatus } from "./status"

type Direction = "to" | "from"
const COLORS: Record<Kind, string> = { all: "var(--good)", except: "var(--good)", some: "var(--some)", none: "var(--border)", unclear: "var(--warning)" }
const WORDS: Record<Kind, string> = { all: "everything", except: "almost everything", some: "some", none: "nothing", unclear: "unclear" }

export function MapPage({ model, stats }: { model: Model; stats: Stats | null }) {
  const [family, setFamily] = useState<Family>("ipv4")
  const [direction, setDirection] = useState<Direction>("to")
  const [chosen, setChosen] = useState("")
  const [open, setOpen] = useState<Cell | null>(null)
  const area = useRef<HTMLDivElement>(null)
  const lines = useLines(area, model)

  const cells = model.access[family].cells
  const cell = (zone: Zone) => chosen && chosen !== zone.name ? cells.find((c) => direction === "to" ? c.from === chosen && c.to === zone.name : c.to === chosen && c.from === zone.name) : undefined
  const router = model.zones.find((z) => z.local)
  const outside = model.zones.filter((z) => z.internet), zones = model.zones.filter((z) => !z.internet && !z.local)
  const title = (name: string) => zoneTitle(model.zones.find((z) => z.name === name), name)
  const node = (z: Zone, icon: ReactNode, children: ReactNode) => (
    <Node key={z.name} zone={z} icon={icon} title={z.internet && z.name !== "internet" ? `${title(z.name)} (internet)` : title(z.name)} chosen={chosen === z.name}
      choose={() => setChosen(chosen === z.name ? "" : z.name)} cell={cell(z)} direction={direction} open={setOpen}>{children}</Node>)
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div><h1 className="text-xl font-semibold">Network map</h1>
          <p className="text-sm text-muted-foreground">{!chosen ? `Choose ${zoned(model) ? "a zone" : "an interface"} to see what it may reach.` : direction === "to" ? <>What <b>{title(chosen)}</b> may reach. Click a result for the rules behind it.</> : <>Who may reach <b>{title(chosen)}</b>. Click a result for the rules behind it.</>}</p></div>
        <div className="flex flex-wrap gap-2">
          <Choice label="Direction" value={direction} onChange={setDirection} options={[["to", "may reach"], ["from", "reached by"]]} />
          <Choice label="Address family" value={family} onChange={setFamily} options={[["ipv4", "IPv4"], ["ipv6", "IPv6"]]} />
        </div>
      </div>
      <div ref={area} className="relative grid items-center gap-x-6 gap-y-8 md:grid-cols-[minmax(10rem,1fr)_minmax(9rem,0.7fr)_minmax(0,2.2fr)] md:gap-x-14 lg:gap-x-20">
        <svg aria-hidden className="pointer-events-none absolute inset-0 hidden size-full md:block">
          {lines.map((l) => {
            const kind = cell(model.zones.find((z) => z.name === l.name)!)?.kind
            const active = kind && kind !== "none"
            return <path key={l.name} d={l.path} fill="none" stroke={active ? COLORS[kind] : l.name === chosen ? "var(--primary)" : "var(--muted-foreground)"}
              strokeWidth={active || l.name === chosen ? 3 : 1.5} strokeDasharray={kind === "none" ? "3 5" : undefined} opacity={active || l.name === chosen ? 1 : 0.35} />
          })}
        </svg>
        <div className="relative space-y-4">
          {outside.map((z) => node(z, <Globe />, <Networks zone={z} model={model} stats={stats} />))}
          {!outside.length && <p className="rounded-xl border border-dashed p-4 text-sm text-muted-foreground">No interface translates addresses to the internet, so vyfocus can't tell where it is.</p>}
        </div>
        <div data-router className="relative">{router && node(router, <Router />, <div className="text-sm text-muted-foreground">{model.host}</div>)}</div>
        <div className="relative space-y-3">{zones.map((z) => node(z, networks(model, z).every((n) => n.type === "wireguard" || n.type === "vti" || n.type === "openvpn") && networks(model, z).length ? <KeyRound /> : <NetworkIcon />, <Networks zone={z} model={model} stats={stats} />))}</div>
      </div>
      <CellSheet cell={open} model={model} family={family} close={() => setOpen(null)} />
    </div>
  )
}

function Node({ zone, icon, title, chosen, choose, cell, direction, open, children }: {
  zone: Zone; icon: ReactNode; title: string; chosen: boolean; choose: () => void; cell?: Cell; direction: Direction; open: (c: Cell) => void; children: ReactNode
}) {
  return (
    <div data-zone={zone.name} className={cn("rounded-xl border bg-card p-4 shadow-sm transition-all", chosen ? "border-primary ring-2 ring-primary/40" : "border-border/60 hover:border-primary/50", cell?.kind === "none" && "opacity-55")}>
      <div className="flex flex-wrap items-center gap-2">
        <button onClick={choose} aria-pressed={chosen} className="flex min-w-0 flex-auto items-center gap-2 text-left font-semibold [&_svg]:size-4 [&_svg]:shrink-0 [&_svg]:text-primary">{icon}<span className="min-w-0 break-words">{title}</span></button>
        {cell && <button onClick={() => open(cell)} aria-label={`${direction === "to" ? "may reach" : "is reached by"}: ${KINDS[cell.kind].text}`}
          className={cn("flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold hover:ring-2 hover:ring-ring", KINDS[cell.kind].style, cell.kind === "none" && "text-muted-foreground")}>{WORDS[cell.kind]}<ArrowRight className="size-3" /></button>}
      </div>
      <div className="mt-2">{children}</div>
    </div>
  )
}

const networks = (model: Model, zone: Zone) => model.networks.filter((n) => n.filtered && (zone.interfaces.includes(n.interface) || (zone.real && n.zone === zone.name)))

function Networks({ zone, model, stats }: { zone: Zone; model: Model; stats: Stats | null }) {
  const found = networks(model, zone)
  if (!found.length) return <div className="text-sm text-muted-foreground">{zone.interfaces.join(", ") || "no interfaces"}</div>
  return <div className={cn("grid gap-x-6 gap-y-3", found.length > 1 && !zone.internet && "sm:grid-cols-2")}>{found.map((n) => <One key={n.interface} network={n} model={model} stats={stats} />)}</div>
}

function One({ network: n, model, stats }: { network: Network; model: Model; stats: Stats | null }) {
  const status = useStatus()
  const fixed = model.dhcp.flatMap((d) => d.subnets).filter((s) => n.addresses.some((a) => inside(a.split("/")[0], s.subnet))).reduce((sum, s) => sum + s.hosts.length, 0)
  const leases = status?.leases?.filter((l) => n.addresses.some((a) => inside(l.address, a))).length ?? 0
  const peers = [
    ...(model.wireguard.find((w) => w.name === n.interface)?.peers.map((p) => {
      const shake = status?.wireguard?.find((w) => w.public_key === p.public_key)?.handshake
      return { name: p.description || p.name, up: status?.wireguard && !!shake && Date.now() / 1000 - shake < 480 }
    }) ?? []),
    ...model.lines.flatMap((l) => { const m = l.replaceAll("'", "").match(/^vpn ipsec site-to-site peer (\S+) vti bind (\S+)$/); return m?.[2] === n.interface ? [m[1]] : [] })
      .map((name) => ({ name, up: status?.ipsec?.find((c) => c.name === name.replace(/[.:@]/g, "-"))?.up })),
  ]
  return (
    <div className="min-w-0 text-sm">
      <div className="flex flex-wrap items-baseline gap-x-2"><Mono className="font-semibold">{n.interface}</Mono><span className="min-w-0 break-words text-muted-foreground">{n.description}</span></div>
      <div>{n.addresses.map((a) => <Mono key={a} className="mr-3 inline-block break-all text-xs">{a}</Mono>)}</div>
      {(fixed > 0 || leases > 0) && <div className="text-xs text-muted-foreground">{[leases > 0 && `${leases} ${leases === 1 ? "device" : "devices"} with a lease`, fixed > 0 && `${fixed} fixed`].filter(Boolean).join(", ")}</div>}
      {stats && n.interface in stats.rx && <div className="text-xs text-muted-foreground tabular-nums">↓ {bits(stats.rx[n.interface])} ↑ {bits(stats.tx[n.interface])}</div>}
      {peers.length > 0 && <ul className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-xs">{peers.map((p) => <li key={p.name} className="flex items-center gap-1"><Waypoints className={cn("size-3", p.up ? "text-good" : "text-muted-foreground")} />{p.name}{p.up === true && <span className="text-muted-foreground">connected</span>}</li>)}</ul>}
    </div>
  )
}

/** From the router to every zone. The cards take the size of what is in them, so the lines are measured */
function useLines(area: React.RefObject<HTMLDivElement | null>, model: Model) {
  const [lines, setLines] = useState<{ name: string; path: string }[]>([])
  useLayoutEffect(() => {
    const element = area.current
    if (!element) return
    const measure = () => {
      const zero = element.getBoundingClientRect(), router = element.querySelector("[data-router]")!.getBoundingClientRect()
      const nodes = [...element.querySelectorAll<HTMLElement>("[data-zone]")].filter((n) => !n.closest("[data-router]"))
      setLines(nodes.map((n) => {
        const box = n.getBoundingClientRect(), left = box.right < router.left
        const [x1, x2] = left ? [router.left, box.right] : [router.right, box.left]
        const y1 = router.top + router.height / 2 - zero.top, y2 = box.top + box.height / 2 - zero.top, middle = (x1 + x2) / 2 - zero.left
        return { name: n.dataset.zone!, path: `M ${x1 - zero.left} ${y1} C ${middle} ${y1}, ${middle} ${y2}, ${x2 - zero.left} ${y2}` }
      }))
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(element)
    element.querySelectorAll("[data-zone]").forEach((n) => observer.observe(n))
    return () => observer.disconnect()
  }, [area, model])
  return lines
}
