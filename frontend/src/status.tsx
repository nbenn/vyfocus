/** What the router has reported about itself, see vyfocus/status.py. Any part can be missing */
import { AlertTriangle, CheckCircle2, CircleOff } from "lucide-react"
import { createContext, type ReactNode, useContext, useEffect, useState } from "react"
import { bytes, type DataSection, duration, type Family, get } from "./data"
import { Mono } from "./parts"

export type Status = {
  time: number; interfaces?: { name: string }[]; version?: string; uptime?: number; disk?: { size: number; used: number }
  rules?: { family: Family; ruleset: string; rule: string; packets: number; bytes: number }[]
  leases?: { address: string; name: string; mac: string; pool: string; end?: number }[]
  wireguard?: { interface: string; public_key: string; endpoint: string; handshake: number; received: number; sent: number }[]
  ipsec?: { name: string; up: boolean; tunnels: { name: string; up: boolean }[] }[]
  openvpn?: { interface: string; up: boolean; clients: { name: string; address: string; tunnel: string; since: string; received: string; sent: string }[] }[]
  lists?: { name: string; entries: number; updated?: number }[]
  vrrp?: { group: string; interface: string; state: string; priority: number; since: number }[]
}

/** null: there is none, or an older config is shown, which it doesn't belong to */
export const StatusContext = createContext<Status | null>(null)
export const useStatus = () => useContext(StatusContext)

export function useFetchedStatus(router: string) {
  const [status, setStatus] = useState<Status | null>(null)
  useEffect(() => {
    if (!router) return
    let current = true
    const load = () => get<Status | null>(`/api/routers/${router}/status`).then((s) => { if (current) setStatus(s) }, () => { /* the age shows that it is old */ })
    load()
    const timer = setInterval(() => { if (!document.hidden) load() }, 10_000)
    return () => { current = false; clearInterval(timer) }
  }, [router])
  return status
}

const now = () => Date.now() / 1000
export const ago = (time: number) => now() - time < 60 ? "just now" : `${duration(now() - time)} ago`
export const old = (status: Status) => now() - status.time > 20 * 60

export function Up({ up, children }: { up: boolean; children: ReactNode }) {
  const Icon = up ? CheckCircle2 : AlertTriangle
  return <span className="flex items-center gap-1.5 whitespace-nowrap"><Icon className={`size-4 shrink-0 ${up ? "text-good" : "text-warning"}`} />{children}</span>
}

/** A peer without traffic for a while is normal: WireGuard only shakes hands when there is something to send */
export function Handshake({ peer }: { peer: string }) {
  const found = useStatus()?.wireguard?.find((w) => w.public_key === peer)
  if (!found) return <>–</>
  if (!found.handshake) return <span className="flex items-center gap-1.5 whitespace-nowrap text-muted-foreground"><CircleOff className="size-4 shrink-0" />never connected</span>
  const recent = now() - found.handshake < 180 + 5 * 60
  return <div className="text-xs"><span className="flex items-center gap-1.5 text-sm whitespace-nowrap">{recent ? <CheckCircle2 className="size-4 shrink-0 text-good" /> : <CircleOff className="size-4 shrink-0 text-muted-foreground" />}{ago(found.handshake)}</span>
    <div className="whitespace-nowrap tabular-nums">↓ {bytes(found.received)} ↑ {bytes(found.sent)}</div><Mono className="text-xs text-muted-foreground">{found.endpoint}</Mono></div>
}

/** Column "Now" for one of the tables, null if there is nothing to say */
export function liveCell(table: DataSection, status: Status | null): ((names: string[]) => ReactNode) | null {
  if (table.title === "VRRP" && status?.vrrp) return ([name]) => {
    const found = status.vrrp!.find((v) => v.group === name)
    return found ? <Up up={found.state === "master" || found.state === "backup"}>{found.state}, {duration(now() - found.since)}</Up> : "–"
  }
  if (table.title === "IPsec connections" && status?.ipsec) return ([name]) => {
    const found = status.ipsec!.find((c) => c.name === name.replaceAll("@", "").replace(/[.:]/g, "-"))
    if (!found) return "–"
    const up = found.tunnels.filter((t) => t.up).length
    return <Up up={found.up && up === found.tunnels.length}>{found.up ? `${up} of ${found.tunnels.length} tunnels up` : "not connected"}</Up>
  }
  if (table.title === "OpenVPN" && status?.openvpn) return ([name]) => {
    const found = status.openvpn!.find((o) => o.interface === name)
    if (!found) return "–"
    return found.clients.length ? <div className="space-y-1">{found.clients.map((c, i) => <div key={i} className="text-xs"><b>{c.name}</b> <Mono className="text-xs">{c.address}</Mono><div className="text-muted-foreground">↓ {c.received} ↑ {c.sent}, since {c.since}</div></div>)}</div> : "nobody connected"
  }
  return null
}
