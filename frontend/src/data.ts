import { useEffect, useState } from "react"

/** What the backend sends: see vyfocus/model.py, compare.py and stats.py */
export type Item = { text: string; name: string }
export type Side = { not: boolean; items: Item[] }
export type Entry = Side & { group: string }
export type Packets = { source: Side; destination: Side; service: string; conditions: string[]; unclear: string[] }
export type Rule = {
  number: string; action: string; jump: string; description: string; disabled: boolean; log: boolean
  states: string[]; protocol: string; source: Entry[]; destination: Entry[]; ports: Entry[]
  conditions: string[]; unclear: string[]
}
export type RuleSet = {
  name: string; description: string; default: string; default_given: boolean; default_jump: string
  default_log: boolean; used: boolean; rules: Rule[]
}
export type Kind = "all" | "except" | "some" | "none" | "unclear"
export type Cell = {
  from: string; to: string; kind: Kind; ruleset: string; reason: string; reached: Record<string, string[]>
  unclear: string[]; cautions: string[]; denied_with: string[]; allowed: Packets[]; blocked: Packets[]
  replies_blocked: string[]
}
export type Family = "ipv4" | "ipv6"
export type Access = { rulesets: Record<string, RuleSet>; cells: Cell[] }
export type Zone = {
  name: string; interfaces: string[]; local: boolean; real: boolean; internet: boolean; description: string
  default: string; default_log: boolean
}
export type Network = {
  interface: string; type: string; vlan: string; description: string; zone: string; addresses: string[]
  mac: string; vrf: string; disabled: boolean; filtered: boolean; dhcp: string[]; dns: string[]
}
export type Host = { name: string; address: string; mac: string; description: string; disabled: boolean }
export type Dhcp = {
  name: string; version: number; description: string; disabled: boolean; authoritative: boolean
  subnets: {
    subnet: string; ranges: string[]; router: string; dns: string[]; domain: string; lease: string
    hosts: Host[]; disabled: boolean
  }[]
}
export type Nat = {
  direction: "source" | "destination" | "static"; number: string; description: string; disabled: boolean
  exclude: boolean; protocol: string; interface: string; source: Entry[]; source_ports: Entry[]
  destination: Entry[]; ports: Entry[]; conditions: string[]; address: Item | null; port: string
}
export type Hop = Item & { distance: string; disabled: boolean }
/** A list in the config, see vyfocus/tables.py. Without `keys` it is a single item */
export type DataSection = {
  page: string; title: string; path: string; keys: string[]; columns: string[]
  rows: { names: string[]; description: string; disabled: boolean; cells: string[][]; more: string[] }[]
}
export type Model = {
  vyfocus: string; host: string; domain: string; timezone: string; zones: Zone[]
  state_policy: Record<"established" | "related" | "invalid", string>
  access: Record<Family, Access>
  groups: { kind: string; name: string; description: string; members: Item[]; includes: string[]; note: string }[]
  networks: Network[]; dhcp: Dhcp[]; nat: Nat[]
  dns: {
    forwarding: null | {
      listen: Item[]; allow: Item[]; servers: string[]; system: boolean; dhcp: string[]; dnssec: string
      domains: { name: string; servers: Item[] }[]
    }
    dynamic: { name: string; hosts: string[]; service: string; interface: string }[]
    hosts: { name: string; addresses: string[]; aliases: string[] }[]
    router: string[]
  }
  ntp: { servers: { name: string; options: string[] }[]; allow: Item[]; listen: string[] }
  wireguard: {
    name: string; description: string; addresses: string[]; port: string
    peers: {
      name: string; description: string; allowed: string[]; endpoint: string; keepalive: string
      public_key: string; preshared_key: boolean; disabled: boolean
    }[]
  }[]
  routing: {
    static: { network: string; description: string; via: Hop[] }[]
    bgp: null | {
      as: string; router_id: string
      neighbors: {
        address: string; as: string; description: string; peer_group: string; disabled: boolean; families: string[]
      }[]
    }
  }
  tables: DataSection[]; lines: string[]; unused_groups: string[]
  lost_forwards: { number: string; target: string; decided_by: string }[]
  rest: { section: string; lines: string[] }[]
}
export type Change = { from: string[]; to: string; family: Family; text: string }
export type Comparison = {
  allows: Change[]; blocks: Change[]; replies: Change[]; unclear: Change[]; zones: string[]
  settings: { section: string; removed: string[]; added: string[] }[]
  access_changed: boolean; changed: boolean
}
export type Version = { id: string; time: number }
export type Router = { name: string; versions: Version[] }
type Values = Record<string, number | null>
export type Stats = {
  uptime: number | null; cpu: number | null; cores: number | null; load: number | null
  memory_used: number | null; memory_total: number | null; connections: number | null; connections_max: number | null
  rx: Values; tx: Values; link: Values; errors: Values; bgp_up: Values; bgp_prefixes: Values; bgp_uptime: Values
}
export type Traffic = { times: number[]; interfaces: Record<string, { rx?: (number | null)[]; tx?: (number | null)[] }> }

export async function get<T>(path: string): Promise<T> {
  const answer = await fetch(path)
  if (answer.status === 401) location.reload()  // the login has run out: the page leads to a new one
  if (!answer.ok) {
    const detail = await answer.json().then((x) => x.detail, () => "")
    throw new Error(detail || `The server answers ${answer.status}`)
  }
  return answer.json()
}

export type Live = {
  times: number[]; interfaces: Record<string, { rx: (number | null)[]; tx: (number | null)[] }>
  cpu: number | null; memory: { total: number; available: number } | null
  rules: { family: Family; ruleset: string; rule: string; action: string; packets: number }[]
}

/** Asks again every 10 seconds, as often as the exporter sends. An empty path asks nothing */
export function useFetched<T>(path: string, seconds = 10) {
  const [data, setData] = useState<T | undefined>(undefined)
  const [error, setError] = useState("")
  useEffect(() => {
    if (!path) return
    let current = true
    const load = () => get<T>(path).then((x) => { if (current) { setData(x); setError("") } }, (e) => { if (current) setError(e.message) })
    load()
    const timer = setInterval(() => { if (!document.hidden) load() }, seconds * 1000)
    return () => { current = false; clearInterval(timer) }
  }, [path, seconds])
  return { data, error }
}

/** Without zones in the config, `zones` has groups of interfaces and the router */
export const zoned = (model: Model) => model.zones.some((z) => z.real)

/** A report file has its data inside; the web page asks the server */
export function embedded(): Model | null {
  const element = document.getElementById("data")
  return element ? JSON.parse(element.textContent!) : null
}

// --- IPv4 addresses ---

export const number = (text: string) => {
  const parts = text.split(".").map(Number)
  return parts.length === 4 && parts.every((p) => Number.isInteger(p) && p >= 0 && p < 256) ? parts.reduce((n, p) => n * 256 + p, 0) : null
}

/** Do the first bits agree? */
export const same = (a: number, b: number, bits: number) => Math.floor(a / 2 ** (32 - bits)) === Math.floor(b / 2 ** (32 - bits))

/** Is an IPv4 address in a network such as 192.0.2.0/24? */
export function inside(address: string, network: string) {
  const [start, bits] = network.split("/")
  const a = number(address), b = number(start)
  return a !== null && b !== null && !!bits && same(a, b, Number(bits))
}

// --- numbers as text ---

export function bits(value: number | null | undefined) {
  if (value == null) return "–"
  const units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]
  let i = 0
  while (value >= 1000 && i < units.length - 1) (value /= 1000), i++
  return `${value < 10 && value % 1 ? value.toFixed(1) : Math.round(value)} ${units[i]}`
}

export function bytes(value: number | null) {
  if (value == null) return "–"
  return value >= 2 ** 30 ? `${(value / 2 ** 30).toFixed(1)} GiB` : `${Math.round(value / 2 ** 20)} MiB`
}

export function duration(seconds: number | null | undefined) {
  if (seconds == null) return "–"
  const days = Math.floor(seconds / 86400), hours = Math.floor((seconds % 86400) / 3600)
  if (days) return `${days} d ${hours} h`
  const minutes = Math.floor((seconds % 3600) / 60)
  return hours ? `${hours} h ${minutes} min` : `${minutes} min`
}

export const when = (time: number) =>
  new Date(time * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
