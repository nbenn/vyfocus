/** Search in the whole config. Results are lines as in `show configuration commands`, with the page that shows them */
import * as Dialog from "@radix-ui/react-dialog"
import { Search } from "lucide-react"
import { useEffect, useMemo, useState } from "react"
import type { Model } from "./data"

const PLACES: [string, string][] = [
  ["firewall group", "rules"], ["firewall zone", "access"], ["firewall ipv4", "rules"], ["firewall ipv6", "rules"], ["nat", "nat"],
  ["service dhcp-server", "dhcp"], ["service dhcpv6-server", "dhcp"], ["service dns", "dns"], ["service ntp", "dns"],
  ["system static-host-mapping", "dns"], ["system name-server", "dns"], ["system time-zone", "dns"],
  ["interfaces wireguard", "vpn"], ["interfaces", "networks"], ["protocols static", "routing"], ["protocols bgp", "routing"],
]
const MOST = 100

const number = (text: string) => {
  const parts = text.split(".").map(Number)
  return parts.length === 4 && parts.every((p) => Number.isInteger(p) && p >= 0 && p < 256) ? parts.reduce((n, p) => n * 256 + p, 0) : null
}

/** Does a network or range in the line contain this IPv4 address? */
function contains(line: string, address: number) {
  for (const m of line.matchAll(/(\d+\.\d+\.\d+\.\d+)(?:\/(\d+)|-(\d+\.\d+\.\d+\.\d+))/g)) {
    const first = number(m[1])
    if (first === null) continue
    if (m[3]) { const last = number(m[3]); if (last !== null && first <= address && address <= last) return true; continue }
    const size = 2 ** (32 - Number(m[2]))
    if (size < 2 ** 32 && Math.floor(first / size) === Math.floor(address / size)) return true
  }
  return false
}

function find(model: Model, text: string) {
  const words = text.toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return []
  const address = words.length === 1 && /^\d+\.\d+\.\d+\.\d+$/.test(words[0]) ? number(words[0]) : null
  const direct = model.lines.filter((l) => words.every((w) => l.toLowerCase().includes(w)))
  const around = address === null ? [] : model.lines.filter((l) => !direct.includes(l) && contains(l, address))
  return [...direct.map((line) => ({ line, around: false })), ...around.map((line) => ({ line, around: true }))]
}

export function SearchBox({ model, pages }: { model: Model; pages: [string, string][] }) {
  const [open, setOpen] = useState(false)
  const [text, setText] = useState("")
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if (e.key === "k" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); setOpen(true) } }
    addEventListener("keydown", key)
    return () => removeEventListener("keydown", key)
  }, [])
  const results = useMemo(() => find(model, text), [model, text])
  const places = useMemo(() => [...model.tables.map((t) => [t.path.split(" *")[0], t.page] as [string, string]), ...PLACES].sort((a, b) => b[0].length - a[0].length), [model])
  const rest = useMemo(() => new Set(model.rest.flatMap((s) => s.lines)), [model])
  const page = (line: string) => rest.has(line) ? "rest" : places.find(([p]) => line === p || line.startsWith(p + " "))?.[1] ?? "rest"
  const title = (id: string) => pages.find((p) => p[0] === id)?.[1] ?? id
  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger className="mx-3 mb-3 flex h-9 items-center gap-2 rounded-md border bg-card px-3 text-sm text-muted-foreground hover:text-foreground"><Search className="size-4" />Search the config</Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/50" />
        <Dialog.Content aria-describedby={undefined} className="fixed top-[8vh] left-1/2 z-50 flex max-h-[80vh] w-[min(52rem,94vw)] -translate-x-1/2 flex-col rounded-xl border bg-card shadow-xl">
          <Dialog.Title className="sr-only">Search the config</Dialog.Title>
          <input autoFocus value={text} onChange={(e) => setText(e.target.value)} aria-label="Search the config" placeholder="Name, address, port, setting ..." className="h-12 shrink-0 border-b bg-transparent px-4 text-sm outline-none" />
          <div className="overflow-y-auto p-2" aria-live="polite">
            {!text.trim() ? <p className="p-2 text-sm text-muted-foreground">An IPv4 address also finds the networks and ranges it is in.</p> : !results.length ? <p className="p-2 text-sm text-muted-foreground">Nothing found.</p> :
              results.slice(0, MOST).map(({ line, around }) => (
                <a key={line} href={`#${page(line)}`} onClick={() => setOpen(false)} className="flex items-baseline justify-between gap-4 rounded-md px-2 py-1.5 hover:bg-accent focus-visible:bg-accent">
                  <span className="font-mono text-xs break-all">{line}</span>
                  <span className="shrink-0 text-xs text-muted-foreground">{around && "contains it · "}{title(page(line))}</span></a>))}
            {results.length > MOST && <p className="p-2 text-sm text-muted-foreground">and {results.length - MOST} more</p>}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
