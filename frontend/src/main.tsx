import { ArrowRightLeft, Focus, GitCompareArrows, Globe, KeyRound, LayoutDashboard, ListTree, type LucideIcon, Moon, MoreHorizontal, Network, Route, Server, ShieldCheck, Sun } from "lucide-react"
import { StrictMode, useEffect, useState } from "react"
import { createRoot } from "react-dom/client"
import { AccessPage } from "./access"
import { embedded, get, type Model, type Stats, type Version, when } from "./data"
import { HistoryPage } from "./history"
import { cn } from "./lib/utils"
import { OverviewPage } from "./overview"
import { DhcpPage, DnsPage, NatPage, NetworksPage, RestPage, RoutingPage, RulesPage, VpnPage } from "./pages"
import "./style.css"

const PAGES: [string, string, LucideIcon][] = [
  ["overview", "Overview", LayoutDashboard], ["access", "Who may reach what", ShieldCheck], ["rules", "Rule sets and groups", ListTree],
  ["networks", "Networks", Network], ["nat", "Address translation", ArrowRightLeft], ["dhcp", "DHCP", Server], ["dns", "DNS and time", Globe],
  ["vpn", "WireGuard", KeyRound], ["routing", "Routing", Route], ["rest", "Everything else", MoreHorizontal], ["history", "Changes", GitCompareArrows],
]
const report = embedded()

function usePage() {
  const read = () => { const h = location.hash.slice(1); return PAGES.some((p) => p[0] === h) ? h : report ? "access" : "overview" }
  const [page, setPage] = useState(read)
  useEffect(() => {
    const change = () => { setPage(read()); scrollTo(0, 0) }
    addEventListener("hashchange", change)
    return () => removeEventListener("hashchange", change)
  }, [])
  return page
}

function useTheme() {
  const saved = () => { try { return localStorage.getItem("theme") } catch { return null } }
  const [dark, setDark] = useState(() => (saved() ?? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")) === "dark")
  useEffect(() => { document.documentElement.classList.toggle("dark", dark) }, [dark])
  return [dark, () => { setDark(!dark); try { localStorage.setItem("theme", dark ? "light" : "dark") } catch { /* a file opened from disk may have no storage */ } }] as const
}

function App() {
  const page = usePage()
  const [dark, toggle] = useTheme()
  const [model, setModel] = useState<Model | null>(report)
  const [versions, setVersions] = useState<Version[]>([])
  const [version, setVersion] = useState("")
  const [live, setLive] = useState(false)
  const [stats, setStats] = useState<Stats | null>(null)
  const [statsError, setStatsError] = useState("")
  const [error, setError] = useState("")

  useEffect(() => {
    if (report) return
    const load = () => get<{ versions: Version[]; stats: boolean }>("/api/versions").then((x) => {
      setLive(x.stats)
      setVersions((old) => (old[0]?.id === x.versions[0]?.id ? old : x.versions))
      setError(x.versions.length ? "" : "empty")
    }, (e) => setError(e.message))
    load()
    const timer = setInterval(load, 30_000)
    return () => clearInterval(timer)
  }, [])
  const shown = version || versions[0]?.id
  useEffect(() => {
    if (!shown) return
    let current = true
    get<Model>(`/api/versions/${shown}`).then((m) => current && setModel(m), (e) => current && setError(e.message))
    return () => { current = false }
  }, [shown])
  useEffect(() => {
    if (!live) return
    const load = () => get<Stats>("/api/stats").then((s) => { setStats(s); setStatsError("") }, (e) => { setStats(null); setStatsError(e.message) })
    load()
    const timer = setInterval(load, 15_000)
    return () => clearInterval(timer)
  }, [live])
  useEffect(() => { if (model) document.title = `${model.host} · vyfocus` }, [model])

  if (!model) return <main className="mx-auto max-w-lg p-10 text-sm">{error === "empty" ? <>
    <h1 className="mb-2 text-lg font-semibold">No config yet</h1>Send one with <code className="font-mono">POST /api/config</code>; the README shows how.</> : error || "Loading"}</main>

  const pages = PAGES.filter((p) => p[0] !== "history" || !report)
  const props = { model, stats }
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[15.5rem_1fr]">
      <aside className="flex flex-col border-b bg-sidebar lg:sticky lg:top-0 lg:h-screen lg:border-r lg:border-b-0">
        <div className="flex items-center gap-3 px-5 pt-5 pb-4">
          <span className="grid size-9 place-items-center rounded-lg bg-primary text-primary-foreground"><Focus className="size-5" /></span>
          <div className="min-w-0"><div className="truncate font-semibold">{model.host}</div><div className="truncate text-xs text-muted-foreground">{model.domain || "VyOS"}</div></div>
          <button onClick={toggle} aria-label="Switch between light and dark" className="ml-auto rounded-md p-2 text-muted-foreground hover:bg-accent hover:text-foreground">{dark ? <Sun className="size-4" /> : <Moon className="size-4" />}</button>
        </div>
        <nav className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-1 lg:flex-col">
          {pages.map(([id, title, Icon]) => (
            <a key={id} href={`#${id}`} aria-current={page === id ? "page" : undefined}
              className={cn("flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm whitespace-nowrap transition-colors", page === id ? "bg-accent font-medium" : "text-muted-foreground hover:bg-muted hover:text-foreground")}>
              <Icon className={cn("size-4 shrink-0", page === id && "text-primary")} />{title}</a>))}
        </nav>
        <div className="hidden space-y-2 border-t p-4 text-xs text-muted-foreground lg:block">
          {versions.length > 0 && <label className="block space-y-1"><span>Config from</span>
            <select value={shown} onChange={(e) => setVersion(e.target.value === versions[0].id ? "" : e.target.value)} className="h-8 w-full rounded-md border bg-card px-2 text-foreground">
              {versions.map((v, i) => <option key={v.id} value={v.id}>{when(v.time)}{i === 0 && " (current)"}</option>)}</select></label>}
          <div>vyfocus {model.vyfocus} · read-only</div>
        </div>
      </aside>
      <main className="mx-auto w-full max-w-7xl min-w-0 space-y-6 p-4 sm:p-6 lg:p-8">
        {version && <p className="rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm">This is an older config. <button className="font-medium underline" onClick={() => setVersion("")}>Show the current one</button></p>}
        {page === "overview" && <OverviewPage model={model} stats={stats} live={live} error={statsError} />}
        {page === "access" && <AccessPage key={shown} model={model} />}
        {page === "rules" && <RulesPage {...props} />}
        {page === "networks" && <NetworksPage {...props} />}
        {page === "nat" && <NatPage {...props} />}
        {page === "dhcp" && <DhcpPage {...props} />}
        {page === "dns" && <DnsPage {...props} />}
        {page === "vpn" && <VpnPage {...props} />}
        {page === "routing" && <RoutingPage {...props} />}
        {page === "rest" && <RestPage {...props} />}
        {page === "history" && versions.length > 0 && <HistoryPage key={versions[0].id} versions={versions} />}
      </main>
    </div>
  )
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>)
