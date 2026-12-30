import { ArrowRightLeft, Boxes, GitCompareArrows, History, Globe, HeartPulse, KeyRound, Laptop, LayoutDashboard, LayoutGrid, ListTree, LogOut, type LucideIcon, Map as MapIcon, Moon, MoreHorizontal, Network, Route, Scale, Server, Settings, ShieldCheck, Signpost, Sun } from "lucide-react"
import { type ReactNode, StrictMode, useEffect, useState } from "react"
import { createRoot } from "react-dom/client"
import { AccessPage } from "./access"
import { embedded, get, type Model, type Router, when } from "./data"
import { DevicesPage } from "./devices"
import { EventsPage } from "./events"
import { HistoryPage } from "./history"
import { cn } from "./lib/utils"
import { MapPage } from "./map"
import { OverviewPage } from "./overview"
import { DhcpPage, DnsPage, NatPage, NetworksPage, RestPage, RoutingPage, RulesPage, VpnPage } from "./pages"
import { ServicesPage } from "./services"
import { SearchBox } from "./search"
import logo from "./logo.svg"
import { StatusContext, useFetchedStatus } from "./status"
import { Tables } from "./tables"
import { RoutersPage, useStats } from "./routers"
import "./style.css"

const PAGES: [string, string, LucideIcon][] = [
  ["overview", "Overview", LayoutDashboard], ["map", "Network map", MapIcon], ["events", "Events", History], ["health", "Service health", HeartPulse], ["devices", "Devices", Laptop], ["access", "Who may reach what", ShieldCheck], ["rules", "Rule sets and groups", ListTree],
  ["networks", "Networks", Network], ["nat", "Address translation", ArrowRightLeft], ["dhcp", "DHCP", Server], ["dns", "DNS and time", Globe],
  ["vpn", "VPN", KeyRound], ["routing", "Routing", Route], ["policies", "Routing policies", Signpost],
  ["availability", "Availability and load", Scale], ["system", "System", Settings], ["services", "Other services", Boxes], ["rest", "Everything else", MoreHorizontal], ["history", "Changes", GitCompareArrows],
]
/** These need the server */
const ONLINE = ["events", "health", "devices", "history"]
const report = embedded()

function usePage() {
  // #devices/192.0.2.10 is the page about one device
  const read = () => { const h = location.hash.slice(1); return PAGES.some((p) => p[0] === h.split("/")[0]) ? h : report ? "access" : "overview" }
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

/** The router is in the address, so that a page of a router can be bookmarked */
const chosen = () => new URLSearchParams(location.search).get("router") ?? ""

function App() {
  const [dark, toggle] = useTheme()
  const [user, setUser] = useState<string | null>(null)
  const button = "rounded-md p-2 text-muted-foreground hover:bg-accent hover:text-foreground"
  const theme = <div className="ml-auto flex">{user && <a href="/logout" title={`Log out ${user}`} aria-label={`Log out ${user}`} className={button}><LogOut className="size-4" /></a>}<button onClick={toggle} aria-label="Switch between light and dark" className={button}>{dark ? <Sun className="size-4" /> : <Moon className="size-4" />}</button></div>
  const [routers, setRouters] = useState<Router[] | null>(null)
  const [live, setLive] = useState(false)
  const [error, setError] = useState("")
  useEffect(() => {
    if (report) return
    const load = () => get<{ routers: Router[]; stats: boolean; user: string | null }>("/api/routers").then((x) => {
      setLive(x.stats)
      setRouters(x.routers)
      setUser(x.user)
    }, (e) => setError(e.message))
    load()
    const timer = setInterval(load, 30_000)
    return () => clearInterval(timer)
  }, [])
  if (report) return <RouterView routers={[]} live={false} theme={theme} />
  if (!routers) return <Message>{error || "Loading"}</Message>
  if (!routers.length) return <Message><h1 className="mb-2 text-lg font-semibold">No config yet</h1>Send one with <code className="font-mono">POST /api/config/&lt;router&gt;</code>; the README shows how.</Message>
  const router = routers.find((r) => r.name === chosen()) ?? (routers.length === 1 ? routers[0] : null)
  return router ? <RouterView router={router} routers={routers} live={live} theme={theme} /> : <RoutersPage routers={routers} live={live} unknown={chosen()} theme={theme} />
}

const Message = ({ children }: { children: ReactNode }) => <main className="mx-auto max-w-lg p-10 text-sm">{children}</main>

/** All pages of one router; a report file has no router, only a model */
function RouterView({ router, routers, live, theme }: { router?: Router; routers: Router[]; live: boolean; theme: ReactNode }) {
  const [page, detail = ""] = usePage().split("/")
  const [model, setModel] = useState<Model | null>(report)
  const [version, setVersion] = useState("")
  const [error, setError] = useState("")
  const name = router?.name ?? "", versions = router?.versions ?? []
  const { stats, error: statsError } = useStats(name, live)
  const status = useFetchedStatus(name)
  const shown = version || versions[0]?.id
  useEffect(() => {
    if (!shown) return
    let current = true
    get<Model>(`/api/routers/${name}/versions/${shown}`).then((m) => current && setModel(m), (e) => current && setError(e.message))
    return () => { current = false }
  }, [name, shown])
  const several = routers.length > 1
  const title = several ? name : model?.host
  useEffect(() => { if (model) document.title = `${title} · vyfocus` }, [model, title])

  if (!model) return <Message>{error || "Loading"}</Message>

  const optional = ["policies", "availability", "system", "services"]
  const pages = PAGES.filter(([id]) => ONLINE.includes(id) ? !report : !optional.includes(id) || model.tables.some((t) => t.page === id))
  const props = { model, stats }
  return (
    <StatusContext.Provider value={version ? null : status}><div className="min-h-screen lg:grid lg:grid-cols-[15.5rem_1fr]">
      <aside className="flex flex-col border-b bg-sidebar lg:sticky lg:top-0 lg:h-screen lg:border-r lg:border-b-0">
        <div className="flex items-center gap-3 px-5 pt-5 pb-4">
          <img src={logo} alt="" className="size-9" />
          <div className="min-w-0"><div className="truncate font-semibold">{title}</div><div className="truncate text-xs text-muted-foreground">{model.domain || "VyOS"}</div></div>
          {theme}
        </div>
        {several && <div className="flex items-center gap-2 px-5 pb-4">
          <select aria-label="Router" value={name} onChange={(e) => location.assign(`?router=${e.target.value}${location.hash}`)} className="h-9 min-w-0 flex-1 rounded-md border bg-card px-2 text-sm">
            {routers.map((r) => <option key={r.name}>{r.name}</option>)}</select>
          <a href="/" title="All routers" aria-label="All routers" className="rounded-md p-2 text-muted-foreground hover:bg-accent hover:text-foreground"><LayoutGrid className="size-4" /></a>
        </div>}
        <SearchBox model={model} pages={PAGES.map(([id, title]) => [id, title])} />
        <nav className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-1 lg:flex-col">
          {pages.map(([id, title, Icon]) => (
            <a key={id} href={`#${id}`} aria-current={page === id ? "page" : undefined}
              className={cn("flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm whitespace-nowrap lg:py-1.5 transition-colors", page === id ? "bg-accent font-medium" : "text-muted-foreground hover:bg-muted hover:text-foreground")}>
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
        {page === "overview" && <OverviewPage model={model} stats={stats} router={name} error={statsError} changed={versions.find((v) => v.id === shown)?.time ?? Infinity} />}
        {page === "events" && name && <EventsPage model={model} router={name} />}
        {page === "health" && name && <ServicesPage router={name} />}
        {page === "devices" && name && <DevicesPage model={model} router={name} address={detail.replaceAll("%3A", ":")} />}
        {page === "map" && <MapPage key={shown} {...props} />}
        {page === "access" && <AccessPage key={shown} model={model} />}
        {page === "rules" && <RulesPage {...props} />}
        {page === "networks" && <NetworksPage {...props} />}
        {page === "nat" && <NatPage {...props} />}
        {page === "dhcp" && <DhcpPage {...props} />}
        {page === "dns" && <DnsPage {...props} />}
        {page === "vpn" && <VpnPage {...props} />}
        {page === "routing" && <RoutingPage {...props} />}
        {optional.includes(page) && <Tables model={model} page={page} empty="The config has nothing for this page." />}
        {page === "rest" && <RestPage {...props} />}
        {page === "history" && versions.length > 0 && <HistoryPage key={versions[0].id} router={router!} routers={routers} />}
      </main>
    </div></StatusContext.Provider>
  )
}

// Set here, since the build puts pictures into the page only when the code imports them
document.head.append(Object.assign(document.createElement("link"), { rel: "icon", href: logo }))

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>)
