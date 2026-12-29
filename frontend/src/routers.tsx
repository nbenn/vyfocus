/** Start page with several routers: a card for each */
import { AlertTriangle, CheckCircle2, CircleHelp, Focus, Route } from "lucide-react"
import { type ReactNode, useEffect, useState } from "react"
import { duration, get, type Router, type Stats, when } from "./data"
import { cn } from "./lib/utils"
import { Nothing } from "./parts"

/** Live numbers of a router, asked for again and again */
export function useStats(router: string, live: boolean) {
  const [stats, setStats] = useState<Stats | null>(null)
  const [error, setError] = useState("")
  useEffect(() => {
    if (!live) return
    let current = true
    const load = () => get<Stats>(`/api/routers/${router}/stats`).then(
      (s) => { if (current) { setStats(s); setError("") } }, (e) => { if (current) { setStats(null); setError(e.message) } })
    load()
    const timer = setInterval(load, 15_000)
    return () => { current = false; clearInterval(timer) }
  }, [router, live])
  return { stats, error }
}

export function RoutersPage({ routers, live, unknown, theme }: { routers: Router[]; live: boolean; unknown: string; theme: ReactNode }) {
  useEffect(() => { document.title = "vyfocus" }, [])
  return (
    <main className="mx-auto w-full max-w-7xl space-y-6 p-4 sm:p-6 lg:p-8">
      <div className="flex items-center gap-3">
        <span className="grid size-9 place-items-center rounded-lg bg-primary text-primary-foreground"><Focus className="size-5" /></span>
        <h1 className="text-xl font-semibold">Routers</h1>{theme}
      </div>
      {unknown && <Nothing>There is no router called {unknown}.</Nothing>}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">{routers.map((r) => <RouterCard key={r.name} router={r} live={live} />)}</div>
    </main>
  )
}

function RouterCard({ router, live }: { router: Router; live: boolean }) {
  const { stats, error } = useStats(router.name, live)
  const peers = Object.values(stats?.bgp_up ?? {})
  const up = peers.filter((x) => x === 1).length
  const memory = stats?.memory_used != null && stats.memory_total ? (100 * stats.memory_used) / stats.memory_total : null
  return (
    <a href={`?router=${router.name}#overview`} className="block space-y-4 rounded-xl border border-border/50 bg-card p-5 shadow-sm transition-shadow hover:shadow-md">
      <div className="flex items-center justify-between gap-3">
        <h2 className="min-w-0 text-lg font-semibold break-words">{router.name}</h2>
        {live && (stats?.uptime != null ? <State icon={<CheckCircle2 className="text-good" />}>running for {duration(stats.uptime)}</State>
          : stats ? <State icon={<CircleHelp className="text-warning" />}>no live numbers</State>
          : error && <State icon={<AlertTriangle className="text-warning" />}>no live numbers</State>)}
      </div>
      {error && <Nothing>{error}</Nothing>}
      {stats?.uptime != null && <>
        <div className="grid grid-cols-2 gap-4">
          <Share label="Processor" value={stats.cpu} />
          <Share label="Memory" value={memory} />
        </div>
        {peers.length > 0 && <State icon={up < peers.length ? <AlertTriangle className="text-warning" /> : <Route className="text-primary" />}>{up} of {peers.length} BGP neighbours connected</State>}
      </>}
      <p className="text-xs text-muted-foreground">Config from {when(router.versions[0].time)}{router.versions.length > 1 && `, ${router.versions.length} versions`}</p>
    </a>
  )
}

const State = ({ icon, children }: { icon: ReactNode; children: ReactNode }) => (
  <span className="flex items-center gap-1.5 text-sm text-muted-foreground [&_svg]:size-4 [&_svg]:shrink-0">{icon}<span>{children}</span></span>
)

function Share({ label, value }: { label: string; value: number | null }) {
  return (
    <div><div className="flex justify-between text-sm"><span className="text-muted-foreground">{label}</span><b className="tabular-nums">{value == null ? "–" : `${Math.round(value)} %`}</b></div>
      <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted">{value != null && <div className={cn("h-full rounded-full", value > 90 ? "bg-critical" : "bg-primary")} style={{ width: `${Math.min(100, Math.max(1, value))}%` }} />}</div></div>
  )
}
