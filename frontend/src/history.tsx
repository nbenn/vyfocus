/** Two versions side by side: first the effect, then the changed lines */
import { CheckCircle2, CircleHelp, GitCompareArrows, MinusCircle, PlusCircle, Unplug } from "lucide-react"
import { type ReactNode, useEffect, useState } from "react"
import { type Change, type Comparison, get, type Router, when } from "./data"
import { cn } from "./lib/utils"
import { Nothing, Section } from "./parts"
import { Badge } from "./ui/badge"

/** Versions are called <router>/<version> here, because two routers can be compared too */
export function HistoryPage({ router, routers }: { router: Router; routers: Router[] }) {
  const { name, versions } = router
  const [pair, setPair] = useState<[string, string]>([versions[1] ? `${name}/${versions[1].id}` : "", `${name}/${versions[0].id}`])
  const [result, setResult] = useState<Comparison | null>(null)
  const [error, setError] = useState("")
  useEffect(() => {
    if (!pair[0]) return
    let current = true
    get<Comparison>(`/api/compare?old=${pair[0]}&new=${pair[1]}`).then((x) => current && (setResult(x), setError("")), (e) => current && setError(e.message))
    return () => { current = false }
  }, [pair])
  const several = routers.length > 1
  if (versions.length < 2 && !several) return <Section title="Changes" icon={<GitCompareArrows />}><Nothing>There is only one version so far. Once the config changes, this page shows what the change does.</Nothing></Section>
  const options = (r: Router) => r.versions.map((v, n) => (
    <option key={v.id} value={`${r.name}/${v.id}`}>{several && `${r.name}, `}{when(v.time)}{n === 0 && " (current)"}</option>))
  const pick = (i: 0 | 1, label: string) => (
    <label className="flex items-center gap-2 text-sm text-muted-foreground">{label}
      <select value={pair[i]} onChange={(e) => setPair(i ? [pair[0], e.target.value] : [e.target.value, pair[1]])} className="h-9 rounded-lg border bg-card px-2 text-foreground">
        {!pair[i] && <option value="">choose a config</option>}
        {several ? routers.map((r) => <optgroup key={r.name} label={r.name}>{options(r)}</optgroup>) : options(router)}
      </select></label>
  )
  const [from, to] = pair.map((x) => x.split("/")[0])
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-4">{pick(0, "From")}{pick(1, "to")}</div>
      {!pair[0] && <Nothing>There is only one version of {name} so far. Choose a config of another router to compare the two.</Nothing>}
      {error && <Nothing>{error}</Nothing>}
      {result && <Differences result={result} routers={from !== to ? [from, to] : null} />}
    </div>
  )
}

function Differences({ result, routers }: { result: Comparison; routers: [string, string] | null }) {
  const list = (entries: Change[], icon: ReactNode, title: string) => entries.length > 0 && (
    <div><h3 className="mb-2 flex items-center gap-2 font-semibold [&_svg]:size-4">{icon}{title}</h3>
      <ul className="divide-y rounded-lg border">{entries.map((e, i) => (
        <li key={i} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 p-3 text-sm"><b>{e.from.join(", ")} → {e.to}</b>{e.family === "ipv6" && <Badge variant="outline">IPv6</Badge>}<span>{e.text}</span></li>))}</ul></div>
  )
  return <>
    <Section title="Who may reach what" icon={<GitCompareArrows />}>
      {!result.access_changed ? <p className="flex items-center gap-2 text-sm"><CheckCircle2 className="size-4 text-good" />{routers ? "No difference." : "No change."}</p> : <div className="space-y-6">
        {list(result.allows, <PlusCircle className="text-good" />, routers ? `Only allowed on ${routers[1]}` : "Newly allowed")}
        {list(result.blocks, <MinusCircle className="text-critical" />, routers ? `Only allowed on ${routers[0]}` : "No longer allowed")}
        {list(result.replies, <Unplug className="text-critical" />, routers ? `Broken on ${routers[1]}` : "Broken")}
        {list(result.unclear, <CircleHelp className="text-warning" />, "Unclear")}
        {result.zones.length > 0 && <div><h3 className="mb-2 font-semibold">Zones{routers && `, from ${routers[0]} to ${routers[1]}`}</h3><ul className="list-disc pl-5 text-sm">{result.zones.map((z) => <li key={z}>{z}</li>)}</ul></div>}
      </div>}
    </Section>
    <Section title={routers ? "Different settings" : "Changed settings"} icon={<GitCompareArrows />}>
      {!result.settings.length ? <Nothing>The settings are the same.</Nothing> : <div className="space-y-4">{result.settings.map((s) => (
        <div key={s.section}><h3 className="mb-1.5 font-semibold">{s.section}</h3>
          <pre className="overflow-x-auto rounded-lg border p-3 font-mono text-xs leading-relaxed">{[...s.removed.map((l) => ["- ", l]), ...s.added.map((l) => ["+ ", l])].map(([sign, l]) => (
            <div key={sign + l} className={cn(sign === "+ " ? "text-good" : "text-critical")}>{sign}{l}</div>))}</pre></div>))}</div>}
    </Section>
  </>
}
