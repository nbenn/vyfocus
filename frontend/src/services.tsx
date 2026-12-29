/** Is every service in the config working? See vyfocus/services.py */
import { AlertTriangle, CheckCircle2, CircleHelp, HeartPulse } from "lucide-react"
import { useState } from "react"
import { duration, useFetched } from "./data"
import { cn } from "./lib/utils"
import { Nothing, Section } from "./parts"
import { ago, old, useStatus } from "./status"

export type Service = { name: string; page: string; state: "ok" | "problem" | "unknown"; facts: string[]; problems: string[]; since: number }

const STATES = {
  ok: { Icon: CheckCircle2, style: "text-good", word: "working" }, problem: { Icon: AlertTriangle, style: "text-warning", word: "problem" },
  unknown: { Icon: CircleHelp, style: "text-muted-foreground", word: "not reported" },
}

export const useServices = (router: string) => useFetched<Service[]>(router && `/api/routers/${router}/services`)

export function ServicesPage({ router }: { router: string }) {
  const { data, error } = useServices(router)
  const status = useStatus()
  if (!data) return <Nothing>{error || "Loading"}</Nothing>
  const count = (state: Service["state"]) => data.filter((s) => s.state === state).length
  return (
    <div className="space-y-4">
      <div><h1 className="text-xl font-semibold">Service health</h1>
        <p className="text-sm text-muted-foreground">{!status ? "The router has not sent its status, so this only lists what the config has. The README shows how to send it."
          : <>{[count("ok") && `${count("ok")} working`, count("problem") && `${count("problem")} with a problem`, count("unknown") && `${count("unknown")} not reported`].filter(Boolean).join(", ")}. Reported {ago(status.time)}{old(status) && <span className="text-warning"> – the router has stopped sending this</span>}.</>}</p></div>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">{data.map((s) => <ServiceCard key={s.name} service={s} />)}</div>
    </div>
  )
}

function ServiceCard({ service: s }: { service: Service }) {
  const [all, setAll] = useState(false)
  const { Icon, style, word } = STATES[s.state]
  const facts = all ? s.facts : s.facts.slice(0, 4)
  return (
    <div className={cn("rounded-xl border bg-card p-4 text-sm shadow-sm", s.state === "problem" ? "border-warning/50" : "border-border/60")}>
      <div className="flex items-center justify-between gap-2">
        <h2 className="font-semibold"><a href={`#${s.page}`} className="hover:text-primary">{s.name}</a></h2>
        <span className={cn("flex items-center gap-1.5 text-xs font-medium whitespace-nowrap", style)}><Icon className="size-4" />{word}</span>
      </div>
      {s.problems.length > 0 && <ul className="mt-2 space-y-0.5 font-medium">{s.problems.map((p) => <li key={p} className="break-words">{p}</li>)}</ul>}
      {facts.length > 0 && <ul className="mt-2 space-y-0.5 text-muted-foreground">{facts.map((f) => <li key={f} className="break-words">{f}</li>)}</ul>}
      {s.facts.length > facts.length && <button onClick={() => setAll(true)} className="text-primary hover:underline">and {s.facts.length - facts.length} more</button>}
      {s.since > 0 && s.state !== "problem" && <p className="mt-2 text-xs text-muted-foreground">running for {duration(Date.now() / 1000 - s.since)}</p>}
    </div>
  )
}

/** For the overview: only what is wrong */
export function ServiceProblems({ router }: { router: string }) {
  const bad = useServices(router).data?.filter((s) => s.state === "problem")
  if (!bad?.length) return null
  return (
    <Section title="Services with a problem" icon={<HeartPulse />} action={<a href="#health" className="text-sm text-primary hover:underline">All services</a>}>
      <ul className="divide-y">{bad.map((s) => <li key={s.name} className="flex items-start gap-3 py-2 text-sm"><AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" aria-label="problem" /><span className="min-w-0 break-words"><b className="font-medium">{s.name}</b>: {s.problems.join(", ")}</span></li>)}</ul>
    </Section>
  )
}
