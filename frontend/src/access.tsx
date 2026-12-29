/** Who may reach what: the table of zones, and the rules behind each cell */
import { useStatus } from "./status"
import { AlertTriangle, ArrowRight, Check, CircleHelp, CornerDownRight, ShieldCheck } from "lucide-react"
import { useState } from "react"
import { type Access as AccessData, type Cell, type Family, type Kind, type Model, type Rule, type RuleSet, type Zone, zoned } from "./data"
import { cn } from "./lib/utils"
import { Choice, Entries, PacketLine, Section } from "./parts"
import { Badge } from "./ui/badge"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "./ui/sheet"

export const KINDS: Record<Kind, { word: string; text: string; style: string }> = {
  all: { word: "all", text: "Everything is allowed", style: "bg-good/15 text-good border-good/30" },
  except: { word: "all but", text: "Everything is allowed except what is listed", style: "bg-good/8 text-good border-good/30 border-dashed" },
  some: { word: "some", text: "Only what is listed is allowed", style: "bg-some/12 text-some border-some/30" },
  none: { word: "", text: "Nothing is allowed", style: "border-transparent text-muted-foreground/50 bg-muted/40" },
  unclear: { word: "unclear", text: "The config has something here that vyfocus does not interpret", style: "bg-warning/15 text-warning border-warning/40" },
}

export function zoneTitle(zone: Zone | undefined, name: string) {
  if (!zone) return name
  if (zone.local) return zone.real ? `${zone.name} (router)` : "router"
  return zone.name === "(no zone)" ? "no zone" : zone.name
}

export function AccessPage({ model }: { model: Model }) {
  const [family, setFamily] = useState<Family>("ipv4")
  const [open, setOpen] = useState<Cell | null>(null)
  const [hover, setHover] = useState<[string, string]>(["", ""])
  const data = model.access[family]
  const cells = new Map(data.cells.map((c) => [`${c.from} ${c.to}`, c]))
  const title = (name: string) => zoneTitle(model.zones.find((z) => z.name === name), name)
  const under = (z: Zone) => !z.real && z.description && <div className="max-w-40 truncate text-xs font-normal text-muted-foreground">{z.description}</div>
  return (
    <Section title="Who may reach what" icon={<ShieldCheck />}
      text={`Rows open the connection, columns receive it. Click a cell for the rules behind it.${zoned(model) ? "" : " This config has no zones, so the table is by interface; interfaces that all rules treat alike are together."}`}
      action={<Choice label="Address family" value={family} onChange={setFamily} options={[["ipv4", "IPv4"], ["ipv6", "IPv6"]]} />}>
      <div className="overflow-x-auto pb-2">
        <table className="w-full border-separate border-spacing-1 text-sm" onMouseLeave={() => setHover(["", ""])}>
          <thead>
            <tr>
              <th className="px-2 text-left text-xs font-normal text-muted-foreground">from \ to</th>
              {model.zones.map((z) => (
                <th key={z.name} scope="col" title={z.interfaces.join(", ")}
                  className={cn("rounded-md px-2 py-1.5 font-medium whitespace-nowrap", hover[1] === z.name && "bg-accent")}>{title(z.name)}{under(z)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {model.zones.map((a) => (
              <tr key={a.name}>
                <th scope="row" title={a.interfaces.join(", ")}
                  className={cn("sticky left-0 z-10 rounded-md bg-card px-2 py-1.5 text-left font-medium whitespace-nowrap", hover[0] === a.name && "bg-accent")}>{title(a.name)}{under(a)}</th>
                {model.zones.map((b) => {
                  const cell = cells.get(`${a.name} ${b.name}`)!
                  const kind = KINDS[cell.kind]
                  const warn = cell.cautions.length > 0 || cell.replies_blocked.length > 0
                  return (
                    <td key={b.name} className="p-0">
                      <button onClick={() => setOpen(cell)} onMouseEnter={() => setHover([a.name, b.name])} onFocus={() => setHover([a.name, b.name])}
                        aria-label={`${title(a.name)} to ${title(b.name)}: ${kind.text}${warn ? ", with a caution" : ""}`}
                        className={cn("flex h-10 w-full min-w-16 items-center justify-center gap-1 rounded-md border text-xs font-semibold whitespace-nowrap transition-all hover:ring-2 hover:ring-ring focus-visible:ring-2 focus-visible:ring-ring",
                          kind.style, a.name === b.name && "opacity-60")}>
                        {cell.kind === "all" && <Check className="size-3.5" />}
                        {cell.kind === "unclear" && <CircleHelp className="size-3.5" />}
                        {kind.word || "·"}
                        {warn && <AlertTriangle className="size-3.5 text-warning" />}
                      </button>
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Legend model={model} cells={data.cells} />
      <CellSheet cell={open} model={model} family={family} close={() => setOpen(null)} />
    </Section>
  )
}

/** The rules behind a cell, from the side */
export function CellSheet({ cell, model, family, close }: { cell: Cell | null; model: Model; family: Family; close: () => void }) {
  const title = (name: string) => zoneTitle(model.zones.find((z) => z.name === name), name)
  return (
    <Sheet open={!!cell} onOpenChange={(x) => !x && close()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-3xl">
        {cell && <Detail cell={cell} data={model.access[family]} model={model} title={title} family={family} />}
      </SheetContent>
    </Sheet>
  )
}

function Legend({ model, cells }: { model: Model; cells: Cell[] }) {
  const used = (Object.keys(KINDS) as Kind[]).filter((k) => cells.some((c) => c.kind === k))
  const replies = model.state_policy.established === "accept"
  return (
    <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-muted-foreground">
      {used.map((k) => (
        <span key={k} className="flex items-center gap-1.5">
          <span className={cn("inline-block rounded border px-1.5 py-0.5 font-semibold", KINDS[k].style)}>{KINDS[k].word || "·"}</span>
          {KINDS[k].text.toLowerCase()}
        </span>
      ))}
      <span>{replies ? "Replies are always allowed (state-policy)." : "There is no general rule that allows replies. Cells whose replies get lost have a warning sign."}</span>
    </div>
  )
}

function Detail({ cell, data, model, title, family }: { cell: Cell; data: AccessData; model: Model; title: (n: string) => string; family: Family }) {
  const base = ["forward filter", "input filter", "output filter"].filter((n) => n in cell.reached)
  const sets = order([...base, ...(cell.ruleset ? [cell.ruleset] : [])], data.rulesets)
  const source = model.zones.find((z) => z.name === cell.from)!, target = model.zones.find((z) => z.name === cell.to)!
  return (
    <div className="space-y-6">
      <SheetHeader>
        <SheetTitle className="flex flex-wrap items-center gap-2 pr-8 text-xl">
          {title(cell.from)} <ArrowRight className="size-5 text-muted-foreground" /> {title(cell.to)}
          <span className={cn("rounded-md border px-2 py-0.5 text-xs", KINDS[cell.kind].style)}>{KINDS[cell.kind].word || "nothing"}</span>
          <Badge variant="outline">{family === "ipv4" ? "IPv4" : "IPv6"}</Badge>
        </SheetTitle>
        <SheetDescription>
          {source.interfaces.join(", ") || "router"} to {target.interfaces.join(", ") || "router"}. Decided by: {cell.reason}{cell.ruleset && <>, rule set <span className="font-mono">{cell.ruleset}</span></>}.
        </SheetDescription>
      </SheetHeader>
      {(cell.unclear.length > 0 || cell.cautions.length > 0 || cell.replies_blocked.length > 0) && (
        <div className="space-y-1 rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm">
          {cell.unclear.map((x) => <p key={x}><b>Not interpreted:</b> {x}. The result may be different.</p>)}
          {cell.cautions.map((x) => <p key={x}><b>Caution:</b> {x}.</p>)}
          {cell.replies_blocked.length > 0 && <div><b>Replies are blocked</b> for some of these connections, so they don't work:
            <ul className="list-disc pl-5">{cell.replies_blocked.map((x) => <li key={x}>{x}</li>)}</ul></div>}
        </div>
      )}
      <div className="space-y-2">
        <h3 className="font-semibold">{cell.kind === "except" ? "Everything except" : "Allowed"}</h3>
        {cell.kind === "all" && <p className="text-sm">Everything.</p>}
        {cell.kind === "none" && <p className="text-sm">Nothing. {cell.denied_with.includes("reject") ? "The sender gets a refusal." : "The connection runs into a timeout."}</p>}
        {(cell.kind === "except" ? cell.blocked : cell.allowed).map((x, i) => <PacketLine key={i} packets={x} />)}
        {cell.kind === "some" && <p className="text-xs text-muted-foreground">Anything else is {cell.denied_with.includes("reject") ? "refused" : "dropped"}.</p>}
      </div>
      {sets.map((name) => data.rulesets[name] && <RuleSetView key={name} family={family} set={data.rulesets[name]} reached={cell.reached[name] ?? []} />)}
    </div>
  )
}

/** Rule sets in the order in which they are entered, with those they jump to */
function order(names: string[], sets: Record<string, RuleSet>, seen: string[] = []) {
  for (const name of names) {
    if (seen.includes(name)) continue
    seen.push(name)
    const set = sets[name]
    if (set) order([...set.rules.filter((r) => !r.disabled).map((r) => r.jump), set.default_jump].filter(Boolean), sets, seen)
  }
  return seen
}

const ACTION: Record<string, string> = { accept: "text-good", drop: "text-critical", reject: "text-critical", missing: "text-warning" }

export function RuleSetView({ set, family, reached }: { set: RuleSet; family: Family; reached?: string[] }) {
  const counters = useStatus()?.rules?.filter((r) => r.family === family && r.ruleset === set.name)
  const hits = (rule: string) => {
    const found = counters?.find((c) => c.rule === rule)
    return found && <span title="Packets since the firewall was last loaded, which happens with every change of it" className={cn("ml-auto text-xs whitespace-nowrap tabular-nums", found.packets ? "text-muted-foreground" : "text-warning")}>{found.packets ? `${found.packets.toLocaleString()} packets` : "no packets yet"}</span>
  }
  const never = (r: Rule) => !!reached && !r.disabled && !reached.includes(r.number)
  return (
    <div className="space-y-2">
      <h3 className="flex flex-wrap items-center gap-2 font-semibold">
        <span className="text-muted-foreground font-normal">Rule set</span><span className="font-mono">{set.name}</span>
        {!set.used && <Badge variant="outline">not used</Badge>}
        {set.description && <span className="text-sm font-normal text-muted-foreground">{set.description}</span>}
      </h3>
      <div className="divide-y rounded-lg border">
        {set.rules.map((r) => (
          <div key={r.number} className={cn("grid grid-cols-[3rem_1fr] gap-x-2 p-3 text-sm", (r.disabled || never(r)) && "opacity-55")}>
            <span className="font-mono text-muted-foreground">{r.number}</span>
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className={cn("font-semibold", ACTION[r.action])}>{r.action}</span>
                {r.jump && <span className="flex items-center gap-1 font-mono"><CornerDownRight className="size-3.5" />{r.jump}</span>}
                <span>{r.description}</span>
                {r.disabled && <Badge variant="outline">disabled</Badge>}
                {never(r) && <Badge variant="outline">{r.states.length && !r.states.includes("new") ? "not for new connections" : "no effect here"}</Badge>}
                {r.log && <Badge variant="outline">logged</Badge>}
                {!r.disabled && hits(r.number)}
              </div>
              <dl className="grid grid-cols-[4rem_1fr] gap-x-2 gap-y-0.5 text-[0.82rem] [&_dt]:text-muted-foreground">
                <dt>service</dt>
                <dd className="flex gap-1.5"><span className="font-mono">{r.protocol.replace("tcp_udp", "tcp/udp") || "any"}</span>{r.ports.length > 0 && <Entries entries={r.ports} />}</dd>
                <dt>from</dt><dd className="min-w-0 [overflow-wrap:anywhere]"><Entries entries={r.source} /></dd>
                <dt>to</dt><dd className="min-w-0 [overflow-wrap:anywhere]"><Entries entries={r.destination} /></dd>
                {r.states.length > 0 && <><dt>state</dt><dd>{r.states.join(", ")}</dd></>}
                {r.conditions.length > 0 && <><dt>only if</dt><dd className="font-mono">{r.conditions.map((c) => <div key={c}>{c}</div>)}</dd></>}
              </dl>
              {r.unclear.map((x) => <p key={x} className="text-warning">Not interpreted: {x}</p>)}
            </div>
          </div>
        ))}
        <div className="grid grid-cols-[3rem_1fr] gap-x-2 p-3 text-sm">
          <span className="text-muted-foreground">else</span>
          <span className="flex flex-wrap items-center gap-x-1"><span className={cn("font-semibold", ACTION[set.default])}>{set.default}</span>{set.default_jump && <span className="font-mono"> {set.default_jump}</span>}
            {!set.default_given && <span className="text-muted-foreground"> (VyOS default, not set in the config)</span>}
            {["return", "continue"].includes(set.default) && <span className="text-muted-foreground"> (back to the rule set that jumped here; if none did: accepted)</span>}
            {hits("default")}
          </span>
        </div>
      </div>
    </div>
  )
}
