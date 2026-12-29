/** Small pieces that several pages use */
import { type ReactNode, useState } from "react"
import { cn } from "./lib/utils"
import type { Entry, Item, Packets, Side } from "./data"
import { Badge } from "./ui/badge"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./ui/table"

export function Section(props: {
  title: ReactNode; text?: ReactNode; icon?: ReactNode; action?: ReactNode; children: ReactNode; className?: string
}) {
  return (
    <Card className={cn("gap-4", props.className)}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 [&_svg]:size-5 [&_svg]:text-primary">{props.icon}{props.title}</CardTitle>
        {props.text && <CardDescription>{props.text}</CardDescription>}
        {props.action && <div data-slot="card-action" className="col-start-2 row-span-2 row-start-1">{props.action}</div>}
      </CardHeader>
      <CardContent>{props.children}</CardContent>
    </Card>
  )
}

export const Nothing = ({ children }: { children: ReactNode }) => (
  <p className="text-sm text-muted-foreground">{children}</p>
)

/** Table with a search field once there is something to search */
export function DataTable<T>(props: {
  rows: T[]; empty: string; columns: { title: string; cell: (row: T) => ReactNode; className?: string }[]
  dim?: (row: T) => boolean; search?: (row: T) => string
}) {
  const [text, setText] = useState("")
  const { rows, columns, search } = props
  if (!rows.length) return <Nothing>{props.empty}</Nothing>
  const found = search && text ? rows.filter((r) => search(r).toLowerCase().includes(text.toLowerCase())) : rows
  return (
    <div className="space-y-3">
      {search && rows.length > 8 && (
        <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Search" aria-label="Search"
          className="h-9 w-full max-w-xs rounded-md border bg-background px-3 text-sm" />
      )}
      <Table>
        <TableHeader>
          <TableRow>{columns.map((c) => <TableHead key={c.title} className="h-10 text-xs text-muted-foreground">{c.title}</TableHead>)}</TableRow>
        </TableHeader>
        <TableBody>
          {found.map((row, i) => (
            <TableRow key={i} className={cn(props.dim?.(row) && "opacity-50")}>
              {columns.map((c) => <TableCell key={c.title} className={cn("whitespace-normal align-top", c.className)}>{c.cell(row)}</TableCell>)}
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {!found.length && <Nothing>Nothing matches.</Nothing>}
    </div>
  )
}

export const Mono = ({ children, className }: { children: ReactNode; className?: string }) => (
  <span className={cn("font-mono text-[0.8rem]", className)}>{children}</span>
)

/** To the page about a device; only the web version has it */
export const DeviceLink = ({ address, children }: { address: string; children: ReactNode }) => (
  <a href={`#devices/${encodeURIComponent(address)}`} className="underline decoration-border underline-offset-4 hover:text-primary hover:decoration-primary">{children}</a>
)

/** An address with the name it has in the config */
export function Address({ item, link }: { item: Item; link?: boolean }) {
  if (link) return <DeviceLink address={item.text}><Address item={item} /></DeviceLink>
  if (!item.name) return <Mono>{item.text}</Mono>
  return <span className="whitespace-nowrap"><span className="font-medium">{item.name}</span> <Mono className="text-muted-foreground">{item.text}</Mono></span>
}

export function List({ items, none = "–", most = 12 }: { items: ReactNode[]; none?: ReactNode; most?: number }) {
  const [all, setAll] = useState(false)
  if (!items.length) return <span className="text-muted-foreground">{none}</span>
  const shown = all ? items : items.slice(0, most)
  return (
    <span className="inline-flex flex-wrap gap-x-3 gap-y-0.5">
      {shown.map((x, i) => <span key={i}>{x}</span>)}
      {items.length > shown.length && (
        <button className="text-primary hover:underline" onClick={() => setAll(true)}>and {items.length - shown.length} more</button>
      )}
    </span>
  )
}

export function Addresses({ side, any = "any" }: { side: Side; any?: string }) {
  if (!side.items.length) return <span className="text-muted-foreground">{any}</span>
  return <>{side.not && <span className="text-warning">all but </span>}<List items={side.items.map((i) => <Address item={i} />)} /></>
}

/** Source, destination or ports of a rule as written, groups with their members */
export function Entries({ entries, any = "any" }: { entries: Entry[]; any?: string }) {
  if (!entries.length) return <span className="text-muted-foreground">{any}</span>
  return (
    <div className="space-y-1">
      {entries.map((e, i) => (
        <div key={i}>
          {e.not && <span className="text-warning">not </span>}
          {e.group && <Badge variant="outline" className="mr-2 font-mono">{e.group}</Badge>}
          <List items={e.items.map((x) => <Address item={x} />)} none={e.group ? "no members" : "–"} />
        </div>
      ))}
    </div>
  )
}

/** One line about a set of packets: tcp 445 · from scanner · to nas */
export function PacketLine({ packets }: { packets: Packets }) {
  return (
    <div className="text-sm leading-relaxed">
      <Badge variant="secondary" className="mr-2 font-mono whitespace-normal">{packets.service}</Badge>
      <span className="text-muted-foreground">from </span><Addresses side={packets.source} />
      <span className="text-muted-foreground"> to </span><Addresses side={packets.destination} />
      {packets.conditions.map((c) => <div key={c} className="pl-1 text-warning">only if: {c}</div>)}
      {packets.unclear.map((c) => <div key={c} className="pl-1 text-warning">not interpreted: {c}</div>)}
    </div>
  )
}

export const Off = ({ when, text = "disabled" }: { when: boolean; text?: string }) =>
  when ? <Badge variant="outline" className="ml-2">{text}</Badge> : null

export function Choice<T extends string>(props: { value: T; options: [T, string][]; onChange: (value: T) => void; label: string }) {
  return (
    <div role="group" aria-label={props.label} className="inline-flex rounded-lg border bg-muted/50 p-0.5">
      {props.options.map(([value, text]) => (
        <button key={value} aria-pressed={value === props.value} onClick={() => props.onChange(value)}
          className={cn("rounded-md px-3 py-1 text-sm transition-colors",
            value === props.value ? "bg-card font-medium shadow-sm" : "text-muted-foreground hover:text-foreground")}>
          {text}
        </button>
      ))}
    </div>
  )
}
