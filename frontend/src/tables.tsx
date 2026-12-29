/** The plain lists of the config: see vyfocus/tables.py */
import { ListTree } from "lucide-react"
import { liveCell, useStatus } from "./status"
import type { DataSection, Model } from "./data"
import { DataTable, List, Mono, Nothing, Off, Section } from "./parts"

export function Tables({ model, page, empty }: { model: Model; page: string; empty?: string }) {
  const found = model.tables.filter((t) => t.page === page)
  if (!found.length) return empty ? <Section title="Nothing here" icon={<ListTree />}><Nothing>{empty}</Nothing></Section> : null
  return <div className="space-y-6">{found.map((t) => <Section key={t.title} title={t.title} icon={<ListTree />}>{t.keys.length ? <Rows table={t} /> : <Facts table={t} />}</Section>)}</div>
}

const Values = ({ values }: { values: string[] }) => <List items={values.map((v) => <Mono className="break-words">{v}</Mono>)} />
const More = ({ lines }: { lines: string[] }) => <div className="space-y-0.5 font-mono text-xs text-muted-foreground">{lines.map((l) => <div key={l} className="break-all">{l}</div>)}</div>

function Rows({ table }: { table: DataSection }) {
  type Row = DataSection["rows"][0]
  const last = table.keys.length - 1
  const live = liveCell(table, useStatus())
  return <DataTable rows={table.rows} empty="" dim={(r) => r.disabled} search={(r) => JSON.stringify(r)} columns={[
    ...table.keys.map((k, i) => ({ title: k, cell: (r: Row) => <><Mono className="font-semibold">{r.names[i]}</Mono>{i === last && <><Off when={r.disabled} /><div className="text-xs text-muted-foreground">{r.description}</div></>}</> })),
    ...(live ? [{ title: "Now", cell: (r: Row) => live(r.names) }] : []),
    ...table.columns.map((c, i) => ({ title: c, cell: (r: Row) => <Values values={r.cells[i]} /> })),
    ...(table.rows.some((r) => r.more.length) ? [{ title: "More", cell: (r: Row) => <More lines={r.more} /> }] : []),
  ]} />
}

function Facts({ table }: { table: DataSection }) {
  const [row] = table.rows
  return <div className="space-y-4">
    <Off when={row.disabled} />{row.description && <p className="text-sm">{row.description}</p>}
    <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr] [&_dt]:text-muted-foreground">{table.columns.map((c, i) => <div key={c} className="contents"><dt>{c}</dt><dd><Values values={row.cells[i]} /></dd></div>)}</dl>
    <More lines={row.more} />
  </div>
}
