import { useState } from "react";
import { useAgents } from "../api";
import { Card, Empty, ErrorBox, FilterInput, Mono, matches, type Tone } from "../ui";

// The registry records what each adapter enforces; anything it does not list is
// warned about in the release manifest (AGENTS.md invariant 2). Two states, no invented "partial".
const states = {
  enforced: { label: "Enforced", tone: "ok" as Tone, text: "text-emerald-700 dark:text-emerald-300", icon: "M3 8.5l3.2 3.2L13 4.8" },
  warns: { label: "Warns only", tone: "warn" as Tone, text: "text-amber-700 dark:text-amber-300", icon: "M8 3.5v5.5M8 11.8v.7" },
} as const;

/** `of` names the cell for assistive tech ("claude-code, sandbox"); the legend omits it and reads as plain text. */
function State({ on, of }: { on: boolean; of?: string }) {
  const s = on ? states.enforced : states.warns;
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap ${s.text}`} {...(of ? { role: "img", "aria-label": `${of}: ${s.label.toLowerCase()}` } : {})}>
      <svg viewBox="0 0 16 16" className="size-4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={s.icon} /></svg>
      <span aria-hidden={of ? true : undefined}>{s.label}</span>
    </span>
  );
}

export function Agents() {
  const { data, error, isLoading } = useAgents();
  const [q, setQ] = useState("");
  if (error) return <ErrorBox error={error} />;
  if (isLoading || !data) return <Empty>Loading…</Empty>;
  const rows = data.capabilities.filter((c) => matches(q, c));
  return (
    <Card title={`Agents · ${data.agents.length}`}>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-2.5">
        <ul className="flex flex-wrap items-center gap-x-4 gap-y-1 text-mute" aria-label="Legend">
          <li><State on /></li><li><State on={false} /></li>
        </ul>
        <FilterInput value={q} onChange={setQ} label="Filter capabilities" />
      </div>
      {data.agents.length === 0 ? <Empty>No harness adapters are registered on this server.</Empty> : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <caption className="sr-only">What each agent adapter enforces, one row per policy capability</caption>
              <thead className="text-[11px] tracking-wide text-mute uppercase">
                <tr className="border-b border-line">
                  <th scope="col" className="sticky left-0 bg-panel px-4 py-2 font-medium">Capability</th>
                  {data.agents.map((a) => (
                    <th key={a.name} scope="col" className="px-4 py-2 font-medium whitespace-nowrap">
                      <div className="text-fg normal-case">{a.name}</div>
                      {a.binary && <Mono className="normal-case">{a.binary}</Mono>}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c} className="border-b border-line last:border-0 hover:bg-panel2">
                    <th scope="row" className="sticky left-0 bg-panel px-4 py-2 font-medium whitespace-nowrap"><Mono>{c}</Mono></th>
                    {data.agents.map((a) => <td key={a.name} className="px-4 py-2"><State on={a.capabilities.includes(c)} of={`${a.name}, ${c}`} /></td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {rows.length === 0 && <Empty>No capability matches this filter.</Empty>}
          <p className="border-t border-line px-4 py-2.5 text-mute">Warns only: the adapter cannot enforce the setting and reports it as a warning in the release manifest instead.</p>
        </>
      )}
    </Card>
  );
}
