import { useId, useState, type KeyboardEvent } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import type { Finding, ScanSummary } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { FindingDetail } from "../components/FindingDetail";
import { CoverageMarker, SeverityInline } from "../components/scans";
import { Drawer, ErrorMessage, Loading, StatusBadge } from "../components/ui";
import { formatDate, shortId } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { FindingsTable } from "./Findings";

function ScanCard({ label, scan }: { label: string; scan: ScanSummary }) {
  return (
    <div className="card">
      <h2>{label}</h2>
      <p>
        <Link to={`/scans/${encodeURIComponent(String(scan.id))}`}>Scan #{scan.id}</Link> <StatusBadge status={scan.status} />{" "}
        <CoverageMarker scan={scan} />
      </p>
      <p className="muted">
        <span className="mono">{shortId(scan.revision)}</span> {scan.branch ?? ""} · {formatDate(scan.created_at)}
      </p>
      <SeverityInline counts={scan.counts} />
    </div>
  );
}

type Tab = "new" | "fixed" | "unverified";
const TABS: { key: Tab; label: string }[] = [
  { key: "new", label: "New" },
  { key: "fixed", label: "Fixed" },
  { key: "unverified", label: "Unverified" },
];

export default function Compare() {
  const { id = "" } = useParams();
  const [params] = useSearchParams();
  const base = params.get("base") ?? "";
  const { api } = useAuth();
  const { data, error, loading } = useAsync(() => (base ? api.compare(id, base) : Promise.reject(new Error("Choose a base scan to compare against."))), [id, base]);
  const [tab, setTab] = useState<Tab>("new");
  const ids = useId();

  // WAI-ARIA tabs: arrow keys, Home and End select and focus a tab; only the selected tab is in the Tab order.
  function moveTab(event: KeyboardEvent<HTMLDivElement>) {
    // Leave modified keys to the browser, such as Alt+ArrowLeft for Back.
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const index = TABS.findIndex(({ key }) => key === tab);
    const target = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: TABS.length - 1 }[event.key];
    if (target === undefined) return;
    event.preventDefault();
    const next = TABS[(target + TABS.length) % TABS.length]!.key;
    setTab(next);
    document.getElementById(`${ids}-${next}`)?.focus();
  }
  const [selected, setSelected] = useState<Finding | null>(null);

  return (
    <div>
      <div className="page-header">
        <p className="breadcrumb">
          {data ? (
            <>
              <Link to={`/projects/${encodeURIComponent(data.head.project)}/scans`}>{data.head.project}</Link> /{" "}
            </>
          ) : null}
          Compare
        </p>
        <h1>Compare scans</h1>
      </div>
      <ErrorMessage error={error} />
      {loading && !data ? <Loading /> : null}
      {data ? (
        <>
          <div className="grid two">
            <ScanCard label="Base" scan={data.base} />
            <ScanCard label="Head" scan={data.head} />
          </div>
          <ul className="compare-stats">
            <li>
              <strong>{data.new.length}</strong> new
            </li>
            <li>
              <strong>{data.fixed.length}</strong> fixed
            </li>
            <li>
              <strong>{data.unchanged}</strong> unchanged
            </li>
          </ul>
          <div className="tabs" role="tablist" aria-label="Comparison" onKeyDown={moveTab}>
            {TABS.map(({ key, label }) => (
              <button
                key={key}
                type="button"
                role="tab"
                id={`${ids}-${key}`}
                aria-selected={tab === key}
                aria-controls={`${ids}-panel`}
                tabIndex={tab === key ? 0 : -1}
                className={tab === key ? "active" : ""}
                onClick={() => setTab(key)}
              >
                {label} ({(data[key] ?? []).length})
              </button>
            ))}
          </div>
          <div role="tabpanel" id={`${ids}-panel`} aria-labelledby={`${ids}-${tab}`} tabIndex={0}>
            <FindingsTable findings={data[tab] ?? []} onSelect={setSelected} />
          </div>
          <p className="muted">{data.unchanged} findings are present in both scans.</p>
        </>
      ) : null}
      {selected ? (
        <Drawer title={selected.rule} onClose={() => setSelected(null)}>
          <FindingDetail finding={selected} canTriage={false} project={data?.head.project} />
        </Drawer>
      ) : null}
    </div>
  );
}
