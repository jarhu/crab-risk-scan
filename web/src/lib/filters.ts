import { CATEGORIES, EMPTY_FILTERS, OWNERSHIP_STATES, SEVERITIES, type FindingFilters } from "../api/types";

const KINDS = ["vulnerability", "review"] as const;
const STATUSES = ["open", "suppressed"] as const;
const BOOLS = ["true", "false"] as const;

function pick<T extends string>(value: string | null, allowed: readonly T[]): T | "" {
  return allowed.find((item) => item === value) ?? "";
}

// Text filters are cut to the server's query limits (crab_risk_scan/server/api_scans.py list_findings): a longer
// value would be refused. Producer names are report identifiers of up to 256 characters, and the server
// accepts a comma-separated list of up to 500.
const LIMITS = { producer: 500, service: 64, owner: 256, q: 200 } as const;

/** Read finding filters from URL search parameters, dropping unknown values. */
export function filtersFromParams(params: URLSearchParams): FindingFilters {
  return {
    severity: pick(params.get("severity"), SEVERITIES),
    category: pick(params.get("category"), CATEGORIES),
    status: pick(params.get("status"), STATUSES),
    producer: (params.get("producer") ?? "").slice(0, LIMITS.producer),
    kind: pick(params.get("kind"), KINDS),
    new: pick(params.get("new"), BOOLS),
    service: (params.get("service") ?? "").slice(0, LIMITS.service),
    owner: (params.get("owner") ?? "").slice(0, LIMITS.owner),
    ownership: pick(params.get("ownership"), OWNERSHIP_STATES),
    q: (params.get("q") ?? "").slice(0, LIMITS.q),
  };
}

/** Write filters and page back to search parameters, omitting empty values. */
export function filtersToParams(filters: FindingFilters, page = 1): URLSearchParams {
  const params = new URLSearchParams();
  for (const key of Object.keys(EMPTY_FILTERS) as (keyof FindingFilters)[]) {
    const value = filters[key].trim();
    if (value) params.set(key, value);
  }
  if (page > 1) params.set("page", String(page));
  return params;
}

export function activeFilterCount(filters: FindingFilters): number {
  return Object.values(filters).filter((value) => value.trim() !== "").length;
}
