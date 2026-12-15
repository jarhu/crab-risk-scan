import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ScanDetail as Scan } from "../api/types";
import ScanDetail from "../pages/ScanDetail";
import { MEMBER, fakeClient, jsonResponse, renderRoute } from "./helpers";

const counts = { critical: 0, high: 2, medium: 5, low: 0, info: 0, unknown: 0 };

// Three findings were suppressed after the scan: the stored gate result no longer matches the current counts.
const SCAN: Scan = {
  id: 7,
  project: "demo",
  revision: null,
  branch: "main",
  source: "upload",
  status: "failed",
  created_at: "2026-12-01T00:00:00Z",
  counts,
  categories: { sast: 7, secrets: 0, iac: 0, sca: 0, container: 0 },
  total: 7,
  suppressed: 5,
  new: null,
  policy: {
    passed: false,
    source: "policy-file",
    minimum_severity: "high",
    new_only: false,
    include_review: true,
    actionable: 6,
    suppressed: 2,
    disabled_findings: 0,
    violations: [{ gate: "severity", count: 6 }],
    expired_exceptions: [],
    stale_exceptions: [],
  },
  imports: [],
  errors: [],
  comparison: null,
  target: "demo",
  repository: null,
  tool: { name: "crab-risk-scan", version: "9.9.9" },
  has_sbom: false,
  producers: [],
  stream_id: 1,
  scanned_at: "2026-12-01T00:00:00Z",
  ownership: null,
};

describe("scan policy block", () => {
  it("labels the stored gate counts as recorded at scan time, apart from the current counts", async () => {
    const { client } = fakeClient((url) => (url.pathname === "/api/v1/scans/7" ? jsonResponse(SCAN) : jsonResponse({ items: [], total: 0 })));
    renderRoute(<ScanDetail />, { path: "/scans/:id", url: "/scans/7", client, user: MEMBER });
    expect(await screen.findByText("At scan time: 6 actionable, 2 suppressed, 0 disabled by policy.")).toBeInTheDocument();
    expect(screen.getByText("5 suppressed.")).toBeInTheDocument();
  });
});
