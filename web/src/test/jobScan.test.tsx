import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { expect, it } from "vitest";
import type { Job } from "../api/types";
import { JobsTable } from "../components/JobsTable";

function job(id: number, extra: Partial<Job>): Job {
  return {
    id, project: "demo", status: "succeeded", source: { type: "path", path: "/srv/repos/demo" }, options: {},
    worker: "w1", attempts: 1, created_at: "2026-01-01T00:00:00Z", started_at: null, finished_at: null,
    scan_id: null, error: null, ...extra,
  };
}

function resultCell(id: number) {
  const row = screen.getByText(`#${id}`).closest("tr")!;
  return within(row).getAllByRole("cell").at(-2)!;
}

it("marks a succeeded job whose scan is incomplete with the scan status and error count (#140)", () => {
  render(
    <MemoryRouter>
      <JobsTable
        jobs={[
          job(1, { scan_id: 11, scan_status: "incomplete", scan_errors: 2 }),
          job(2, { scan_id: 12, scan_status: "incomplete", scan_errors: 1 }),
          job(3, { scan_id: 13, scan_status: "passed", scan_errors: 0 }),
          job(4, { scan_id: 14, scan_status: "incomplete", scan_errors: null }),
          job(5, { scan_id: 15 }),
        ]}
        canCancel={() => false}
        onCancel={() => undefined}
      />
    </MemoryRouter>,
  );
  expect(resultCell(1)).toHaveTextContent("Scan #11scan incomplete, 2 errors");
  expect(resultCell(2)).toHaveTextContent("scan incomplete, 1 error");
  expect(resultCell(3)).toHaveTextContent("Scan #13scan passed");
  expect(resultCell(3)).not.toHaveTextContent("error");
  // Pending scans have no error count yet; the status still shows the scan is incomplete.
  expect(resultCell(4)).toHaveTextContent("scan incomplete");
  expect(resultCell(4)).not.toHaveTextContent("error");
  // Older servers send neither field.
  expect(resultCell(5)).toHaveTextContent(/^Scan #15$/);
});
