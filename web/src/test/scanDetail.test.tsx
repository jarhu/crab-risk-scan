import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { describe, expect, it } from "vitest";
import type { ScanDetail as Scan } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import ScanDetail from "../pages/ScanDetail";
import { MAINTAINER, SCAN, fakeClient, jsonResponse } from "./helpers";

const HISTORY = 150;

function Where() {
  const location = useLocation();
  return <p>At {location.pathname + location.search}</p>;
}

/** Scan #5 of a project with scans #150 (newest) down to #1, served in pages like the server. */
function renderScan(scan: Scan = SCAN, failures: number[] = []) {
  const { client, fetchSpy } = fakeClient((url) => {
    if (url.pathname === "/api/v1/scans/5") return jsonResponse(scan);
    if (url.pathname === "/api/v1/projects/demo/scans") {
      const page = Number(url.searchParams.get("page"));
      const failing = failures.indexOf(page);
      if (failing >= 0) {
        failures.splice(failing, 1);
        return jsonResponse({ detail: "temporarily unavailable" }, 503);
      }
      const size = Number(url.searchParams.get("page_size"));
      const ids = Array.from({ length: HISTORY }, (_, i) => HISTORY - i).slice((page - 1) * size, page * size);
      return jsonResponse({ items: ids.map((id) => ({ ...SCAN, id })), total: HISTORY });
    }
    return jsonResponse({ items: [], total: 0 });
  });
  render(
    <MemoryRouter initialEntries={["/scans/5"]}>
      <AuthProvider client={client} initialUser={MAINTAINER}>
        <Routes>
          <Route path="/scans/:id" element={<ScanDetail />} />
          <Route path="/scans/:id/*" element={<Where />} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  return fetchSpy;
}

describe("scan detail", () => {
  it("offers older scans to compare with on request", async () => {
    const fetchSpy = renderScan();
    const select = await screen.findByRole("combobox", { name: "Compare with" });
    // Scans #150 to #51 after the placeholder; scan #5 itself is never offered.
    await within(select).findByRole("option", { name: /^#150 / });
    expect(within(select).getAllByRole("option")).toHaveLength(101);
    expect(within(select).queryByRole("option", { name: /^#50 / })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Load older scans" }));
    expect(await within(select).findByRole("option", { name: /^#1 / })).toBeInTheDocument();
    expect(within(select).getAllByRole("option")).toHaveLength(150);
    expect(within(select).queryByRole("option", { name: /^#5 / })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load older scans" })).not.toBeInTheDocument();
    const pages = fetchSpy.mock.calls
      .map(([input]) => new URL(String(input), "http://localhost"))
      .filter((url) => url.pathname === "/api/v1/projects/demo/scans")
      .map((url) => url.searchParams.get("page"));
    expect(pages).toEqual(["1", "2"]);

    await userEvent.selectOptions(select, "1");
    await userEvent.click(screen.getByRole("button", { name: "Compare" }));
    expect(await screen.findByText("At /scans/5/compare?base=1")).toBeInTheDocument();
  });

  it("retries a page of older scans that failed to load instead of skipping it", async () => {
    renderScan(SCAN, [2]);
    const select = await screen.findByRole("combobox", { name: "Compare with" });
    await within(select).findByRole("option", { name: /^#150 / });
    await userEvent.click(screen.getByRole("button", { name: "Load older scans" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("temporarily unavailable");
    await userEvent.click(screen.getByRole("button", { name: "Retry loading scans" }));
    expect(await within(select).findByRole("option", { name: /^#1 / })).toBeInTheDocument();
    expect(within(select).getAllByRole("option")).toHaveLength(150);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("links the open finding count to the open findings", async () => {
    renderScan({ ...SCAN, total: 3, suppressed: 2 });
    await userEvent.click(await screen.findByRole("link", { name: "View open findings (3)" }));
    expect(await screen.findByText("At /scans/5/findings?status=open")).toBeInTheDocument();
  });
});
