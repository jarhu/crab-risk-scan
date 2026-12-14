import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Project, ProjectException, User } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import type { ProjectContext } from "../components/Layout";
import { lastPage } from "../lib/paging";
import AdminTokens from "../pages/AdminTokens";
import AdminUsers from "../pages/AdminUsers";
import Exceptions from "../pages/Exceptions";
import { ADMIN, MAINTAINER, fakeClient, jsonResponse, renderRoute } from "./helpers";

const PROJECT: Project = { key: "demo", name: "Demo", scan_path: "/srv/repos/demo", role: "maintainer" };

function exception(index: number): ProjectException {
  return {
    fingerprint: index.toString(16).padStart(64, "0"),
    status: "accepted",
    justification: null,
    reason: `Reason ${index}`,
    reviewer: "lead",
    expires: null,
    ticket: null,
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-01T10:00:00Z",
  };
}

/** A paged list of `count()` rows built by `row`, 50 per page, like the server's default page size. */
function pageOf<T>(url: URL, count: number, row: (index: number) => T) {
  const page = Number(url.searchParams.get("page") ?? "1");
  const size = Number(url.searchParams.get("page_size") ?? "50");
  const items = Array.from({ length: Math.max(0, Math.min(size, count - (page - 1) * size)) }, (_, i) => row((page - 1) * size + i + 1));
  return jsonResponse({ items, total: count });
}

afterEach(() => vi.restoreAllMocks());

describe("lastPage", () => {
  it("is at least one", () => {
    expect(lastPage(0, 50)).toBe(1);
    expect(lastPage(50, 50)).toBe(1);
    expect(lastPage(51, 50)).toBe(2);
  });
});

describe("deleting the only row of the last page", () => {
  it("moves the exceptions list back to the new last page", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let count = 51;
    const { client } = fakeClient(async (url, init) => {
      if (init.method === "DELETE") {
        count -= 1;
        return jsonResponse(null, 204);
      }
      return pageOf(url, count, exception);
    });
    const context: ProjectContext = { project: PROJECT, canMaintain: true, reloadProject: () => undefined };
    render(
      <MemoryRouter initialEntries={["/projects/demo/exceptions"]}>
        <AuthProvider client={client} initialUser={MAINTAINER}>
          <Routes>
            <Route element={<Outlet context={context} />}>
              <Route path="/projects/:key/exceptions" element={<Exceptions />} />
            </Route>
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );
    await userEvent.click(await screen.findByRole("button", { name: "Next" }));
    const row = await screen.findByRole("row", { name: /Reason 51/ });
    await userEvent.click(within(row).getByRole("button", { name: "Delete" }));
    expect(await screen.findByRole("row", { name: /Reason 50/ })).toBeInTheDocument();
    expect(screen.queryByText("No exceptions.")).not.toBeInTheDocument();
  });

  it("moves the users list back to page 1 when one page remains", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const user = (index: number): User => ({ id: 100 + index, username: `user${index}`, role: "member", active: true, memberships: [] });
    let count = 51;
    const { client } = fakeClient(async (url, init) => {
      if (init.method === "DELETE") {
        count -= 1;
        return jsonResponse(null, 204);
      }
      if (url.pathname.endsWith("/users")) return pageOf(url, count, user);
      return jsonResponse({});
    });
    renderRoute(<AdminUsers />, { path: "/admin/users", url: "/admin/users", client, user: ADMIN });
    await userEvent.click(await screen.findByRole("button", { name: "Next" }));
    const row = await screen.findByRole("row", { name: /user51/ });
    await userEvent.click(within(row).getByRole("button", { name: "Delete" }));
    expect(await screen.findByRole("row", { name: /user50/ })).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Pagination" })).not.toBeInTheDocument();
  });

  it("moves the token list back to the new last page", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const token = (index: number) => ({ id: index, name: `token${index}`, prefix: null, scopes: ["read"], project: null, created_by: null, created_at: null, last_used_at: null });
    let count = 51;
    const { client } = fakeClient(async (url, init) => {
      if (init.method === "DELETE") {
        count -= 1;
        return jsonResponse(null, 204);
      }
      if (url.pathname.endsWith("/tokens")) return pageOf(url, count, token);
      return jsonResponse({ items: [], total: 0 });
    });
    renderRoute(<AdminTokens />, { path: "/admin/tokens", url: "/admin/tokens", client, user: ADMIN });
    await userEvent.click(await screen.findByRole("button", { name: "Next" }));
    const row = await screen.findByRole("row", { name: /token51/ });
    await userEvent.click(within(row).getByRole("button", { name: "Revoke" }));
    expect(await screen.findByRole("row", { name: /token50/ })).toBeInTheDocument();
    expect(screen.queryByText("No tokens.")).not.toBeInTheDocument();
  });
});
