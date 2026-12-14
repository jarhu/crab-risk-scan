import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { safeNextPath } from "../lib/safe";
import Login from "../pages/Login";
import { ADMIN, fakeClient, jsonResponse } from "./helpers";

function Where() {
  const location = useLocation();
  return <p>At {location.pathname + location.search + location.hash}</p>;
}

function renderLogin(next: string, signedIn = false) {
  const { client } = fakeClient((url, init) => {
    if (url.pathname === "/api/v1/auth/login") return jsonResponse({ token: "t0k3n", expires_at: "2026-12-31T00:00:00Z", user: ADMIN });
    const authorized = Boolean((init.headers as Record<string, string> | undefined)?.Authorization);
    if (url.pathname === "/api/v1/auth/me") return authorized ? jsonResponse(ADMIN) : jsonResponse({ detail: "not signed in" }, 401);
    return jsonResponse({});
  });
  render(
    <ErrorBoundary>
      <MemoryRouter initialEntries={[`/login?next=${encodeURIComponent(next)}`]}>
        <AuthProvider client={client} initialUser={signedIn ? ADMIN : undefined}>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="*" element={<Where />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    </ErrorBoundary>,
  );
}

afterEach(() => {
  sessionStorage.clear();
  vi.restoreAllMocks();
});

describe("post-login destination", () => {
  it("keeps same-origin application paths as given", () => {
    expect(safeNextPath("/projects/demo/scans?page=2#top")).toBe("/projects/demo/scans?page=2#top");
    expect(safeNextPath("/scans/7/findings?q=a%20b")).toBe("/scans/7/findings?q=a%20b");
    expect(safeNextPath("/projects/a%2Fb")).toBe("/projects/a%2Fb");
    expect(safeNextPath("/projects/%C3%A4")).toBe("/projects/%C3%A4");
  });

  it.each([
    null,
    "",
    "projects",
    "https://evil.example/",
    "//evil.example",
    "/\\evil.example",
    "/\t/evil.example",
    "/\n/evil.example",
    "/ /evil.example",
    "/.//evil.example",
    "/%2e//evil.example",
    "/a/..//evil.example",
    "/a/%2e%2e//evil.example",
    "/login",
    "/login?next=/x",
    "/x/../login",
  ])("sends %j to the dashboard", (value) => {
    expect(safeNextPath(value)).toBe("/");
  });

  it("signs in and opens the dashboard when next would collapse to another host", async () => {
    renderLogin("/\t/evil.example");
    await userEvent.type(await screen.findByLabelText("Username"), "admin");
    await userEvent.type(screen.getByLabelText("Password"), "correct-horse");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("At /")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("sends a signed-in user to the dashboard for such a next value", async () => {
    renderLogin("/.//evil.example", true);
    expect(await screen.findByText("At /")).toBeInTheDocument();
  });

  it("signs in and opens the requested page", async () => {
    renderLogin("/projects/demo?tab=scans#recent");
    await userEvent.type(await screen.findByLabelText("Username"), "admin");
    await userEvent.type(screen.getByLabelText("Password"), "correct-horse");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("At /projects/demo?tab=scans#recent")).toBeInTheDocument();
  });
});

describe("render errors", () => {
  it("show a way back to the dashboard instead of a blank page", () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    function Broken(): never {
      throw new Error("boom");
    }
    render(
      <ErrorBoundary>
        <Broken />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("heading", { name: "Something went wrong" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Go to the dashboard" })).toHaveAttribute("href", "/");
  });
});
