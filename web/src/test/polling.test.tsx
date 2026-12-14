import { act, render, screen } from "@testing-library/react";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import AdminWorkers from "../pages/AdminWorkers";
import Jobs from "../pages/Jobs";
import { ADMIN, fakeClient, jsonResponse, renderRoute } from "./helpers";

afterEach(() => {
  vi.useRealTimers();
});

function pendingResponse() {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

async function advance(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

function renderJobs(client: ReturnType<typeof fakeClient>["client"]) {
  render(
    <MemoryRouter initialEntries={["/jobs"]}>
      <AuthProvider client={client} initialUser={ADMIN}>
        <Routes>
          <Route element={<Outlet context={{ project: { key: "demo" }, canMaintain: true }} />}>
            <Route path="/jobs" element={<Jobs />} />
          </Route>
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

it("keeps the active job visible until a slow refresh finishes, then stops polling", async () => {
  vi.useFakeTimers();
  const { client, fetchSpy } = fakeClient(() => jsonResponse({ items: [{ id: 7, status: "running" }], total: 1 }));
  renderJobs(client);
  await advance(0);
  expect(screen.getByText("running")).toBeInTheDocument();

  const refresh = pendingResponse();
  fetchSpy.mockReturnValueOnce(refresh.promise);
  await advance(3000);
  await advance(6000);
  expect(fetchSpy).toHaveBeenCalledTimes(2);
  expect(screen.getByText("running")).toBeInTheDocument();

  await act(async () => {
    refresh.resolve(jsonResponse({ items: [{ id: 7, status: "succeeded" }], total: 1 }));
  });
  expect(screen.getByText("succeeded")).toBeInTheDocument();
  await advance(3000);
  expect(fetchSpy).toHaveBeenCalledTimes(2);
});

it("resumes polling one interval after a slow refresh that still reports an active job", async () => {
  vi.useFakeTimers();
  const { client, fetchSpy } = fakeClient(() => jsonResponse({ items: [{ id: 7, status: "running" }], total: 1 }));
  renderJobs(client);
  await advance(0);

  const refresh = pendingResponse();
  fetchSpy.mockReturnValueOnce(refresh.promise);
  await advance(3000);
  await advance(4000);
  expect(fetchSpy).toHaveBeenCalledTimes(2);

  await act(async () => {
    refresh.resolve(jsonResponse({ items: [{ id: 7, status: "running" }, { id: 8, status: "queued" }], total: 2 }));
  });
  expect(screen.getByText("#8")).toBeInTheDocument();
  await advance(2999);
  expect(fetchSpy).toHaveBeenCalledTimes(2);
  await advance(1);
  expect(fetchSpy).toHaveBeenCalledTimes(3);
});

it.each(["workers", "jobs"])("polls the other list while the %s request is still in flight", async (slow) => {
  vi.useFakeTimers();
  const pending = pendingResponse();
  const { client, fetchSpy } = fakeClient((url) =>
    url.pathname.endsWith("/" + slow) ? pending.promise : jsonResponse({ items: [], total: 0 }),
  );
  renderRoute(<AdminWorkers />, { path: "/admin/workers", url: "/admin/workers", client, user: ADMIN });
  await advance(0);
  await advance(5000);
  await advance(5000);
  const calls = () => fetchSpy.mock.calls.filter(([url]) => String(url).includes("/" + slow)).length;
  expect(calls()).toBe(1);
  expect(fetchSpy).toHaveBeenCalledTimes(4);

  const row = slow === "workers" ? { name: "worker-1", active: true } : { id: 42, status: "running", project: "demo" };
  await act(async () => {
    pending.resolve(jsonResponse({ items: [row], total: 1 }));
  });
  expect(screen.getByText(slow === "workers" ? "worker-1" : "#42")).toBeInTheDocument();
  fetchSpy.mockImplementation(async () => jsonResponse({ items: [], total: 0 }));
  await advance(5000);
  expect(calls()).toBe(2);
});
