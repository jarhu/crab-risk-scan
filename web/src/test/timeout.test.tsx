import { act, render, screen } from "@testing-library/react";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { ApiError, REQUEST_TIMEOUT_MS, TIMEOUT_DETAIL, TOKEN_KEY } from "../api/client";
import { AuthProvider } from "../auth/AuthContext";
import Jobs from "../pages/Jobs";
import { ADMIN, fakeClient, jsonResponse } from "./helpers";

afterEach(() => {
  vi.useRealTimers();
  sessionStorage.clear();
});

const never = () => new Promise<Response>(() => undefined);

async function advance(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

it("rejects a request that never settles after the timeout, aborts it and keeps the session", async () => {
  vi.useFakeTimers();
  sessionStorage.setItem(TOKEN_KEY, "s3ss10n");
  const { client, fetchSpy, onUnauthorized } = fakeClient(never);
  let settled: unknown = "pending";
  client.dashboard().then(
    () => (settled = "resolved"),
    (reason: unknown) => (settled = reason),
  );

  await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS - 1);
  expect(settled).toBe("pending");
  await vi.advanceTimersByTimeAsync(1);
  expect(settled).toBeInstanceOf(ApiError);
  expect(settled).toMatchObject({ status: 0, message: TIMEOUT_DETAIL });

  const signal = fetchSpy.mock.calls[0]?.[1]?.signal;
  expect(signal?.aborted).toBe(true);
  expect(onUnauthorized).not.toHaveBeenCalled();
  expect(sessionStorage.getItem(TOKEN_KEY)).toBe("s3ss10n");
});

it("times out a response whose body never arrives", async () => {
  vi.useFakeTimers();
  const body = new ReadableStream<Uint8Array>({ start: () => undefined });
  const { client } = fakeClient(() => new Response(body, { status: 200 }));
  const result = client.dashboard().catch((reason: unknown) => reason);
  await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS);
  expect(await result).toMatchObject({ status: 0, message: TIMEOUT_DETAIL });
});

it("clears the timer when a request finishes in time", async () => {
  vi.useFakeTimers();
  const { client } = fakeClient(() => jsonResponse({ ok: true }));
  await expect(client.health()).resolves.toEqual({ ok: true });
  expect(vi.getTimerCount()).toBe(0);
});

it("shows the timeout and resumes polling the Jobs list on the next interval", async () => {
  vi.useFakeTimers();
  sessionStorage.setItem(TOKEN_KEY, "s3ss10n");
  const running = () => jsonResponse({ items: [{ id: 7, status: "running" }], total: 1 });
  const { client, fetchSpy, onUnauthorized } = fakeClient(running);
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
  await advance(0);
  expect(screen.getByText("running")).toBeInTheDocument();
  expect(fetchSpy).toHaveBeenCalledTimes(1);

  fetchSpy.mockImplementationOnce(never);
  await advance(3000);
  expect(fetchSpy).toHaveBeenCalledTimes(2);
  await advance(REQUEST_TIMEOUT_MS - 1);
  expect(fetchSpy).toHaveBeenCalledTimes(2);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();

  await advance(1);
  expect(screen.getByRole("alert")).toHaveTextContent(TIMEOUT_DETAIL);
  expect(screen.getByText("running")).toBeInTheDocument();

  await advance(3000);
  expect(fetchSpy).toHaveBeenCalledTimes(3);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(onUnauthorized).not.toHaveBeenCalled();
  expect(sessionStorage.getItem(TOKEN_KEY)).toBe("s3ss10n");
});
