import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { describe, expect, it } from "vitest";
import type { Project, Schedule, ScheduleInput } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import type { ProjectContext } from "../components/Layout";
import { formatDate } from "../lib/format";
import Schedules, { carriedOptions, changedScheduleFields, optionsSummary } from "../pages/Schedules";
import { MAINTAINER, fakeClient, jsonResponse } from "./helpers";

const PROJECT: Project = { key: "demo", name: "Demo", scan_path: "/srv/repos/demo", role: "maintainer" };

const STORED: Schedule = {
  id: 7,
  project: "demo",
  cron: "0 3 * * *",
  source: { type: "path", path: "/srv/repos/other" },
  options: { engines: "auto", sbom: false },
  enabled: true,
  next_run_at: "2026-12-09T03:00:00Z",
  last_run_at: null,
};

function renderSchedules(stored: Schedule = STORED) {
  const { client, fetchSpy } = fakeClient(async (url, init) => {
    if (init.method === "PATCH") return jsonResponse({ ...stored, ...JSON.parse(String(init.body)) });
    if (init.method === "POST") return jsonResponse({ ...stored, ...JSON.parse(String(init.body)), id: 8 }, 201);
    if (url.pathname.endsWith("/projects/demo/schedules")) return jsonResponse({ items: [stored], total: 1 });
    return jsonResponse({});
  });
  const context: ProjectContext = { project: PROJECT, canMaintain: true, reloadProject: () => undefined };
  render(
    <MemoryRouter initialEntries={["/projects/demo/schedules"]}>
      <AuthProvider client={client} initialUser={MAINTAINER}>
        <Routes>
          <Route element={<Outlet context={context} />}>
            <Route path="/projects/:key/schedules" element={<Schedules />} />
          </Route>
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  // Bodies of the PATCH requests sent so far.
  return () => bodies(fetchSpy, "PATCH");
}

function bodies(fetchSpy: ReturnType<typeof fakeClient>["fetchSpy"], method: string) {
  return fetchSpy.mock.calls.filter(([, init]) => init?.method === method).map(([, init]) => JSON.parse(String(init?.body)));
}

async function openEditor() {
  await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
  return within(screen.getByRole("dialog", { name: "Edit schedule" }));
}

describe("schedule editing", () => {
  it("sends only the cron when only the cron changed", async () => {
    const patchBodies = renderSchedules();
    const dialog = await openEditor();
    const cron = dialog.getByLabelText(/^Cron/);
    await userEvent.clear(cron);
    await userEvent.type(cron, "0 4 * * *");
    await userEvent.click(dialog.getByRole("button", { name: "Save schedule" }));
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ cron: "0 4 * * *" });
  });

  it("sends the source, and not the cron, when only the path changed", async () => {
    const patchBodies = renderSchedules();
    const dialog = await openEditor();
    const path = dialog.getByLabelText(/^Path inside/);
    await userEvent.clear(path);
    await userEvent.type(path, "/srv/repos/demo");
    await userEvent.click(dialog.getByRole("button", { name: "Save schedule" }));
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ source: { type: "path", path: "/srv/repos/demo" } });
  });

  it("skips the request when nothing changed", async () => {
    const patchBodies = renderSchedules();
    const dialog = await openEditor();
    await userEvent.click(dialog.getByRole("button", { name: "Save schedule" }));
    expect(await screen.findByText("Schedule saved.")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(patchBodies()).toHaveLength(0);
  });
});

describe("skipped schedule runs", () => {
  async function skippedCell() {
    const table = await screen.findByRole("table");
    const column = within(table).getAllByRole("columnheader").findIndex((header) => header.textContent === "Skipped runs");
    return within(within(table).getAllByRole("row")[1]!).getAllByRole("cell")[column];
  }

  it("shows how many runs found the job queue full, and when the last one did", async () => {
    renderSchedules({ ...STORED, skipped_runs: 3, last_skipped_at: "2026-12-10T03:00:00Z" });
    expect(await skippedCell()).toHaveTextContent(`3, last ${formatDate("2026-12-10T03:00:00Z")}`);
  });

  it("shows a dash for a schedule without skipped runs", async () => {
    renderSchedules({ ...STORED, skipped_runs: 0, last_skipped_at: null });
    expect(await skippedCell()).toHaveTextContent(/^—$/);
  });
});

describe("changedScheduleFields", () => {
  const before: ScheduleInput = { cron: "0 3 * * *", enabled: true, source: { type: "git", url: "https://git.example.com/r.git" }, options: { engines: "auto", sbom: false } };

  it("is empty for identical inputs", () => {
    expect(changedScheduleFields(before, structuredClone(before))).toEqual({});
  });

  it("keeps each changed field and drops the others", () => {
    expect(changedScheduleFields(before, { ...before, enabled: false })).toEqual({ enabled: false });
    expect(changedScheduleFields(before, { ...before, options: { engines: "auto", sbom: true } })).toEqual({ options: { engines: "auto", sbom: true } });
    const source = { type: "git" as const, url: "https://git.example.com/r.git", ref: "main" };
    expect(changedScheduleFields(before, { ...before, cron: "0 4 * * *", source })).toEqual({ cron: "0 4 * * *", source });
  });
});

describe("stored option labels (#315)", () => {
  const BRANCHED: Schedule = { ...STORED, options: { engines: "auto", sbom: false, branch: "release/1.x" } };
  const LEGACY_PATH: Schedule = { ...STORED, options: { engines: "auto", sbom: false, branch: "release/1.x", revision: "abc1234" } };
  const LEGACY_GIT: Schedule = { ...STORED, source: { type: "git", url: "https://git.example.com/r.git" }, options: { engines: "auto", sbom: false, branch: "main" } };

  async function save(dialog: ReturnType<typeof within>) {
    await userEvent.click(dialog.getByRole("button", { name: "Save schedule" }));
  }

  async function setCron(dialog: ReturnType<typeof within>, value: string) {
    const cron = dialog.getByLabelText(/^Cron/);
    await userEvent.clear(cron);
    await userEvent.type(cron, value);
  }

  it("keeps a path schedule's branch when the engines change", async () => {
    const patchBodies = renderSchedules(BRANCHED);
    const dialog = await openEditor();
    const engines = dialog.getByLabelText("Engines");
    await userEvent.clear(engines);
    await userEvent.type(engines, "none");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ options: { branch: "release/1.x", engines: "none", sbom: false } });
  });

  it("keeps the branch when SBOM or fail-on change", async () => {
    const patchBodies = renderSchedules(BRANCHED);
    const dialog = await openEditor();
    await userEvent.click(dialog.getByLabelText("Generate SBOM"));
    await userEvent.selectOptions(dialog.getByLabelText("Fail on"), "high");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ options: { branch: "release/1.x", engines: "auto", sbom: true, fail_on: "high" } });
  });

  it("sends only the cron, and enable sends only enabled, for a schedule with a branch", async () => {
    const patchBodies = renderSchedules(BRANCHED);
    const dialog = await openEditor();
    await setCron(dialog, "0 4 * * *");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ cron: "0 4 * * *" });
    await userEvent.click(await screen.findByRole("button", { name: "Disable" }));
    await waitFor(() => expect(patchBodies()).toHaveLength(2));
    expect(patchBodies()[1]).toEqual({ enabled: false });
  });

  it("says the branch is kept, and sends only the source for a path change", async () => {
    const patchBodies = renderSchedules(BRANCHED);
    const dialog = await openEditor();
    expect(dialog.getByText("Branch label release/1.x is kept. Change it through the API.")).toBeInTheDocument();
    const path = dialog.getByLabelText(/^Path inside/);
    await userEvent.clear(path);
    await userEvent.type(path, "/srv/repos/demo");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ source: { type: "path", path: "/srv/repos/demo" } });
  });

  it("leaves the branch out, with a note, when the source changes to git", async () => {
    const patchBodies = renderSchedules(BRANCHED);
    const dialog = await openEditor();
    await userEvent.click(dialog.getByLabelText(/Git repository/));
    expect(dialog.getByText("Branch label release/1.x is removed on save: git sources take the branch from Ref.")).toBeInTheDocument();
    await userEvent.type(dialog.getByLabelText("Repository URL"), "https://git.example.com/r.git");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ source: { type: "git", url: "https://git.example.com/r.git" }, options: { engines: "auto", sbom: false } });
  });

  it("keeps the branch when the form goes to git and back to path", async () => {
    const patchBodies = renderSchedules(BRANCHED);
    const dialog = await openEditor();
    await userEvent.click(dialog.getByLabelText(/Git repository/));
    await userEvent.click(dialog.getByLabelText(/Server path/));
    await setCron(dialog, "0 4 * * *");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ cron: "0 4 * * *" });
  });

  it("leaves a stored revision out when the options are saved, and keeps the branch", async () => {
    const patchBodies = renderSchedules(LEGACY_PATH);
    const dialog = await openEditor();
    expect(dialog.getByText("Stored revision label abc1234 is not used by runs. It is removed when the options are saved.")).toBeInTheDocument();
    await userEvent.click(dialog.getByLabelText("Generate SBOM"));
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ options: { branch: "release/1.x", engines: "auto", sbom: true } });
  });

  it("does not send the options of a schedule with a stored revision for a cron or path change", async () => {
    const patchBodies = renderSchedules(LEGACY_PATH);
    let dialog = await openEditor();
    await setCron(dialog, "0 4 * * *");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ cron: "0 4 * * *" });
    dialog = await openEditor();
    const path = dialog.getByLabelText(/^Path inside/);
    await userEvent.clear(path);
    await userEvent.type(path, "/srv/repos/demo");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(2));
    expect(patchBodies()[1]).toEqual({ source: { type: "path", path: "/srv/repos/demo" } });
  });

  it("leaves a git schedule's stored branch out when the options are saved", async () => {
    const patchBodies = renderSchedules(LEGACY_GIT);
    const dialog = await openEditor();
    expect(dialog.getByText("Stored branch label main is not used by runs. It is removed when the options or the source are saved.")).toBeInTheDocument();
    await userEvent.click(dialog.getByLabelText("Generate SBOM"));
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ options: { engines: "auto", sbom: true } });
  });

  it("sends options without the branch when a git schedule's ref changes", async () => {
    const patchBodies = renderSchedules(LEGACY_GIT);
    const dialog = await openEditor();
    await userEvent.type(dialog.getByLabelText("Ref (optional)"), "main");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ source: { type: "git", url: "https://git.example.com/r.git", ref: "main" }, options: { engines: "auto", sbom: false } });
  });

  it("sends options without the branch when a git schedule moves to a path", async () => {
    const patchBodies = renderSchedules(LEGACY_GIT);
    const dialog = await openEditor();
    await userEvent.click(dialog.getByLabelText(/Server path/));
    await userEvent.type(dialog.getByLabelText(/^Path inside/), "/srv/repos/demo");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ source: { type: "path", path: "/srv/repos/demo" }, options: { engines: "auto", sbom: false } });
  });

  it("sends only the cron for a git schedule with a stored branch", async () => {
    const patchBodies = renderSchedules(LEGACY_GIT);
    const dialog = await openEditor();
    await setCron(dialog, "0 4 * * *");
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ cron: "0 4 * * *" });
  });

  it("keeps option keys it does not know, without showing their values", async () => {
    const options = { engines: "auto", sbom: false, future_key: "kept-value" } as Schedule["options"];
    const patchBodies = renderSchedules({ ...STORED, options });
    const dialog = await openEditor();
    expect(screen.queryByText(/kept-value/)).not.toBeInTheDocument();
    await userEvent.click(dialog.getByLabelText("Generate SBOM"));
    await save(dialog);
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ options: { future_key: "kept-value", engines: "auto", sbom: true } });
  });

  it("creates a schedule without labels", async () => {
    const { client, fetchSpy } = fakeClient(async (url, init) => {
      if (init.method === "POST") return jsonResponse({ ...STORED, ...JSON.parse(String(init.body)), id: 8 }, 201);
      if (url.pathname.endsWith("/projects/demo/schedules")) return jsonResponse({ items: [BRANCHED], total: 1 });
      return jsonResponse({});
    });
    const context: ProjectContext = { project: PROJECT, canMaintain: true, reloadProject: () => undefined };
    render(
      <MemoryRouter initialEntries={["/projects/demo/schedules"]}>
        <AuthProvider client={client} initialUser={MAINTAINER}>
          <Routes>
            <Route element={<Outlet context={context} />}>
              <Route path="/projects/:key/schedules" element={<Schedules />} />
            </Route>
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );
    const form = within(screen.getByRole("region", { name: "New schedule" }));
    await userEvent.type(form.getByLabelText(/^Cron/), "0 3 * * *");
    await userEvent.type(form.getByLabelText(/^Path inside/), "/srv/repos/demo");
    await userEvent.click(form.getByRole("button", { name: "Create schedule" }));
    await waitFor(() => expect(bodies(fetchSpy, "POST")).toHaveLength(1));
    expect(bodies(fetchSpy, "POST")[0]).toEqual({ cron: "0 3 * * *", enabled: true, source: { type: "path", path: "/srv/repos/demo" }, options: { engines: "auto", sbom: false } });
  });

  it("shows the labels in the list, and marks those runs do not use", async () => {
    renderSchedules(LEGACY_PATH);
    const table = await screen.findByRole("table");
    expect(within(table).getByText("engines auto, branch release/1.x, revision abc1234 (not used by runs)")).toBeInTheDocument();
  });
});

describe("carriedOptions", () => {
  it("keeps keys the form does not edit, minus the labels the source does not take", () => {
    const options = { engines: "all", sbom: true, fail_on: "high", branch: "main", revision: "abc1234", future_key: 1 } as Schedule["options"];
    expect(carriedOptions(options, "path")).toEqual({ branch: "main", future_key: 1 });
    expect(carriedOptions(options, "git")).toEqual({ future_key: 1 });
    expect(carriedOptions(null, "path")).toEqual({});
    expect(carriedOptions(undefined, "git")).toEqual({});
  });
});

describe("optionsSummary", () => {
  it("lists the options and the labels", () => {
    expect(optionsSummary(STORED)).toBe("engines auto");
    expect(optionsSummary({ source: STORED.source, options: { engines: "all", sbom: true, fail_on: "high", branch: "main" } })).toBe("engines all, SBOM, fail on high, branch main");
    expect(optionsSummary({ source: { type: "git", url: "https://git.example.com/r.git" }, options: { branch: "main", revision: "abc1234" } })).toBe(
      "engines auto, branch main (not used by runs), revision abc1234 (not used by runs)",
    );
  });
});
