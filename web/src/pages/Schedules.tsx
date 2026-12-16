import { useState, type FormEvent } from "react";
import type { JobOptions, JobSource, Schedule, ScheduleInput } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { EMPTY_JOB, JobFields, jobInputFrom, jobValuesFrom, type JobValues } from "../components/JobFields";
import { useProject } from "../components/Layout";
import { Can, Drawer, Empty, ErrorMessage, Loading, Notice, StatusBadge, confirmAction, useAction } from "../components/ui";
import { formatDate, sourceLabel } from "../lib/format";
import { useAsync } from "../lib/useAsync";

interface ScheduleValues {
  cron: string;
  enabled: boolean;
  job: JobValues;
  /** Stored options the form does not edit, kept so that saving options does not drop them. */
  carried: Record<string, unknown>;
}

const FORM_OPTION_KEYS: ReadonlySet<string> = new Set(["engines", "sbom", "fail_on"]);

/** The stored options a save carries through for a source of `sourceType`: every key the form does
 * not edit, unknown keys included, minus the labels the API rejects on schedules. That is
 * `revision` on every source and `branch` on git sources; runs leave both out anyway. */
export function carriedOptions(options: Record<string, unknown> | JobOptions | null | undefined, sourceType: JobSource["type"]): Record<string, unknown> {
  const carried: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(options ?? {})) {
    if (FORM_OPTION_KEYS.has(key) || key === "revision" || (key === "branch" && sourceType === "git")) continue;
    carried[key] = value;
  }
  return carried;
}

const CRON_PATTERN = "^\\S+\\s+\\S+\\s+\\S+\\s+\\S+\\s+\\S+$";

function scheduleInput(values: ScheduleValues): ScheduleInput {
  const job = jobInputFrom(values.job);
  // The carried options are filtered again for the source the form now holds, so switching to git
  // leaves a path branch out. The form's own options win.
  const options = { ...carriedOptions(values.carried, values.job.type), ...job.options } as JobOptions;
  return { cron: values.cron.trim().replace(/\s+/g, " "), enabled: values.enabled, source: job.source, options };
}

function storedLabel(options: JobOptions | null | undefined, key: "branch" | "revision"): string | null {
  const value: unknown = options?.[key];
  return typeof value === "string" && value !== "" ? value : null;
}

/** The text of the list's Options cell. Labels a run does not use are marked as such. */
export function optionsSummary(schedule: Pick<Schedule, "source" | "options">): string {
  const options = schedule.options ?? {};
  let text = `engines ${options.engines ?? "auto"}`;
  if (options.sbom) text += ", SBOM";
  if (options.fail_on) text += `, fail on ${options.fail_on}`;
  const branch = storedLabel(options, "branch");
  if (branch) text += `, branch ${branch}${schedule.source.type === "git" ? " (not used by runs)" : ""}`;
  const revision = storedLabel(options, "revision");
  if (revision) text += `, revision ${revision} (not used by runs)`;
  return text;
}

/** Notes for the edit form on the stored labels, for the source type the form now holds. */
function labelNotes(stored: Schedule, formType: JobSource["type"]): string[] {
  const notes: string[] = [];
  const branch = storedLabel(stored.options, "branch");
  if (branch && stored.source.type === "git") {
    notes.push(`Stored branch label ${branch} is not used by runs. It is removed when the options or the source are saved.`);
  } else if (branch && formType === "git") {
    notes.push(`Branch label ${branch} is removed on save: git sources take the branch from Ref.`);
  } else if (branch) {
    notes.push(`Branch label ${branch} is kept. Change it through the API.`);
  }
  const revision = storedLabel(stored.options, "revision");
  if (revision) notes.push(`Stored revision label ${revision} is not used by runs. It is removed when the options are saved.`);
  return notes;
}

const SCHEDULE_FIELDS = ["cron", "enabled", "source", "options"] as const;

/** The fields of `after` that differ from `before`. Both sides must come from `scheduleInput`
 * so key order and option defaults match. Options also hold the stored keys the form does not
 * edit, filtered for the target source. An unchanged source is left out of the PATCH body so
 * the server keeps its original owner's scope. */
export function changedScheduleFields(before: ScheduleInput, after: ScheduleInput): Partial<ScheduleInput> {
  const changed: Partial<ScheduleInput> = {};
  for (const key of SCHEDULE_FIELDS) {
    if (JSON.stringify(before[key]) !== JSON.stringify(after[key])) Object.assign(changed, { [key]: after[key] });
  }
  return changed;
}

function ScheduleForm({
  initial,
  stored,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  initial: ScheduleValues;
  stored?: Schedule;
  submitLabel: string;
  onSubmit: (input: ScheduleInput) => Promise<unknown>;
  onCancel?: () => void;
}) {
  const [values, setValues] = useState<ScheduleValues>(initial);
  const { busy, error, run } = useAction();
  async function submit(event: FormEvent) {
    event.preventDefault();
    await run(() => onSubmit(scheduleInput(values)));
  }
  return (
    <form className="form-grid" onSubmit={submit}>
      <ErrorMessage error={error} />
      <label className="field">
        <span>Cron (UTC: minute hour day-of-month month day-of-week)</span>
        <input
          required
          className="mono"
          pattern={CRON_PATTERN}
          title="Five space-separated fields, for example 0 3 * * 1"
          placeholder="0 3 * * *"
          maxLength={120}
          value={values.cron}
          onChange={(e) => setValues({ ...values, cron: e.target.value })}
        />
      </label>
      <label className="field checkbox">
        <input type="checkbox" checked={values.enabled} onChange={(e) => setValues({ ...values, enabled: e.target.checked })} /> Enabled
      </label>
      {stored
        ? labelNotes(stored, values.job.type).map((note) => (
            <p key={note} className="muted small wide">
              {note}
            </p>
          ))
        : null}
      <JobFields values={values.job} onChange={(job) => setValues({ ...values, job })} />
      <div className="form-actions">
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {submitLabel}
        </button>
        {onCancel ? (
          <button type="button" className="btn" onClick={onCancel}>
            Cancel
          </button>
        ) : null}
      </div>
    </form>
  );
}

function editValues(schedule: Schedule): ScheduleValues {
  const options = schedule.options ?? {};
  return { cron: schedule.cron, enabled: schedule.enabled, job: jobValuesFrom(schedule.source, options), carried: carriedOptions(options, schedule.source.type) };
}

export default function Schedules() {
  const { project, canMaintain } = useProject();
  const { api } = useAuth();
  const { data, error, loading, reload } = useAsync(() => api.schedules(project.key), [project.key]);
  const [editing, setEditing] = useState<Schedule | null>(null);
  const [creating, setCreating] = useState(0);
  const [notice, setNotice] = useState("");
  const action = useAction();

  async function mutate(message: string, work: () => Promise<unknown>) {
    const done = await action.run(async () => {
      await work();
      return true;
    });
    if (done) {
      setNotice(message);
      reload();
    }
  }

  return (
    <div>
      <h2>Schedules</h2>
      <p className="muted">
        Schedules queue a scan job at each cron time. Times are UTC. A run that finds the project's job queue full is skipped and counted under Skipped runs.
      </p>
      <Can allowed={canMaintain}>
        <section className="card" aria-labelledby="new-schedule">
          <h3 id="new-schedule">New schedule</h3>
          <ScheduleForm
            key={creating}
            initial={{ cron: "", enabled: true, job: EMPTY_JOB, carried: {} }}
            submitLabel="Create schedule"
            onSubmit={async (input) => {
              await api.createSchedule(project.key, input);
              setCreating((n) => n + 1);
              setNotice("Schedule created.");
              reload();
            }}
          />
        </section>
      </Can>
      {notice ? <Notice>{notice}</Notice> : null}
      <ErrorMessage error={error ?? action.error} />
      {loading && !data ? <Loading /> : null}
      {data ? (
        data.items.length === 0 ? (
          <Empty>No schedules.</Empty>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Cron</th>
                <th scope="col">Source</th>
                <th scope="col">Options</th>
                <th scope="col">State</th>
                <th scope="col">Next run</th>
                <th scope="col">Last run</th>
                <th scope="col">Skipped runs</th>
                {canMaintain ? <th scope="col">Actions</th> : null}
              </tr>
            </thead>
            <tbody>
              {data.items.map((schedule) => (
                <tr key={schedule.id}>
                  <td className="mono">{schedule.cron}</td>
                  <td className="mono small">{sourceLabel(schedule.source)}</td>
                  <td className="small">{optionsSummary(schedule)}</td>
                  <td>
                    <StatusBadge status={schedule.enabled ? "enabled" : "disabled"} />
                  </td>
                  <td>{schedule.enabled ? formatDate(schedule.next_run_at) : "—"}</td>
                  <td>{formatDate(schedule.last_run_at)}</td>
                  <td>{schedule.skipped_runs ? `${schedule.skipped_runs}, last ${formatDate(schedule.last_skipped_at)}` : "—"}</td>
                  <Can allowed={canMaintain}>
                    <td className="row-actions">
                      <button type="button" className="btn" onClick={() => setEditing(schedule)}>
                        Edit
                      </button>
                      <button
                        type="button"
                        className="btn"
                        disabled={action.busy}
                        onClick={() => mutate(schedule.enabled ? "Schedule disabled." : "Schedule enabled.", () => api.updateSchedule(schedule.id, { enabled: !schedule.enabled }))}
                      >
                        {schedule.enabled ? "Disable" : "Enable"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={action.busy}
                        onClick={() => {
                          if (confirmAction("Delete this schedule?")) void mutate("Schedule deleted.", () => api.deleteSchedule(schedule.id));
                        }}
                      >
                        Delete
                      </button>
                    </td>
                  </Can>
                </tr>
              ))}
            </tbody>
          </table>
        )
      ) : null}
      {editing ? (
        <Drawer title="Edit schedule" onClose={() => setEditing(null)}>
          <ScheduleForm
            initial={editValues(editing)}
            stored={editing}
            submitLabel="Save schedule"
            onCancel={() => setEditing(null)}
            onSubmit={async (input) => {
              const changed = changedScheduleFields(scheduleInput(editValues(editing)), input);
              // A source change alone makes the API re-check the stored options against the new source,
              // and it answers 422 for a branch stored on a git schedule. Send the options without it.
              if (editing.source.type === "git" && "branch" in (editing.options ?? {}) && "source" in changed && !("options" in changed)) {
                changed.options = input.options;
              }
              if (Object.keys(changed).length > 0) await api.updateSchedule(editing.id, changed);
              setEditing(null);
              setNotice("Schedule saved.");
              reload();
            }}
          />
        </Drawer>
      ) : null}
    </div>
  );
}
