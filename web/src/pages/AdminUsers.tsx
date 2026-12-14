import { useState, type FormEvent } from "react";
import type { GlobalRole, User } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { Drawer, Empty, ErrorMessage, Loading, Notice, Pagination, StatusBadge, confirmAction, useAction } from "../components/ui";
import { formatDate } from "../lib/format";
import { useClampedPage } from "../lib/paging";
import { useAsync } from "../lib/useAsync";

const PAGE_SIZE = 50;
// Mirror crab_risk_scan/server/security.py: usernames 1-64 characters, passwords 10-1024 characters.
const MAX_USERNAME = 64;
const MIN_PASSWORD = 10;
const MAX_PASSWORD = 1024;

/** Password length as the server counts it (code points), not as the browser's minlength and maxlength do (UTF-16 units). No maxlength is set for that reason. */
function passwordProblem(password: string): string | null {
  const length = Array.from(password).length;
  return length < MIN_PASSWORD || length > MAX_PASSWORD ? `Password must be ${MIN_PASSWORD} to ${MAX_PASSWORD} characters.` : null;
}

function UserForm({ user, onSubmit, onCancel }: { user?: User; onSubmit: (body: { username: string; password?: string; role: GlobalRole; active: boolean }) => Promise<unknown>; onCancel?: () => void }) {
  const [username, setUsername] = useState(user?.username ?? "");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<GlobalRole>(user?.role ?? "member");
  const [active, setActive] = useState(user?.active ?? true);
  const { busy, error, run } = useAction();

  async function submit(event: FormEvent) {
    event.preventDefault();
    const body: { username: string; password?: string; role: GlobalRole; active: boolean } = { username: username.trim(), role, active };
    if (password) body.password = password;
    const done = await run(async () => {
      const problem = password ? passwordProblem(password) : null;
      if (problem) throw new Error(problem);
      await onSubmit(body);
      return true;
    });
    if (done && !user) {
      setUsername("");
      setPassword("");
      setRole("member");
      setActive(true);
    }
  }

  return (
    <form className="form-grid" onSubmit={submit}>
      <ErrorMessage error={error} />
      <label className="field">
        <span>Username</span>
        <input required maxLength={MAX_USERNAME} autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />
      </label>
      <label className="field">
        <span>{user ? "New password (leave empty to keep)" : "Password"}</span>
        <input type="password" required={!user} minLength={MIN_PASSWORD} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </label>
      <label className="field">
        <span>Role</span>
        <select value={role} onChange={(e) => setRole(e.target.value === "admin" ? "admin" : "member")}>
          <option value="member">member</option>
          <option value="admin">admin</option>
        </select>
      </label>
      <label className="field checkbox">
        <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} /> Active
      </label>
      <div className="form-actions">
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {user ? "Save user" : "Create user"}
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

export default function AdminUsers() {
  const { api, user: me } = useAuth();
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useAsync(() => api.users({ page, page_size: PAGE_SIZE }), [page]);
  useClampedPage(page, setPage, data?.total, PAGE_SIZE, loading);
  const [editing, setEditing] = useState<User | null>(null);
  const [notice, setNotice] = useState("");
  const removal = useAction();

  return (
    <div>
      <div className="page-header">
        <h1>Users</h1>
      </div>
      <section className="card" aria-labelledby="new-user">
        <h2 id="new-user">Create user</h2>
        <UserForm
          onSubmit={async (body) => {
            await api.createUser({ ...body, password: body.password ?? "" });
            setNotice(`User ${body.username} created.`);
            reload();
          }}
        />
      </section>
      {notice ? <Notice>{notice}</Notice> : null}
      <ErrorMessage error={error ?? removal.error} />
      {loading && !data ? <Loading /> : null}
      {data ? (
        data.items.length === 0 ? (
          <Empty>No users.</Empty>
        ) : (
          <>
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Username</th>
                  <th scope="col">Role</th>
                  <th scope="col">State</th>
                  <th scope="col">Created</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((user) => (
                  <tr key={user.id}>
                    <td>{user.username}</td>
                    <td>{user.role}</td>
                    <td>
                      <StatusBadge status={user.active ? "active" : "inactive"} />
                    </td>
                    <td>{formatDate(user.created_at)}</td>
                    <td className="row-actions">
                      <button type="button" className="btn" onClick={() => setEditing(user)}>
                        Edit
                      </button>
                      {String(user.id) !== String(me?.id) ? (
                        <button
                          type="button"
                          className="btn btn-danger"
                          disabled={removal.busy}
                          onClick={async () => {
                            if (!confirmAction(`Delete user ${user.username}?`)) return;
                            const done = await removal.run(async () => {
                              await api.deleteUser(user.id);
                              return true;
                            });
                            if (done) {
                              setNotice(`User ${user.username} deleted.`);
                              reload();
                            }
                          }}
                        >
                          Delete
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination page={page} pageSize={PAGE_SIZE} total={data.total} onPage={setPage} />
          </>
        )
      ) : null}
      {editing ? (
        <Drawer title={`Edit ${editing.username}`} onClose={() => setEditing(null)}>
          <UserForm
            user={editing}
            onCancel={() => setEditing(null)}
            onSubmit={async (body) => {
              await api.updateUser(editing.id, body);
              setEditing(null);
              setNotice(`User ${body.username} saved.`);
              reload();
            }}
          />
        </Drawer>
      ) : null}
    </div>
  );
}
