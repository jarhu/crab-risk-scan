import { fireEvent, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import AdminUsers from "../pages/AdminUsers";
import { ADMIN, fakeClient, jsonResponse, renderRoute } from "./helpers";

function renderUsers() {
  const created: unknown[] = [];
  const { client } = fakeClient(async (url, init) => {
    if (init.method === "POST") {
      created.push(JSON.parse(String(init.body)));
      return jsonResponse({ id: 9, username: "alice", role: "member", active: true, memberships: [] }, 201);
    }
    if (url.pathname.endsWith("/users")) return jsonResponse({ items: [], total: 0 });
    return jsonResponse({});
  });
  renderRoute(<AdminUsers />, { path: "/admin/users", url: "/admin/users", client, user: ADMIN });
  return created;
}

describe("user form limits", () => {
  it("matches the server's username and password lengths", async () => {
    renderUsers();
    const form = within(await screen.findByRole("region", { name: "Create user" }));
    expect(form.getByLabelText("Username")).toHaveAttribute("maxlength", "64");
    const password = form.getByLabelText("Password");
    expect(password).toHaveAttribute("minlength", "10");
    // The upper bound is checked in code points on submit; a maxlength would count UTF-16 units.
    expect(password).not.toHaveAttribute("maxlength");
  });

  it("counts password characters as the server does before sending", async () => {
    const created = renderUsers();
    const region = await screen.findByRole("region", { name: "Create user" });
    const form = within(region);
    await userEvent.type(form.getByLabelText("Username"), "alice");
    // Five astral characters are ten UTF-16 units, so the browser's minlength accepts them; the server counts five.
    fireEvent.change(form.getByLabelText("Password"), { target: { value: "\u{1F511}".repeat(5) } });
    fireEvent.submit(region.querySelector("form")!);
    expect(await form.findByRole("alert")).toHaveTextContent("Password must be 10 to 1024 characters.");
    expect(created).toHaveLength(0);

    fireEvent.change(form.getByLabelText("Password"), { target: { value: "correct-horse" } });
    fireEvent.submit(region.querySelector("form")!);
    expect(await screen.findByText("User alice created.")).toBeInTheDocument();
    expect(created).toEqual([{ username: "alice", password: "correct-horse", role: "member", active: true }]);
  });
});
