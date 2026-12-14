import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it } from "vitest";
import { Drawer } from "../components/ui";
import Compare from "../pages/Compare";
import { ADMIN, SCAN, fakeClient, jsonResponse, renderRoute } from "./helpers";

function Harness() {
  const [open, setOpen] = useState(false);
  const [ticks, setTicks] = useState(0);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        Open
      </button>
      <button type="button">Outside</button>
      {open ? (
        // A new onClose on every render, as the pages pass inline arrows.
        <Drawer title="Edit" onClose={() => setOpen(false)}>
          <label>
            Reason <input />
          </label>
          <button type="button" onClick={() => setTicks((value) => value + 1)}>
            Render parent ({ticks})
          </button>
        </Drawer>
      ) : null}
    </>
  );
}

describe("drawer focus", () => {
  it("keeps focus inside while open and returns it to the opener on close", async () => {
    render(<Harness />);
    const opener = screen.getByRole("button", { name: "Open" });
    await userEvent.click(opener);
    const dialog = screen.getByRole("dialog", { name: "Edit" });
    expect(dialog).toHaveFocus();

    // Shift+Tab from the panel goes to the last control; Tab from the last control wraps to the first.
    await userEvent.tab({ shift: true });
    expect(screen.getByRole("button", { name: /Render parent/ })).toHaveFocus();
    await userEvent.tab();
    expect(screen.getByRole("button", { name: "Close" })).toHaveFocus();
    await userEvent.tab({ shift: true });
    expect(screen.getByRole("button", { name: /Render parent/ })).toHaveFocus();

    // A parent render with a new onClose leaves focus on the control the user is on.
    await userEvent.click(screen.getByRole("button", { name: "Render parent (0)" }));
    expect(screen.getByRole("button", { name: "Render parent (1)" })).toHaveFocus();

    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });
});

describe("drawer focus edge cases", () => {
  it("brings focus that left the panel back with Tab or Shift+Tab", async () => {
    render(<Harness />);
    await userEvent.click(screen.getByRole("button", { name: "Open" }));
    screen.getByRole("button", { name: "Outside" }).focus();
    await userEvent.tab();
    expect(screen.getByRole("button", { name: "Close" })).toHaveFocus();
    screen.getByRole("button", { name: "Outside" }).focus();
    await userEvent.tab({ shift: true });
    expect(screen.getByRole("button", { name: /Render parent/ })).toHaveFocus();
  });

  it("moves focus to the main region when the opener is gone after closing", async () => {
    function RowHarness() {
      const [row, setRow] = useState(true);
      const [open, setOpen] = useState(false);
      return (
        <main id="main" tabIndex={-1}>
          {row ? (
            <button type="button" onClick={() => setOpen(true)}>
              Open row
            </button>
          ) : null}
          {open ? (
            <Drawer
              title="Triage"
              onClose={() => {
                setOpen(false);
                setRow(false);
              }}
            >
              <p>Body</p>
            </Drawer>
          ) : null}
        </main>
      );
    }
    render(<RowHarness />);
    await userEvent.click(screen.getByRole("button", { name: "Open row" }));
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.getByRole("main")).toHaveFocus();
  });
});

describe("compare tabs", () => {
  it("move with the arrow keys, Home and End, keeping one tab in the Tab order", async () => {
    const finding = { fingerprint: "f".repeat(64), rule: "rule-new", severity: "high", category: "sast", producer: "bandit", path: "app.py", line: 1 };
    const body = { base: { ...SCAN, id: 1 }, head: { ...SCAN, id: 2 }, new: [finding], fixed: [], unverified: [], unchanged: 0 };
    const { client } = fakeClient(() => jsonResponse(body));
    renderRoute(<Compare />, { path: "/scans/:id/compare", url: "/scans/2/compare?base=1", client, user: ADMIN });
    const added = await screen.findByRole("tab", { name: "New (1)" });
    const fixed = screen.getByRole("tab", { name: "Fixed (0)" });
    const unverified = screen.getByRole("tab", { name: "Unverified (0)" });
    expect(added).toHaveAttribute("tabindex", "0");
    expect(fixed).toHaveAttribute("tabindex", "-1");
    expect(screen.getByRole("tabpanel")).toHaveAccessibleName("New (1)");

    added.focus();
    await userEvent.keyboard("{ArrowRight}");
    expect(fixed).toHaveFocus();
    expect(fixed).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel")).toHaveAccessibleName("Fixed (0)");
    await userEvent.keyboard("{End}");
    expect(unverified).toHaveFocus();
    await userEvent.keyboard("{ArrowRight}");
    expect(added).toHaveFocus();
    await userEvent.keyboard("{ArrowLeft}");
    expect(unverified).toHaveFocus();
    await userEvent.keyboard("{Home}");
    expect(added).toHaveFocus();
    // Modified keys belong to the browser, such as Alt+ArrowRight for Forward.
    await userEvent.keyboard("{Alt>}{ArrowRight}{/Alt}");
    expect(added).toHaveFocus();
    expect(added).toHaveAttribute("aria-selected", "true");
    expect(added).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("rule-new")).toBeInTheDocument();
  });
});
