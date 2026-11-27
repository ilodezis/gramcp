import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes, createAppQueryClient } from "../App";
import { PreferencesProvider } from "../lib/preferences";
import { WorkspaceProvider, useWorkspace } from "../state/workspace";
import { makeMockState } from "../test/fixtures";

afterEach(() => {
  vi.restoreAllMocks();
});

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function renderTools() {
  window.localStorage.clear();
  const qc = createAppQueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <PreferencesProvider>
        <MemoryRouter initialEntries={["/settings/tools"]}>
          <AppRoutes />
        </MemoryRouter>
      </PreferencesProvider>
    </QueryClientProvider>,
  );
}

describe("ToolsPage", () => {
  it("enforces ceiling locks, avoids dual preset highlight, and saves via PUT /settings/api/tools", async () => {
    const user = userEvent.setup();
    const state = makeMockState();

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/tools") && init?.method === "PUT") {
        const body = JSON.parse(String(init.body)) as { enabled_tools: string[] };
        state.tools = state.tools.map((t) => ({
          ...t,
          enabled: body.enabled_tools.includes(t.name),
        }));
        return new Response(
          JSON.stringify({ ok: true, enabled_tools: body.enabled_tools, estimated_tokens: 200 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderTools();

    expect(await screen.findByText("Inspect connection status")).toBeInTheDocument();

    // Ceiling-locked tool cannot be toggled
    const lockedSwitch = screen.getByRole("switch", { name: "Toggle delete_messages" });
    expect(lockedSwitch).toBeDisabled();

    // Clicking Standard highlights Standard ONLY, not Daily (even though sets match)
    const dailyBtn = screen.getByRole("button", { name: "Daily" });
    const standardBtn = screen.getByRole("button", { name: "Standard" });
    await user.click(standardBtn);
    expect(standardBtn).toHaveAttribute("aria-pressed", "true");
    expect(dailyBtn).toHaveAttribute("aria-pressed", "false");

    // Toggling send_message brings up SaveBar and saves
    const sendSwitch = screen.getByRole("switch", { name: "Toggle send_message" });
    await user.click(sendSwitch);
    expect(screen.getByRole("button", { name: "Save changes" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/tools?account=personal",
        expect.objectContaining({
          method: "PUT",
          body: JSON.stringify({ enabled_tools: ["status"] }),
        }),
      );
    });
  });

  it("resets discarded tool drafts across A -> B -> A account switches", async () => {
    const user = userEvent.setup();
    const personalState = makeMockState({ account: "personal" });
    const workState = makeMockState({
      account: "work",
      tools: makeMockState().tools.map((t) =>
        t.name === "send_message" ? { ...t, enabled: false } : t,
      ),
    });

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        const body = url.includes("account=work") ? workState : personalState;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderTools();
    const sendSwitch = await screen.findByRole("switch", { name: "Toggle send_message" });
    expect(sendSwitch).toBeChecked();

    // Dirty tool draft on account A ("personal")
    await user.click(sendSwitch);
    expect(sendSwitch).not.toBeChecked();
    expect(screen.getByRole("button", { name: "Save changes" })).toBeInTheDocument();

    // Switch A -> B ("work") and confirm discarding unsaved changes
    await user.selectOptions(screen.getAllByLabelText("Active account")[0]!, "work");
    await user.click(await screen.findByRole("button", { name: "Switch & discard" }));
    await waitFor(() => {
      expect(screen.getByRole("switch", { name: "Toggle send_message" })).not.toBeChecked();
    });
    expect(screen.queryByRole("button", { name: "Save changes" })).not.toBeInTheDocument();

    // Switch B -> A ("personal"): clean server state must be restored without resurrecting discarded draft
    await user.selectOptions(screen.getAllByLabelText("Active account")[0]!, "personal");
    await waitFor(() => {
      expect(screen.getByRole("switch", { name: "Toggle send_message" })).toBeChecked();
    });
    expect(screen.queryByRole("button", { name: "Save changes" })).not.toBeInTheDocument();
  });

  it("resets tool drafts on A -> B -> A even when B state fetch is still pending", async () => {
    const user = userEvent.setup();
    const personalState = makeMockState({ account: "personal" });
    const workDeferred = createDeferred<Response>();

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        if (url.includes("account=work")) {
          return workDeferred.promise;
        }
        return new Response(JSON.stringify(personalState), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    function Harness() {
      const { activeAccount, draftTools, savedTools, toolsDirty, toggleTool, forceSelectAccount } =
        useWorkspace();
      return (
        <div>
          <span data-testid="active-account">{activeAccount ?? ""}</span>
          <span data-testid="draft-tools">{[...draftTools].sort().join(",")}</span>
          <span data-testid="saved-tools">{[...savedTools].sort().join(",")}</span>
          <span data-testid="tools-dirty">{String(toolsDirty)}</span>
          <button type="button" onClick={() => toggleTool("send_message")}>
            toggle-send
          </button>
          <button type="button" onClick={() => forceSelectAccount("work")}>
            switch-work
          </button>
          <button type="button" onClick={() => forceSelectAccount("personal")}>
            switch-personal
          </button>
        </div>
      );
    }

    window.localStorage.clear();
    const qc = createAppQueryClient();
    render(
      <QueryClientProvider client={qc}>
        <PreferencesProvider>
          <WorkspaceProvider>
            <Harness />
          </WorkspaceProvider>
        </PreferencesProvider>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("saved-tools")).toHaveTextContent("send_message,status");
    });

    // Make A dirty, switch to B while B is pending, then switch back to A
    await user.click(screen.getByRole("button", { name: "toggle-send" }));
    expect(screen.getByTestId("tools-dirty")).toHaveTextContent("true");

    await user.click(screen.getByRole("button", { name: "switch-work" }));
    expect(screen.getByTestId("draft-tools")).toHaveTextContent("");
    expect(screen.getByTestId("saved-tools")).toHaveTextContent("");

    await user.click(screen.getByRole("button", { name: "switch-personal" }));
    await waitFor(() => {
      expect(screen.getByTestId("draft-tools")).toHaveTextContent("send_message,status");
    });
    expect(screen.getByTestId("tools-dirty")).toHaveTextContent("false");
  });

  it("does not clobber new account state or notice when slow saveAllChanges settles after forceSelectAccount", async () => {
    const user = userEvent.setup();
    const personalState = makeMockState({ account: "personal" });
    const workState = makeMockState({
      account: "work",
      tools: makeMockState().tools.map((t) =>
        t.name === "send_message" ? { ...t, enabled: false } : t,
      ),
    });

    const putDeferred = createDeferred<Response>();

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        const body = url.includes("account=work") ? workState : personalState;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/tools") && init?.method === "PUT") {
        return putDeferred.promise;
      }
      return new Response("{}", { status: 404 });
    });

    function Harness() {
      const {
        activeAccount,
        draftTools,
        savedTools,
        notice,
        savingAll,
        toggleTool,
        saveAllChanges,
        forceSelectAccount,
      } = useWorkspace();
      return (
        <div>
          <span data-testid="active-account">{activeAccount ?? ""}</span>
          <span data-testid="draft-tools">{[...draftTools].sort().join(",")}</span>
          <span data-testid="saved-tools">{[...savedTools].sort().join(",")}</span>
          <span data-testid="notice">{notice?.text ?? ""}</span>
          <span data-testid="saving">{String(savingAll)}</span>
          <button type="button" onClick={() => toggleTool("send_message")}>
            toggle-send
          </button>
          <button type="button" onClick={() => void saveAllChanges()}>
            save-now
          </button>
          <button type="button" onClick={() => forceSelectAccount("work")}>
            force-work
          </button>
        </div>
      );
    }

    window.localStorage.clear();
    const qc = createAppQueryClient();
    render(
      <QueryClientProvider client={qc}>
        <PreferencesProvider>
          <WorkspaceProvider>
            <Harness />
          </WorkspaceProvider>
        </PreferencesProvider>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("saved-tools")).toHaveTextContent("send_message,status");
    });

    // Make draft dirty on personal and start slow saveAllChanges
    await user.click(screen.getByRole("button", { name: "toggle-send" }));
    expect(screen.getByTestId("draft-tools")).toHaveTextContent("status");
    await user.click(screen.getByRole("button", { name: "save-now" }));
    expect(screen.getByTestId("saving")).toHaveTextContent("true");

    // Force-switch to work while personal PUT is still in-flight
    await user.click(screen.getByRole("button", { name: "force-work" }));
    await waitFor(() => {
      expect(screen.getByTestId("active-account")).toHaveTextContent("work");
      expect(screen.getByTestId("saved-tools")).toHaveTextContent("status");
      expect(screen.getByTestId("draft-tools")).toHaveTextContent("status");
    });
    expect(screen.getByTestId("notice")).toHaveTextContent("");
    expect(screen.getByTestId("saving")).toHaveTextContent("false");

    // Resolve the stale personal PUT with tools that differ from work
    await act(async () => {
      putDeferred.resolve(
        new Response(
          JSON.stringify({ ok: true, enabled_tools: ["status", "send_message"], estimated_tokens: 600 }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
      await Promise.resolve();
    });

    // New account's tools and notice must remain intact
    expect(screen.getByTestId("active-account")).toHaveTextContent("work");
    expect(screen.getByTestId("saved-tools")).toHaveTextContent("status");
    expect(screen.getByTestId("draft-tools")).toHaveTextContent("status");
    expect(screen.getByTestId("notice")).toHaveTextContent("");
    expect(qc.getQueryData(["settings-state", "work"])).toMatchObject({ account: "work" });
    expect(
      (qc.getQueryData(["settings-state", null]) as { tools: { name: string; enabled: boolean }[] } | undefined)
        ?.tools.find((t) => t.name === "send_message")?.enabled,
    ).toBe(true);
  });

  it("updates clean draftTools on same-account refetch while preserving dirty draftTools", async () => {
    const user = userEvent.setup();
    let currentState = makeMockState({ account: "personal" });

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(currentState), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    function Harness() {
      const { draftTools, savedTools, toolsDirty, toggleTool, refetchState } = useWorkspace();
      return (
        <div>
          <span data-testid="draft-tools">{[...draftTools].sort().join(",")}</span>
          <span data-testid="saved-tools">{[...savedTools].sort().join(",")}</span>
          <span data-testid="tools-dirty">{String(toolsDirty)}</span>
          <button type="button" onClick={() => void refetchState()}>
            refetch-now
          </button>
          <button type="button" onClick={() => toggleTool("status")}>
            toggle-status
          </button>
        </div>
      );
    }

    window.localStorage.clear();
    const qc = createAppQueryClient();
    render(
      <QueryClientProvider client={qc}>
        <PreferencesProvider>
          <WorkspaceProvider>
            <Harness />
          </WorkspaceProvider>
        </PreferencesProvider>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("saved-tools")).toHaveTextContent("send_message,status");
    });
    expect(screen.getByTestId("draft-tools")).toHaveTextContent("send_message,status");
    expect(screen.getByTestId("tools-dirty")).toHaveTextContent("false");

    // Server state changes while user has no unsaved edits; refetch must sync draftTools cleanly
    currentState = makeMockState({
      account: "personal",
      tools: makeMockState().tools.map((t) =>
        t.name === "send_message" ? { ...t, enabled: false } : t,
      ),
    });
    await user.click(screen.getByRole("button", { name: "refetch-now" }));
    await waitFor(() => {
      expect(screen.getByTestId("saved-tools")).toHaveTextContent("status");
      expect(screen.getByTestId("draft-tools")).toHaveTextContent("status");
    });
    expect(screen.getByTestId("tools-dirty")).toHaveTextContent("false");

    // Now make a local draft edit and refetch updated server state; local edit must be preserved
    await user.click(screen.getByRole("button", { name: "toggle-status" }));
    expect(screen.getByTestId("draft-tools")).toHaveTextContent("");
    expect(screen.getByTestId("tools-dirty")).toHaveTextContent("true");

    currentState = makeMockState({ account: "personal" });
    await user.click(screen.getByRole("button", { name: "refetch-now" }));
    await waitFor(() => {
      expect(screen.getByTestId("saved-tools")).toHaveTextContent("send_message,status");
    });
    expect(screen.getByTestId("draft-tools")).toHaveTextContent("");
    expect(screen.getByTestId("tools-dirty")).toHaveTextContent("true");
  });
});
