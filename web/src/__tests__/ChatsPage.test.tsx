import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes, createAppQueryClient } from "../App";
import type { DialogsResponse } from "../api/types";
import { PreferencesProvider } from "../lib/preferences";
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

function renderChats() {
  window.localStorage.clear();
  const qc = createAppQueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <PreferencesProvider>
        <MemoryRouter initialEntries={["/settings/chats"]}>
          <AppRoutes />
        </MemoryRouter>
      </PreferencesProvider>
    </QueryClientProvider>,
  );
}

describe("ChatsPage", () => {
  it("handles username drift re-pin, conflict badge, manual peer resolution, and PUT /settings/api/chats", async () => {
    const user = userEvent.setup();
    const state = makeMockState();
    const dialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "104209381",
          kind: "user",
          title: "Alex Rivera",
          username: "alex_new",
          pinned_username: "alex_old",
          username_mismatch: true,
          allow_send: true,
          block_read: false,
        },
        {
          peer_id: "-1001122334455",
          kind: "channel",
          title: "Private Archive",
          username: null,
          pinned_username: null,
          username_mismatch: false,
          allow_send: true,
          block_read: true,
        },
      ],
    };

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs/resolve") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            peer_id: "555000",
            kind: "user",
            title: "Bob",
            username: "bob_dev",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.startsWith("/settings/api/dialogs")) {
        return new Response(JSON.stringify(dialogs), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/chats") && init?.method === "PUT") {
        return new Response(
          JSON.stringify({ ok: true, allow_send_count: 3, block_read_count: 1 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();

    expect(await screen.findByText("Alex Rivera")).toBeInTheDocument();
    expect(screen.getByText(/Conflict: Block Read overrides Send/i)).toBeInTheDocument();

    // Re-pin drifted handle
    await user.click(screen.getByRole("button", { name: "Re-pin @alex_new" }));
    expect(screen.getByRole("button", { name: "Save changes" })).toBeInTheDocument();

    // Add a new peer via resolve endpoint
    await user.click(screen.getByRole("button", { name: "Add peer" }));
    await user.type(screen.getByPlaceholderText(/Peer ID, @username, or me/i), "@bob_dev");
    await user.click(screen.getByRole("button", { name: "Resolve & add" }));

    expect(await screen.findByText("Bob")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/chats?account=personal",
        expect.objectContaining({
          method: "PUT",
          body: expect.stringContaining('"pinned_username":"alex_new"'),
        }),
      );
    });
  });

  it("does not flag pinned_only rows as handle drift while still flagging live missing usernames", async () => {
    const user = userEvent.setup();
    const state = makeMockState({
      chat_summary: { allow_send_count: 2, block_read_count: 0, mismatch_count: 1 },
    });
    const dialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "300001",
          kind: "user",
          title: "Pinned Alice",
          username: null,
          pinned_username: "pinned_alice",
          username_mismatch: false,
          allow_send: true,
          block_read: false,
          pinned_only: true,
        },
        {
          peer_id: "300002",
          kind: "user",
          title: "Gone Handle",
          username: null,
          pinned_username: "gone_handle",
          username_mismatch: true,
          allow_send: true,
          block_read: false,
          pinned_only: false,
        },
      ],
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs")) {
        return new Response(JSON.stringify(dialogs), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();

    expect(await screen.findByText("Pinned Alice")).toBeInTheDocument();
    expect(screen.getByText("Gone Handle")).toBeInTheDocument();

    // Only the live dialog without a username should count as handle drift.
    expect(screen.getByRole("button", { name: "Drift (1)" })).toBeInTheDocument();
    expect(screen.queryByText(/Pinned @pinned_alice, live is no username/)).not.toBeInTheDocument();
    expect(screen.getByText(/Pinned @gone_handle, live is no username/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Drift (1)" }));
    expect(screen.queryByText("Pinned Alice")).not.toBeInTheDocument();
    expect(screen.getByText("Gone Handle")).toBeInTheDocument();
  });

  it("does not show handle drift before or after saving when upstream_ok is false", async () => {
    const user = userEvent.setup();
    const state = makeMockState({
      chat_summary: { allow_send_count: 2, block_read_count: 0, mismatch_count: 0 },
    });
    const dialogs: DialogsResponse = {
      upstream_ok: false,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "300003",
          kind: "user",
          title: "Offline Bob",
          username: null,
          pinned_username: "offline_bob",
          username_mismatch: false,
          allow_send: true,
          block_read: false,
          pinned_only: false,
        },
        {
          peer_id: "300004",
          kind: "user",
          title: "Extra Carol",
          username: null,
          pinned_username: null,
          username_mismatch: false,
          allow_send: false,
          block_read: false,
          pinned_only: false,
        },
      ],
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs")) {
        return new Response(JSON.stringify(dialogs), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/chats") && init?.method === "PUT") {
        return new Response(
          JSON.stringify({ ok: true, allow_send_count: 2, block_read_count: 0 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();

    expect(await screen.findByText("Offline Bob")).toBeInTheDocument();
    expect(screen.getByText(/Live Telegram dialog sync failed/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Dismiss" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Drift" })).toBeInTheDocument();
    expect(screen.queryByText(/Handle changed/)).not.toBeInTheDocument();

    // Toggle another chat and save to exercise optimistic cache update in workspace.tsx.
    await user.click(screen.getByLabelText("Allow Send: Extra Carol"));
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Save changes" })).not.toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Drift" })).toBeInTheDocument();
    expect(screen.queryByText(/Handle changed/)).not.toBeInTheDocument();
  });

  it("prompts for confirmation before refreshing when chats have unsaved edits", async () => {
    const user = userEvent.setup();
    const state = makeMockState();
    const dialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "400001",
          kind: "user",
          title: "Dirty Chat",
          username: "dirty_chat",
          pinned_username: null,
          username_mismatch: false,
          allow_send: false,
          block_read: false,
        },
      ],
    };

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs")) {
        return new Response(JSON.stringify(dialogs), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();
    expect(await screen.findByText("Dirty Chat")).toBeInTheDocument();

    // Clean refresh runs immediately without confirmation dialog.
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/dialogs?refresh=1&account=personal",
        expect.anything(),
      );
    });
    const refreshCallsBeforeDirty = fetchMock.mock.calls.filter(([u]) =>
      String(u).includes("refresh=1"),
    ).length;
    expect(refreshCallsBeforeDirty).toBe(1);

    // Make chats dirty, then click Refresh -> ConfirmDialog must open.
    await user.click(screen.getByLabelText("Allow Send: Dirty Chat"));
    await user.click(screen.getByRole("button", { name: "Refresh" }));

    expect(await screen.findByText(/Discard unsaved chat edits\?/i)).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.filter(([u]) => String(u).includes("refresh=1")).length,
    ).toBe(1);

    // Cancelling keeps drafts and skips refresh.
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(
      fetchMock.mock.calls.filter(([u]) => String(u).includes("refresh=1")).length,
    ).toBe(1);

    // Confirming triggers refresh=1.
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await user.click(await screen.findByRole("button", { name: "Refresh & discard" }));
    await waitFor(() => {
      expect(
        fetchMock.mock.calls.filter(([u]) => String(u).includes("refresh=1")).length,
      ).toBe(2);
    });
  });

  it("ignores slow handleRefresh response that resolves after switching accounts", async () => {
    const user = userEvent.setup();
    const personalState = makeMockState({ account: "personal" });
    const workState = makeMockState({ account: "work" });

    const personalDialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "100001",
          kind: "user",
          title: "Personal Chat",
          username: "personal_chat",
          pinned_username: null,
          username_mismatch: false,
          allow_send: false,
          block_read: false,
        },
      ],
    };
    const staleRefreshDialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "199999",
          kind: "user",
          title: "Stale Refreshed Personal",
          username: "stale_personal",
          pinned_username: "stale_personal",
          username_mismatch: false,
          allow_send: true,
          block_read: false,
        },
      ],
    };
    const workDialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "200001",
          kind: "user",
          title: "Work Chat",
          username: "work_chat",
          pinned_username: null,
          username_mismatch: false,
          allow_send: false,
          block_read: false,
        },
      ],
    };

    const refreshDeferred = createDeferred<Response>();
    let refreshSignal: AbortSignal | undefined;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        const body = url.includes("account=work") ? workState : personalState;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs")) {
        if (url.includes("refresh=1") && url.includes("account=personal")) {
          refreshSignal = init?.signal ?? undefined;
          return refreshDeferred.promise;
        }
        const body = url.includes("account=work") ? workDialogs : personalDialogs;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();
    expect(await screen.findByText("Personal Chat")).toBeInTheDocument();

    // Start slow refresh on personal
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(refreshSignal).toBeDefined();
    });
    expect(refreshSignal?.aborted).toBe(false);

    // Switch to work while personal refresh is still in-flight
    await user.selectOptions(screen.getAllByLabelText("Active account")[0]!, "work");
    expect(await screen.findByText("Work Chat")).toBeInTheDocument();
    expect(refreshSignal?.aborted).toBe(true);

    // Even if the underlying fetch resolves late with stale data, work's dialogs & drafts stay intact
    await act(async () => {
      refreshDeferred.resolve(
        new Response(JSON.stringify(staleRefreshDialogs), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
      await Promise.resolve();
    });

    expect(screen.getByText("Work Chat")).toBeInTheDocument();
    expect(screen.queryByText("Stale Refreshed Personal")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save changes" })).not.toBeInTheDocument();
  });

  it("ignores slow handleAddPeer response that resolves after switching accounts", async () => {
    const user = userEvent.setup();
    const personalState = makeMockState({ account: "personal" });
    const workState = makeMockState({ account: "work" });

    const personalDialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "100001",
          kind: "user",
          title: "Personal Chat",
          username: "personal_chat",
          pinned_username: null,
          username_mismatch: false,
          allow_send: false,
          block_read: false,
        },
      ],
    };
    const workDialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "200001",
          kind: "user",
          title: "Work Chat",
          username: "work_chat",
          pinned_username: null,
          username_mismatch: false,
          allow_send: false,
          block_read: false,
        },
      ],
    };

    const resolveDeferred = createDeferred<Response>();
    let resolveSignal: AbortSignal | undefined;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        const body = url.includes("account=work") ? workState : personalState;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs/resolve") && init?.method === "POST") {
        resolveSignal = init?.signal ?? undefined;
        return resolveDeferred.promise;
      }
      if (url.startsWith("/settings/api/dialogs")) {
        const body = url.includes("account=work") ? workDialogs : personalDialogs;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();
    expect(await screen.findByText("Personal Chat")).toBeInTheDocument();

    // Open Add peer form and submit slow resolve request on personal
    await user.click(screen.getByRole("button", { name: "Add peer" }));
    await user.type(screen.getByPlaceholderText(/Peer ID, @username, or me/i), "@late_peer");
    await user.click(screen.getByRole("button", { name: "Resolve & add" }));

    await waitFor(() => {
      expect(resolveSignal).toBeDefined();
    });
    expect(resolveSignal?.aborted).toBe(false);

    // Switch to work while resolve is still pending
    await user.selectOptions(screen.getAllByLabelText("Active account")[0]!, "work");
    expect(await screen.findByText("Work Chat")).toBeInTheDocument();
    expect(resolveSignal?.aborted).toBe(true);
    expect(screen.queryByPlaceholderText(/Peer ID, @username, or me/i)).not.toBeInTheDocument();

    // Resolve late: peer must not be injected into work's list, drafts, or notices
    await act(async () => {
      resolveDeferred.resolve(
        new Response(
          JSON.stringify({
            peer_id: "777000",
            kind: "user",
            title: "Late Peer",
            username: "late_peer",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
      await Promise.resolve();
    });

    expect(screen.getByText("Work Chat")).toBeInTheDocument();
    expect(screen.queryByText("Late Peer")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save changes" })).not.toBeInTheDocument();
    expect(screen.queryByText(/Late Peer/i)).not.toBeInTheDocument();
  });

  it("uses canonical-ID offline fallback on 502 but surfaces not-found error on online 404", async () => {
    const user = userEvent.setup();
    const state = makeMockState();
    const dialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [],
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs/resolve") && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { query: string };
        if (body.query === "123456") {
          return new Response(JSON.stringify({ error: "Peer not found" }), {
            status: 404,
            headers: { "content-type": "application/json" },
          });
        }
        if (body.query === "@missing_user") {
          return new Response(JSON.stringify({ error: "Username not found" }), {
            status: 404,
            headers: { "content-type": "application/json" },
          });
        }
        if (body.query === "-1009876543210") {
          return new Response(JSON.stringify({ error: "Telegram offline" }), {
            status: 502,
            headers: { "content-type": "application/json" },
          });
        }
      }
      if (url.startsWith("/settings/api/dialogs")) {
        return new Response(JSON.stringify(dialogs), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();
    await screen.findByText(/No dialogs available/i);

    // Online 404 for numeric ID must NOT silently add via fallback
    await user.click(screen.getByRole("button", { name: "Add peer" }));
    const peerInput = screen.getByPlaceholderText(/Peer ID, @username, or me/i);
    await user.type(peerInput, "123456");
    await user.click(screen.getByRole("button", { name: "Resolve & add" }));

    expect(await screen.findByText(/Failed to resolve peer: Peer not found/i)).toBeInTheDocument();
    expect(screen.queryByText("123456")).not.toBeInTheDocument();

    // Online 404 for @username must surface server 404 error, not "resolver unavailable"
    await user.clear(peerInput);
    await user.type(peerInput, "@missing_user");
    await user.click(screen.getByRole("button", { name: "Resolve & add" }));

    expect(await screen.findByText(/Failed to resolve peer: Username not found/i)).toBeInTheDocument();
    expect(screen.queryByText(/backend dialog resolver is unavailable/i)).not.toBeInTheDocument();

    // Offline 502 for canonical ID falls back to manual peer entry
    await user.clear(peerInput);
    await user.type(peerInput, "-1009876543210");
    await user.click(screen.getByRole("button", { name: "Resolve & add" }));

    expect(await screen.findByText(/Added -1009876543210 \(-1009876543210\) to draft list/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save changes" })).toBeInTheDocument();
  });

  it("allows clearing a drifted pinned_username when live dialog.username is null", async () => {
    const user = userEvent.setup();
    const state = makeMockState({
      chat_summary: { allow_send_count: 1, block_read_count: 0, mismatch_count: 1 },
    });
    const dialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "strict",
      dialogs: [
        {
          peer_id: "300002",
          kind: "user",
          title: "Gone Handle",
          username: null,
          pinned_username: "gone_handle",
          username_mismatch: true,
          allow_send: true,
          block_read: false,
          pinned_only: false,
        },
      ],
    };

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs")) {
        return new Response(JSON.stringify(dialogs), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/chats") && init?.method === "PUT") {
        return new Response(
          JSON.stringify({ ok: true, allow_send_count: 1, block_read_count: 0 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();

    expect(await screen.findByText("Gone Handle")).toBeInTheDocument();
    expect(screen.getByText(/Pinned @gone_handle, live is no username/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Clear pin" }));
    expect(screen.queryByText(/Handle changed/)).not.toBeInTheDocument();
    expect(screen.getByText("Pinned ID 300002")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/chats?account=personal",
        expect.objectContaining({
          method: "PUT",
          body: expect.stringContaining('"pinned_username":null'),
        }),
      );
    });
  });

  it("displays warning banner in ChatsPage when runtime whitelist_mode is off", async () => {
    const state = makeMockState({
      policy: {
        ...makeMockState().policy,
        whitelist_mode: "off",
        whitelist_mode_overridden: true,
      },
    });
    const dialogs: DialogsResponse = {
      upstream_ok: true,
      whitelist_mode: "off",
      dialogs: [],
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/dialogs")) {
        return new Response(JSON.stringify(dialogs), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderChats();
    expect(
      await screen.findByText(/Whitelist mode is Off for this account/i),
    ).toBeInTheDocument();
  });
});
