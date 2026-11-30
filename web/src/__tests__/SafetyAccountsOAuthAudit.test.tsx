import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes, createAppQueryClient } from "../App";
import type { AuditResponse, QrLoginSnapshot } from "../api/types";
import { PreferencesProvider } from "../lib/preferences";
import { makeMockState } from "../test/fixtures";

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function renderAt(path: string, initialLang?: "en" | "ru") {
  window.localStorage.clear();
  if (initialLang) {
    window.localStorage.setItem("gramcp_lang", initialLang);
  }
  const qc = createAppQueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <PreferencesProvider>
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes />
        </MemoryRouter>
      </PreferencesProvider>
    </QueryClientProvider>,
  );
}

describe("Safety, Accounts/QR, OAuth, and Audit pages", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });
  it("toggles kill switch and saves signature in SafetyPolicyPage", async () => {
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
      if (url.startsWith("/settings/api/pause") && init?.method === "POST") {
        state.sending_paused = true;
        return new Response(JSON.stringify({ ok: true, sending_paused: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/signature") && init?.method === "PUT") {
        const body = JSON.parse(String(init.body));
        const eff = { ...body, is_override: true };
        state.effective_signature = eff;
        return new Response(JSON.stringify({ ok: true, effective_signature: eff }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/safety");
    expect(await screen.findByText("Outbound sending is active")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Pause all sending" }));
    expect(await screen.findByText("Outbound sending is paused")).toBeInTheDocument();

    const textInput = screen.getByLabelText("Signature text");
    await user.clear(textInput);
    await user.type(textInput, "-- Bot");
    await user.click(screen.getByRole("button", { name: "Save signature" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/signature?account=personal",
        expect.objectContaining({ method: "PUT" }),
      );
    });
  });

  it("handles QR -> 2FA -> authorized flow and dynamic account removal via ConfirmDialog (never window.confirm)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup();
    const confirmSpy = vi.spyOn(window, "confirm");
    const state = makeMockState();

    const qrStartSnap: QrLoginSnapshot = {
      login_id: "login-1",
      alias: "sales",
      display_name: "Sales Bot",
      phase: "pending_qr",
      qr_svg_data_uri: "data:image/svg+xml;base64,PHN2Zy8+",
      expires_at_ms: Date.now() + 120_000,
    };
    const qr2faSnap: QrLoginSnapshot = {
      login_id: "login-1",
      alias: "sales",
      display_name: "Sales Bot",
      phase: "needs_2fa",
      hint: "favorite cat",
      expires_at_ms: Date.now() + 120_000,
    };
    const qrDoneSnap: QrLoginSnapshot = {
      login_id: "login-1",
      alias: "sales",
      display_name: "Sales Bot",
      phase: "authorized",
      activated: true,
    };

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/start" && init?.method === "POST") {
        return new Response(JSON.stringify(qrStartSnap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/login-1") {
        return new Response(JSON.stringify(qr2faSnap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/login-1/2fa" && init?.method === "POST") {
        state.accounts.push({
          alias: "sales",
          display_name: "Sales Bot",
          is_default: false,
          is_static: false,
          sending_paused: false,
          hard_ceiling: ["read", "organize", "send"],
          whitelist_mode: "strict",
        });
        return new Response(JSON.stringify(qrDoneSnap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/work" && init?.method === "DELETE") {
        state.accounts = state.accounts.filter((a) => a.alias !== "work");
        return new Response(JSON.stringify({ ok: true, alias: "work" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/accounts");
    expect((await screen.findAllByText("Work Ops")).length).toBeGreaterThan(0);

    // Remove dynamic account via ConfirmDialog
    await user.click(screen.getByRole("button", { name: "Remove" }));
    expect(screen.getByText(/Remove dynamic account "work"\?/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Remove account" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/accounts/work",
        expect.objectContaining({ method: "DELETE" }),
      );
    });
    expect(confirmSpy).not.toHaveBeenCalled();

    // Start QR login flow
    await user.click(screen.getByRole("button", { name: "Add account (QR)" }));
    await user.type(screen.getByLabelText("Account alias"), "sales");
    await user.click(screen.getByRole("button", { name: "Generate QR code" }));

    expect(await screen.findByAltText("Telegram QR Login")).toHaveAttribute(
      "src",
      "data:image/svg+xml;base64,PHN2Zy8+",
    );

    // Advance fake clock for poll -> needs_2fa -> submit 2FA -> authorized
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(await screen.findByText(/Password hint: favorite cat/i)).toBeInTheDocument();
    await user.type(screen.getByLabelText("2FA Cloud Password"), "secret-2fa");
    await user.click(screen.getByRole("button", { name: "Verify password" }));

    expect(await screen.findByText(/Account "sales" authorized and active\./i)).toBeInTheDocument();
  });

  it("revokes OAuth clients via ConfirmDialog without window.confirm", async () => {
    const user = userEvent.setup();
    const confirmSpy = vi.spyOn(window, "confirm");
    const state = makeMockState();

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/oauth/clients/cli_1/revoke" && init?.method === "POST") {
        state.oauth.clients = [];
        return new Response(
          JSON.stringify({ ok: true, client_id: "cli_1", revoked_tokens: 2 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/oauth");
    expect(await screen.findByText("Claude Desktop")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Revoke" }));
    expect(screen.getByText(/Revoke OAuth client "Claude Desktop"\?/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Revoke client" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/oauth/clients/cli_1/revoke",
        expect.objectContaining({ method: "POST" }),
      );
    });
    expect(confirmSpy).not.toHaveBeenCalled();
  });

  it("switches audit account scope to all and expands JSON details", async () => {
    const user = userEvent.setup();
    const state = makeMockState();
    const audit: AuditResponse = {
      events: [
        {
          id: 99,
          account_id: "__global__",
          ts_ms: 1795501000000,
          event_type: "allow_send_added",
          tool_name: "send_message",
          target_peer: "12345",
          reason: null,
          high_risk: false,
          details: { chars: 42, signature_applied: true },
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
      if (url.startsWith("/settings/api/audit")) {
        return new Response(JSON.stringify(audit), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/audit");
    expect((await screen.findAllByText("send_message")).length).toBeGreaterThan(0);

    const scopeSelect = screen.getByLabelText("Account scope");
    await user.selectOptions(scopeSelect, "all");

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("scope=all"),
        expect.anything(),
      );
    });

    const expandBtns = screen.getAllByRole("button", { expanded: false });
    await user.click(expandBtns[0]!);
    expect(screen.getAllByText(/"signature_applied": true/).length).toBeGreaterThan(0);
  });

  it("keeps polling across repeated pending_qr snapshots, rotates QR, and calls POST /activate on authorized", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup();
    const state = makeMockState();
    const fixedExpiry = Date.now() + 120_000;

    const svgInitial = "data:image/svg+xml;base64,PHN2ZyBpZD0iMSI+PC9zdmc+";
    const svgRotated = "data:image/svg+xml;base64,PHN2ZyBpZD0iMiI+PC9zdmc+";

    const startSnap: QrLoginSnapshot = {
      login_id: "login-poll",
      alias: "sales",
      display_name: "Sales Bot",
      phase: "pending_qr",
      qr_svg_data_uri: svgInitial,
      expires_at_ms: fixedExpiry,
    };
    const poll1Snap: QrLoginSnapshot = {
      ...startSnap,
      qr_svg_data_uri: svgInitial,
    };
    const poll2Snap: QrLoginSnapshot = {
      ...startSnap,
      qr_svg_data_uri: svgRotated,
    };
    const poll3UnactivatedSnap: QrLoginSnapshot = {
      login_id: "login-poll",
      alias: "sales",
      display_name: "Sales Bot",
      phase: "authorized",
      activated: false,
    };
    const activatedSnap: QrLoginSnapshot = {
      login_id: "login-poll",
      alias: "sales",
      display_name: "Sales Bot",
      phase: "authorized",
      activated: true,
    };

    let pollCount = 0;
    let activateCount = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/start" && init?.method === "POST") {
        return new Response(JSON.stringify(startSnap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/login-poll/activate" && init?.method === "POST") {
        activateCount += 1;
        state.accounts.push({
          alias: "sales",
          display_name: "Sales Bot",
          is_default: false,
          is_static: false,
          sending_paused: false,
          hard_ceiling: ["read", "organize", "send"],
          whitelist_mode: "strict",
        });
        return new Response(JSON.stringify(activatedSnap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/login-poll") {
        pollCount += 1;
        if (pollCount === 1) {
          return new Response(JSON.stringify(poll1Snap), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (pollCount === 2) {
          return new Response(JSON.stringify(poll2Snap), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(JSON.stringify(poll3UnactivatedSnap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/accounts");
    await user.click(await screen.findByRole("button", { name: "Add account (QR)" }));
    await user.type(screen.getByLabelText("Account alias"), "sales");
    await user.click(screen.getByRole("button", { name: "Generate QR code" }));

    expect(await screen.findByAltText("Telegram QR Login")).toHaveAttribute("src", svgInitial);

    // 1st poll: identical pending_qr (same login_id & expires_at_ms)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(pollCount).toBe(1);
    expect(screen.getByAltText("Telegram QR Login")).toHaveAttribute("src", svgInitial);

    // 2nd poll: rotated QR SVG, still pending_qr
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(pollCount).toBe(2);
    expect(screen.getByAltText("Telegram QR Login")).toHaveAttribute("src", svgRotated);

    // 3rd poll: GET returns authorized, followed by POST /activate before notice fires
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(pollCount).toBe(3);
    expect(activateCount).toBe(1);
    expect(await screen.findByText(/Account "sales" authorized and active\./i)).toBeInTheDocument();
  });

  it("shows Logout button only when auth.mode is password", async () => {
    for (const mode of ["password", "cloudflare_access", "proxy_header"] as const) {
      const state = makeMockState({
        auth: { mode, user: "alice@example.com" },
      });
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const url = String(input);
        if (url.startsWith("/settings/api/state")) {
          return new Response(JSON.stringify(state), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response("{}", { status: 404 });
      });

      const { unmount } = renderAt("/settings/tools");
      expect((await screen.findAllByText("alice@example.com")).length).toBeGreaterThan(0);

      if (mode === "password") {
        expect(screen.getAllByRole("button", { name: "Log out" }).length).toBeGreaterThan(0);
      } else {
        expect(screen.queryByRole("button", { name: "Log out" })).not.toBeInTheDocument();
      }
      unmount();
      vi.restoreAllMocks();
    }
  });

  it("prompts before discarding unsaved signature draft on account switch without showing SaveBar", async () => {
    const user = userEvent.setup();
    const state = makeMockState();

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/safety");
    const textInput = await screen.findByLabelText("Signature text");
    await user.clear(textInput);
    await user.type(textInput, "-- Unsaved draft");

    expect(screen.queryByRole("button", { name: "Save changes" })).not.toBeInTheDocument();

    const accountSelect = screen.getAllByLabelText("Active account")[0]!;
    await user.selectOptions(accountSelect, "work");

    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument();
  });

  it("renders pending scheduled sends and formats sub-MiB byte limits and schedule horizon in SafetyPolicyPage", async () => {
    const state = makeMockState({
      policy: {
        whitelist_mode: "strict",
        safe_delete_only: true,
        safe_delete_window_mins: 60,
        rate_limit: { global_per_hour: 60, per_chat_per_hour: 20 },
        signature: {
          enabled: true,
          text: "\n\n— Sent by AI",
          opt_out_token: "[nosig]",
          collapse_label: "[via AI]",
        },
        hard_ceiling: ["read", "organize", "send"],
        media_max_bytes: 262144,
        in_memory_media_max_bytes: 524288,
        max_schedule_horizon_days: 365,
        transport: "http",
      },
      scheduled_sends: {
        pending_count: 2,
        items: [
          {
            chat_id: "100200300",
            message_id: 77,
            schedule_at_ms: 1795600000000,
            created_at_ms: 1795500000000,
          },
          {
            chat_id: "-100999888",
            message_id: 88,
            schedule_at_ms: 1795603600000,
            created_at_ms: 1795500000000,
          },
        ],
      },
    });

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/safety");

    expect(await screen.findByText("Pending Scheduled Sends")).toBeInTheDocument();
    expect(screen.getByText("100200300")).toBeInTheDocument();
    expect(screen.getByText("77")).toBeInTheDocument();
    expect(screen.getByText("-100999888")).toBeInTheDocument();
    expect(screen.getByText("88")).toBeInTheDocument();

    expect(screen.getByText("256 KiB")).toBeInTheDocument();
    expect(screen.getByText("512 KiB")).toBeInTheDocument();
    expect(screen.queryByText("0 MiB")).not.toBeInTheDocument();
    expect(screen.getByText("365 days")).toBeInTheDocument();
  });

  it("shows persistent error notice when scheduled_cancel has failures on pause", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup();
    const state = makeMockState();

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/pause") && init?.method === "POST") {
        state.sending_paused = true;
        return new Response(
          JSON.stringify({
            ok: true,
            sending_paused: true,
            scheduled_cancel: {
              pending: 2,
              cancelled: 1,
              failed: [
                {
                  chat_id: "-100999888",
                  message_ids: [88],
                  error: "rpc timeout",
                },
              ],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/safety");
    await user.click(await screen.findByRole("button", { name: "Pause all sending" }));

    expect(await screen.findByText("Outbound sending is paused")).toBeInTheDocument();
    const alerts = await screen.findAllByRole("alert");
    const failureAlert = alerts.find((el) => el.textContent?.includes("-100999888"));
    expect(failureAlert).toBeDefined();
    expect(failureAlert?.textContent).toMatch(/1/);

    // Persistent error notice (autoHideMs = 0) must still be visible after 10 seconds.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(
      screen.getAllByRole("alert").some((el) => el.textContent?.includes("-100999888")),
    ).toBe(true);
  });

  it("shows warn toast mentioning cancelled scheduled count on clean pause", async () => {
    const user = userEvent.setup();
    const state = makeMockState();

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/pause") && init?.method === "POST") {
        state.sending_paused = true;
        return new Response(
          JSON.stringify({
            ok: true,
            sending_paused: true,
            scheduled_cancel: {
              pending: 3,
              cancelled: 3,
              failed: [],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/safety");
    await user.click(await screen.findByRole("button", { name: "Pause all sending" }));

    const statusNotice = await screen.findByRole("status");
    expect(statusNotice.textContent).toMatch(/paused/i);
    expect(statusNotice.textContent).toMatch(/3/);
  });

  it("cancels active QR login session server-side when QrLoginDialog unmounts", async () => {
    const user = userEvent.setup();
    const state = makeMockState();

    const qrStartSnap: QrLoginSnapshot = {
      login_id: "login-unmount",
      alias: "sales",
      display_name: "Sales Bot",
      phase: "pending_qr",
      qr_svg_data_uri: "data:image/svg+xml;base64,PHN2Zy8+",
      expires_at_ms: Date.now() + 120_000,
    };

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/start" && init?.method === "POST") {
        return new Response(JSON.stringify(qrStartSnap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/login-unmount/cancel" && init?.method === "POST") {
        return new Response(
          JSON.stringify({ ...qrStartSnap, phase: "cancelled" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    const { unmount } = renderAt("/settings/accounts");
    await user.click(await screen.findByRole("button", { name: "Add account (QR)" }));
    await user.type(screen.getByLabelText("Account alias"), "sales");
    await user.click(screen.getByRole("button", { name: "Generate QR code" }));

    expect(await screen.findByAltText("Telegram QR Login")).toBeInTheDocument();

    unmount();

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/accounts/qr/login-unmount/cancel",
        expect.objectContaining({ method: "POST" }),
      );
    });
  });

  it("cancels needs_2fa QR session on unmount", async () => {
    const user = userEvent.setup();
    const state = makeMockState();

    const qr2faSnap: QrLoginSnapshot = {
      login_id: "login-2fa-unmount",
      alias: "sales",
      display_name: "Sales Bot",
      phase: "needs_2fa",
      hint: "pet",
      expires_at_ms: Date.now() + 120_000,
    };

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/start" && init?.method === "POST") {
        return new Response(JSON.stringify(qr2faSnap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/login-2fa-unmount/cancel" && init?.method === "POST") {
        return new Response(
          JSON.stringify({ ...qr2faSnap, phase: "cancelled" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    const { unmount } = renderAt("/settings/accounts");
    await user.click(await screen.findByRole("button", { name: "Add account (QR)" }));
    await user.type(screen.getByLabelText("Account alias"), "sales");
    await user.click(screen.getByRole("button", { name: "Generate QR code" }));

    expect(await screen.findByLabelText("2FA Cloud Password")).toBeInTheDocument();
    unmount();

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/accounts/qr/login-2fa-unmount/cancel",
        expect.objectContaining({ method: "POST" }),
      );
    });
  });

  it("exposes real backend event filters and tone classes in AuditPage (no dead settings_login_* or allow_send)", async () => {
    const user = userEvent.setup();
    const state = makeMockState();
    const audit: AuditResponse = {
      events: [
        {
          id: 1,
          account_id: "personal",
          ts_ms: 1795501000000,
          event_type: "kill_switch_paused",
          tool_name: "settings_api",
          target_peer: null,
          reason: null,
          high_risk: true,
          details: { sending_paused: true },
        },
        {
          id: 2,
          account_id: "personal",
          ts_ms: 1795501001000,
          event_type: "allow_send_added",
          tool_name: "cli_chats",
          target_peer: "12345",
          reason: null,
          high_risk: false,
          details: null,
        },
        {
          id: 3,
          account_id: "__global__",
          ts_ms: 1795501002000,
          event_type: "login_failed",
          tool_name: "settings_auth",
          target_peer: null,
          reason: null,
          high_risk: true,
          details: null,
        },
        {
          id: 4,
          account_id: "personal",
          ts_ms: 1795501003000,
          event_type: "pre_send",
          tool_name: "send_message",
          target_peer: "12345",
          reason: null,
          high_risk: false,
          details: null,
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
      if (url.startsWith("/settings/api/audit")) {
        return new Response(JSON.stringify(audit), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/audit");
    expect((await screen.findAllByText("login_failed")).length).toBeGreaterThan(0);
    const eventSelect = screen.getByLabelText("All events");

    for (const filterValue of [
      "pre_send",
      "pre_delete",
      "pre_*",
      "allow_send_*",
      "kill_switch_*",
      "scheduled_sends_cancelled",
      "oauth_*",
      "login_*",
      "logout",
      "account_*",
    ]) {
      expect(screen.getByRole("option", { name: filterValue })).toBeInTheDocument();
    }
    expect(screen.queryByRole("option", { name: "settings_login_*" })).not.toBeInTheDocument();
    expect(screen.queryByRole("option", { name: "allow_send" })).not.toBeInTheDocument();

    // Check tone classes on real backend event types
    expect(screen.getAllByText("login_failed")[0]).toHaveClass("text-[var(--danger-ink)]");
    expect(screen.getAllByText("allow_send_added")[0]).toHaveClass("text-[var(--ok-ink)]");
    expect(
      screen.getAllByText("pre_send").some((el) => el.classList.contains("text-[var(--accent-ink)]")),
    ).toBe(true);

    await user.selectOptions(eventSelect, "login_*");
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("event=login_*"),
        expect.anything(),
      );
    });
    expect(screen.getAllByText("login_failed").length).toBeGreaterThan(0);
    expect(screen.queryByText("send_message")).not.toBeInTheDocument();

    await user.selectOptions(eventSelect, "allow_send_*");
    expect(screen.getAllByText("allow_send_added").length).toBeGreaterThan(0);
    expect(screen.queryByText("login_failed")).not.toBeInTheDocument();
  });

  it("keeps sigSavedFlash visible across stateData refetch and clears it on account switch", async () => {
    const user = userEvent.setup();
    const personalState = makeMockState({ account: "personal" });
    const workState = makeMockState({ account: "work" });

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        const body = url.includes("account=work") ? workState : personalState;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/signature") && init?.method === "PUT") {
        const body = JSON.parse(String(init.body));
        const eff = { ...body, is_override: true };
        personalState.effective_signature = eff;
        personalState.policy.signature = body;
        return new Response(JSON.stringify({ ok: true, effective_signature: eff }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/safety");
    const textInput = await screen.findByLabelText("Signature text");
    await user.clear(textInput);
    await user.type(textInput, "-- Updated Footer");
    await user.click(screen.getByRole("button", { name: "Save signature" }));

    // Wait for state refetch + verify inline sigSavedFlash stays visible
    await waitFor(() => {
      expect(screen.getAllByText("Signature saved and active immediately.").length).toBeGreaterThanOrEqual(2);
    });

    // Switch account -> inline sigSavedFlash must clear
    await user.selectOptions(screen.getAllByLabelText("Active account")[0]!, "work");
    await waitFor(() => {
      expect(screen.queryByText("Signature saved and active immediately.")).not.toBeInTheDocument();
    });
  });

  it("cancels late startQrLogin response and ignores late poll error when QrLoginDialog closes and reopens", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup();
    const state = makeMockState();

    const startDeferred = createDeferred<Response>();
    const pollDeferred = createDeferred<Response>();
    let startCall = 0;

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/start" && init?.method === "POST") {
        startCall += 1;
        if (startCall === 1) {
          return startDeferred.promise;
        }
        return new Response(
          JSON.stringify({
            login_id: "fresh-login",
            alias: "fresh",
            display_name: "Fresh",
            phase: "pending_qr",
            qr_svg_data_uri: "data:image/svg+xml;base64,PHN2Zy8+",
            expires_at_ms: Date.now() + 120_000,
          } satisfies QrLoginSnapshot),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url === "/settings/api/accounts/qr/fresh-login") {
        return pollDeferred.promise;
      }
      if (url === "/settings/api/accounts/qr/late-login/cancel" && init?.method === "POST") {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/fresh-login/cancel" && init?.method === "POST") {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/accounts");
    await user.click(await screen.findByRole("button", { name: "Add account (QR)" }));
    await user.type(screen.getByLabelText("Account alias"), "stale");
    await user.click(screen.getByRole("button", { name: "Generate QR code" }));

    // Close and immediately reopen while startQrLogin #1 is still in flight
    await user.click(screen.getAllByRole("button", { name: "Cancel" })[0]!);
    await user.click(screen.getByRole("button", { name: "Add account (QR)" }));

    // Resolve stale startQrLogin #1 late -> must immediately cancel late-login and NOT show QR in reopened modal
    await act(async () => {
      startDeferred.resolve(
        new Response(
          JSON.stringify({
            login_id: "late-login",
            alias: "stale",
            display_name: "",
            phase: "pending_qr",
            qr_svg_data_uri: "data:image/svg+xml;base64,PHN2Zy8+",
            expires_at_ms: Date.now() + 120_000,
          } satisfies QrLoginSnapshot),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/accounts/qr/late-login/cancel",
        expect.objectContaining({ method: "POST" }),
      );
    });
    expect(screen.queryByAltText("Telegram QR Login")).not.toBeInTheDocument();

    // Start fresh QR session and let poll #1 stay in flight
    await user.type(screen.getByLabelText("Account alias"), "fresh");
    await user.click(screen.getByRole("button", { name: "Generate QR code" }));
    expect(await screen.findByAltText("Telegram QR Login")).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });

    // Close and reopen while poll #1 is in flight
    await user.click(screen.getAllByRole("button", { name: "Cancel" })[0]!);
    await user.click(screen.getByRole("button", { name: "Add account (QR)" }));

    // Reject stale poll #1 -> reopened modal must stay clean with zero error alert
    await act(async () => {
      pollDeferred.reject(new Error("Stale poll network failure"));
      await Promise.resolve();
    });

    expect(screen.queryByText(/Stale poll network failure/i)).not.toBeInTheDocument();
  });

  it("shows error in QrLoginDialog when POST /activate fails instead of calling onAuthorized", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup();
    const state = makeMockState();

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/accounts/qr/start" && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            login_id: "login-act-err",
            alias: "sales",
            display_name: "Sales",
            phase: "pending_qr",
            qr_svg_data_uri: "data:image/svg+xml;base64,PHN2Zy8+",
            expires_at_ms: Date.now() + 120_000,
          } satisfies QrLoginSnapshot),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url === "/settings/api/accounts/qr/login-act-err") {
        return new Response(
          JSON.stringify({
            login_id: "login-act-err",
            alias: "sales",
            display_name: "Sales",
            phase: "authorized",
            activated: false,
          } satisfies QrLoginSnapshot),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url === "/settings/api/accounts/qr/login-act-err/activate" && init?.method === "POST") {
        return new Response(JSON.stringify({ error: "activation failed" }), {
          status: 502,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    renderAt("/settings/accounts");
    await user.click(await screen.findByRole("button", { name: "Add account (QR)" }));
    await user.type(screen.getByLabelText("Account alias"), "sales");
    await user.click(screen.getByRole("button", { name: "Generate QR code" }));
    expect(await screen.findByAltText("Telegram QR Login")).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("activation failed");
    expect(screen.queryByText(/Account "sales" authorized and active\./i)).not.toBeInTheDocument();
  });

  it("renders SafetyPolicyPage and AuditPage cleanly in Russian locale", async () => {
    const state = makeMockState();
    const audit: AuditResponse = {
      events: [
        {
          id: 1,
          account_id: "__global__",
          ts_ms: 1795501000000,
          event_type: "login_success",
          tool_name: "settings_auth",
          target_peer: null,
          reason: null,
          high_risk: false,
          details: null,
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
      if (url.startsWith("/settings/api/audit")) {
        return new Response(JSON.stringify(audit), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    const { unmount } = renderAt("/settings/safety", "ru");
    expect(await screen.findByText("Отправка активна")).toBeInTheDocument();
    expect(screen.getByText("Политика и Kill Switch")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Сохранить подпись" })).toBeInTheDocument();
    unmount();

    renderAt("/settings/audit", "ru");
    expect(await screen.findByText("Журнал аудита")).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Все события" })).toBeInTheDocument();
    expect((await screen.findAllByText("сервер")).length).toBeGreaterThan(0);
  });

  it("toggles per-account whitelist_mode on static and dynamic QR accounts and shows warning when off", async () => {
    const user = userEvent.setup();
    const workState = makeMockState({
      account: "work",
      policy: {
        ...makeMockState().policy,
        whitelist_mode: "strict",
        config_whitelist_mode: "strict",
        whitelist_mode_overridden: false,
      },
    });
    const personalState = makeMockState({
      account: "personal",
      policy: {
        ...makeMockState().policy,
        whitelist_mode: "strict",
        config_whitelist_mode: "strict",
        whitelist_mode_overridden: false,
      },
    });

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith("/settings/api/state")) {
        const acct = new URL(url, "http://localhost").searchParams.get("account");
        const payload = acct === "work" ? workState : personalState;
        return new Response(JSON.stringify(payload), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("/settings/api/whitelist-mode") && init?.method === "POST") {
        const acct = new URL(url, "http://localhost").searchParams.get("account") ?? "personal";
        const body = JSON.parse(String(init.body)) as { mode: "strict" | "off" };
        const target = acct === "work" ? workState : personalState;
        const prev = target.policy.whitelist_mode;
        target.policy.whitelist_mode = body.mode;
        target.policy.whitelist_mode_overridden = true;
        target.accounts = target.accounts.map((a) =>
          a.alias === acct ? { ...a, whitelist_mode: body.mode } : a,
        );
        return new Response(
          JSON.stringify({
            ok: true,
            account: acct,
            whitelist_mode: body.mode,
            config_whitelist_mode: "strict",
            whitelist_mode_overridden: true,
            previous_whitelist_mode: prev,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.startsWith("/settings/api/whitelist-mode") && init?.method === "DELETE") {
        const acct = new URL(url, "http://localhost").searchParams.get("account") ?? "personal";
        const target = acct === "work" ? workState : personalState;
        const prev = target.policy.whitelist_mode;
        target.policy.whitelist_mode = "strict";
        target.policy.whitelist_mode_overridden = false;
        target.accounts = target.accounts.map((a) =>
          a.alias === acct ? { ...a, whitelist_mode: "strict" } : a,
        );
        return new Response(
          JSON.stringify({
            ok: true,
            account: acct,
            whitelist_mode: "strict",
            config_whitelist_mode: "strict",
            whitelist_mode_overridden: false,
            previous_whitelist_mode: prev,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    });

    // Dynamic QR account ("work") selected via localStorage.
    window.localStorage.clear();
    window.localStorage.setItem("gramcp_lang", "en");
    window.localStorage.setItem("gramcp_account", "work");
    const qc = createAppQueryClient();
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <PreferencesProvider>
          <MemoryRouter initialEntries={["/settings/safety"]}>
            <AppRoutes />
          </MemoryRouter>
        </PreferencesProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText("Destination Whitelist Mode")).toBeInTheDocument();
    const strictBtn = screen.getByRole("button", { name: "Strict (pinning required)" });
    const offBtn = screen.getByRole("button", { name: "Off (blacklist only)" });
    expect(strictBtn).toHaveAttribute("aria-pressed", "true");
    expect(offBtn).toHaveAttribute("aria-pressed", "false");

    await user.click(offBtn);

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/whitelist-mode?account=work",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ mode: "off" }),
        }),
      );
    });
    expect(
      await screen.findByText(/The agent can send to any chat outside read_blacklist/i),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reset to default" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Reset to default" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/whitelist-mode?account=work",
        expect.objectContaining({ method: "DELETE" }),
      );
    });
    await waitFor(() => {
      expect(
        screen.queryByText(/The agent can send to any chat outside read_blacklist/i),
      ).not.toBeInTheDocument();
    });
    unmount();

    // Also works on static account ("personal").
    renderAt("/settings/safety");
    await screen.findByText("Destination Whitelist Mode");
    await user.click(screen.getByRole("button", { name: "Off (blacklist only)" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/settings/api/whitelist-mode?account=personal",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ mode: "off" }),
        }),
      );
    });
  });
});
