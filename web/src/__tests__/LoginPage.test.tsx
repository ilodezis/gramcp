import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes, createAppQueryClient } from "../App";
import { PreferencesProvider } from "../lib/preferences";
import { makeMockState } from "../test/fixtures";

function renderLogin(initialEntry = "/settings/login") {
  window.history.replaceState({}, "", initialEntry);
  const qc = createAppQueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <PreferencesProvider>
        <MemoryRouter initialEntries={[initialEntry]}>
          <AppRoutes />
        </MemoryRouter>
      </PreferencesProvider>
    </QueryClientProvider>,
  );
}

describe("LoginPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("displays OAuth continuation note when next targets /oauth/authorize and toggles password visibility", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "unauthorized" }), {
        status: 401,
        headers: { "content-type": "application/json" },
      }),
    );

    renderLogin("/settings/login?next=%2Foauth%2Fauthorize%3Fclient_id%3Dabc");

    expect(
      screen.getByText(/review and approve the OAuth 2\.1 client authorization/i),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Dismiss" })).not.toBeInTheDocument();

    const pwInput = screen.getByLabelText("Password") as HTMLInputElement;
    expect(pwInput.type).toBe("password");

    await user.click(screen.getByRole("button", { name: "Show password" }));
    expect(pwInput.type).toBe("text");
    expect(screen.getByRole("button", { name: "Hide password" })).toBeInTheDocument();
  });

  it("renders invalid credential error on 401 and lockout timer on 429", async () => {
    const user = userEvent.setup();
    let loginAttempts = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : "";
      const method = init?.method ?? "GET";
      if (url.startsWith("/settings/api/state") && method === "GET") {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/login" && method === "POST") {
        loginAttempts += 1;
        if (loginAttempts === 1) {
          return new Response(JSON.stringify({ ok: false, error: "invalid credentials" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({ ok: false, error: "too many failed attempts", retry_after_secs: 95 }),
          {
            status: 429,
            headers: { "content-type": "application/json", "Retry-After": "95" },
          },
        );
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    renderLogin();
    const pwInput = screen.getByLabelText("Password");
    const submitBtn = screen.getByRole("button", { name: "Sign in" });

    await user.type(pwInput, "wrong");
    await user.click(submitBtn);

    expect(await screen.findByRole("alert")).toHaveTextContent(/Invalid password/i);

    await user.click(submitBtn);
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/01:3/);
      expect(screen.getByRole("button", { name: "Sign in" })).toBeDisabled();
    });
  });

  it("redirects automatically when an existing session or CF Access header succeeds on mount", async () => {
    const state = makeMockState();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : "";
      if (url.startsWith("/settings/api/state")) {
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    renderLogin("/settings/login?next=%2Fsettings%2Ftools");

    expect(await screen.findByText("send_message")).toBeInTheDocument();
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
  });

  it("never redirects back to /settings/login when next or redirect_to points to /settings/login", async () => {
    const user = userEvent.setup();
    const state = makeMockState();
    let authed = false;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : "";
      if (url.startsWith("/settings/api/state")) {
        if (!authed) {
          return new Response(JSON.stringify({ error: "unauthorized" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(JSON.stringify(state), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "/settings/api/login" && init?.method === "POST") {
        authed = true;
        return new Response(
          JSON.stringify({ ok: true, redirect_to: "/settings/login?next=%2Fsettings%2Flogin" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    renderLogin("/settings/login?next=%2Fsettings%2Flogin%3Floop%3D1");

    await user.type(screen.getByLabelText("Password"), "secret");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByText("send_message")).toBeInTheDocument();
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
  });

  it("renders RU locale on LoginPage when language is switched to ru", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "unauthorized" }), {
        status: 401,
        headers: { "content-type": "application/json" },
      }),
    );

    renderLogin("/settings/login");
    await user.click(screen.getByRole("button", { name: "ru" }));

    expect(screen.getByText("Вход администратора")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Войти" })).toBeInTheDocument();
  });
});
