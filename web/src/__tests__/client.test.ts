import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, apiFetch, safeRedirectTarget } from "../api/client";
import { inferCanonicalClientFallback } from "../lib/peers";

describe("safeRedirectTarget", () => {
  it("accepts safe relative settings and oauth authorize targets including @ in query strings", () => {
    expect(safeRedirectTarget("/settings")).toBe("/settings");
    expect(safeRedirectTarget("/settings/chats")).toBe("/settings/chats");
    expect(safeRedirectTarget("/settings/tools?tab=core")).toBe("/settings/tools?tab=core");
    expect(safeRedirectTarget("/oauth/authorize?client_id=abc&state=1")).toBe(
      "/oauth/authorize?client_id=abc&state=1",
    );
    expect(
      safeRedirectTarget("/oauth/authorize?client_id=abc&state=user@example.com"),
    ).toBe("/oauth/authorize?client_id=abc&state=user@example.com");
    expect(safeRedirectTarget("/settings/audit?q=user@domain.test")).toBe(
      "/settings/audit?q=user@domain.test",
    );
  });

  it("rejects /settings/login targets, open redirects, protocol-relative URLs, @ in path, hashes, and control chars", () => {
    expect(safeRedirectTarget("/settings/login")).toBeNull();
    expect(safeRedirectTarget("/settings/login/")).toBeNull();
    expect(safeRedirectTarget("/settings/login?next=%2Fsettings")).toBeNull();
    expect(safeRedirectTarget("/settings%2Flogin")).toBeNull();
    expect(safeRedirectTarget("https://evil.example/settings")).toBeNull();
    expect(safeRedirectTarget("//evil.example/settings")).toBeNull();
    expect(safeRedirectTarget("//@evil.example/settings")).toBeNull();
    expect(safeRedirectTarget("/settings@evil.example")).toBeNull();
    expect(safeRedirectTarget("/settings%40evil.example")).toBeNull();
    expect(safeRedirectTarget("/oauth/authorize#https://evil.example")).toBeNull();
    expect(safeRedirectTarget("/settings\\evil")).toBeNull();
    expect(safeRedirectTarget("/settings\nSet-Cookie:a=1")).toBeNull();
    expect(safeRedirectTarget("/mcp/default")).toBeNull();
  });
});

describe("apiFetch", () => {
  const originalLocation = window.location;

  afterEach(() => {
    Object.defineProperty(window, "location", {
      configurable: true,
      value: originalLocation,
    });
  });

  it("attaches application/json and default {} body for mutating requests", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );

    const res = await apiFetch<{ ok: boolean }>("/settings/api/oauth/revoke-all", {
      method: "POST",
    });
    expect(res.ok).toBe(true);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [, init] = fetchSpy.mock.calls[0]!;
    expect(init?.method).toBe("POST");
    expect((init?.headers as Record<string, string>)["content-type"]).toBe("application/json");
    expect(init?.body).toBe("{}");
  });

  it("extracts retry_after_secs on HTTP 429", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: false, error: "locked", retry_after_secs: 120 }), {
        status: 429,
        headers: { "content-type": "application/json", "Retry-After": "120" },
      }),
    );

    await expect(
      apiFetch("/settings/api/login", { method: "POST", body: { password: "x" }, redirectOn401: false }),
    ).rejects.toMatchObject({
      status: 429,
      retryAfterSecs: 120,
    } satisfies Partial<ApiError>);
  });

  it("redirects 401 to /settings/login?next=... with @ query preserved and prevents 401 loops on /settings/login", async () => {
    const assignMock = vi.fn();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: {
        origin: "http://localhost:3000",
        pathname: "/oauth/authorize",
        search: "?client_id=c1&state=alice@example.com",
        assign: assignMock,
      },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 }),
    );

    await expect(apiFetch("/settings/api/state")).rejects.toMatchObject({ status: 401 });
    expect(assignMock).toHaveBeenCalledWith(
      "/settings/login?next=%2Foauth%2Fauthorize%3Fclient_id%3Dc1%26state%3Dalice%40example.com",
    );

    // On /settings/login, 401 must not trigger another redirect loop
    assignMock.mockClear();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: {
        origin: "http://localhost:3000",
        pathname: "/settings/login",
        search: "?next=%2Fsettings%2Ftools",
        assign: assignMock,
      },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 }),
    );

    await expect(apiFetch("/settings/api/state")).rejects.toMatchObject({ status: 401 });
    expect(assignMock).not.toHaveBeenCalled();
  });
});

describe("inferCanonicalClientFallback", () => {
  it("parses canonical Telegram peer IDs cleanly", () => {
    expect(inferCanonicalClientFallback("me")).toEqual({
      peer_id: "me",
      kind: "self",
      title: "Saved Messages (me)",
      username: null,
    });
    expect(inferCanonicalClientFallback("123456")).toMatchObject({
      peer_id: "123456",
      kind: "user",
    });
    expect(inferCanonicalClientFallback("-42")).toMatchObject({
      peer_id: "-42",
      kind: "basic_group",
    });
    expect(inferCanonicalClientFallback("-1009876543210")).toMatchObject({
      peer_id: "-1009876543210",
      kind: "supergroup",
    });
    expect(inferCanonicalClientFallback("-1000000000000")).toBeNull();
    expect(inferCanonicalClientFallback("@alice")).toBeNull();
  });
});
