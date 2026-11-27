import { QueryClient } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "../api/client";
import { createAppQueryClient } from "../App";
import {
  CACHE_STORAGE_KEY,
  PERSIST_MAX_AGE_MS,
  clearPersistedCache,
  shouldPersistQuery,
} from "../lib/queryCache";

function buildQuery(client: QueryClient, key: unknown[], data: unknown) {
  client.setQueryData(key, data);
  const query = client.getQueryCache().find({ queryKey: key });
  if (!query) throw new Error("query not found");
  return query;
}

describe("query cache defaults", () => {
  it("keeps settings fresh for five minutes and in memory for thirty", () => {
    const client = createAppQueryClient();
    const defaults = client.getDefaultOptions().queries;
    expect(defaults?.staleTime).toBe(5 * 60_000);
    expect(defaults?.gcTime).toBe(30 * 60_000);
    expect(defaults?.gcTime).toBeGreaterThanOrEqual(PERSIST_MAX_AGE_MS);
  });
});

describe("shouldPersistQuery", () => {
  it("persists only successful settings and dialog queries", () => {
    const client = new QueryClient();
    expect(shouldPersistQuery(buildQuery(client, ["settings-state", "default"], {}))).toBe(true);
    expect(shouldPersistQuery(buildQuery(client, ["dialogs", "default"], {}))).toBe(true);
    expect(shouldPersistQuery(buildQuery(client, ["audit", "default"], {}))).toBe(false);
  });

  it("skips queries that have not loaded successfully", () => {
    const client = new QueryClient();
    client.getQueryCache().build(client, { queryKey: ["dialogs", "x"] });
    const pending = client.getQueryCache().find({ queryKey: ["dialogs", "x"] });
    expect(pending && shouldPersistQuery(pending)).toBe(false);
  });
});

describe("clearing the persisted cache", () => {
  afterEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it("removes the stored snapshot", () => {
    window.sessionStorage.setItem(CACHE_STORAGE_KEY, "{}");
    clearPersistedCache();
    expect(window.sessionStorage.getItem(CACHE_STORAGE_KEY)).toBeNull();
  });

  it("drops the snapshot when the API answers 401", async () => {
    window.sessionStorage.setItem(CACHE_STORAGE_KEY, "{}");
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 401 }));
    await expect(
      apiFetch("/settings/api/state", { redirectOn401: false }),
    ).rejects.toMatchObject({ status: 401 });
    expect(window.sessionStorage.getItem(CACHE_STORAGE_KEY)).toBeNull();
  });
});
