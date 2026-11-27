import type { Query } from "@tanstack/react-query";
import { createSyncStoragePersister } from "@tanstack/query-sync-storage-persister";

/**
 * Query results survive a page reload through `sessionStorage`: the snapshot lives only as long
 * as the tab, never reaches disk-backed `localStorage`, and is dropped on logout or any 401.
 * Dialog lists contain chat titles and usernames, so they must not outlive the session.
 */
export const CACHE_STORAGE_KEY = "gramcp.query-cache";
export const PERSIST_MAX_AGE_MS = 10 * 60_000;
export const CACHE_BUSTER = __APP_BUILD_ID__;

const PERSISTED_ROOTS = new Set(["settings-state", "dialogs"]);

function sessionStore(): Storage | undefined {
  try {
    return window.sessionStorage;
  } catch {
    return undefined;
  }
}

export const queryPersister = createSyncStoragePersister({
  storage: sessionStore(),
  key: CACHE_STORAGE_KEY,
});

export function shouldPersistQuery(query: Query): boolean {
  const root = query.queryKey[0];
  return (
    query.state.status === "success" && typeof root === "string" && PERSISTED_ROOTS.has(root)
  );
}

export function clearPersistedCache(): void {
  try {
    sessionStore()?.removeItem(CACHE_STORAGE_KEY);
  } catch {
    // Storage may be blocked; nothing was persisted in that case.
  }
}
