import { clearPersistedCache } from "../lib/queryCache";
import type {
  AuditResponse,
  DialogsResponse,
  LoginResponse,
  PauseResponse,
  PutChatsRequest,
  PutChatsResponse,
  PutSignatureResponse,
  PutToolsResponse,
  QrLoginSnapshot,
  ResolveDialogResponse,
  SettingsStateResponse,
  SignatureConfig,
  WhitelistModeResponse,
} from "./types";

export class ApiError extends Error {
  status: number;
  data: Record<string, unknown> | null;
  retryAfterSecs: number | null;

  constructor(
    status: number,
    message: string,
    data: Record<string, unknown> | null = null,
    retryAfterSecs: number | null = null,
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
    this.retryAfterSecs = retryAfterSecs;
  }
}

export function withAccount(path: string, account: string | null | undefined): string {
  if (!account) return path;
  const sep = path.includes("?") ? "&" : "?";
  return `${path}${sep}account=${encodeURIComponent(account)}`;
}

/**
 * Matches backend `validate_safe_next_redirect` rules: allows only relative
 * `/settings`, `/settings/...`, or `/oauth/authorize` targets on the same origin.
 */
export function safeRedirectTarget(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  if (/[\\\r\n\t\0#]/.test(trimmed)) return null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }

  const pathOnly = trimmed.split("?")[0] ?? "";
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(pathOnly);
  } catch {
    return null;
  }

  for (const candidate of [pathOnly, decodedPath]) {
    if (
      !candidate.startsWith("/") ||
      candidate.startsWith("//") ||
      candidate.includes("..") ||
      candidate.includes("://") ||
      /[@\\#\x00-\x1f\x7f]/.test(candidate)
    ) {
      return null;
    }
  }

  try {
    const parsed = new URL(trimmed, window.location.origin);
    if (
      parsed.origin !== window.location.origin ||
      parsed.username ||
      parsed.password ||
      parsed.hash ||
      /^\/\//.test(parsed.pathname)
    ) {
      return null;
    }
    const isLoginPath =
      decodedPath === "/settings/login" ||
      decodedPath.startsWith("/settings/login/") ||
      parsed.pathname === "/settings/login" ||
      parsed.pathname.startsWith("/settings/login/");
    const allowed =
      !isLoginPath &&
      (decodedPath === "/settings" ||
        decodedPath.startsWith("/settings/") ||
        decodedPath === "/oauth/authorize");
    if (!allowed) return null;
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return null;
  }
}

export interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
  redirectOn401?: boolean;
}

export async function apiFetch<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {};
  let serializedBody: string | undefined;

  if (method !== "GET") {
    // Backend `verify_csrf` requires `application/json` on every non-GET request.
    headers["content-type"] = "application/json";
    serializedBody = JSON.stringify(options.body ?? {});
  }

  const res = await fetch(path, {
    method,
    headers,
    body: serializedBody,
    signal: options.signal,
  });

  if (res.status === 401) {
    clearPersistedCache();
  }

  if (res.status === 401 && options.redirectOn401 !== false) {
    const onLoginPage =
      window.location.pathname === "/settings/login" ||
      window.location.pathname.startsWith("/settings/login/");
    if (!onLoginPage) {
      const next = `${window.location.pathname}${window.location.search}`;
      const safeNext = safeRedirectTarget(next);
      const target = safeNext
        ? `/settings/login?next=${encodeURIComponent(safeNext)}`
        : "/settings/login";
      window.location.assign(target);
    }
    throw new ApiError(401, "Session expired");
  }

  const parsed = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!res.ok) {
    const retryHeader = Number.parseInt(res.headers.get("Retry-After") ?? "", 10);
    const bodyRetry =
      parsed && typeof parsed.retry_after_secs === "number" ? parsed.retry_after_secs : null;
    const retryAfterSecs =
      bodyRetry ?? (Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : null);
    const errMsg =
      parsed && typeof parsed.error === "string" && parsed.error
        ? parsed.error
        : `HTTP ${res.status}`;
    throw new ApiError(res.status, errMsg, parsed, retryAfterSecs);
  }

  return (parsed ?? {}) as T;
}

export function login(password: string, next: string | null): Promise<LoginResponse> {
  return apiFetch<LoginResponse>("/settings/api/login", {
    method: "POST",
    body: next ? { password, next } : { password },
    redirectOn401: false,
  });
}

export function logout(): Promise<{ ok: boolean }> {
  return apiFetch<{ ok: boolean }>("/settings/api/logout", {
    method: "POST",
    body: {},
    redirectOn401: false,
  });
}

export function checkSession(signal?: AbortSignal): Promise<SettingsStateResponse> {
  return apiFetch<SettingsStateResponse>("/settings/api/state", {
    signal,
    redirectOn401: false,
  });
}

export function fetchState(account: string | null, signal?: AbortSignal): Promise<SettingsStateResponse> {
  return apiFetch<SettingsStateResponse>(withAccount("/settings/api/state", account), { signal });
}

export function putTools(account: string | null, enabledTools: string[]): Promise<PutToolsResponse> {
  return apiFetch<PutToolsResponse>(withAccount("/settings/api/tools", account), {
    method: "PUT",
    body: { enabled_tools: enabledTools },
  });
}

export function fetchDialogs(
  account: string | null,
  refresh = false,
  signal?: AbortSignal,
): Promise<DialogsResponse> {
  const path = `/settings/api/dialogs${refresh ? "?refresh=1" : ""}`;
  return apiFetch<DialogsResponse>(withAccount(path, account), { signal });
}

export function resolveDialog(
  account: string | null,
  query: string,
  signal?: AbortSignal,
): Promise<ResolveDialogResponse> {
  return apiFetch<ResolveDialogResponse>(withAccount("/settings/api/dialogs/resolve", account), {
    method: "POST",
    body: { query },
    signal,
  });
}

export function putChats(account: string | null, payload: PutChatsRequest): Promise<PutChatsResponse> {
  return apiFetch<PutChatsResponse>(withAccount("/settings/api/chats", account), {
    method: "PUT",
    body: payload,
  });
}

export function postPause(account: string | null, paused: boolean): Promise<PauseResponse> {
  return apiFetch<PauseResponse>(withAccount("/settings/api/pause", account), {
    method: "POST",
    body: { paused },
  });
}

export function putSignature(
  account: string | null,
  payload: SignatureConfig,
): Promise<PutSignatureResponse> {
  return apiFetch<PutSignatureResponse>(withAccount("/settings/api/signature", account), {
    method: "PUT",
    body: payload,
  });
}

export function postWhitelistMode(
  account: string | null,
  mode: "strict" | "off",
): Promise<WhitelistModeResponse> {
  return apiFetch<WhitelistModeResponse>(withAccount("/settings/api/whitelist-mode", account), {
    method: "POST",
    body: { mode },
  });
}

export function deleteWhitelistMode(account: string | null): Promise<WhitelistModeResponse> {
  return apiFetch<WhitelistModeResponse>(withAccount("/settings/api/whitelist-mode", account), {
    method: "DELETE",
    body: {},
  });
}

export function fetchAudit(
  params: {
    account: string | null;
    scopeAll: boolean;
    eventFilter: string;
    limit: number;
  },
  signal?: AbortSignal,
): Promise<AuditResponse> {
  const qs = new URLSearchParams({
    event: params.eventFilter,
    limit: String(params.limit),
  });
  let path = `/settings/api/audit?${qs.toString()}`;
  if (params.scopeAll) {
    path += "&scope=all";
  } else {
    path = withAccount(path, params.account);
  }
  return apiFetch<AuditResponse>(path, { signal });
}

export function revokeAllOAuth(): Promise<{ ok: boolean; revoked_clients: number }> {
  return apiFetch<{ ok: boolean; revoked_clients: number }>("/settings/api/oauth/revoke-all", {
    method: "POST",
    body: {},
  });
}

export function revokeOAuthClient(
  clientId: string,
): Promise<{ ok: boolean; client_id: string; revoked_tokens: number }> {
  return apiFetch<{ ok: boolean; client_id: string; revoked_tokens: number }>(
    `/settings/api/oauth/clients/${encodeURIComponent(clientId)}/revoke`,
    { method: "POST", body: {} },
  );
}

export function startQrLogin(
  alias: string,
  displayName?: string,
  signal?: AbortSignal,
): Promise<QrLoginSnapshot> {
  const body = displayName ? { alias, display_name: displayName } : { alias };
  return apiFetch<QrLoginSnapshot>("/settings/api/accounts/qr/start", {
    method: "POST",
    body,
    signal,
  });
}

export function pollQrLogin(loginId: string, signal?: AbortSignal): Promise<QrLoginSnapshot> {
  return apiFetch<QrLoginSnapshot>(`/settings/api/accounts/qr/${encodeURIComponent(loginId)}`, {
    signal,
  });
}

export function activateQrLogin(loginId: string, signal?: AbortSignal): Promise<QrLoginSnapshot> {
  return apiFetch<QrLoginSnapshot>(
    `/settings/api/accounts/qr/${encodeURIComponent(loginId)}/activate`,
    { method: "POST", body: {}, signal },
  );
}

export function submitQr2fa(
  loginId: string,
  password: string,
  signal?: AbortSignal,
): Promise<QrLoginSnapshot> {
  return apiFetch<QrLoginSnapshot>(
    `/settings/api/accounts/qr/${encodeURIComponent(loginId)}/2fa`,
    { method: "POST", body: { password }, signal },
  );
}

export function cancelQrLogin(loginId: string): Promise<QrLoginSnapshot> {
  return apiFetch<QrLoginSnapshot>(
    `/settings/api/accounts/qr/${encodeURIComponent(loginId)}/cancel`,
    { method: "POST", body: {} },
  );
}

export function deleteAccount(alias: string): Promise<{ ok: boolean; alias: string }> {
  return apiFetch<{ ok: boolean; alias: string }>(
    `/settings/api/accounts/${encodeURIComponent(alias)}`,
    { method: "DELETE", body: {} },
  );
}
