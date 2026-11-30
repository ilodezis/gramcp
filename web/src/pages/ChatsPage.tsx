import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Plus, RefreshCw, Search } from "lucide-react";
import { ApiError, fetchDialogs, resolveDialog } from "../api/client";
import type { DialogItem, DialogsResponse } from "../api/types";
import { Button } from "../components/Button";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { EmptyState } from "../components/EmptyState";
import { NoticeBanner } from "../components/NoticeBanner";
import { SkeletonRows } from "../components/SkeletonRows";
import { inferCanonicalClientFallback, normalizeHandle } from "../lib/peers";
import { usePreferences } from "../lib/preferences";
import { useWorkspace } from "../state/workspace";

type ChatFilter = "all" | "send" | "blocked" | "mismatch";
type AddMode = "allow_send" | "block_read" | "list_only";

function isAbortError(err: unknown): boolean {
  return (err instanceof DOMException || err instanceof Error) && err.name === "AbortError";
}

export function ChatsPage() {
  const { t } = usePreferences();
  const queryClient = useQueryClient();
  const {
    activeAccount,
    stateData,
    draftSend,
    draftBlocked,
    chatsDirty,
    syncDialogsBaseline,
    toggleDialogSend,
    toggleDialogBlock,
    repinDialog,
    applyAddedDialog,
    pushNotice,
  } = useWorkspace();

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<ChatFilter>("all");
  const [showAddPeer, setShowAddPeer] = useState(false);
  const [peerQuery, setPeerQuery] = useState("");
  const [addMode, setAddMode] = useState<AddMode>("allow_send");
  const [addingPeer, setAddingPeer] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [confirmRefreshOpen, setConfirmRefreshOpen] = useState(false);

  const activeAccountRef = useRef<string | null>(activeAccount);
  const refreshAbortRef = useRef<AbortController | null>(null);
  const addPeerAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    activeAccountRef.current = activeAccount;
    refreshAbortRef.current?.abort();
    refreshAbortRef.current = null;
    addPeerAbortRef.current?.abort();
    addPeerAbortRef.current = null;
    setRefreshing(false);
    setAddingPeer(false);
    setConfirmRefreshOpen(false);
    setShowAddPeer(false);
    setPeerQuery("");
  }, [activeAccount]);

  useEffect(() => {
    return () => {
      refreshAbortRef.current?.abort();
      refreshAbortRef.current = null;
      addPeerAbortRef.current?.abort();
      addPeerAbortRef.current = null;
    };
  }, []);

  useEffect(() => {
    document.title = `${t("nav_chats")} — ${t("app_title")}`;
  }, [t]);

  const dialogsQuery = useQuery({
    queryKey: ["dialogs", activeAccount],
    // Matches the server-side dialog cache; "Refresh" bypasses both.
    staleTime: 2 * 60_000,
    enabled: Boolean(stateData && activeAccount),
    queryFn: async ({ signal }) => fetchDialogs(activeAccount, false, signal),
  });

  useEffect(() => {
    if (dialogsQuery.data && activeAccount) {
      syncDialogsBaseline(activeAccount, dialogsQuery.data, false);
    }
  }, [activeAccount, dialogsQuery.data, syncDialogsBaseline]);

  async function handleRefresh() {
    const targetAccount = activeAccount;
    if (!targetAccount || refreshing) return;
    refreshAbortRef.current?.abort();
    const controller = new AbortController();
    refreshAbortRef.current = controller;
    setRefreshing(true);
    try {
      const fresh = await fetchDialogs(targetAccount, true, controller.signal);
      if (controller.signal.aborted || activeAccountRef.current !== targetAccount) {
        return;
      }
      queryClient.setQueryData<DialogsResponse>(["dialogs", targetAccount], fresh);
      syncDialogsBaseline(targetAccount, fresh, true);
    } catch (err) {
      if (
        isAbortError(err) ||
        controller.signal.aborted ||
        activeAccountRef.current !== targetAccount
      ) {
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      pushNotice(t("dialogs_load_err", { msg }), "error");
    } finally {
      if (refreshAbortRef.current === controller) {
        refreshAbortRef.current = null;
      }
      if (!controller.signal.aborted && activeAccountRef.current === targetAccount) {
        setRefreshing(false);
      }
    }
  }

  const upstreamOk = dialogsQuery.data?.upstream_ok ?? true;
  const effectiveWhitelistMode =
    stateData?.policy.whitelist_mode ?? dialogsQuery.data?.whitelist_mode ?? "strict";

  function isDialogDrift(dialog: DialogItem): boolean {
    if (!upstreamOk || dialog.pinned_only) return false;
    const pinned = draftSend.get(dialog.peer_id)?.pinned_username ?? null;
    if (!pinned) return false;
    const normPinned = normalizeHandle(pinned);
    if (!normPinned) return false;
    const serverPinned = normalizeHandle(dialog.pinned_username);
    if (dialog.username_mismatch && normPinned === serverPinned) return true;
    const live = normalizeHandle(dialog.username) ?? "";
    return normPinned !== live;
  }

  function peerKindText(kind: string): string {
    if (kind === "user") return t("kind_user");
    if (kind === "self") return t("kind_self");
    if (kind === "basic_group") return t("kind_basic_group");
    if (kind === "supergroup") return t("kind_supergroup");
    if (kind === "channel") return t("kind_channel");
    return t("kind_unknown");
  }

  const dialogs = dialogsQuery.data?.dialogs ?? [];

  const driftCount = useMemo(
    () => dialogs.filter((d) => isDialogDrift(d)).length,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [dialogs, draftSend, upstreamOk],
  );

  const filteredDialogs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return dialogs.filter((d) => {
      const canSend = draftSend.has(d.peer_id);
      const isBlocked = draftBlocked.has(d.peer_id);
      const drift = isDialogDrift(d);
      if (filter === "send" && !canSend) return false;
      if (filter === "blocked" && !isBlocked) return false;
      if (filter === "mismatch" && !drift) return false;
      if (!q) return true;
      const pinned = draftSend.get(d.peer_id)?.pinned_username ?? "";
      return (
        (d.title ?? "").toLowerCase().includes(q) ||
        (d.username ?? "").toLowerCase().includes(q) ||
        pinned.toLowerCase().includes(q) ||
        d.peer_id.toLowerCase().includes(q)
      );
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dialogs, draftBlocked, draftSend, filter, search, upstreamOk]);

  async function handleAddPeer(e: FormEvent) {
    e.preventDefault();
    const raw = peerQuery.trim();
    const targetAccount = activeAccount;
    if (!raw || !targetAccount || addingPeer) return;

    addPeerAbortRef.current?.abort();
    const controller = new AbortController();
    addPeerAbortRef.current = controller;
    setAddingPeer(true);
    try {
      let item: { peer_id: string; kind: string; title: string; username: string | null };
      let resolvedLive = true;
      try {
        item = await resolveDialog(targetAccount, raw, controller.signal);
      } catch (err) {
        if (
          isAbortError(err) ||
          controller.signal.aborted ||
          activeAccountRef.current !== targetAccount
        ) {
          return;
        }
        const fallback = inferCanonicalClientFallback(raw);
        if (
          err instanceof ApiError &&
          (err.status === 502 || err.status === 405 || err.status === 501)
        ) {
          if (fallback) {
            item = fallback;
            resolvedLive = false;
          } else if (raw.startsWith("@")) {
            throw new Error(t("add_peer_need_resolve"));
          } else {
            throw err;
          }
        } else {
          throw err;
        }
      }

      if (controller.signal.aborted || activeAccountRef.current !== targetAccount) {
        return;
      }

      const existingDialogs =
        queryClient.getQueryData<DialogsResponse>(["dialogs", targetAccount])?.dialogs ?? dialogs;
      const existing = existingDialogs.find((d) => d.peer_id === item.peer_id);
      const targetDialog: DialogItem = existing ?? {
        peer_id: item.peer_id,
        kind: item.kind || "user",
        title: item.title || item.peer_id,
        username: item.username ? item.username.replace(/^@/, "") : null,
        pinned_username: null,
        username_mismatch: false,
        allow_send: false,
        block_read: false,
        pinned_only: !resolvedLive,
      };

      if (!existing) {
        queryClient.setQueryData<DialogsResponse>(["dialogs", targetAccount], (old) => ({
          upstream_ok: old?.upstream_ok ?? true,
          whitelist_mode: old?.whitelist_mode ?? stateData?.policy.whitelist_mode ?? "strict",
          dialogs: [targetDialog, ...(old?.dialogs ?? [])],
        }));
      }

      applyAddedDialog(targetDialog, addMode);
      setPeerQuery("");
      setShowAddPeer(false);
      pushNotice(
        t("add_peer_ok", { title: targetDialog.title || targetDialog.peer_id, id: targetDialog.peer_id }),
        "ok",
        5000,
      );
    } catch (err) {
      if (
        isAbortError(err) ||
        controller.signal.aborted ||
        activeAccountRef.current !== targetAccount
      ) {
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      pushNotice(t("add_peer_err", { msg }), "error");
    } finally {
      if (addPeerAbortRef.current === controller) {
        addPeerAbortRef.current = null;
      }
      if (!controller.signal.aborted && activeAccountRef.current === targetAccount) {
        setAddingPeer(false);
      }
    }
  }

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="m-0 text-xl font-semibold tracking-tight text-[var(--ink)]">
            {t("chats_title")}
          </h1>
          <p className="m-0 text-[13px] text-[var(--ink-secondary)]">{t("chats_subtitle")}</p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              if (chatsDirty) {
                setConfirmRefreshOpen(true);
              } else {
                void handleRefresh();
              }
            }}
            disabled={refreshing || dialogsQuery.isLoading}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing || dialogsQuery.isFetching ? "animate-spin" : ""}`} aria-hidden="true" />
            <span>{t("refresh")}</span>
          </Button>
          <Button
            variant={showAddPeer ? "secondary" : "primary"}
            size="sm"
            aria-expanded={showAddPeer}
            onClick={() => setShowAddPeer((prev) => !prev)}
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("add_peer_btn")}</span>
          </Button>
        </div>
      </header>

      {/* Optional inline Add Peer form */}
      {showAddPeer ? (
        <form
          onSubmit={(e) => void handleAddPeer(e)}
          className="flex flex-col gap-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-3.5 sm:flex-row sm:items-center"
        >
          <input
            type="text"
            value={peerQuery}
            onChange={(e) => setPeerQuery(e.target.value)}
            placeholder={t("add_peer_ph")}
            aria-label={t("add_peer_ph")}
            autoFocus
            className="h-9 flex-1 rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] px-3 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
          />
          <select
            aria-label="Initial rule"
            value={addMode}
            onChange={(e) => setAddMode(e.target.value as AddMode)}
            className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] px-2.5 text-[13px] text-[var(--ink)] cursor-pointer"
          >
            <option value="allow_send">{t("add_mode_send")}</option>
            <option value="block_read">{t("add_mode_block")}</option>
            <option value="list_only">{t("add_mode_none")}</option>
          </select>
          <Button type="submit" variant="primary" disabled={addingPeer || !peerQuery.trim()}>
            {t("add_peer_submit")}
          </Button>
        </form>
      ) : null}

      {/* Filter bar */}
      <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative flex-1">
          <Search
            className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[var(--ink-muted)]"
            aria-hidden="true"
          />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("chat_search_ph")}
            aria-label={t("chat_search_ph")}
            className="h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] pr-3 pl-9 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
          />
        </div>

        <div
          role="group"
          aria-label="Filter dialogs"
          className="inline-flex flex-wrap rounded-lg border border-[var(--border-strong)] bg-[var(--surface-subtle)] p-0.5"
        >
          {(
            [
              { id: "all", label: t("cfilter_all") },
              { id: "send", label: t("cfilter_send") },
              { id: "blocked", label: t("cfilter_blocked") },
              {
                id: "mismatch",
                label: driftCount > 0 ? `${t("cfilter_drift")} (${driftCount})` : t("cfilter_drift"),
              },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              aria-pressed={filter === item.id}
              onClick={() => setFilter(item.id)}
              className={`h-7 rounded-md px-2.5 text-xs font-medium cursor-pointer transition-colors ${
                filter === item.id
                  ? "bg-[var(--surface)] text-[var(--ink)] shadow-[var(--shadow-sm)]"
                  : "text-[var(--ink-secondary)] hover:text-[var(--ink)]"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {effectiveWhitelistMode === "off" ? (
        <NoticeBanner tone="warn" message={t("chats_whitelist_off_warn")} />
      ) : null}

      {dialogsQuery.data && !dialogsQuery.data.upstream_ok ? (
        <NoticeBanner tone="warn" message={t("upstream_warn")} />
      ) : null}

      {dialogsQuery.isLoading ? <SkeletonRows rows={6} /> : null}

      {dialogsQuery.isError ? (
        <EmptyState
          title={t("dialogs_load_err", {
            msg: dialogsQuery.error instanceof Error ? dialogsQuery.error.message : "error",
          })}
          action={
            <Button variant="secondary" onClick={() => void dialogsQuery.refetch()}>
              {t("refresh")}
            </Button>
          }
        />
      ) : null}

      {dialogsQuery.data && !dialogsQuery.isLoading ? (
        filteredDialogs.length === 0 ? (
          <EmptyState
            title={dialogs.length === 0 ? t("chats_empty") : t("chats_filtered_empty")}
            action={
              search || filter !== "all" ? (
                <Button
                  variant="secondary"
                  onClick={() => {
                    setSearch("");
                    setFilter("all");
                  }}
                >
                  {t("show_all_chats")}
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
            <div className="hidden items-center justify-between border-b border-[var(--border)] bg-[var(--surface-subtle)]/60 px-4 py-2 text-xs font-semibold text-[var(--ink-muted)] md:flex">
              <span>{t("col_dialog")}</span>
              <div className="grid w-[224px] grid-cols-2 text-center">
                <span>{t("col_allow_send")}</span>
                <span>{t("col_block_read")}</span>
              </div>
            </div>

            <ul className="m-0 list-none divide-y divide-[var(--border)] p-0">
              {filteredDialogs.map((dialog) => {
                const canSend = draftSend.has(dialog.peer_id);
                const isBlocked = draftBlocked.has(dialog.peer_id);
                const conflict = canSend && isBlocked;
                const pinned = draftSend.get(dialog.peer_id)?.pinned_username ?? null;
                const drift = isDialogDrift(dialog);
                const liveUname = dialog.username ? `@${dialog.username.replace(/^@/, "")}` : null;

                return (
                  <li
                    key={dialog.peer_id}
                    className="flex flex-col gap-3 px-4 py-3.5 transition-colors hover:bg-[var(--surface-hover)] md:flex-row md:items-center md:justify-between"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate text-[14px] font-semibold text-[var(--ink)]">
                          {dialog.title || dialog.peer_id}
                        </span>
                        <span className="text-xs text-[var(--ink-muted)]">
                          {peerKindText(dialog.kind)}
                        </span>
                        {conflict ? (
                          <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-[var(--danger-soft)] text-[var(--danger-ink)]">
                            {t("conflict_badge")}
                          </span>
                        ) : null}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-[var(--ink-muted)]">
                        <span className="font-mono-data">{dialog.peer_id}</span>
                        {liveUname ? (
                          <span className="font-mono-data text-[var(--ink-secondary)]">
                            {liveUname}
                          </span>
                        ) : null}
                        {canSend || pinned ? (
                          <span className="font-mono-data text-[var(--ok-ink)]">
                            {pinned
                              ? t("pin_badge_uname", { uname: pinned, id: dialog.peer_id })
                              : t("pin_badge_id", { id: dialog.peer_id })}
                          </span>
                        ) : null}
                      </div>

                      {drift ? (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <span className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-medium bg-[var(--warn-soft)] text-[var(--warn-ink)]">
                            <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                            <span>
                              {t("drift_badge")}:{" "}
                              {t("drift_detail", {
                                pinned: pinned ?? "",
                                live: liveUname ?? t("drift_missing"),
                              })}
                            </span>
                          </span>
                          {dialog.username ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => repinDialog(dialog)}
                            >
                              {t("repin_btn", { uname: dialog.username.replace(/^@/, "") })}
                            </Button>
                          ) : (
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => repinDialog(dialog)}
                            >
                              {t("clear_pin_btn")}
                            </Button>
                          )}
                        </div>
                      ) : null}
                    </div>

                    <div className="grid grid-cols-2 gap-2 md:w-[224px] md:shrink-0">
                      <label className="flex cursor-pointer items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--canvas)] px-3 py-2 text-xs font-medium text-[var(--ink-secondary)] md:justify-center md:border-0 md:bg-transparent md:p-1.5">
                        <span className="md:hidden">{t("col_allow_send")}</span>
                        <input
                          type="checkbox"
                          checked={canSend}
                          aria-label={`${t("col_allow_send")}: ${dialog.title || dialog.peer_id}`}
                          onChange={(e) => toggleDialogSend(dialog, e.target.checked)}
                          className="h-4 w-4 cursor-pointer accent-[var(--ok)]"
                        />
                      </label>

                      <label className="flex cursor-pointer items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--canvas)] px-3 py-2 text-xs font-medium text-[var(--ink-secondary)] md:justify-center md:border-0 md:bg-transparent md:p-1.5">
                        <span className="md:hidden">{t("col_block_read")}</span>
                        <input
                          type="checkbox"
                          checked={isBlocked}
                          aria-label={`${t("col_block_read")}: ${dialog.title || dialog.peer_id}`}
                          onChange={(e) => toggleDialogBlock(dialog, e.target.checked)}
                          className="h-4 w-4 cursor-pointer accent-[var(--danger)]"
                        />
                      </label>
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>
        )
      ) : null}

      <ConfirmDialog
        open={confirmRefreshOpen}
        title={t("chats_refresh_discard_title")}
        description={t("chats_refresh_discard_desc")}
        confirmLabel={t("chats_refresh_discard_confirm")}
        cancelLabel={t("cancel")}
        tone="danger"
        loading={refreshing}
        onConfirm={() => {
          setConfirmRefreshOpen(false);
          void handleRefresh();
        }}
        onCancel={() => setConfirmRefreshOpen(false)}
      />
    </div>
  );
}
