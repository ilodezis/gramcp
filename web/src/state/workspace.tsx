import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, fetchState, putChats, putTools } from "../api/client";
import type {
  DialogItem,
  DialogsResponse,
  PresetId,
  SettingsStateResponse,
  ToolItem,
} from "../api/types";
import { usePreferences } from "../lib/preferences";

const ACCOUNT_KEY = "gramcp_account";

export type NoticeTone = "info" | "ok" | "warn" | "error";

export interface NoticeMessage {
  id: number;
  tone: NoticeTone;
  text: string;
}

export interface DraftSendEntry {
  peer_id: string;
  pinned_username: string | null;
  label: string | null;
}

export interface DraftBlockEntry {
  peer_id: string;
  label: string | null;
}

function safeGetAccount(): string | null {
  try {
    const raw = window.localStorage.getItem(ACCOUNT_KEY);
    return raw && raw.trim() ? raw.trim() : null;
  } catch {
    return null;
  }
}

function safeSetAccount(alias: string | null): void {
  try {
    if (alias) window.localStorage.setItem(ACCOUNT_KEY, alias);
    else window.localStorage.removeItem(ACCOUNT_KEY);
  } catch {
    // Ignore storage errors.
  }
}

export function isToolLocked(tool: ToolItem, hardCeiling: ReadonlySet<string>): boolean {
  return Boolean(tool.locked_by_ceiling || !hardCeiling.has(tool.tier));
}

export function isToolDestructive(tool: ToolItem): boolean {
  return Boolean(tool.tier === "destructive" || tool.annotations?.destructive);
}

function sameStringSets(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const v of a) {
    if (!b.has(v)) return false;
  }
  return true;
}

function sameSendMaps(
  a: ReadonlyMap<string, DraftSendEntry>,
  b: ReadonlyMap<string, DraftSendEntry>,
): boolean {
  if (a.size !== b.size) return false;
  for (const [k, av] of a) {
    const bv = b.get(k);
    if (!bv) return false;
    if ((av.pinned_username ?? null) !== (bv.pinned_username ?? null)) return false;
  }
  return true;
}

function sameBlockMaps(
  a: ReadonlyMap<string, DraftBlockEntry>,
  b: ReadonlyMap<string, DraftBlockEntry>,
): boolean {
  if (a.size !== b.size) return false;
  for (const k of a.keys()) {
    if (!b.has(k)) return false;
  }
  return true;
}

export function computeToolBudget(tools: readonly ToolItem[], selected: ReadonlySet<string>) {
  let totalTokens = 0;
  let enabledTokens = 0;
  for (const tool of tools) {
    const tok = Number(tool.estimated_tokens) || 0;
    totalTokens += tok;
    if (selected.has(tool.name)) enabledTokens += tok;
  }
  const savedTokens = Math.max(0, totalTokens - enabledTokens);
  const savedPct = totalTokens > 0 ? Math.round((savedTokens / totalTokens) * 100) : 0;
  return {
    enabledCount: selected.size,
    totalCount: tools.length,
    enabledTokens,
    totalTokens,
    savedPct,
  };
}

interface WorkspaceContextValue {
  requestedAccount: string | null;
  activeAccount: string | null;
  stateData: SettingsStateResponse | undefined;
  isLoading: boolean;
  isError: boolean;
  error: Error | null;
  refetchState: () => Promise<unknown>;

  // Account switching (prompts if dirty unless forced)
  pendingAccountSwitch: string | null;
  requestAccountSwitch: (alias: string) => void;
  confirmAccountSwitch: () => void;
  cancelAccountSwitch: () => void;
  forceSelectAccount: (alias: string | null) => void;

  // Notices
  notice: NoticeMessage | null;
  pushNotice: (text: string, tone?: NoticeTone, autoHideMs?: number) => void;
  dismissNotice: () => void;

  // Tool drafts
  savedTools: Set<string>;
  draftTools: Set<string>;
  preferredPreset: PresetId | null;
  setPreferredPreset: (preset: PresetId | null) => void;
  toggleTool: (name: string) => void;
  setToolsDraft: (next: Set<string>) => void;
  toolsDirty: boolean;

  // Chat drafts
  dialogsLoadedForAccount: string | null;
  savedSend: Map<string, DraftSendEntry>;
  draftSend: Map<string, DraftSendEntry>;
  savedBlocked: Map<string, DraftBlockEntry>;
  draftBlocked: Map<string, DraftBlockEntry>;
  syncDialogsBaseline: (accountKey: string, resp: DialogsResponse, replaceDrafts: boolean) => void;
  toggleDialogSend: (dialog: DialogItem, allow: boolean) => void;
  toggleDialogBlock: (dialog: DialogItem, block: boolean) => void;
  repinDialog: (dialog: DialogItem) => void;
  applyAddedDialog: (dialog: DialogItem, mode: "allow_send" | "block_read" | "list_only") => void;
  chatsDirty: boolean;

  // Signature draft (tracked for account-switch prompt without triggering SaveBar)
  signatureDirty: boolean;
  setSignatureDirty: (dirty: boolean) => void;

  // Combined SaveBar
  hasUnsavedChanges: boolean;
  savingAll: boolean;
  discardAllChanges: () => void;
  saveAllChanges: () => Promise<void>;
}

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const { t } = usePreferences();
  const queryClient = useQueryClient();

  const [requestedAccount, setRequestedAccount] = useState<string | null>(() => safeGetAccount());
  const [pendingAccountSwitch, setPendingAccountSwitch] = useState<string | null>(null);
  const [notice, setNotice] = useState<NoticeMessage | null>(null);
  const noticeTimerRef = useRef<number | null>(null);
  const noticeSeqRef = useRef(0);

  const [savedTools, setSavedTools] = useState<Set<string>>(() => new Set());
  const [draftTools, setDraftTools] = useState<Set<string>>(() => new Set());
  const [preferredPreset, setPreferredPreset] = useState<PresetId | null>(null);

  const [dialogsLoadedForAccount, setDialogsLoadedForAccount] = useState<string | null>(null);
  const [savedSend, setSavedSend] = useState<Map<string, DraftSendEntry>>(() => new Map());
  const [draftSend, setDraftSend] = useState<Map<string, DraftSendEntry>>(() => new Map());
  const [savedBlocked, setSavedBlocked] = useState<Map<string, DraftBlockEntry>>(() => new Map());
  const [draftBlocked, setDraftBlocked] = useState<Map<string, DraftBlockEntry>>(() => new Map());
  const [signatureDirty, setSignatureDirty] = useState(false);
  const [savingAll, setSavingAll] = useState(false);

  const stateQuery = useQuery({
    queryKey: ["settings-state", requestedAccount],
    queryFn: async ({ signal }) => {
      try {
        return await fetchState(requestedAccount, signal);
      } catch (err) {
        if (err instanceof ApiError && err.status === 400 && requestedAccount) {
          safeSetAccount(null);
          setRequestedAccount(null);
          return await fetchState(null, signal);
        }
        throw err;
      }
    },
    retry: (count, err) => {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403 || err.status === 404)) {
        return false;
      }
      return count < 1;
    },
  });

  const stateData = stateQuery.data;
  const activeAccount = stateData?.account ?? requestedAccount;
  const baselineAccountRef = useRef<string | null>(null);
  const accountEpochRef = useRef(0);
  const activeAccountRef = useRef<string | null>(activeAccount);
  const savedToolsRef = useRef(savedTools);

  useEffect(() => {
    activeAccountRef.current = activeAccount;
  }, [activeAccount]);

  useEffect(() => {
    savedToolsRef.current = savedTools;
  }, [savedTools]);

  useEffect(() => {
    if (!stateData) return;
    if (requestedAccount && stateData.account !== requestedAccount) return;
    const ceiling = new Set<string>(stateData.hard_ceiling);
    const nextSaved = new Set(
      stateData.tools
        .filter((tool) => tool.enabled && !isToolLocked(tool, ceiling))
        .map((tool) => tool.name),
    );
    const switchedAccount = baselineAccountRef.current !== stateData.account;
    baselineAccountRef.current = stateData.account;

    const prevSavedTools = savedToolsRef.current;
    savedToolsRef.current = nextSaved;
    setSavedTools(nextSaved);
    if (switchedAccount) {
      setDraftTools(new Set(nextSaved));
      setPreferredPreset(null);
      setDialogsLoadedForAccount(null);
      setSavedSend(new Map());
      setDraftSend(new Map());
      setSavedBlocked(new Map());
      setDraftBlocked(new Map());
    } else {
      // Keep unsaved tool edits if state refetched for the same account, otherwise sync.
      setDraftTools((prev) =>
        sameStringSets(prev, prevSavedTools) ? new Set(nextSaved) : prev,
      );
    }
  }, [requestedAccount, stateData, stateQuery.dataUpdatedAt]);

  const dismissNotice = useCallback(() => {
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
      noticeTimerRef.current = null;
    }
    setNotice(null);
  }, []);

  const pushNotice = useCallback(
    (text: string, tone: NoticeTone = "ok", autoHideMs = 0) => {
      if (noticeTimerRef.current !== null) {
        window.clearTimeout(noticeTimerRef.current);
        noticeTimerRef.current = null;
      }
      const id = ++noticeSeqRef.current;
      setNotice({ id, tone, text });
      if (autoHideMs > 0) {
        noticeTimerRef.current = window.setTimeout(() => {
          setNotice((prev) => (prev?.id === id ? null : prev));
        }, autoHideMs);
      }
    },
    [],
  );

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current !== null) {
        window.clearTimeout(noticeTimerRef.current);
      }
    };
  }, []);

  const toolsDirty = useMemo(
    () => !sameStringSets(draftTools, savedTools),
    [draftTools, savedTools],
  );

  const chatsDirty = useMemo(
    () => !sameSendMaps(draftSend, savedSend) || !sameBlockMaps(draftBlocked, savedBlocked),
    [draftSend, savedSend, draftBlocked, savedBlocked],
  );

  const hasUnsavedChanges = toolsDirty || chatsDirty;

  const applyAccountChange = useCallback(
    (alias: string | null) => {
      accountEpochRef.current += 1;
      activeAccountRef.current = alias;
      baselineAccountRef.current = null;
      savedToolsRef.current = new Set();
      safeSetAccount(alias);
      setRequestedAccount(alias);
      setPendingAccountSwitch(null);
      setSavedTools(new Set());
      setDraftTools(new Set());
      setPreferredPreset(null);
      setDialogsLoadedForAccount(null);
      setSavedSend(new Map());
      setDraftSend(new Map());
      setSavedBlocked(new Map());
      setDraftBlocked(new Map());
      setSignatureDirty(false);
      setSavingAll(false);
      dismissNotice();
    },
    [dismissNotice],
  );

  const requestAccountSwitch = useCallback(
    (alias: string) => {
      if (!alias || alias === activeAccount) return;
      if (hasUnsavedChanges || signatureDirty) {
        setPendingAccountSwitch(alias);
        return;
      }
      applyAccountChange(alias);
    },
    [activeAccount, applyAccountChange, hasUnsavedChanges, signatureDirty],
  );

  const confirmAccountSwitch = useCallback(() => {
    if (pendingAccountSwitch) {
      applyAccountChange(pendingAccountSwitch);
    }
  }, [applyAccountChange, pendingAccountSwitch]);

  const cancelAccountSwitch = useCallback(() => {
    setPendingAccountSwitch(null);
  }, []);

  const toggleTool = useCallback((name: string) => {
    setPreferredPreset(null);
    setDraftTools((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  }, []);

  const setToolsDraft = useCallback((next: Set<string>) => {
    setDraftTools(new Set(next));
  }, []);

  const syncDialogsBaseline = useCallback(
    (accountKey: string, resp: DialogsResponse, replaceDrafts: boolean) => {
      if (activeAccountRef.current !== null && accountKey !== activeAccountRef.current) {
        return;
      }
      const nextSavedSend = new Map<string, DraftSendEntry>();
      const nextSavedBlocked = new Map<string, DraftBlockEntry>();
      for (const d of resp.dialogs) {
        if (d.allow_send) {
          nextSavedSend.set(d.peer_id, {
            peer_id: d.peer_id,
            pinned_username: d.pinned_username
              ? d.pinned_username.replace(/^@/, "").toLowerCase()
              : null,
            label: d.title || null,
          });
        }
        if (d.block_read) {
          nextSavedBlocked.set(d.peer_id, {
            peer_id: d.peer_id,
            label: d.title || null,
          });
        }
      }

      const firstLoadForAccount = dialogsLoadedForAccount !== accountKey;
      setDialogsLoadedForAccount(accountKey);
      setSavedSend(nextSavedSend);
      setSavedBlocked(nextSavedBlocked);
      if (firstLoadForAccount || replaceDrafts) {
        setDraftSend(new Map([...nextSavedSend.entries()].map(([k, v]) => [k, { ...v }])));
        setDraftBlocked(new Map([...nextSavedBlocked.entries()].map(([k, v]) => [k, { ...v }])));
      }
    },
    [dialogsLoadedForAccount],
  );

  const toggleDialogSend = useCallback(
    (dialog: DialogItem, allow: boolean) => {
      setDraftSend((prev) => {
        const next = new Map(prev);
        if (allow) {
          const existingSaved = savedSend.get(dialog.peer_id);
          const pinned = existingSaved
            ? existingSaved.pinned_username
            : dialog.username
              ? dialog.username.replace(/^@/, "").toLowerCase()
              : null;
          next.set(dialog.peer_id, {
            peer_id: dialog.peer_id,
            pinned_username: pinned,
            label: dialog.title || null,
          });
        } else {
          next.delete(dialog.peer_id);
        }
        return next;
      });
    },
    [savedSend],
  );

  const toggleDialogBlock = useCallback((dialog: DialogItem, block: boolean) => {
    setDraftBlocked((prev) => {
      const next = new Map(prev);
      if (block) {
        next.set(dialog.peer_id, { peer_id: dialog.peer_id, label: dialog.title || null });
      } else {
        next.delete(dialog.peer_id);
      }
      return next;
    });
  }, []);

  const repinDialog = useCallback((dialog: DialogItem) => {
    const normalized = dialog.username
      ? dialog.username.replace(/^@/, "").toLowerCase() || null
      : null;
    setDraftSend((prev) => {
      const next = new Map(prev);
      next.set(dialog.peer_id, {
        peer_id: dialog.peer_id,
        pinned_username: normalized,
        label: dialog.title || null,
      });
      return next;
    });
  }, []);

  const applyAddedDialog = useCallback(
    (dialog: DialogItem, mode: "allow_send" | "block_read" | "list_only") => {
      if (mode === "allow_send") {
        setDraftSend((prev) => {
          const next = new Map(prev);
          next.set(dialog.peer_id, {
            peer_id: dialog.peer_id,
            pinned_username: dialog.username ? dialog.username.replace(/^@/, "").toLowerCase() : null,
            label: dialog.title || null,
          });
          return next;
        });
      } else if (mode === "block_read") {
        setDraftBlocked((prev) => {
          const next = new Map(prev);
          next.set(dialog.peer_id, {
            peer_id: dialog.peer_id,
            label: dialog.title || null,
          });
          return next;
        });
      }
    },
    [],
  );

  const discardAllChanges = useCallback(() => {
    setPreferredPreset(null);
    setDraftTools(new Set(savedTools));
    setDraftSend(new Map([...savedSend.entries()].map(([k, v]) => [k, { ...v }])));
    setDraftBlocked(new Map([...savedBlocked.entries()].map(([k, v]) => [k, { ...v }])));
  }, [savedBlocked, savedSend, savedTools]);

  const saveAllChanges = useCallback(async () => {
    if (savingAll || !hasUnsavedChanges) return;
    const startEpoch = accountEpochRef.current;
    const targetAccount = activeAccount ?? null;
    const targetRequestedAccount = requestedAccount;
    setSavingAll(true);
    try {
      if (toolsDirty) {
        const res = await putTools(targetAccount, [...draftTools]);
        const committed = Array.isArray(res.enabled_tools)
          ? new Set(res.enabled_tools)
          : new Set(draftTools);
        if (accountEpochRef.current === startEpoch) {
          savedToolsRef.current = committed;
          setSavedTools(committed);
          setDraftTools(new Set(committed));
        }
        queryClient.setQueryData<SettingsStateResponse>(
          ["settings-state", targetRequestedAccount],
          (old) =>
            old
              ? {
                  ...old,
                  tools: old.tools.map((item) => ({
                    ...item,
                    enabled: committed.has(item.name),
                  })),
                }
              : old,
        );
      }

      if (chatsDirty) {
        const allowSend = [...draftSend.values()].map((entry) => ({
          peer_id: entry.peer_id,
          pinned_username: entry.pinned_username || null,
          label: entry.label || null,
        }));
        const blockRead = [...draftBlocked.values()].map((entry) => ({
          peer_id: entry.peer_id,
          label: entry.label || null,
        }));
        await putChats(targetAccount, { allow_send: allowSend, block_read: blockRead });

        const committedSend = new Map([...draftSend.entries()].map(([k, v]) => [k, { ...v }]));
        const committedBlocked = new Map([...draftBlocked.entries()].map(([k, v]) => [k, { ...v }]));
        if (accountEpochRef.current === startEpoch) {
          setSavedSend(committedSend);
          setDraftSend(new Map([...committedSend.entries()].map(([k, v]) => [k, { ...v }])));
          setSavedBlocked(committedBlocked);
          setDraftBlocked(new Map([...committedBlocked.entries()].map(([k, v]) => [k, { ...v }])));
        }

        let mismatchCount = 0;
        queryClient.setQueryData<DialogsResponse>(["dialogs", targetAccount], (old) => {
          if (!old) return old;
          const nextDialogs = old.dialogs.map((d) => {
            const s = committedSend.get(d.peer_id);
            const allow = Boolean(s);
            const block = committedBlocked.has(d.peer_id);
            const pinnedUname = s?.pinned_username || null;
            const live = (d.username ?? "").replace(/^@/, "").toLowerCase();
            const mismatch = Boolean(
              old.upstream_ok && pinnedUname && !d.pinned_only && pinnedUname.toLowerCase() !== live,
            );
            if (mismatch) mismatchCount += 1;
            return {
              ...d,
              allow_send: allow,
              block_read: block,
              pinned_username: pinnedUname,
              username_mismatch: mismatch,
            };
          });
          return { ...old, dialogs: nextDialogs };
        });

        queryClient.setQueryData<SettingsStateResponse>(
          ["settings-state", targetRequestedAccount],
          (old) =>
            old
              ? {
                  ...old,
                  chat_summary: {
                    allow_send_count: committedSend.size,
                    block_read_count: committedBlocked.size,
                    mismatch_count: mismatchCount,
                  },
                }
              : old,
        );
      }

      if (accountEpochRef.current === startEpoch) {
        pushNotice(t("save_ok"), "ok", 4500);
      }
      await queryClient.invalidateQueries({ queryKey: ["settings-state"] });
    } catch (err) {
      if (accountEpochRef.current === startEpoch) {
        const msg = err instanceof Error ? err.message : String(err);
        pushNotice(t("save_err", { msg }), "error");
      }
    } finally {
      if (accountEpochRef.current === startEpoch) {
        setSavingAll(false);
      }
    }
  }, [
    activeAccount,
    chatsDirty,
    draftBlocked,
    draftSend,
    draftTools,
    hasUnsavedChanges,
    pushNotice,
    queryClient,
    requestedAccount,
    savingAll,
    t,
    toolsDirty,
  ]);

  const value = useMemo<WorkspaceContextValue>(
    () => ({
      requestedAccount,
      activeAccount,
      stateData,
      isLoading: stateQuery.isLoading,
      isError: stateQuery.isError,
      error: stateQuery.error as Error | null,
      refetchState: stateQuery.refetch,
      pendingAccountSwitch,
      requestAccountSwitch,
      confirmAccountSwitch,
      cancelAccountSwitch,
      forceSelectAccount: applyAccountChange,
      notice,
      pushNotice,
      dismissNotice,
      savedTools,
      draftTools,
      preferredPreset,
      setPreferredPreset,
      toggleTool,
      setToolsDraft,
      toolsDirty,
      dialogsLoadedForAccount,
      savedSend,
      draftSend,
      savedBlocked,
      draftBlocked,
      syncDialogsBaseline,
      toggleDialogSend,
      toggleDialogBlock,
      repinDialog,
      applyAddedDialog,
      chatsDirty,
      signatureDirty,
      setSignatureDirty,
      hasUnsavedChanges,
      savingAll,
      discardAllChanges,
      saveAllChanges,
    }),
    [
      requestedAccount,
      activeAccount,
      stateData,
      stateQuery.isLoading,
      stateQuery.isError,
      stateQuery.error,
      stateQuery.refetch,
      pendingAccountSwitch,
      requestAccountSwitch,
      confirmAccountSwitch,
      cancelAccountSwitch,
      applyAccountChange,
      notice,
      pushNotice,
      dismissNotice,
      savedTools,
      draftTools,
      preferredPreset,
      toggleTool,
      setToolsDraft,
      toolsDirty,
      dialogsLoadedForAccount,
      savedSend,
      draftSend,
      savedBlocked,
      draftBlocked,
      syncDialogsBaseline,
      toggleDialogSend,
      toggleDialogBlock,
      repinDialog,
      applyAddedDialog,
      chatsDirty,
      signatureDirty,
      hasUnsavedChanges,
      savingAll,
      discardAllChanges,
      saveAllChanges,
    ],
  );

  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>;
}

export function useWorkspace(): WorkspaceContextValue {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) {
    throw new Error("useWorkspace must be used within WorkspaceProvider");
  }
  return ctx;
}
