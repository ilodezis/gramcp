import { useMemo } from "react";
import { usePreferences } from "../lib/preferences";
import { computeToolBudget, useWorkspace } from "../state/workspace";
import { Button } from "./Button";

function formatTokensK(tokens: number, lang: "en" | "ru"): string {
  const k = (tokens / 1000).toFixed(1);
  return lang === "ru" ? k.replace(".", ",") : k;
}

export function SaveBar() {
  const { lang, t } = usePreferences();
  const {
    stateData,
    toolsDirty,
    chatsDirty,
    hasUnsavedChanges,
    savingAll,
    draftTools,
    savedTools,
    draftSend,
    savedSend,
    draftBlocked,
    savedBlocked,
    discardAllChanges,
    saveAllChanges,
  } = useWorkspace();

  const toolsSummary = useMemo(() => {
    if (!toolsDirty || !stateData) return null;
    let added = 0;
    let removed = 0;
    for (const x of draftTools) if (!savedTools.has(x)) added += 1;
    for (const x of savedTools) if (!draftTools.has(x)) removed += 1;
    const budget = computeToolBudget(stateData.tools, draftTools);
    const chunks: string[] = [];
    if (added > 0) chunks.push(`+${added}`);
    if (removed > 0) chunks.push(`-${removed}`);
    return t("delta_tools", {
      changes: chunks.join(" / "),
      tokens: formatTokensK(budget.enabledTokens, lang),
      saved: budget.savedPct,
    });
  }, [draftTools, lang, savedTools, stateData, t, toolsDirty]);

  const chatsSummary = useMemo(() => {
    if (!chatsDirty) return null;
    let changes = 0;
    for (const [id, v] of draftSend) {
      const s = savedSend.get(id);
      if (!s || (s.pinned_username ?? null) !== (v.pinned_username ?? null)) changes += 1;
    }
    for (const id of savedSend.keys()) {
      if (!draftSend.has(id)) changes += 1;
    }
    for (const id of draftBlocked.keys()) {
      if (!savedBlocked.has(id)) changes += 1;
    }
    for (const id of savedBlocked.keys()) {
      if (!draftBlocked.has(id)) changes += 1;
    }
    return t("delta_chats", {
      count: changes,
      send: draftSend.size,
      blocked: draftBlocked.size,
    });
  }, [chatsDirty, draftBlocked, draftSend, savedBlocked, savedSend, t]);

  if (!hasUnsavedChanges) return null;

  return (
    <div
      role="region"
      aria-label="Unsaved changes"
      className="fixed inset-x-0 bottom-0 z-30 border-t border-[var(--border-strong)] bg-[var(--surface)]/95 backdrop-blur-sm lg:left-[236px]"
    >
      <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] font-medium text-[var(--ink-secondary)] tabular-nums">
          {toolsSummary ? <span>{toolsSummary}</span> : null}
          {toolsSummary && chatsSummary ? (
            <span aria-hidden="true" className="text-[var(--ink-muted)]">
              ·
            </span>
          ) : null}
          {chatsSummary ? <span>{chatsSummary}</span> : null}
        </div>
        <div className="flex w-full items-center gap-2 sm:w-auto">
          <Button
            variant="ghost"
            className="flex-1 sm:flex-none"
            onClick={discardAllChanges}
            disabled={savingAll}
          >
            {t("discard")}
          </Button>
          <Button
            variant="primary"
            className="flex-1 sm:flex-none"
            onClick={() => void saveAllChanges()}
            disabled={savingAll}
          >
            {savingAll ? t("saving") : t("save_changes")}
          </Button>
        </div>
      </div>
    </div>
  );
}
