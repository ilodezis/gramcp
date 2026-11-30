import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Clock, RotateCcw, ShieldAlert, ShieldCheck } from "lucide-react";
import { deleteWhitelistMode, postPause, postWhitelistMode, putSignature } from "../api/client";
import type { DialogsResponse, SettingsStateResponse, ToolTier } from "../api/types";
import { Button } from "../components/Button";
import { EmptyState } from "../components/EmptyState";
import { SkeletonRows } from "../components/SkeletonRows";
import { Switch } from "../components/Switch";
import type { I18nKey } from "../i18n";
import { usePreferences } from "../lib/preferences";
import { useWorkspace } from "../state/workspace";

const TIERS: ToolTier[] = [
  "read",
  "organize",
  "send",
  "moderate",
  "destructive",
  "account",
  "money",
];

function formatEscapedPreview(raw: string): string {
  if (!raw) return "—";
  return raw.replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t");
}

function formatByteLimit(bytes?: number | null): string {
  if (bytes === undefined || bytes === null || !Number.isFinite(bytes) || bytes <= 0) {
    return "—";
  }
  if (bytes < 1024 * 1024) {
    return `${Math.max(1, Math.round(bytes / 1024))} KiB`;
  }
  const mib = bytes / (1024 * 1024);
  if (Math.abs(mib - Math.round(mib)) < 0.05) {
    return `${Math.round(mib)} MiB`;
  }
  return `${mib.toFixed(1)} MiB`;
}

function formatScheduledTs(tsMs: number, lang: string): { local: string; iso: string } {
  const d = new Date(Number(tsMs));
  if (Number.isNaN(d.getTime())) return { local: String(tsMs), iso: "" };
  return {
    local: d.toLocaleString(lang === "ru" ? "ru-RU" : "en-US", {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }),
    iso: d.toISOString(),
  };
}

function tierLabelKey(tier: ToolTier): I18nKey {
  return `tier_${tier}` as I18nKey;
}

export function SafetyPolicyPage() {
  const { lang, t } = usePreferences();
  const queryClient = useQueryClient();
  const {
    activeAccount,
    requestedAccount,
    stateData,
    isLoading,
    isError,
    error,
    pushNotice,
    setSignatureDirty,
  } = useWorkspace();

  const [pausing, setPausing] = useState(false);
  const [wlSaving, setWlSaving] = useState(false);

  const sigTextId = useId();
  const sigOptoutId = useId();
  const sigCollapseId = useId();
  const sigSwitchId = useId();

  const serverSig = stateData?.effective_signature ?? stateData?.policy?.signature ?? null;

  const [sigEnabled, setSigEnabled] = useState(true);
  const [sigText, setSigText] = useState("");
  const [sigOptout, setSigOptout] = useState("");
  const [sigCollapse, setSigCollapse] = useState("");
  const [sigSaving, setSigSaving] = useState(false);
  const [sigError, setSigError] = useState<string | null>(null);
  const [sigSavedFlash, setSigSavedFlash] = useState(false);
  const prevSigAccountRef = useRef<string | null>(activeAccount);

  useEffect(() => {
    document.title = `${t("nav_safety")} — ${t("app_title")}`;
  }, [t]);

  useEffect(() => {
    const accountChanged = prevSigAccountRef.current !== activeAccount;
    prevSigAccountRef.current = activeAccount;
    if (accountChanged) {
      setSigSavedFlash(false);
    }
    if (!serverSig) return;
    setSigEnabled(Boolean(serverSig.enabled));
    setSigText(serverSig.text ?? "");
    setSigOptout(serverSig.opt_out_token ?? "");
    setSigCollapse(serverSig.collapse_label ?? "");
    setSigError(null);
  }, [
    activeAccount,
    serverSig?.enabled,
    serverSig?.text,
    serverSig?.opt_out_token,
    serverSig?.collapse_label,
  ]);

  const sigDirty = useMemo(() => {
    if (!serverSig) return false;
    return (
      sigEnabled !== Boolean(serverSig.enabled) ||
      sigText !== (serverSig.text ?? "") ||
      sigOptout !== (serverSig.opt_out_token ?? "") ||
      sigCollapse !== (serverSig.collapse_label ?? "")
    );
  }, [serverSig, sigCollapse, sigEnabled, sigOptout, sigText]);

  useEffect(() => {
    setSignatureDirty(sigDirty);
  }, [setSignatureDirty, sigDirty]);

  useEffect(() => {
    return () => setSignatureDirty(false);
  }, [setSignatureDirty]);

  async function handlePauseToggle() {
    if (!stateData || pausing) return;
    setPausing(true);
    const nextPaused = !stateData.sending_paused;
    try {
      const resp = await postPause(activeAccount, nextPaused);
      const actualPaused = resp.sending_paused ?? nextPaused;
      queryClient.setQueryData<SettingsStateResponse>(
        ["settings-state", requestedAccount],
        (old) =>
          old
            ? {
                ...old,
                sending_paused: actualPaused,
                accounts: old.accounts.map((a) =>
                  a.alias === old.account ? { ...a, sending_paused: actualPaused } : a,
                ),
              }
            : old,
      );
      const cancelReport = resp.scheduled_cancel;
      if (actualPaused && cancelReport && cancelReport.failed.length > 0) {
        pushNotice(
          t("kill_toast_paused_cancel_failed", {
            count: cancelReport.failed.length,
            chats: cancelReport.failed.map((f) => f.chat_id).join(", "),
          }),
          "error",
          0,
        );
      } else if (actualPaused && cancelReport && cancelReport.cancelled > 0) {
        pushNotice(
          t("kill_toast_paused_with_cancelled", { count: cancelReport.cancelled }),
          "warn",
          4500,
        );
      } else {
        pushNotice(
          t(actualPaused ? "kill_toast_paused" : "kill_toast_resumed"),
          actualPaused ? "warn" : "ok",
          4500,
        );
      }
      await queryClient.invalidateQueries({ queryKey: ["settings-state"] });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      pushNotice(msg, "error");
    } finally {
      setPausing(false);
    }
  }

  async function handleSignatureSubmit(e: FormEvent) {
    e.preventDefault();
    if (sigSaving || !stateData) return;
    setSigError(null);
    setSigSavedFlash(false);

    const payload = {
      enabled: sigEnabled,
      text: sigText,
      opt_out_token: sigOptout,
      collapse_label: sigCollapse,
    };

    const fields = [payload.text, payload.opt_out_token, payload.collapse_label];
    if (fields.some((val) => [...val].length > 256)) {
      setSigError(t("sig_err_len"));
      return;
    }
    if (fields.some((val) => /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(val))) {
      setSigError(t("sig_err_ctrl"));
      return;
    }

    setSigSaving(true);
    try {
      const resp = await putSignature(activeAccount, payload);
      const updated = resp.effective_signature ?? { ...payload, is_override: true };
      queryClient.setQueryData<SettingsStateResponse>(
        ["settings-state", requestedAccount],
        (old) =>
          old
            ? {
                ...old,
                effective_signature: updated,
                policy: {
                  ...old.policy,
                  signature: {
                    enabled: updated.enabled,
                    text: updated.text,
                    opt_out_token: updated.opt_out_token,
                    collapse_label: updated.collapse_label,
                  },
                },
              }
            : old,
      );
      setSigSavedFlash(true);
      pushNotice(t("sig_saved_ok"), "ok", 4500);
      await queryClient.invalidateQueries({ queryKey: ["settings-state"] });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setSigError(t("sig_err_save", { msg }));
      pushNotice(t("sig_err_save", { msg }), "error");
    } finally {
      setSigSaving(false);
    }
  }

  function discardSignature() {
    if (!serverSig) return;
    setSigEnabled(Boolean(serverSig.enabled));
    setSigText(serverSig.text ?? "");
    setSigOptout(serverSig.opt_out_token ?? "");
    setSigCollapse(serverSig.collapse_label ?? "");
    setSigError(null);
    setSigSavedFlash(false);
  }

  const isOverride = Boolean(serverSig && "is_override" in serverSig && serverSig.is_override);
  const scheduledItems = stateData?.scheduled_sends?.items ?? [];
  const effectiveWhitelistMode = stateData?.policy.whitelist_mode ?? "strict";
  const whitelistModeOverridden = Boolean(stateData?.policy.whitelist_mode_overridden);

  function applyWhitelistCache(
    nextMode: "strict" | "off",
    overridden: boolean,
    configDefault?: "strict" | "off",
  ) {
    queryClient.setQueryData<SettingsStateResponse>(
      ["settings-state", requestedAccount],
      (old) =>
        old
          ? {
              ...old,
              policy: {
                ...old.policy,
                whitelist_mode: nextMode,
                config_whitelist_mode: configDefault ?? old.policy.config_whitelist_mode,
                whitelist_mode_overridden: overridden,
              },
              accounts: old.accounts.map((a) =>
                a.alias === old.account ? { ...a, whitelist_mode: nextMode } : a,
              ),
            }
          : old,
    );
    if (activeAccount) {
      queryClient.setQueryData<DialogsResponse>(["dialogs", activeAccount], (old) =>
        old ? { ...old, whitelist_mode: nextMode } : old,
      );
    }
  }

  async function handleWhitelistModeChange(nextMode: "strict" | "off") {
    if (!stateData || wlSaving || effectiveWhitelistMode === nextMode) return;
    setWlSaving(true);
    try {
      const resp = await postWhitelistMode(activeAccount, nextMode);
      const actualMode = resp.whitelist_mode ?? nextMode;
      applyWhitelistCache(
        actualMode,
        resp.whitelist_mode_overridden ?? true,
        resp.config_whitelist_mode,
      );
      pushNotice(
        t(actualMode === "strict" ? "wl_saved_strict" : "wl_saved_off"),
        actualMode === "off" ? "warn" : "ok",
        4500,
      );
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["settings-state"] }),
        queryClient.invalidateQueries({ queryKey: ["dialogs"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      pushNotice(t("wl_err_save", { msg }), "error");
    } finally {
      setWlSaving(false);
    }
  }

  async function handleWhitelistModeReset() {
    if (!stateData || wlSaving || !whitelistModeOverridden) return;
    setWlSaving(true);
    try {
      const resp = await deleteWhitelistMode(activeAccount);
      applyWhitelistCache(
        resp.whitelist_mode,
        resp.whitelist_mode_overridden ?? false,
        resp.config_whitelist_mode,
      );
      pushNotice(t("wl_reset_ok"), "ok", 4500);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["settings-state"] }),
        queryClient.invalidateQueries({ queryKey: ["dialogs"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      pushNotice(t("wl_err_save", { msg }), "error");
    } finally {
      setWlSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="m-0 text-xl font-semibold tracking-tight text-[var(--ink)]">
          {t("safety_title")}
        </h1>
        <p className="m-0 text-[13px] text-[var(--ink-secondary)]">{t("safety_subtitle")}</p>
      </header>

      {isLoading ? <SkeletonRows rows={4} /> : null}

      {isError ? (
        <EmptyState title={t("state_load_err", { msg: error?.message ?? "unknown" })} />
      ) : null}

      {stateData ? (
        <>
          {/* Emergency Kill Switch */}
          <section
            className={`flex flex-col items-start gap-4 rounded-xl border p-5 sm:flex-row sm:items-center sm:justify-between ${
              stateData.sending_paused
                ? "border-[var(--danger)] bg-[var(--danger-soft)]"
                : "border-[var(--border)] bg-[var(--surface)]"
            }`}
          >
            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2.5">
                {stateData.sending_paused ? (
                  <ShieldAlert className="h-5 w-5 shrink-0 text-[var(--danger-ink)]" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-5 w-5 shrink-0 text-[var(--ok-ink)]" aria-hidden="true" />
                )}
                <h2 className="m-0 text-base font-semibold text-[var(--ink)]">
                  {t(stateData.sending_paused ? "kill_title_paused" : "kill_title_active")}
                </h2>
              </div>
              <p className="m-0 max-w-2xl text-[13px] text-[var(--ink-secondary)]">
                {t(stateData.sending_paused ? "kill_desc_paused" : "kill_desc_active")}
              </p>
            </div>

            <Button
              variant={stateData.sending_paused ? "ok" : "danger"}
              disabled={pausing}
              onClick={() => void handlePauseToggle()}
            >
              {pausing
                ? t("kill_updating")
                : t(stateData.sending_paused ? "kill_btn_resume" : "kill_btn_pause")}
            </Button>
          </section>

          {/* Pending Scheduled Sends */}
          {scheduledItems.length > 0 ? (
            <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
              <div className="border-b border-[var(--border)] px-5 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <Clock className="h-4 w-4 shrink-0 text-[var(--ink-secondary)]" aria-hidden="true" />
                  <h2 className="m-0 text-base font-semibold text-[var(--ink)]">
                    {t("scheduled_title")}
                  </h2>
                  <span className="rounded bg-[var(--surface-subtle)] px-2 py-0.5 text-xs font-semibold tabular-nums text-[var(--ink-secondary)]">
                    {stateData.scheduled_sends?.pending_count ?? scheduledItems.length}
                  </span>
                </div>
                <p className="mt-1 mb-0 text-[13px] text-[var(--ink-secondary)]">
                  {t("scheduled_desc")}
                </p>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-[13px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] bg-[var(--surface-subtle)]/60 text-xs font-semibold text-[var(--ink-muted)]">
                      <th className="px-5 py-2.5">{t("scheduled_col_chat")}</th>
                      <th className="px-5 py-2.5">{t("scheduled_col_msg")}</th>
                      <th className="px-5 py-2.5">{t("scheduled_col_at")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {scheduledItems.map((item) => {
                      const ts = formatScheduledTs(item.schedule_at_ms, lang);
                      return (
                        <tr key={`${item.chat_id}:${item.message_id}`}>
                          <td className="font-mono-data px-5 py-2.5 text-xs text-[var(--ink)]">
                            {item.chat_id}
                          </td>
                          <td className="font-mono-data px-5 py-2.5 text-xs tabular-nums text-[var(--ink-secondary)]">
                            {item.message_id}
                          </td>
                          <td
                            title={ts.iso}
                            className="font-mono-data px-5 py-2.5 text-xs text-[var(--ink-secondary)]"
                          >
                            {ts.local}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}

          {/* Destination Whitelist Mode */}
          <section className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="m-0 text-base font-semibold text-[var(--ink)]">
                    {t("wl_title")}
                  </h2>
                  <span
                    className={`rounded px-2 py-0.5 text-xs font-medium ${
                      whitelistModeOverridden
                        ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                        : "border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-secondary)]"
                    }`}
                  >
                    {t(whitelistModeOverridden ? "wl_source_override" : "wl_source_default")}
                  </span>
                </div>
                <p className="m-0 max-w-2xl text-[13px] text-[var(--ink-secondary)]">
                  {t("wl_desc_strict")}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 sm:shrink-0">
                <div
                  role="group"
                  aria-label={t("wl_title")}
                  className="inline-flex rounded-lg border border-[var(--border-strong)] bg-[var(--surface-subtle)] p-0.5"
                >
                  {(["strict", "off"] as const).map((mode) => {
                    const active = effectiveWhitelistMode === mode;
                    return (
                      <button
                        key={mode}
                        type="button"
                        aria-pressed={active}
                        disabled={wlSaving}
                        onClick={() => void handleWhitelistModeChange(mode)}
                        className={`h-8 rounded-md px-3 text-xs font-semibold cursor-pointer transition-colors disabled:opacity-60 ${
                          active
                            ? mode === "off"
                              ? "bg-[var(--warn-soft)] text-[var(--warn-ink)] shadow-[var(--shadow-sm)]"
                              : "bg-[var(--ok-soft)] text-[var(--ok-ink)] shadow-[var(--shadow-sm)]"
                            : "text-[var(--ink-secondary)] hover:text-[var(--ink)]"
                        }`}
                      >
                        {t(mode === "strict" ? "policy_whitelist_strict" : "policy_whitelist_off")}
                      </button>
                    );
                  })}
                </div>
                {whitelistModeOverridden ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={wlSaving}
                    onClick={() => void handleWhitelistModeReset()}
                  >
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("wl_reset_btn")}</span>
                  </Button>
                ) : null}
              </div>
            </div>

            {effectiveWhitelistMode === "off" ? (
              <div
                role="status"
                className="mt-3.5 rounded-lg border border-[var(--warn)] bg-[var(--warn-soft)] px-3.5 py-2.5 text-[13px] font-medium text-[var(--warn-ink)]"
              >
                {t("wl_desc_off")}
              </div>
            ) : null}
          </section>

          {/* Outgoing AI Signature */}
          <section className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <h2 className="m-0 text-base font-semibold text-[var(--ink)]">
                {t("sig_title")}
              </h2>
              {serverSig ? (
                <span
                  className={`rounded px-2 py-0.5 text-xs font-medium ${
                    isOverride
                      ? "bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                      : "border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-secondary)]"
                  }`}
                >
                  {t(isOverride ? "sig_source_override" : "sig_source_default")}
                </span>
              ) : null}
            </div>

            <form onSubmit={(e) => void handleSignatureSubmit(e)} noValidate className="space-y-4">
              <label
                htmlFor={sigSwitchId}
                className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-[var(--border)] bg-[var(--canvas)] px-3.5 py-2.5 text-[13px] font-medium text-[var(--ink)]"
              >
                <span>{t("sig_enabled_label")}</span>
                <Switch
                  id={sigSwitchId}
                  checked={sigEnabled}
                  onCheckedChange={(checked) => {
                    setSigEnabled(checked);
                    setSigError(null);
                    setSigSavedFlash(false);
                  }}
                />
              </label>

              <div>
                <label
                  htmlFor={sigTextId}
                  className="mb-1.5 block text-[13px] font-medium text-[var(--ink-secondary)]"
                >
                  {t("sig_text_label")}
                </label>
                <textarea
                  id={sigTextId}
                  rows={3}
                  maxLength={256}
                  value={sigText}
                  onChange={(e) => {
                    setSigText(e.target.value);
                    setSigError(null);
                    setSigSavedFlash(false);
                  }}
                  placeholder="\n\n— Sent by AI"
                  className="font-mono-data w-full rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] px-3 py-2 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
                />
                <p className="mt-1.5 mb-0 text-xs text-[var(--ink-muted)] break-all">
                  {t("sig_preview_label")}{" "}
                  <code className="font-mono-data rounded border border-[var(--border)] bg-[var(--surface-subtle)] px-1.5 py-0.5 text-[var(--ink)]">
                    {formatEscapedPreview(sigText)}
                  </code>
                </p>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor={sigOptoutId}
                    className="mb-1.5 block text-[13px] font-medium text-[var(--ink-secondary)]"
                  >
                    {t("sig_optout_label")}
                  </label>
                  <input
                    id={sigOptoutId}
                    type="text"
                    maxLength={256}
                    value={sigOptout}
                    onChange={(e) => {
                      setSigOptout(e.target.value);
                      setSigError(null);
                      setSigSavedFlash(false);
                    }}
                    placeholder="[nosig]"
                    className="font-mono-data h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] px-3 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
                  />
                  <p className="mt-1 mb-0 text-xs text-[var(--ink-muted)]">
                    {t("sig_optout_hint")}
                  </p>
                </div>

                <div>
                  <label
                    htmlFor={sigCollapseId}
                    className="mb-1.5 block text-[13px] font-medium text-[var(--ink-secondary)]"
                  >
                    {t("sig_collapse_label")}
                  </label>
                  <input
                    id={sigCollapseId}
                    type="text"
                    maxLength={256}
                    value={sigCollapse}
                    onChange={(e) => {
                      setSigCollapse(e.target.value);
                      setSigError(null);
                      setSigSavedFlash(false);
                    }}
                    placeholder="[via AI]"
                    className="font-mono-data h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] px-3 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
                  />
                  <p className="mt-1 mb-0 text-xs text-[var(--ink-muted)]">
                    {t("sig_collapse_hint")}
                  </p>
                </div>
              </div>

              {sigError ? (
                <div
                  role="alert"
                  className="rounded-lg border border-[var(--danger)] bg-[var(--danger-soft)] px-3 py-2 text-[13px] font-medium text-[var(--danger-ink)]"
                >
                  {sigError}
                </div>
              ) : null}

              <div className="flex flex-wrap items-center gap-2.5">
                <Button type="submit" variant="primary" disabled={sigSaving}>
                  {sigSaving ? t("sig_saving_btn") : t("sig_save_btn")}
                </Button>
                {sigDirty ? (
                  <Button variant="ghost" onClick={discardSignature} disabled={sigSaving}>
                    {t("discard")}
                  </Button>
                ) : null}
                {sigSavedFlash ? (
                  <span role="status" className="text-[13px] font-medium text-[var(--ok-ink)]">
                    {t("sig_saved_ok")}
                  </span>
                ) : null}
              </div>
            </form>
          </section>

          {/* Configured Security Boundaries (read-only ledger) */}
          <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
            <div className="border-b border-[var(--border)] px-5 py-4">
              <h2 className="m-0 text-base font-semibold text-[var(--ink)]">
                {t("policy_ledger_title")}
              </h2>
              <p className="mt-1 mb-0 text-[13px] text-[var(--ink-secondary)]">
                {t("policy_ledger_desc")}
              </p>
            </div>

            <dl className="m-0 divide-y divide-[var(--border)]">
              <div className="grid gap-1 px-5 py-3.5 sm:grid-cols-3 sm:items-center">
                <dt className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  {t("policy_safe_delete")}
                </dt>
                <dd className="m-0 text-[13px] text-[var(--ink)] sm:col-span-2">
                  <span
                    className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${
                      stateData.policy.safe_delete_only
                        ? "bg-[var(--ok-soft)] text-[var(--ok-ink)]"
                        : "bg-[var(--warn-soft)] text-[var(--warn-ink)]"
                    }`}
                  >
                    {stateData.policy.safe_delete_only
                      ? t("policy_safe_delete_on", {
                          mins: stateData.policy.safe_delete_window_mins ?? 60,
                        })
                      : t("policy_safe_delete_off")}
                  </span>
                </dd>
              </div>

              <div className="grid gap-1 px-5 py-3.5 sm:grid-cols-3 sm:items-center">
                <dt className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  {t("policy_rate_limit")}
                </dt>
                <dd className="m-0 text-[13px] font-medium text-[var(--ink)] tabular-nums sm:col-span-2">
                  {t("policy_rate_limit_val", {
                    global: stateData.policy.rate_limit?.global_per_hour ?? 60,
                    chat: stateData.policy.rate_limit?.per_chat_per_hour ?? 20,
                  })}
                </dd>
              </div>

              <div className="grid gap-2 px-5 py-3.5 sm:grid-cols-3 sm:items-start">
                <dt className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  {t("policy_ceiling")}
                </dt>
                <dd className="m-0 flex flex-wrap gap-1.5 sm:col-span-2">
                  {TIERS.map((tier) => {
                    const allowed = stateData.hard_ceiling.includes(tier);
                    return (
                      <span
                        key={tier}
                        className={`rounded border px-2 py-0.5 text-xs font-medium ${
                          allowed
                            ? "border-[var(--border-strong)] bg-[var(--surface-subtle)] text-[var(--ink)]"
                            : "border-[var(--border)] bg-transparent text-[var(--ink-muted)] line-through"
                        }`}
                      >
                        {t(tierLabelKey(tier))}
                      </span>
                    );
                  })}
                </dd>
              </div>

              <div className="grid gap-1 px-5 py-3.5 sm:grid-cols-3 sm:items-center">
                <dt className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  {t("policy_media_max")}
                </dt>
                <dd className="font-mono-data m-0 text-[13px] text-[var(--ink)] sm:col-span-2">
                  {formatByteLimit(stateData.policy.media_max_bytes)}
                </dd>
              </div>

              <div className="grid gap-1 px-5 py-3.5 sm:grid-cols-3 sm:items-center">
                <dt className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  {t("policy_in_memory_media_max")}
                </dt>
                <dd className="font-mono-data m-0 text-[13px] text-[var(--ink)] sm:col-span-2">
                  {formatByteLimit(stateData.policy.in_memory_media_max_bytes)}
                </dd>
              </div>

              <div className="grid gap-1 px-5 py-3.5 sm:grid-cols-3 sm:items-center">
                <dt className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  {t("policy_schedule_horizon")}
                </dt>
                <dd className="font-mono-data m-0 text-[13px] text-[var(--ink)] sm:col-span-2">
                  {stateData.policy.max_schedule_horizon_days
                    ? t("policy_schedule_horizon_val", {
                        days: stateData.policy.max_schedule_horizon_days,
                      })
                    : "—"}
                </dd>
              </div>

              <div className="grid gap-1 px-5 py-3.5 sm:grid-cols-3 sm:items-center">
                <dt className="text-[13px] font-medium text-[var(--ink-secondary)]">
                  {t("policy_transport")}
                </dt>
                <dd className="font-mono-data m-0 text-[13px] text-[var(--ink)] sm:col-span-2">
                  {stateData.policy.transport ?? "stdio"}
                </dd>
              </div>
            </dl>
          </section>
        </>
      ) : null}
    </div>
  );
}
