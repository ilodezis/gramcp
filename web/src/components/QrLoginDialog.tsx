import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { X } from "lucide-react";
import {
  ApiError,
  activateQrLogin,
  cancelQrLogin,
  pollQrLogin,
  startQrLogin,
  submitQr2fa,
} from "../api/client";
import type { QrLoginSnapshot } from "../api/types";
import { Button } from "../components/Button";
import { usePreferences } from "../lib/preferences";

export interface QrLoginDialogProps {
  open: boolean;
  presetAlias: string;
  presetLabel: string;
  isStatic: boolean;
  isRelogin: boolean;
  onClose: () => void;
  onAuthorized: (alias: string) => Promise<void> | void;
}

function isAbortError(err: unknown): boolean {
  return (err instanceof DOMException || err instanceof Error) && err.name === "AbortError";
}

function formatCountdown(secs: number): string {
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return `${String(mins).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}

export function QrLoginDialog({
  open,
  presetAlias,
  presetLabel,
  isStatic,
  isRelogin,
  onClose,
  onAuthorized,
}: QrLoginDialogProps) {
  const { t } = usePreferences();
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const aliasInputRef = useRef<HTMLInputElement | null>(null);
  const twoFaInputRef = useRef<HTMLInputElement | null>(null);

  const titleId = useId();
  const aliasId = useId();
  const labelId = useId();
  const twoFaId = useId();

  const [alias, setAlias] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [twoFaPassword, setTwoFaPassword] = useState("");
  const [snapshot, setSnapshot] = useState<QrLoginSnapshot | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Monotonic generation counter + AbortController for in-flight start/2FA requests.
  const dialogGenRef = useRef(0);
  const actionControllerRef = useRef<AbortController | null>(null);

  // Keep latest snapshot accessible on close without triggering cancel loops.
  const activeSessionRef = useRef<{ loginId: string | null; phase: string | null }>({
    loginId: null,
    phase: null,
  });

  useEffect(() => {
    activeSessionRef.current = {
      loginId: snapshot?.login_id ?? null,
      phase: snapshot?.phase ?? null,
    };
  }, [snapshot]);

  // Cancel any in-flight QR/2FA session if the dialog unmounts (e.g., on route navigation).
  useEffect(() => {
    return () => {
      dialogGenRef.current += 1;
      actionControllerRef.current?.abort();
      actionControllerRef.current = null;
      const { loginId, phase } = activeSessionRef.current;
      if (loginId && (phase === "pending_qr" || phase === "needs_2fa")) {
        activeSessionRef.current = { loginId: null, phase: null };
        void cancelQrLogin(loginId).catch(() => {});
      }
    };
  }, []);

  useEffect(() => {
    const dialog = dialogRef.current;
    dialogGenRef.current += 1;
    actionControllerRef.current?.abort();
    actionControllerRef.current = null;

    if (open) {
      const prev = activeSessionRef.current;
      if (prev.loginId && (prev.phase === "pending_qr" || prev.phase === "needs_2fa")) {
        activeSessionRef.current = { loginId: null, phase: null };
        void cancelQrLogin(prev.loginId).catch(() => {});
      }
      setAlias(presetAlias);
      setDisplayName(presetLabel);
      setTwoFaPassword("");
      setSnapshot(null);
      setErrorMsg(null);
      setSubmitting(false);
      if (dialog && !dialog.open) {
        dialog.showModal();
      }
      if (!isRelogin) {
        window.setTimeout(() => aliasInputRef.current?.focus(), 0);
      }
    } else {
      const prev = activeSessionRef.current;
      if (prev.loginId && (prev.phase === "pending_qr" || prev.phase === "needs_2fa")) {
        activeSessionRef.current = { loginId: null, phase: null };
        void cancelQrLogin(prev.loginId).catch(() => {});
      }
      if (dialog?.open) {
        dialog.close();
      }
    }
  }, [isRelogin, open, presetAlias, presetLabel]);

  // Live countdown ticker while waiting on QR or 2FA
  useEffect(() => {
    if (!open || !snapshot?.expires_at_ms) return;
    if (snapshot.phase !== "pending_qr" && snapshot.phase !== "needs_2fa") return;
    setNowMs(Date.now());
    const id = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(id);
  }, [open, snapshot?.expires_at_ms, snapshot?.phase]);

  function applySnapshot(nextSnap: QrLoginSnapshot) {
    setSnapshot(nextSnap);
    if (nextSnap.phase === "authorized") {
      activeSessionRef.current = { loginId: null, phase: "authorized" };
      void onAuthorized(nextSnap.alias);
      return;
    }
    if (nextSnap.phase === "pending_qr") {
      const uri = nextSnap.qr_svg_data_uri;
      if (uri && !uri.startsWith("data:image/svg+xml;base64,")) {
        setErrorMsg(t("qr_invalid_image"));
      } else {
        setErrorMsg(nextSnap.error ?? null);
      }
      return;
    }
    if (nextSnap.phase === "needs_2fa") {
      setTwoFaPassword("");
      setErrorMsg(nextSnap.error ?? null);
      window.setTimeout(() => twoFaInputRef.current?.focus(), 0);
      return;
    }
    const fallbackKey =
      nextSnap.phase === "expired"
        ? "qr_status_expired"
        : nextSnap.phase === "cancelled"
          ? "qr_status_cancelled"
          : "qr_status_error";
    setErrorMsg(nextSnap.error || t(fallbackKey));
  }

  const applySnapshotRef = useRef(applySnapshot);
  applySnapshotRef.current = applySnapshot;

  // Polling loop for pending_qr and expiry re-check during needs_2fa
  useEffect(() => {
    if (!open || !snapshot?.login_id) return;
    const loginId = snapshot.login_id;
    const gen = dialogGenRef.current;
    let cancelled = false;
    let timer: number | null = null;
    let activeController: AbortController | null = null;

    const handlePollError = (err: unknown, controller: AbortController) => {
      if (
        cancelled ||
        controller.signal.aborted ||
        isAbortError(err) ||
        dialogGenRef.current !== gen
      ) {
        return;
      }
      if (err instanceof ApiError && err.data && typeof err.data.phase === "string") {
        applySnapshotRef.current(err.data as unknown as QrLoginSnapshot);
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        setSnapshot((prev) => (prev ? { ...prev, phase: "error" } : null));
        setErrorMsg(msg);
      }
    };

    const pollOnce = async (controller: AbortController): Promise<QrLoginSnapshot | null> => {
      const nextSnap = await pollQrLogin(loginId, controller.signal);
      if (cancelled || controller.signal.aborted || dialogGenRef.current !== gen) {
        return null;
      }
      if (nextSnap.phase === "authorized") {
        const activatedSnap = await activateQrLogin(
          nextSnap.login_id || loginId,
          controller.signal,
        );
        if (cancelled || controller.signal.aborted || dialogGenRef.current !== gen) {
          return null;
        }
        applySnapshotRef.current(activatedSnap);
        return activatedSnap;
      }
      applySnapshotRef.current(nextSnap);
      return nextSnap;
    };

    if (snapshot.phase === "pending_qr") {
      const schedulePendingPoll = () => {
        timer = window.setTimeout(async () => {
          if (cancelled || dialogGenRef.current !== gen) return;
          const controller = new AbortController();
          activeController = controller;
          try {
            const nextSnap = await pollOnce(controller);
            if (
              nextSnap &&
              nextSnap.phase === "pending_qr" &&
              !cancelled &&
              dialogGenRef.current === gen
            ) {
              schedulePendingPoll();
            }
          } catch (err) {
            handlePollError(err, controller);
          }
        }, 2000);
      };
      schedulePendingPoll();
    } else if (snapshot.phase === "needs_2fa" && snapshot.expires_at_ms) {
      const delayMs = Math.max(250, snapshot.expires_at_ms - Date.now() + 250);
      timer = window.setTimeout(async () => {
        if (cancelled || dialogGenRef.current !== gen) return;
        const controller = new AbortController();
        activeController = controller;
        try {
          await pollOnce(controller);
        } catch (err) {
          handlePollError(err, controller);
        }
      }, delayMs);
    }

    return () => {
      cancelled = true;
      activeController?.abort();
      if (timer !== null) {
        window.clearTimeout(timer);
      }
    };
  }, [open, snapshot?.login_id, snapshot?.phase, snapshot?.expires_at_ms]);

  function handleDialogClose() {
    dialogGenRef.current += 1;
    actionControllerRef.current?.abort();
    actionControllerRef.current = null;
    const { loginId, phase } = activeSessionRef.current;
    activeSessionRef.current = { loginId: null, phase: null };
    setTwoFaPassword("");
    if (loginId && (phase === "pending_qr" || phase === "needs_2fa")) {
      void cancelQrLogin(loginId).catch(() => {});
    }
    onClose();
  }

  async function handleStartSubmit(e: FormEvent) {
    e.preventDefault();
    if (submitting) return;
    const trimmedAlias = alias.trim();
    const trimmedLabel = displayName.trim();
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(trimmedAlias)) {
      setErrorMsg(t("qr_alias_invalid"));
      aliasInputRef.current?.focus();
      return;
    }

    const gen = dialogGenRef.current;
    actionControllerRef.current?.abort();
    const controller = new AbortController();
    actionControllerRef.current = controller;

    setErrorMsg(null);
    setSubmitting(true);
    try {
      const snap = await startQrLogin(
        trimmedAlias,
        trimmedLabel || undefined,
        controller.signal,
      );
      if (dialogGenRef.current !== gen || controller.signal.aborted) {
        if (snap?.login_id) {
          void cancelQrLogin(snap.login_id).catch(() => {});
        }
        return;
      }
      if (snap.phase === "authorized" && !snap.activated) {
        const activatedSnap = await activateQrLogin(snap.login_id, controller.signal);
        if (dialogGenRef.current !== gen || controller.signal.aborted) {
          return;
        }
        applySnapshot(activatedSnap);
        return;
      }
      applySnapshot(snap);
    } catch (err) {
      if (dialogGenRef.current !== gen || controller.signal.aborted || isAbortError(err)) {
        return;
      }
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      if (actionControllerRef.current === controller) {
        actionControllerRef.current = null;
      }
      if (dialogGenRef.current === gen) {
        setSubmitting(false);
      }
    }
  }

  async function handle2faSubmit(e: FormEvent) {
    e.preventDefault();
    if (submitting || !snapshot?.login_id) return;
    if (!twoFaPassword) {
      setErrorMsg(t("qr_2fa_required"));
      twoFaInputRef.current?.focus();
      return;
    }

    const gen = dialogGenRef.current;
    actionControllerRef.current?.abort();
    const controller = new AbortController();
    actionControllerRef.current = controller;

    setErrorMsg(null);
    setSubmitting(true);
    try {
      const snap = await submitQr2fa(snapshot.login_id, twoFaPassword, controller.signal);
      if (dialogGenRef.current !== gen || controller.signal.aborted) {
        if (snap?.login_id && (snap.phase === "pending_qr" || snap.phase === "needs_2fa")) {
          void cancelQrLogin(snap.login_id).catch(() => {});
        }
        return;
      }
      if (snap.phase === "authorized" && snap.activated === false) {
        const activatedSnap = await activateQrLogin(snap.login_id, controller.signal);
        if (dialogGenRef.current !== gen || controller.signal.aborted) {
          return;
        }
        applySnapshot(activatedSnap);
        return;
      }
      applySnapshot(snap);
    } catch (err) {
      if (dialogGenRef.current !== gen || controller.signal.aborted || isAbortError(err)) {
        return;
      }
      if (err instanceof ApiError && err.data && typeof err.data.phase === "string") {
        applySnapshot(err.data as unknown as QrLoginSnapshot);
      } else {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (actionControllerRef.current === controller) {
        actionControllerRef.current = null;
      }
      if (dialogGenRef.current === gen) {
        setSubmitting(false);
      }
    }
  }

  function handleRetry() {
    dialogGenRef.current += 1;
    actionControllerRef.current?.abort();
    actionControllerRef.current = null;
    activeSessionRef.current = { loginId: null, phase: null };
    setSnapshot(null);
    setErrorMsg(null);
    setTwoFaPassword("");
    setSubmitting(false);
  }

  const phase = snapshot?.phase ?? null;
  const remainingSecs =
    snapshot?.expires_at_ms && snapshot.expires_at_ms > nowMs
      ? Math.max(0, Math.ceil((snapshot.expires_at_ms - nowMs) / 1000))
      : 0;
  const validQrUri =
    snapshot?.qr_svg_data_uri &&
    snapshot.qr_svg_data_uri.startsWith("data:image/svg+xml;base64,")
      ? snapshot.qr_svg_data_uri
      : null;

  return (
    <dialog
      ref={dialogRef}
      className="modal-dialog"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        handleDialogClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) {
          handleDialogClose();
        }
      }}
    >
      <div className="p-5">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 id={titleId} className="m-0 text-base font-semibold text-[var(--ink)]">
              {isRelogin && presetAlias
                ? t("qr_relogin_title", { alias: presetAlias })
                : t("qr_modal_title")}
            </h2>
            <p className="mt-1 mb-0 text-[13px] text-[var(--ink-secondary)]">
              {t("qr_modal_desc")}
            </p>
          </div>
          <button
            type="button"
            onClick={handleDialogClose}
            aria-label={t("cancel")}
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)] cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {errorMsg ? (
          <div
            role="alert"
            aria-live="assertive"
            className="mt-4 rounded-lg border border-[var(--danger)] bg-[var(--danger-soft)] px-3 py-2 text-[13px] font-medium text-[var(--danger-ink)]"
          >
            {errorMsg}
          </div>
        ) : null}

        {/* Step 1: Start form */}
        {!phase ? (
          <form onSubmit={(e) => void handleStartSubmit(e)} noValidate className="mt-4 space-y-4">
            <div>
              <label
                htmlFor={aliasId}
                className="mb-1.5 block text-[13px] font-medium text-[var(--ink-secondary)]"
              >
                {t("qr_alias_label")}
              </label>
              <input
                ref={aliasInputRef}
                id={aliasId}
                type="text"
                required
                readOnly={isRelogin && Boolean(presetAlias)}
                maxLength={32}
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
                placeholder={t("qr_alias_ph")}
                className="font-mono-data h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] px-3 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)] read-only:opacity-70"
              />
              <p className="mt-1 mb-0 text-xs text-[var(--ink-muted)]">{t("qr_alias_hint")}</p>
            </div>

            <div>
              <label
                htmlFor={labelId}
                className="mb-1.5 block text-[13px] font-medium text-[var(--ink-secondary)]"
              >
                {t("qr_display_label")}
              </label>
              <input
                id={labelId}
                type="text"
                readOnly={isStatic}
                maxLength={120}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder={t("qr_display_ph")}
                className="h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] px-3 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)] read-only:opacity-70"
              />
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <Button variant="ghost" onClick={handleDialogClose}>
                {t("cancel")}
              </Button>
              <Button type="submit" variant="primary" disabled={submitting}>
                {submitting ? t("qr_starting_btn") : t("qr_generate_btn")}
              </Button>
            </div>
          </form>
        ) : null}

        {/* Step 2: QR image & polling */}
        {phase === "pending_qr" ? (
          <div className="mt-5 flex flex-col items-center space-y-4 text-center">
            {validQrUri ? (
              <div className="inline-flex rounded-xl border border-[var(--border)] bg-white p-3 shadow-[var(--shadow-sm)]">
                <img
                  src={validQrUri}
                  alt="Telegram QR Login"
                  className="qr-pixelated block h-56 w-56"
                />
              </div>
            ) : null}

            <div className="space-y-1">
              <p className="m-0 text-sm font-semibold text-[var(--ink)]">
                {t("qr_status_pending")}
              </p>
              {snapshot?.expires_at_ms ? (
                <p className="font-mono-data m-0 text-xs text-[var(--ink-muted)]">
                  {t("qr_countdown", { time: formatCountdown(remainingSecs) })}
                </p>
              ) : null}
              <p className="m-0 pt-1 text-xs text-[var(--ink-secondary)]">{t("qr_scan_steps")}</p>
            </div>

            <div className="flex w-full justify-end">
              <Button variant="ghost" onClick={handleDialogClose}>
                {t("cancel")}
              </Button>
            </div>
          </div>
        ) : null}

        {/* Step 3: 2FA cloud password */}
        {phase === "needs_2fa" ? (
          <form onSubmit={(e) => void handle2faSubmit(e)} noValidate className="mt-4 space-y-4">
            <p className="m-0 text-sm font-semibold text-[var(--ink)]">
              {t("qr_status_needs_2fa")}
            </p>
            {snapshot?.hint ? (
              <p className="m-0 text-xs text-[var(--ink-muted)]">
                {t("qr_2fa_hint", { hint: snapshot.hint })}
              </p>
            ) : null}

            <div>
              <label
                htmlFor={twoFaId}
                className="mb-1.5 block text-[13px] font-medium text-[var(--ink-secondary)]"
              >
                {t("qr_2fa_label")}
              </label>
              <input
                ref={twoFaInputRef}
                id={twoFaId}
                type="password"
                autoComplete="current-password"
                required
                value={twoFaPassword}
                onChange={(e) => setTwoFaPassword(e.target.value)}
                className="h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] px-3 text-sm text-[var(--ink)]"
              />
            </div>

            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={handleDialogClose}>
                {t("cancel")}
              </Button>
              <Button type="submit" variant="primary" disabled={submitting}>
                {submitting ? t("qr_2fa_verifying") : t("qr_2fa_submit")}
              </Button>
            </div>
          </form>
        ) : null}

        {/* Step 4: Terminal non-authorized */}
        {phase === "expired" || phase === "cancelled" || phase === "error" ? (
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="ghost" onClick={handleDialogClose}>
              {t("cancel")}
            </Button>
            <Button variant="primary" onClick={handleRetry}>
              {t("qr_retry")}
            </Button>
          </div>
        ) : null}
      </div>
    </dialog>
  );
}
