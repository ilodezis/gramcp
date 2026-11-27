import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import type { NoticeTone } from "../state/workspace";

export interface NoticeBannerProps {
  tone: NoticeTone;
  message: string;
  dismissLabel?: string;
  onDismiss?: () => void;
}

const TONE_STYLES: Record<NoticeTone, string> = {
  ok: "bg-[var(--ok-soft)] border-[var(--ok)] text-[var(--ok-ink)]",
  info: "bg-[var(--accent-soft)] border-[var(--accent)] text-[var(--accent-ink)]",
  warn: "bg-[var(--warn-soft)] border-[var(--warn)] text-[var(--warn-ink)]",
  error: "bg-[var(--danger-soft)] border-[var(--danger)] text-[var(--danger-ink)]",
};

export function NoticeBanner({ tone, message, dismissLabel, onDismiss }: NoticeBannerProps) {
  const Icon =
    tone === "ok"
      ? CheckCircle2
      : tone === "warn"
        ? AlertTriangle
        : tone === "error"
          ? AlertCircle
          : Info;

  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      aria-live={tone === "error" ? "assertive" : "polite"}
      className={`mb-4 flex items-start justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-[13px] ${TONE_STYLES[tone]}`}
    >
      <div className="flex min-w-0 items-start gap-2.5">
        <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <span className="break-words font-medium">{message}</span>
      </div>
      {onDismiss ? (
        <button
          type="button"
          onClick={onDismiss}
          aria-label={dismissLabel ?? "Dismiss"}
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md hover:bg-black/10 dark:hover:bg-white/10 cursor-pointer"
        >
          <X className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      ) : null}
    </div>
  );
}
