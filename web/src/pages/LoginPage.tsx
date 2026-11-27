import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { Eye, EyeOff, Monitor, Moon, Sun } from "lucide-react";
import { ApiError, checkSession, login, safeRedirectTarget } from "../api/client";
import { BrandMark } from "../components/BrandMark";
import { Button } from "../components/Button";
import { NoticeBanner } from "../components/NoticeBanner";
import { usePreferences, type ThemeMode } from "../lib/preferences";

function formatCountdown(secs: number): string {
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return `${String(mins).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}

export function LoginPage() {
  const { lang, setLang, theme, setTheme, t } = usePreferences();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const pwId = useId();
  const pwRef = useRef<HTMLInputElement | null>(null);

  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lockoutUntilMs, setLockoutUntilMs] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const safeNext = useMemo(() => {
    const raw = new URLSearchParams(window.location.search).get("next");
    return safeRedirectTarget(raw);
  }, []);

  const isOAuthFlow = Boolean(safeNext && safeNext.startsWith("/oauth/authorize"));

  useEffect(() => {
    document.title = t("login_title");
  }, [t]);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    checkSession(controller.signal)
      .then(() => {
        if (!active) return;
        const target = safeNext ?? "/settings";
        if (target.startsWith("/oauth/authorize")) {
          window.location.replace(target);
          return;
        }
        navigate(target, { replace: true });
      })
      .catch(() => {
        // Stay on the password form when unauthenticated or aborted.
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [navigate, safeNext]);

  useEffect(() => {
    if (lockoutUntilMs <= Date.now()) return;
    const id = window.setInterval(() => {
      const current = Date.now();
      setNowMs(current);
      if (current >= lockoutUntilMs) {
        setLockoutUntilMs(0);
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [lockoutUntilMs]);

  const lockoutRemainingSecs =
    lockoutUntilMs > nowMs ? Math.ceil((lockoutUntilMs - nowMs) / 1000) : 0;

  const displayedError =
    lockoutRemainingSecs > 0
      ? t("login_err_429_wait", { time: formatCountdown(lockoutRemainingSecs) })
      : errorMsg;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (lockoutRemainingSecs > 0 || submitting) return;

    if (!password) {
      setErrorMsg(t("login_pw_required"));
      pwRef.current?.focus();
      return;
    }

    setErrorMsg(null);
    setSubmitting(true);
    try {
      const data = await login(password, safeNext);
      const target = safeRedirectTarget(data.redirect_to) ?? safeNext ?? "/settings";
      if (target.startsWith("/oauth/authorize")) {
        window.location.replace(target);
        return;
      }
      await queryClient.invalidateQueries({ queryKey: ["settings-state"] });
      navigate(target, { replace: true });
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          if (err.retryAfterSecs && err.retryAfterSecs > 0) {
            const until = Date.now() + err.retryAfterSecs * 1000;
            setNowMs(Date.now());
            setLockoutUntilMs(until);
          } else {
            setErrorMsg(err.message || t("login_err_429"));
          }
        } else if (err.status === 401) {
          setErrorMsg(t("login_err_401"));
          pwRef.current?.select();
        } else {
          setErrorMsg(err.message || t("login_err_http", { status: err.status }));
        }
      } else {
        setErrorMsg(t("login_err_net"));
      }
    } finally {
      setSubmitting(false);
    }
  }

  const themeOptions: { id: ThemeMode; label: string; Icon: typeof Monitor }[] = [
    { id: "system", label: t("theme_system"), Icon: Monitor },
    { id: "light", label: t("theme_light"), Icon: Sun },
    { id: "dark", label: t("theme_dark"), Icon: Moon },
  ];

  return (
    <div className="grid min-h-dvh place-items-center bg-[var(--canvas)] px-4 py-8 text-[var(--ink)]">
      <div className="w-full max-w-[400px]">
        {/* Toolbar */}
        <div className="mb-3 flex items-center justify-end gap-2">
          <div
            role="group"
            aria-label="Language"
            className="inline-flex rounded-lg border border-[var(--border-strong)] bg-[var(--surface-subtle)] p-0.5"
          >
            {(["en", "ru"] as const).map((code) => (
              <button
                key={code}
                type="button"
                aria-pressed={lang === code}
                onClick={() => setLang(code)}
                className={`h-6 rounded-md px-2 text-[11px] font-semibold uppercase cursor-pointer transition-colors ${
                  lang === code
                    ? "bg-[var(--surface)] text-[var(--ink)] shadow-[var(--shadow-sm)]"
                    : "text-[var(--ink-muted)] hover:text-[var(--ink)]"
                }`}
              >
                {code}
              </button>
            ))}
          </div>

          <div
            role="group"
            aria-label="Color theme"
            className="inline-flex rounded-lg border border-[var(--border-strong)] bg-[var(--surface-subtle)] p-0.5"
          >
            {themeOptions.map(({ id, label, Icon }) => (
              <button
                key={id}
                type="button"
                title={label}
                aria-label={label}
                aria-pressed={theme === id}
                onClick={() => setTheme(id)}
                className={`inline-flex h-6 w-7 items-center justify-center rounded-md cursor-pointer transition-colors ${
                  theme === id
                    ? "bg-[var(--surface)] text-[var(--ink)] shadow-[var(--shadow-sm)]"
                    : "text-[var(--ink-muted)] hover:text-[var(--ink)]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            ))}
          </div>
        </div>

        <main className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-6 shadow-[var(--shadow-lg)]">
          <div className="flex items-center gap-2.5">
            <BrandMark className="h-8 w-8 shrink-0 text-[var(--ink)]" />
            <div>
              <h1 className="m-0 text-base font-semibold tracking-tight text-[var(--ink)]">
                gramcp
              </h1>
              <p className="m-0 text-xs text-[var(--ink-muted)]">{t("login_heading")}</p>
            </div>
          </div>

          <p className="mt-4 mb-5 text-[13px] leading-relaxed text-[var(--ink-secondary)]">
            {t("login_desc")}
          </p>

          {isOAuthFlow ? (
            <NoticeBanner tone="info" message={t("login_oauth_note")} />
          ) : null}

          <form onSubmit={(e) => void handleSubmit(e)} noValidate className="space-y-4">
            <div>
              <label
                htmlFor={pwId}
                className="mb-1.5 block text-[13px] font-medium text-[var(--ink-secondary)]"
              >
                {t("login_pw_label")}
              </label>
              <div className="relative flex items-center">
                <input
                  ref={pwRef}
                  id={pwId}
                  name="password"
                  type={showPw ? "text" : "password"}
                  autoComplete="current-password"
                  required
                  autoFocus
                  enterKeyHint="done"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={t("login_pw_placeholder")}
                  className="h-10 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--canvas)] pr-11 pl-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
                />
                <button
                  type="button"
                  aria-pressed={showPw}
                  aria-label={t(showPw ? "hide_pw" : "show_pw")}
                  onClick={() => setShowPw((prev) => !prev)}
                  className="absolute right-1.5 inline-flex h-7 w-7 items-center justify-center rounded-md text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)] cursor-pointer"
                >
                  {showPw ? (
                    <EyeOff className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>

            {displayedError ? (
              <div
                role="alert"
                aria-live="assertive"
                className="rounded-lg border border-[var(--danger)] bg-[var(--danger-soft)] px-3 py-2 text-[13px] font-medium text-[var(--danger-ink)]"
              >
                {displayedError}
              </div>
            ) : null}

            <Button
              type="submit"
              variant="primary"
              className="h-10 w-full text-sm"
              disabled={submitting || lockoutRemainingSecs > 0}
            >
              {submitting ? t("login_submitting") : t("login_submit")}
            </Button>
          </form>

          <p className="mt-4 mb-0 text-center text-xs text-[var(--ink-muted)]">
            {t("login_hint")}
          </p>
        </main>
      </div>
    </div>
  );
}
