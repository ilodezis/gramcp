import { useEffect, useId, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import {
  AlertOctagon,
  KeyRound,
  LogOut,
  Menu,
  MessageSquare,
  Monitor,
  Moon,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
  Wrench,
  X,
} from "lucide-react";
import { logout } from "../api/client";
import { clearPersistedCache } from "../lib/queryCache";
import { usePreferences, type ThemeMode } from "../lib/preferences";
import { computeToolBudget, useWorkspace } from "../state/workspace";
import { BrandMark } from "./BrandMark";
import { Button } from "./Button";
import { ConfirmDialog } from "./ConfirmDialog";
import { NoticeBanner } from "./NoticeBanner";
import { SaveBar } from "./SaveBar";

function navLinkClass({ isActive }: { isActive: boolean }): string {
  return `flex items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-colors duration-150 ${
    isActive
      ? "bg-[var(--surface)] text-[var(--ink)] shadow-[var(--shadow-sm)] border border-[var(--border)]"
      : "text-[var(--ink-secondary)] border border-transparent hover:bg-[var(--surface-hover)] hover:text-[var(--ink)]"
  }`;
}

export function AppShell() {
  const { lang, setLang, theme, setTheme, t } = usePreferences();
  const {
    activeAccount,
    stateData,
    draftTools,
    draftSend,
    draftBlocked,
    dialogsLoadedForAccount,
    notice,
    dismissNotice,
    pendingAccountSwitch,
    requestAccountSwitch,
    confirmAccountSwitch,
    cancelAccountSwitch,
  } = useWorkspace();

  const navigate = useNavigate();
  const location = useLocation();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const drawerRef = useRef<HTMLDialogElement | null>(null);
  const accountSelectId = useId();

  useEffect(() => {
    const dialog = drawerRef.current;
    if (!dialog) return;
    if (drawerOpen && !dialog.open) {
      dialog.showModal();
    } else if (!drawerOpen && dialog.open) {
      dialog.close();
    }
  }, [drawerOpen]);

  // Close mobile drawer when route changes
  useEffect(() => {
    setDrawerOpen(false);
  }, [location.pathname]);

  const accounts = stateData?.accounts ?? [];
  const isMultiAccount = accounts.length > 1;
  const activeMeta = accounts.find((a) => a.alias === activeAccount) ?? accounts[0];
  const sendingPaused = Boolean(stateData?.sending_paused);

  const toolsBudget = stateData
    ? computeToolBudget(stateData.tools, draftTools)
    : null;

  const chatsAllowCount =
    dialogsLoadedForAccount === activeAccount
      ? draftSend.size
      : (stateData?.chat_summary?.allow_send_count ?? 0);
  const chatsBlockCount =
    dialogsLoadedForAccount === activeAccount
      ? draftBlocked.size
      : (stateData?.chat_summary?.block_read_count ?? 0);
  const driftCount = stateData?.chat_summary?.mismatch_count ?? 0;

  const activeOAuthClients = (stateData?.oauth?.clients ?? []).filter(
    (c) => !c.revoked_at_ms,
  ).length;

  const isToolsActive =
    location.pathname === "/settings" ||
    location.pathname === "/settings/" ||
    location.pathname === "/settings/tools";

  const currentSectionTitle = (() => {
    if (isToolsActive) return t("nav_tools");
    if (location.pathname.startsWith("/settings/chats")) return t("nav_chats");
    if (location.pathname.startsWith("/settings/safety")) return t("nav_safety");
    if (location.pathname.startsWith("/settings/accounts")) return t("nav_accounts");
    if (location.pathname.startsWith("/settings/oauth")) return t("nav_oauth");
    if (location.pathname.startsWith("/settings/audit")) return t("nav_audit");
    return t("app_title");
  })();

  async function handleLogout() {
    try {
      await logout();
    } catch {
      // Redirect unconditionally on logout attempt.
    } finally {
      clearPersistedCache();
      window.location.replace("/settings/login");
    }
  }

  const themeOptions: { id: ThemeMode; label: string; Icon: typeof Monitor }[] = [
    { id: "system", label: t("theme_system"), Icon: Monitor },
    { id: "light", label: t("theme_light"), Icon: Sun },
    { id: "dark", label: t("theme_dark"), Icon: Moon },
  ];

  const renderSidebarInner = (isMobile: boolean) => (
    <div className="flex h-full flex-col justify-between p-3.5">
      <div className="space-y-4">
        {/* Brand header */}
        <div className="flex items-center justify-between gap-2 px-1">
          <div className="flex items-center gap-2.5">
            <BrandMark className="h-6 w-6 text-[var(--ink)]" />
            <span className="text-[15px] font-semibold tracking-tight text-[var(--ink)]">
              gramcp
            </span>
          </div>
          {isMobile ? (
            <button
              type="button"
              onClick={() => setDrawerOpen(false)}
              aria-label={t("close_menu")}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-[var(--ink-secondary)] hover:bg-[var(--surface-hover)] hover:text-[var(--ink)] cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          ) : null}
        </div>

        {/* Account switcher */}
        <div className="px-0.5">
          <label
            htmlFor={isMobile ? `${accountSelectId}-m` : accountSelectId}
            className="mb-1.5 block text-[11px] font-medium text-[var(--ink-muted)]"
          >
            {t("account_label")}
          </label>
          {isMultiAccount ? (
            <select
              id={isMobile ? `${accountSelectId}-m` : accountSelectId}
              value={activeAccount ?? ""}
              onChange={(e) => requestAccountSwitch(e.target.value)}
              className="h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[13px] font-medium text-[var(--ink)] cursor-pointer"
            >
              {accounts.map((acc) => {
                const base = acc.display_name || acc.alias;
                const tags: string[] = [];
                if (acc.is_default) tags.push(t("account_default"));
                if (acc.sending_paused) tags.push(t("account_paused"));
                const label = tags.length > 0 ? `${base} · ${tags.join(", ")}` : base;
                return (
                  <option key={acc.alias} value={acc.alias}>
                    {label}
                  </option>
                );
              })}
            </select>
          ) : (
            <div className="flex h-9 items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 text-[13px]">
              <span className="truncate font-medium text-[var(--ink)]">
                {activeMeta?.display_name || activeMeta?.alias || "default"}
              </span>
              {activeMeta?.display_name && activeMeta.display_name !== activeMeta.alias ? (
                <span className="font-mono-data text-[11px] text-[var(--ink-muted)]">
                  {activeMeta.alias}
                </span>
              ) : null}
            </div>
          )}
        </div>

        {/* Navigation: Account scope */}
        <nav aria-label="Account sections" className="space-y-1">
          <div className="px-2 pb-1 text-[11px] font-medium text-[var(--ink-muted)]">
            {t("nav_account_group")}
          </div>
          <NavLink
            to="/settings/tools"
            className={({ isActive }) => navLinkClass({ isActive: isActive || isToolsActive })}
          >
            <span className="flex items-center gap-2.5">
              <Wrench className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{t("nav_tools")}</span>
            </span>
            <span className="tabular-nums text-[11px] text-[var(--ink-muted)]">
              {toolsBudget ? `${toolsBudget.enabledCount}/${toolsBudget.totalCount}` : "—"}
            </span>
          </NavLink>

          <NavLink to="/settings/chats" className={navLinkClass}>
            <span className="flex items-center gap-2.5">
              <MessageSquare className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{t("nav_chats")}</span>
            </span>
            <span className="flex items-center gap-1.5 tabular-nums text-[11px]">
              {driftCount > 0 ? (
                <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold bg-[var(--warn-soft)] text-[var(--warn-ink)]">
                  {driftCount}
                </span>
              ) : null}
              <span className="text-[var(--ink-muted)]">
                {stateData ? `${chatsAllowCount}/${chatsBlockCount}` : "—"}
              </span>
            </span>
          </NavLink>

          <NavLink to="/settings/safety" className={navLinkClass}>
            <span className="flex items-center gap-2.5">
              {sendingPaused ? (
                <ShieldAlert className="h-4 w-4 shrink-0 text-[var(--danger-ink)]" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
              )}
              <span>{t("nav_safety")}</span>
            </span>
            {sendingPaused ? (
              <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold bg-[var(--danger-soft)] text-[var(--danger-ink)]">
                {t("kill_status_paused")}
              </span>
            ) : null}
          </NavLink>
        </nav>

        {/* Navigation: Server scope */}
        <nav
          aria-label="Server sections"
          className="space-y-1 border-t border-[var(--border)] pt-3"
        >
          <div className="px-2 pb-1 text-[11px] font-medium text-[var(--ink-muted)]">
            {t("nav_server_group")}
          </div>

          <NavLink to="/settings/accounts" className={navLinkClass}>
            <span className="flex items-center gap-2.5">
              <Users className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{t("nav_accounts")}</span>
            </span>
            <span className="tabular-nums text-[11px] text-[var(--ink-muted)]">
              {stateData ? accounts.length : "—"}
            </span>
          </NavLink>

          <NavLink to="/settings/oauth" className={navLinkClass}>
            <span className="flex items-center gap-2.5">
              <KeyRound className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{t("nav_oauth")}</span>
            </span>
            <span className="tabular-nums text-[11px] text-[var(--ink-muted)]">
              {stateData
                ? stateData.oauth.enabled
                  ? activeOAuthClients
                  : t("oauth_status_off")
                : "—"}
            </span>
          </NavLink>

          <NavLink to="/settings/audit" className={navLinkClass}>
            <span className="flex items-center gap-2.5">
              <ScrollText className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{t("nav_audit")}</span>
            </span>
          </NavLink>
        </nav>
      </div>

      {/* Footer preferences & auth */}
      <div className="space-y-2.5 border-t border-[var(--border)] pt-3">
        <div className="flex items-center justify-between gap-2">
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

        {stateData && stateData.auth.mode !== "none" ? (
          <div className="flex items-center justify-between gap-2 pt-1">
            <span
              className="truncate text-xs text-[var(--ink-muted)]"
              title={stateData.auth.user ?? undefined}
            >
              {stateData.auth.user ?? "admin"}
            </span>
            {stateData.auth.mode === "password" ? (
              <Button variant="ghost" size="sm" onClick={() => void handleLogout()}>
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("logout")}</span>
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  );

  return (
    <div className="min-h-dvh bg-[var(--canvas)] text-[var(--ink)]">
      {/* Desktop rail */}
      <aside className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:flex lg:w-[236px] lg:flex-col lg:border-r lg:border-[var(--border)] lg:bg-[var(--rail)]">
        {renderSidebarInner(false)}
      </aside>

      {/* Mobile header & drawer */}
      <header className="sticky top-0 z-20 flex h-[52px] items-center justify-between gap-3 border-b border-[var(--border)] bg-[var(--rail)]/95 px-4 backdrop-blur-sm lg:hidden">
        <div className="flex min-w-0 items-center gap-2.5">
          <button
            type="button"
            onClick={() => setDrawerOpen(true)}
            aria-label={t("open_menu")}
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] text-[var(--ink)] cursor-pointer"
          >
            <Menu className="h-4 w-4" aria-hidden="true" />
          </button>
          <span className="truncate text-sm font-semibold text-[var(--ink)]">
            {currentSectionTitle}
          </span>
        </div>
        {sendingPaused ? (
          <button
            type="button"
            onClick={() => navigate("/settings/safety")}
            className="rounded-md bg-[var(--danger-soft)] px-2 py-1 text-[11px] font-semibold text-[var(--danger-ink)] cursor-pointer"
          >
            {t("kill_status_paused")}
          </button>
        ) : isMultiAccount && activeAccount ? (
          <span className="font-mono-data truncate text-xs text-[var(--ink-muted)]">
            {activeAccount}
          </span>
        ) : null}
      </header>

      <dialog
        ref={drawerRef}
        className="drawer-dialog lg:hidden"
        aria-label="Navigation"
        onCancel={(e) => {
          e.preventDefault();
          setDrawerOpen(false);
        }}
        onClick={(e) => {
          if (e.target === drawerRef.current) setDrawerOpen(false);
        }}
      >
        {renderSidebarInner(true)}
      </dialog>

      {/* Workspace */}
      <div className="flex min-h-dvh flex-col lg:pl-[236px]">
        {sendingPaused ? (
          <div
            role="alert"
            className="border-b border-[var(--danger)] bg-[var(--danger-soft)] text-[var(--danger-ink)]"
          >
            <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-2.5 px-4 py-2.5 text-[13px] sm:px-6 lg:px-8">
              <span className="flex items-center gap-2 font-medium">
                <AlertOctagon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{t("kill_strip_msg")}</span>
              </span>
              <Button
                variant="danger"
                size="sm"
                onClick={() => navigate("/settings/safety")}
              >
                {t("kill_strip_cta")}
              </Button>
            </div>
          </div>
        ) : null}

        <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-6 pb-24 sm:px-6 lg:px-8">
          {notice ? (
            <NoticeBanner
              tone={notice.tone}
              message={notice.text}
              dismissLabel={t("dismiss")}
              onDismiss={dismissNotice}
            />
          ) : null}

          <Outlet />
        </main>
      </div>

      <SaveBar />

      <ConfirmDialog
        open={pendingAccountSwitch !== null}
        title={t("account_switch_title")}
        description={t("account_switch_desc")}
        confirmLabel={t("account_switch_confirm")}
        cancelLabel={t("cancel")}
        tone="danger"
        onConfirm={confirmAccountSwitch}
        onCancel={cancelAccountSwitch}
      />
    </div>
  );
}
