import { Fragment, useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, RefreshCw, Search } from "lucide-react";
import { fetchAudit } from "../api/client";
import type { AuditEventRow } from "../api/types";
import { Button } from "../components/Button";
import { EmptyState } from "../components/EmptyState";
import { SkeletonRows } from "../components/SkeletonRows";
import { usePreferences } from "../lib/preferences";
import { useWorkspace } from "../state/workspace";

const EVENT_FILTERS = [
  "",
  "pre_send",
  "pre_delete",
  "pre_*",
  "gate_check",
  "media_download",
  "deny_*",
  "signature_suppressed",
  "username_mismatch",
  "allow_send_*",
  "block_read_*",
  "chats_updated",
  "tools_updated",
  "signature_updated",
  "settings_whitelist_mode_updated",
  "kill_switch_*",
  "scheduled_sends_cancelled",
  "oauth_*",
  "login_*",
  "logout",
  "account_*",
] as const;

function eventToneClass(eventType: string): string {
  if (
    eventType.startsWith("deny") ||
    eventType === "username_mismatch" ||
    eventType === "account_removed" ||
    eventType === "account_state_purged" ||
    eventType === "login_failed" ||
    eventType === "login_locked" ||
    eventType === "oauth_refresh_reuse" ||
    eventType === "kill_switch_paused" ||
    eventType === "join_blacklisted_leave_failed"
  ) {
    return "bg-[var(--danger-soft)] text-[var(--danger-ink)]";
  }
  if (
    eventType === "signature_suppressed" ||
    eventType === "scheduled_sends_cancelled" ||
    eventType === "oauth_revoked_all" ||
    eventType === "oauth_client_revoked" ||
    eventType === "oauth_token_revoked" ||
    eventType === "block_read_added" ||
    eventType === "allow_send_removed"
  ) {
    return "bg-[var(--warn-soft)] text-[var(--warn-ink)]";
  }
  if (
    eventType === "allow_send_added" ||
    eventType === "account_qr_authorized" ||
    eventType === "login_success" ||
    eventType === "kill_switch_resumed"
  ) {
    return "bg-[var(--ok-soft)] text-[var(--ok-ink)]";
  }
  if (eventType.startsWith("pre_")) {
    return "bg-[var(--accent-soft)] text-[var(--accent-ink)]";
  }
  return "border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-secondary)]";
}

function normalizeRow(raw: AuditEventRow & { event?: Partial<AuditEventRow> }): AuditEventRow {
  if (raw.event) {
    return {
      ...raw,
      ...raw.event,
      id: raw.id,
      account_id: raw.account_id,
    };
  }
  return raw;
}

export function AuditPage() {
  const { lang, t } = usePreferences();
  const { activeAccount, stateData } = useWorkspace();

  const [scopeAll, setScopeAll] = useState(false);
  const [eventFilter, setEventFilter] = useState("");
  const [limit, setLimit] = useState(100);
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState<number | null>(null);

  useEffect(() => {
    document.title = `${t("nav_audit")} — ${t("app_title")}`;
  }, [t]);

  const isMulti = (stateData?.accounts?.length ?? 0) > 1;
  const effectiveScopeAll = isMulti && scopeAll;

  const auditQuery = useQuery({
    queryKey: ["audit", activeAccount, effectiveScopeAll, eventFilter, limit],
    staleTime: 30_000,
    enabled: Boolean(stateData),
    queryFn: ({ signal }) =>
      fetchAudit(
        {
          account: activeAccount,
          scopeAll: effectiveScopeAll,
          eventFilter,
          limit,
        },
        signal,
      ),
  });

  const rows = useMemo(() => {
    const rawList = (auditQuery.data?.events ?? []).map(normalizeRow);
    const q = search.trim().toLowerCase();
    return rawList.filter((ev) => {
      if (eventFilter) {
        if (eventFilter.endsWith("*")) {
          const prefix = eventFilter.slice(0, -1);
          if (!ev.event_type.startsWith(prefix)) return false;
        } else if (
          ev.event_type !== eventFilter &&
          ev.reason !== eventFilter &&
          !(
            eventFilter === "signature_suppressed" &&
            typeof ev.details === "object" &&
            ev.details !== null &&
            (ev.details as Record<string, unknown>).signature_applied === false
          )
        ) {
          return false;
        }
      }
      if (!q) return true;
      const detailsText =
        typeof ev.details === "string" ? ev.details : JSON.stringify(ev.details ?? null);
      return (
        (ev.event_type ?? "").toLowerCase().includes(q) ||
        (ev.account_id ?? "").toLowerCase().includes(q) ||
        (ev.tool_name ?? "").toLowerCase().includes(q) ||
        (ev.target_peer ?? "").toLowerCase().includes(q) ||
        (ev.reason ?? "").toLowerCase().includes(q) ||
        detailsText.toLowerCase().includes(q)
      );
    });
  }, [auditQuery.data, eventFilter, search]);

  function formatTs(tsMs: number): { local: string; iso: string } {
    const d = new Date(Number(tsMs));
    if (Number.isNaN(d.getTime())) return { local: String(tsMs), iso: "" };
    return {
      local: d.toLocaleString(lang === "ru" ? "ru-RU" : "en-US", {
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      }),
      iso: d.toISOString(),
    };
  }

  function formatAccountLabel(accountId: string): string {
    if (!accountId) return "—";
    if (accountId === "__global__") return t("audit_global_account");
    return accountId;
  }

  function formatDetailsPretty(details: unknown): string {
    if (details === null || details === undefined) return "—";
    if (typeof details === "string") return details;
    return JSON.stringify(details, null, 2);
  }

  function formatDetailsCompact(details: unknown): string {
    if (details === null || details === undefined) return "—";
    if (typeof details === "string") return details;
    return JSON.stringify(details);
  }

  return (
    <div className="space-y-5">
      <header className="space-y-1">
        <h1 className="m-0 text-xl font-semibold tracking-tight text-[var(--ink)]">
          {t("audit_title")}
        </h1>
        <p className="m-0 text-[13px] text-[var(--ink-secondary)]">{t("audit_subtitle")}</p>
      </header>

      {/* Filter toolbar */}
      <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
        {isMulti ? (
          <select
            aria-label="Account scope"
            value={scopeAll ? "all" : "active"}
            onChange={(e) => setScopeAll(e.target.value === "all")}
            className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[13px] text-[var(--ink)] cursor-pointer"
          >
            <option value="active">{t("audit_scope_active")}</option>
            <option value="all">{t("audit_scope_all")}</option>
          </select>
        ) : null}

        <select
          aria-label={t("audit_all_events")}
          value={eventFilter}
          onChange={(e) => setEventFilter(e.target.value)}
          className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[13px] text-[var(--ink)] cursor-pointer"
        >
          {EVENT_FILTERS.map((ev) => (
            <option key={ev || "all"} value={ev}>
              {ev || t("audit_all_events")}
            </option>
          ))}
        </select>

        <div className="relative flex-1 min-w-[200px]">
          <Search
            className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[var(--ink-muted)]"
            aria-hidden="true"
          />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("audit_search_ph")}
            aria-label={t("audit_search_ph")}
            className="h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] pr-3 pl-9 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
          />
        </div>

        <div className="flex items-center gap-2">
          <select
            aria-label="Max rows"
            value={limit}
            onChange={(e) => setLimit(Number.parseInt(e.target.value, 10) || 100)}
            className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[13px] text-[var(--ink)] tabular-nums cursor-pointer"
          >
            <option value={50}>50</option>
            <option value={100}>100</option>
            <option value={250}>250</option>
          </select>

          <Button
            variant="secondary"
            size="md"
            disabled={auditQuery.isFetching}
            onClick={() => void auditQuery.refetch()}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${auditQuery.isFetching ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>{t("refresh")}</span>
          </Button>
        </div>
      </div>

      {auditQuery.isLoading ? <SkeletonRows rows={6} /> : null}

      {auditQuery.isError ? (
        <EmptyState
          title={t("audit_load_err", {
            msg: auditQuery.error instanceof Error ? auditQuery.error.message : "error",
          })}
          action={
            <Button variant="secondary" onClick={() => void auditQuery.refetch()}>
              {t("refresh")}
            </Button>
          }
        />
      ) : null}

      {auditQuery.data && !auditQuery.isLoading ? (
        rows.length === 0 ? (
          <EmptyState title={t("audit_empty")} />
        ) : (
          <>
            {/* Desktop table */}
            <div className="hidden overflow-x-auto rounded-xl border border-[var(--border)] bg-[var(--surface)] md:block">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[var(--border-strong)] bg-[var(--surface-subtle)]/70 text-xs font-semibold text-[var(--ink-secondary)]">
                    <th className="px-3 py-2.5">{t("audit_col_time")}</th>
                    {isMulti ? <th className="px-3 py-2.5">{t("audit_col_account")}</th> : null}
                    <th className="px-3 py-2.5">{t("audit_col_event")}</th>
                    <th className="px-3 py-2.5">{t("audit_col_tool")}</th>
                    <th className="px-3 py-2.5">{t("audit_col_target")}</th>
                    <th className="px-3 py-2.5">{t("audit_col_reason")}</th>
                    <th className="px-3 py-2.5">{t("audit_col_details")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {rows.map((ev) => {
                    const ts = formatTs(ev.ts_ms);
                    const hasDetails = ev.details !== null && ev.details !== undefined;
                    const isExpanded = expandedId === ev.id;
                    const colSpan = isMulti ? 7 : 6;

                    return (
                      <Fragment key={ev.id}>
                        <tr className="align-top transition-colors hover:bg-[var(--surface-hover)]">
                          <td
                            title={ts.iso}
                            className="font-mono-data whitespace-nowrap px-3 py-2.5 text-xs text-[var(--ink-secondary)]"
                          >
                            {ts.local}
                          </td>
                          {isMulti ? (
                            <td className="px-3 py-2.5">
                              <span
                                className={`font-mono-data inline-block rounded px-1.5 py-0.5 text-xs ${
                                  ev.account_id === "__global__"
                                    ? "bg-[var(--account-soft)] text-[var(--account-ink)]"
                                    : "border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-secondary)]"
                                }`}
                              >
                                {formatAccountLabel(ev.account_id)}
                              </span>
                            </td>
                          ) : null}
                          <td className="px-3 py-2.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span
                                className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium ${eventToneClass(ev.event_type)}`}
                              >
                                {ev.event_type}
                              </span>
                              {ev.high_risk ? (
                                <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-[var(--warn-soft)] text-[var(--warn-ink)]">
                                  {t("badge_high_risk")}
                                </span>
                              ) : null}
                            </div>
                          </td>
                          <td className="font-mono-data whitespace-nowrap px-3 py-2.5 text-xs text-[var(--ink)]">
                            {ev.tool_name}
                          </td>
                          <td className="font-mono-data whitespace-nowrap px-3 py-2.5 text-xs text-[var(--ink-secondary)]">
                            {ev.target_peer ?? "—"}
                          </td>
                          <td className="px-3 py-2.5">
                            {ev.reason ? (
                              <span className="font-mono-data inline-block rounded border border-[var(--border)] bg-[var(--surface-subtle)] px-1.5 py-0.5 text-xs text-[var(--ink-secondary)]">
                                {ev.reason}
                              </span>
                            ) : (
                              <span className="text-[var(--ink-muted)]">—</span>
                            )}
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap">
                            {hasDetails ? (
                              <button
                                type="button"
                                aria-expanded={isExpanded}
                                title={formatDetailsCompact(ev.details)}
                                onClick={() =>
                                  setExpandedId((prev) => (prev === ev.id ? null : ev.id))
                                }
                                className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent-ink)] hover:underline cursor-pointer"
                              >
                                {isExpanded ? (
                                  <ChevronDown className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                                ) : (
                                  <ChevronRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                                )}
                                <span className="font-mono-data">JSON</span>
                              </button>
                            ) : (
                              <span className="text-[var(--ink-muted)]">—</span>
                            )}
                          </td>
                        </tr>
                        {isExpanded && hasDetails ? (
                          <tr className="bg-[var(--canvas)]">
                            <td colSpan={colSpan} className="px-4 py-3">
                              <pre className="font-mono-data m-0 overflow-x-auto rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3 text-xs leading-relaxed text-[var(--ink)]">
                                {formatDetailsPretty(ev.details)}
                              </pre>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Mobile stacked cards */}
            <ul className="m-0 list-none space-y-2.5 p-0 md:hidden">
              {rows.map((ev) => {
                const ts = formatTs(ev.ts_ms);
                const hasDetails = ev.details !== null && ev.details !== undefined;
                const isExpanded = expandedId === ev.id;
                return (
                  <li
                    key={ev.id}
                    className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3.5 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono-data text-xs font-medium text-[var(--ink)]">
                        {ts.local}
                      </span>
                      <div className="flex items-center gap-1.5">
                        {isMulti ? (
                          <span className="font-mono-data rounded border border-[var(--border)] bg-[var(--surface-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--ink-secondary)]">
                            {formatAccountLabel(ev.account_id)}
                          </span>
                        ) : null}
                        <span
                          className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${eventToneClass(ev.event_type)}`}
                        >
                          {ev.event_type}
                        </span>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
                      <div>
                        <span className="text-[var(--ink-muted)]">{t("audit_col_tool")}: </span>
                        <span className="font-mono-data text-[var(--ink)]">{ev.tool_name}</span>
                      </div>
                      <div>
                        <span className="text-[var(--ink-muted)]">{t("audit_col_target")}: </span>
                        <span className="font-mono-data text-[var(--ink)]">
                          {ev.target_peer ?? "—"}
                        </span>
                      </div>
                      {ev.reason ? (
                        <div className="col-span-2">
                          <span className="text-[var(--ink-muted)]">{t("audit_col_reason")}: </span>
                          <span className="font-mono-data text-[var(--ink-secondary)]">
                            {ev.reason}
                          </span>
                        </div>
                      ) : null}
                    </div>

                    {hasDetails ? (
                      <div>
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          onClick={() => setExpandedId((prev) => (prev === ev.id ? null : ev.id))}
                          className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent-ink)] cursor-pointer"
                        >
                          {isExpanded ? (
                            <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          <span>{t(isExpanded ? "audit_collapse" : "audit_expand")}</span>
                        </button>
                        {isExpanded ? (
                          <pre className="font-mono-data mt-2 mb-0 overflow-x-auto rounded-lg border border-[var(--border)] bg-[var(--canvas)] p-2.5 text-xs text-[var(--ink)]">
                            {formatDetailsPretty(ev.details)}
                          </pre>
                        ) : null}
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </>
        )
      ) : null}
    </div>
  );
}
