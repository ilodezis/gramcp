import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { revokeAllOAuth, revokeOAuthClient } from "../api/client";
import type { OAuthClientDto, SettingsStateResponse } from "../api/types";
import { Button } from "../components/Button";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { EmptyState } from "../components/EmptyState";
import { SkeletonRows } from "../components/SkeletonRows";
import { usePreferences } from "../lib/preferences";
import { useWorkspace } from "../state/workspace";

export function OAuthPage() {
  const { lang, t } = usePreferences();
  const queryClient = useQueryClient();
  const { requestedAccount, stateData, isLoading, isError, error, pushNotice } = useWorkspace();

  const [confirmAll, setConfirmAll] = useState(false);
  const [confirmClient, setConfirmClient] = useState<OAuthClientDto | null>(null);
  const [revoking, setRevoking] = useState(false);

  useEffect(() => {
    document.title = `${t("nav_oauth")} — ${t("app_title")}`;
  }, [t]);

  function formatDate(tsMs: number): { local: string; iso: string } {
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

  async function handleRevokeAll() {
    if (revoking) return;
    setRevoking(true);
    try {
      await revokeAllOAuth();
      queryClient.setQueryData<SettingsStateResponse>(
        ["settings-state", requestedAccount],
        (old) => (old ? { ...old, oauth: { ...old.oauth, clients: [] } } : old),
      );
      setConfirmAll(false);
      pushNotice(t("oauth_revoked_all_ok"), "ok", 4500);
      await queryClient.invalidateQueries({ queryKey: ["settings-state"] });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      pushNotice(t("oauth_revoke_err", { msg }), "error");
    } finally {
      setRevoking(false);
    }
  }

  async function handleRevokeClient() {
    if (!confirmClient || revoking) return;
    const id = confirmClient.client_id;
    setRevoking(true);
    try {
      await revokeOAuthClient(id);
      queryClient.setQueryData<SettingsStateResponse>(
        ["settings-state", requestedAccount],
        (old) =>
          old
            ? {
                ...old,
                oauth: {
                  ...old.oauth,
                  clients: old.oauth.clients.filter((c) => c.client_id !== id),
                },
              }
            : old,
      );
      setConfirmClient(null);
      pushNotice(t("oauth_revoked_client_ok", { id }), "ok", 4500);
      await queryClient.invalidateQueries({ queryKey: ["settings-state"] });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      pushNotice(t("oauth_revoke_err", { msg }), "error");
    } finally {
      setRevoking(false);
    }
  }

  const oauth = stateData?.oauth;
  const activeClients = (oauth?.clients ?? []).filter((c) => !c.revoked_at_ms);

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2.5">
            <h1 className="m-0 text-xl font-semibold tracking-tight text-[var(--ink)]">
              {t("oauth_title")}
            </h1>
            {oauth ? (
              <span
                className={`rounded px-2 py-0.5 text-xs font-semibold ${
                  oauth.enabled
                    ? "bg-[var(--ok-soft)] text-[var(--ok-ink)]"
                    : "border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-secondary)]"
                }`}
              >
                {t(oauth.enabled ? "oauth_status_on" : "oauth_status_off")}
              </span>
            ) : null}
          </div>
          <p className="m-0 text-[13px] text-[var(--ink-secondary)]">{t("oauth_subtitle")}</p>
        </div>

        {oauth?.enabled ? (
          <Button
            variant="danger"
            disabled={revoking || activeClients.length === 0}
            onClick={() => setConfirmAll(true)}
          >
            {t("oauth_revoke_all")}
          </Button>
        ) : null}
      </header>

      {isLoading ? <SkeletonRows rows={3} /> : null}

      {isError ? (
        <EmptyState title={t("state_load_err", { msg: error?.message ?? "unknown" })} />
      ) : null}

      {oauth ? (
        !oauth.enabled ? (
          <EmptyState title={t("oauth_empty_disabled")} />
        ) : (
          <div className="space-y-5">
            <dl className="m-0 grid gap-4 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4 sm:grid-cols-2">
              <div className="space-y-1">
                <dt className="text-xs font-medium text-[var(--ink-muted)]">{t("oauth_issuer")}</dt>
                <dd className="font-mono-data m-0 break-all text-[13px] text-[var(--ink)]">
                  {oauth.issuer ?? "—"}
                </dd>
              </div>
              <div className="space-y-1">
                <dt className="text-xs font-medium text-[var(--ink-muted)]">{t("oauth_dcr")}</dt>
                <dd className="m-0 text-[13px] font-medium text-[var(--ink)]">
                  {oauth.allow_dynamic_registration
                    ? t("oauth_dcr_on", { max: oauth.max_registered_clients ?? 25 })
                    : t("oauth_dcr_off")}
                </dd>
              </div>
            </dl>

            {activeClients.length === 0 ? (
              <EmptyState title={t("oauth_empty_clients")} />
            ) : (
              <ul className="m-0 list-none divide-y divide-[var(--border)] overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] p-0">
                {activeClients.map((client) => {
                  const ts = formatDate(client.created_at_ms);
                  return (
                    <li
                      key={client.client_id}
                      className="flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[14px] font-semibold text-[var(--ink)]">
                            {client.client_name || t("oauth_unnamed_client")}
                          </span>
                          <span className="font-mono-data text-xs text-[var(--ink-muted)]">
                            {client.client_id}
                          </span>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {(client.redirect_uris ?? []).map((uri) => (
                            <span
                              key={uri}
                              className="font-mono-data rounded border border-[var(--border)] bg-[var(--canvas)] px-2 py-0.5 text-xs text-[var(--ink-secondary)]"
                            >
                              {uri}
                            </span>
                          ))}
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-3">
                        <span
                          title={ts.iso}
                          className="tabular-nums text-xs text-[var(--ink-muted)]"
                        >
                          {t("oauth_registered_at", { time: ts.local })}
                        </span>
                        <Button
                          variant="danger"
                          size="sm"
                          disabled={revoking}
                          onClick={() => setConfirmClient(client)}
                        >
                          {t("oauth_revoke_client")}
                        </Button>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )
      ) : null}

      <ConfirmDialog
        open={confirmAll}
        title={t("oauth_revoke_all_title")}
        description={t("oauth_revoke_all_desc")}
        confirmLabel={t("oauth_revoke_all_confirm")}
        cancelLabel={t("cancel")}
        tone="danger"
        loading={revoking}
        onConfirm={() => void handleRevokeAll()}
        onCancel={() => setConfirmAll(false)}
      />

      <ConfirmDialog
        open={confirmClient !== null}
        title={t("oauth_revoke_client_title", {
          name: confirmClient?.client_name || confirmClient?.client_id || "",
        })}
        description={t("oauth_revoke_client_desc")}
        confirmLabel={t("oauth_revoke_client_confirm")}
        cancelLabel={t("cancel")}
        tone="danger"
        loading={revoking}
        onConfirm={() => void handleRevokeClient()}
        onCancel={() => setConfirmClient(null)}
      />
    </div>
  );
}
