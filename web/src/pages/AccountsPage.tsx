import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { QrCode, Trash2 } from "lucide-react";
import { deleteAccount } from "../api/client";
import type { AccountSummary } from "../api/types";
import { Button } from "../components/Button";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { EmptyState } from "../components/EmptyState";
import { QrLoginDialog } from "../components/QrLoginDialog";
import { SkeletonRows } from "../components/SkeletonRows";
import { usePreferences } from "../lib/preferences";
import { useWorkspace } from "../state/workspace";

interface QrModalConfig {
  open: boolean;
  alias: string;
  label: string;
  isStatic: boolean;
  isRelogin: boolean;
}

export function AccountsPage() {
  const { t } = usePreferences();
  const queryClient = useQueryClient();
  const {
    activeAccount,
    stateData,
    isLoading,
    isError,
    error,
    requestAccountSwitch,
    forceSelectAccount,
    pushNotice,
  } = useWorkspace();

  const [qrModal, setQrModal] = useState<QrModalConfig>({
    open: false,
    alias: "",
    label: "",
    isStatic: false,
    isRelogin: false,
  });

  const [confirmRemoveAlias, setConfirmRemoveAlias] = useState<string | null>(null);
  const [removing, setRemoving] = useState(false);

  useEffect(() => {
    document.title = `${t("nav_accounts")} — ${t("app_title")}`;
  }, [t]);

  async function handleAuthorized(alias: string) {
    setQrModal((prev) => ({ ...prev, open: false }));
    forceSelectAccount(alias);
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["settings-state"] }),
      queryClient.invalidateQueries({ queryKey: ["dialogs"] }),
      queryClient.invalidateQueries({ queryKey: ["audit"] }),
    ]);
    pushNotice(t("qr_authorized_ok", { alias }), "ok", 6000);
  }

  async function handleRemoveConfirm() {
    const alias = confirmRemoveAlias;
    if (!alias || removing) return;
    setRemoving(true);
    try {
      await deleteAccount(alias);
      if (activeAccount === alias) {
        forceSelectAccount(null);
      }
      setConfirmRemoveAlias(null);
      await queryClient.invalidateQueries({ queryKey: ["settings-state"] });
      pushNotice(t("account_removed_ok", { alias }), "ok", 5000);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      pushNotice(t("account_remove_err", { msg }), "error");
    } finally {
      setRemoving(false);
    }
  }

  function openAddModal() {
    setQrModal({ open: true, alias: "", label: "", isStatic: false, isRelogin: false });
  }

  function openReloginModal(acc: AccountSummary) {
    setQrModal({
      open: true,
      alias: acc.alias,
      label: acc.display_name || "",
      isStatic: acc.is_static,
      isRelogin: true,
    });
  }

  const accounts = stateData?.accounts ?? [];
  const isMulti = accounts.length > 1;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="m-0 text-xl font-semibold tracking-tight text-[var(--ink)]">
            {t("accounts_title")}
          </h1>
          <p className="m-0 text-[13px] text-[var(--ink-secondary)]">{t("accounts_subtitle")}</p>
        </div>

        <Button variant="primary" onClick={openAddModal}>
          <QrCode className="h-4 w-4" aria-hidden="true" />
          <span>{t("add_account_qr")}</span>
        </Button>
      </header>

      {isLoading ? <SkeletonRows rows={3} /> : null}

      {isError ? (
        <EmptyState title={t("state_load_err", { msg: error?.message ?? "unknown" })} />
      ) : null}

      {stateData ? (
        <ul className="m-0 list-none divide-y divide-[var(--border)] overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] p-0">
          {accounts.map((acc) => {
            const isActive = acc.alias === activeAccount;
            return (
              <li
                key={acc.alias}
                className="flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[15px] font-semibold text-[var(--ink)]">
                      {acc.display_name || acc.alias}
                    </span>
                    {acc.display_name && acc.display_name !== acc.alias ? (
                      <span className="font-mono-data text-xs text-[var(--ink-muted)]">
                        {acc.alias}
                      </span>
                    ) : null}
                    {acc.is_default ? (
                      <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-[var(--ok-soft)] text-[var(--ok-ink)]">
                        {t("account_default")}
                      </span>
                    ) : null}
                    {isMulti && isActive ? (
                      <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-[var(--accent-soft)] text-[var(--accent-ink)]">
                        {t("account_active_tag")}
                      </span>
                    ) : null}
                    {acc.sending_paused ? (
                      <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-[var(--danger-soft)] text-[var(--danger-ink)]">
                        {t("kill_status_paused")}
                      </span>
                    ) : null}
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-[var(--ink-secondary)]">
                    <span>{t(acc.is_static ? "account_static" : "account_dynamic")}</span>
                    <span className="text-[var(--ink-muted)]">·</span>
                    <span>{t("account_whitelist", { mode: acc.whitelist_mode })}</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 sm:shrink-0">
                  {isMulti && !isActive ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => requestAccountSwitch(acc.alias)}
                    >
                      {t("account_select")}
                    </Button>
                  ) : null}
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => openReloginModal(acc)}
                  >
                    <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("account_relogin")}</span>
                  </Button>
                  {!acc.is_static && !acc.is_default ? (
                    <Button
                      variant="danger"
                      size="sm"
                      onClick={() => setConfirmRemoveAlias(acc.alias)}
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t("account_remove")}</span>
                    </Button>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ul>
      ) : null}

      <QrLoginDialog
        open={qrModal.open}
        presetAlias={qrModal.alias}
        presetLabel={qrModal.label}
        isStatic={qrModal.isStatic}
        isRelogin={qrModal.isRelogin}
        onClose={() => setQrModal((prev) => ({ ...prev, open: false }))}
        onAuthorized={handleAuthorized}
      />

      <ConfirmDialog
        open={confirmRemoveAlias !== null}
        title={t("account_remove_title", { alias: confirmRemoveAlias ?? "" })}
        description={t("account_remove_desc")}
        confirmLabel={t("account_remove_confirm")}
        cancelLabel={t("cancel")}
        tone="danger"
        loading={removing}
        onConfirm={() => void handleRemoveConfirm()}
        onCancel={() => setConfirmRemoveAlias(null)}
      />
    </div>
  );
}
