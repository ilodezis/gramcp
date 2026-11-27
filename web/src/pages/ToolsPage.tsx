import { useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Lock, Search } from "lucide-react";
import type { PresetId, PresetMeta, ToolItem, ToolTier } from "../api/types";
import { Button } from "../components/Button";
import { EmptyState } from "../components/EmptyState";
import { SkeletonRows } from "../components/SkeletonRows";
import { Switch } from "../components/Switch";
import type { I18nKey } from "../i18n";
import { usePreferences } from "../lib/preferences";
import {
  computeToolBudget,
  isToolDestructive,
  isToolLocked,
  useWorkspace,
} from "../state/workspace";

const TIERS: ToolTier[] = [
  "read",
  "organize",
  "send",
  "moderate",
  "destructive",
  "account",
  "money",
];

type StatusFilter = "all" | "enabled" | "disabled" | "high_risk" | "destructive" | "locked";

function tierLabelKey(tier: ToolTier): I18nKey {
  return `tier_${tier}` as I18nKey;
}

function presetLabelKey(id: PresetId): I18nKey {
  return `preset_${id}` as I18nKey;
}

function resolveActivePresetId(
  presets: readonly PresetMeta[],
  draftTools: ReadonlySet<string>,
  lockedNames: ReadonlySet<string>,
  preferredPreset: PresetId | null,
): PresetId | null {
  const matches: PresetId[] = [];
  for (const preset of presets) {
    const effective = (preset.tools ?? []).filter((name) => !lockedNames.has(name));
    if (effective.length === draftTools.size && effective.every((name) => draftTools.has(name))) {
      matches.push(preset.id);
    }
  }
  if (matches.length === 0) return null;
  if (preferredPreset && matches.includes(preferredPreset)) return preferredPreset;
  return matches[0] ?? null;
}

export function ToolsPage() {
  const { lang, t } = usePreferences();
  const {
    stateData,
    isLoading,
    isError,
    error,
    draftTools,
    preferredPreset,
    setPreferredPreset,
    toggleTool,
    setToolsDraft,
    pushNotice,
  } = useWorkspace();

  const [search, setSearch] = useState("");
  const [domainFilter, setDomainFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [tierFilter, setTierFilter] = useState<ToolTier | "all">("all");
  const [collapsedDomains, setCollapsedDomains] = useState<Set<string>>(() => new Set());

  useEffect(() => {
    document.title = `${t("nav_tools")} — ${t("app_title")}`;
  }, [t]);

  const ceilingSet = useMemo(
    () => new Set<string>(stateData?.hard_ceiling ?? []),
    [stateData],
  );

  const lockedNames = useMemo(() => {
    const out = new Set<string>();
    for (const tool of stateData?.tools ?? []) {
      if (isToolLocked(tool, ceilingSet)) out.add(tool.name);
    }
    return out;
  }, [ceilingSet, stateData]);

  const budget = useMemo(
    () => computeToolBudget(stateData?.tools ?? [], draftTools),
    [draftTools, stateData],
  );

  const pctActive =
    budget.totalTokens > 0 ? Math.round((budget.enabledTokens / budget.totalTokens) * 100) : 0;

  const activePresetId = useMemo(
    () =>
      resolveActivePresetId(
        stateData?.presets ?? [],
        draftTools,
        lockedNames,
        preferredPreset,
      ),
    [draftTools, lockedNames, preferredPreset, stateData],
  );

  const domainCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const tool of stateData?.tools ?? []) {
      map.set(tool.domain, (map.get(tool.domain) ?? 0) + 1);
    }
    return map;
  }, [stateData]);

  const domainLabel = (domainId: string) => {
    const meta = stateData?.domains.find((d) => d.id === domainId);
    if (!meta) return domainId;
    return lang === "ru" ? meta.label_ru || meta.label_en : meta.label_en || meta.label_ru;
  };

  const filteredTools = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (stateData?.tools ?? []).filter((tool) => {
      if (domainFilter !== "all" && tool.domain !== domainFilter) return false;
      if (tierFilter !== "all" && tool.tier !== tierFilter) return false;
      const on = !isToolLocked(tool, ceilingSet) && draftTools.has(tool.name);
      const locked = isToolLocked(tool, ceilingSet);
      if (statusFilter === "enabled" && !on) return false;
      if (statusFilter === "disabled" && on) return false;
      if (statusFilter === "high_risk" && !tool.high_risk) return false;
      if (statusFilter === "destructive" && !isToolDestructive(tool)) return false;
      if (statusFilter === "locked" && !locked) return false;

      if (!q) return true;
      return (
        tool.name.toLowerCase().includes(q) ||
        tool.description_en.toLowerCase().includes(q) ||
        tool.description_ru.toLowerCase().includes(q) ||
        tool.domain.toLowerCase().includes(q) ||
        tool.tier.toLowerCase().includes(q)
      );
    });
  }, [ceilingSet, domainFilter, draftTools, search, stateData, statusFilter, tierFilter]);

  const groupedTools = useMemo(() => {
    const byDomain = new Map<string, ToolItem[]>();
    for (const tool of filteredTools) {
      const list = byDomain.get(tool.domain);
      if (list) list.push(tool);
      else byDomain.set(tool.domain, [tool]);
    }
    const order = (stateData?.domains ?? []).map((d) => d.id);
    for (const d of byDomain.keys()) {
      if (!order.includes(d)) order.push(d);
    }
    return order
      .map((id) => ({ id, items: byDomain.get(id) ?? [] }))
      .filter((g) => g.items.length > 0);
  }, [filteredTools, stateData]);

  function applyPreset(preset: PresetMeta) {
    const allowed = (preset.tools ?? []).filter((name) => !lockedNames.has(name));
    const blockedCount = (preset.tools ?? []).length - allowed.length;
    setPreferredPreset(preset.id);
    setToolsDraft(new Set(allowed));
    if (blockedCount > 0) {
      pushNotice(t("preset_ceiling_note", { count: blockedCount }), "info", 5000);
    }
  }

  function toggleDomainGroup(items: ToolItem[], enable: boolean) {
    setPreferredPreset(null);
    const next = new Set(draftTools);
    for (const tool of items) {
      if (isToolLocked(tool, ceilingSet)) continue;
      if (enable) next.add(tool.name);
      else next.delete(tool.name);
    }
    setToolsDraft(next);
  }

  function toggleCollapse(domainId: string) {
    setCollapsedDomains((prev) => {
      const next = new Set(prev);
      if (next.has(domainId)) next.delete(domainId);
      else next.add(domainId);
      return next;
    });
  }

  function resetFilters() {
    setSearch("");
    setDomainFilter("all");
    setStatusFilter("all");
    setTierFilter("all");
  }

  const formattedTokens =
    lang === "ru"
      ? (budget.enabledTokens / 1000).toFixed(1).replace(".", ",")
      : (budget.enabledTokens / 1000).toFixed(1);

  return (
    <div className="space-y-5">
      <header className="space-y-1">
        <h1 className="m-0 text-xl font-semibold tracking-tight text-[var(--ink)]">
          {t("tools_title")}
        </h1>
        <p className="m-0 text-[13px] text-[var(--ink-secondary)]">{t("tools_subtitle")}</p>
      </header>

      {isLoading ? <SkeletonRows rows={6} /> : null}

      {isError ? (
        <EmptyState
          title={t("state_load_err", { msg: error?.message ?? "unknown" })}
        />
      ) : null}

      {stateData ? (
        <>
          {/* Context budget & Presets */}
          <section className="space-y-3.5 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
            <div className="text-[13px] font-medium text-[var(--ink)] tabular-nums">
              {t("budget_label", {
                enabled: budget.enabledCount,
                total: budget.totalCount,
                tokens: formattedTokens,
                saved: budget.savedPct,
              })}
            </div>

            <progress
              className="budget-meter"
              max={100}
              value={pctActive}
              aria-label={t("budget_meter_aria")}
            />

            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <span className="mr-1 text-xs font-medium text-[var(--ink-muted)]">
                {t("presets_label")}:
              </span>
              {stateData.presets.map((preset) => {
                const isActive = activePresetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    aria-pressed={isActive}
                    onClick={() => applyPreset(preset)}
                    className={`h-7 rounded-md border px-2.5 text-xs font-medium cursor-pointer transition-colors ${
                      isActive
                        ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent-ink)]"
                        : "border-[var(--border-strong)] bg-[var(--canvas)] text-[var(--ink-secondary)] hover:bg-[var(--surface-hover)] hover:text-[var(--ink)]"
                    }`}
                  >
                    {t(presetLabelKey(preset.id))}
                  </button>
                );
              })}
            </div>
          </section>

          {/* Filter bar */}
          <div className="flex flex-col gap-2 lg:flex-row lg:items-center">
            <div className="relative min-w-0 flex-1 lg:min-w-60">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[var(--ink-muted)]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("tool_search_ph")}
                aria-label={t("tool_search_ph")}
                className="h-9 w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] pr-3 pl-9 text-[13px] text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
              />
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:flex">
              <select
                aria-label={t("all_domains")}
                value={domainFilter}
                onChange={(e) => setDomainFilter(e.target.value)}
                className="col-span-2 h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[13px] text-[var(--ink)] cursor-pointer sm:col-span-1 lg:w-48"
              >
                <option value="all">
                  {t("all_domains")} ({stateData.domains.length})
                </option>
                {stateData.domains.map((d) => (
                  <option key={d.id} value={d.id}>
                    {lang === "ru" ? d.label_ru : d.label_en} ({domainCounts.get(d.id) ?? 0})
                  </option>
                ))}
              </select>

              <select
                aria-label={t("state_all")}
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as StatusFilter)}
                className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[13px] text-[var(--ink)] cursor-pointer lg:w-40"
              >
                <option value="all">{t("state_all")}</option>
                <option value="enabled">{t("state_enabled")}</option>
                <option value="disabled">{t("state_disabled")}</option>
                <option value="high_risk">{t("state_high_risk")}</option>
                <option value="destructive">{t("state_destructive")}</option>
                <option value="locked">{t("state_locked")}</option>
              </select>

              <select
                aria-label={t("tier_all")}
                value={tierFilter}
                onChange={(e) => setTierFilter(e.target.value as ToolTier | "all")}
                className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[13px] text-[var(--ink)] cursor-pointer lg:w-40"
              >
                <option value="all">{t("tier_all")}</option>
                {TIERS.map((tier) => (
                  <option key={tier} value={tier}>
                    {t(tierLabelKey(tier))}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Domain groups */}
          {groupedTools.length === 0 ? (
            <EmptyState
              title={t("tools_empty")}
              action={
                <Button variant="secondary" onClick={resetFilters}>
                  {t("reset_filters")}
                </Button>
              }
            />
          ) : (
            <div className="space-y-4">
              {groupedTools.map(({ id, items }) => {
                const isCollapsed = collapsedDomains.has(id);
                const unlockedItems = items.filter((item) => !isToolLocked(item, ceilingSet));
                const enabledCount = items.filter(
                  (item) => !isToolLocked(item, ceilingSet) && draftTools.has(item.name),
                ).length;
                const allUnlockedOn =
                  unlockedItems.length > 0 &&
                  unlockedItems.every((item) => draftTools.has(item.name));

                return (
                  <section
                    key={id}
                    className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]"
                  >
                    <div className="flex items-center justify-between gap-3 border-b border-[var(--border)] bg-[var(--surface-subtle)]/60 px-4 py-2.5">
                      <button
                        type="button"
                        aria-expanded={!isCollapsed}
                        onClick={() => toggleCollapse(id)}
                        className="flex min-w-0 items-center gap-2 text-left cursor-pointer"
                      >
                        {isCollapsed ? (
                          <ChevronRight className="h-4 w-4 shrink-0 text-[var(--ink-muted)]" aria-hidden="true" />
                        ) : (
                          <ChevronDown className="h-4 w-4 shrink-0 text-[var(--ink-muted)]" aria-hidden="true" />
                        )}
                        <h2 className="m-0 truncate text-sm font-semibold text-[var(--ink)]">
                          {domainLabel(id)}
                        </h2>
                        <span className="tabular-nums text-xs text-[var(--ink-muted)]">
                          {enabledCount}/{items.length}
                        </span>
                      </button>

                      {unlockedItems.length > 0 ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => toggleDomainGroup(items, !allUnlockedOn)}
                        >
                          {t(allUnlockedOn ? "group_disable" : "group_enable")}
                        </Button>
                      ) : null}
                    </div>

                    {!isCollapsed ? (
                      <ul className="m-0 list-none divide-y divide-[var(--border)] p-0">
                        {items.map((tool) => {
                          const locked = isToolLocked(tool, ceilingSet);
                          const enabled = !locked && draftTools.has(tool.name);
                          const destructive = isToolDestructive(tool);
                          const desc =
                            lang === "ru"
                              ? tool.description_ru || tool.description_en
                              : tool.description_en || tool.description_ru;

                          return (
                            <li
                              key={tool.name}
                              className={`flex items-center justify-between gap-4 px-4 py-3 transition-colors hover:bg-[var(--surface-hover)] ${
                                locked ? "opacity-70" : ""
                              }`}
                            >
                              <div className="min-w-0 flex-1 space-y-1">
                                <p className="m-0 text-[13.5px] font-medium text-[var(--ink)]">
                                  {desc}
                                </p>
                                <div className="flex flex-wrap items-center gap-2 text-xs">
                                  <span className="font-mono-data text-[var(--ink-muted)]">
                                    {tool.name}
                                  </span>
                                  {tool.tier !== "destructive" &&
                                  tool.tier !== "money" &&
                                  tool.tier !== "account" ? (
                                    <>
                                      <span className="text-[var(--ink-muted)]">·</span>
                                      <span className="text-[var(--ink-secondary)]">
                                        {t(tierLabelKey(tool.tier))}
                                      </span>
                                    </>
                                  ) : null}

                                  {tool.high_risk ? (
                                    <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-[var(--warn-soft)] text-[var(--warn-ink)]">
                                      {t("badge_high_risk")}
                                    </span>
                                  ) : null}

                                  {destructive && tool.tier !== "destructive" ? (
                                    <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-[var(--danger-soft)] text-[var(--danger-ink)]">
                                      {t("badge_destructive")}
                                    </span>
                                  ) : null}

                                  {tool.tier === "destructive" ? (
                                    <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-[var(--danger-soft)] text-[var(--danger-ink)]">
                                      {t("badge_destructive")}
                                    </span>
                                  ) : null}

                                  {tool.tier === "money" ? (
                                    <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-[var(--money-soft)] text-[var(--money-ink)]">
                                      {t("tier_money")}
                                    </span>
                                  ) : null}

                                  {tool.tier === "account" ? (
                                    <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-[var(--account-soft)] text-[var(--account-ink)]">
                                      {t("tier_account")}
                                    </span>
                                  ) : null}

                                  {locked ? (
                                    <span className="inline-flex items-center gap-1 rounded border border-[var(--border-strong)] bg-[var(--surface-subtle)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--ink-secondary)]">
                                      <Lock className="h-3 w-3" aria-hidden="true" />
                                      <span>{t("badge_locked")}</span>
                                    </span>
                                  ) : null}
                                </div>
                              </div>

                              <div className="flex shrink-0 items-center gap-3.5">
                                <span className="font-mono-data hidden text-xs text-[var(--ink-muted)] sm:inline">
                                  ~{tool.estimated_tokens} {t("tok_unit")}
                                </span>
                                <Switch
                                  checked={enabled}
                                  disabled={locked}
                                  aria-label={t("toggle_tool_aria", { name: tool.name })}
                                  onCheckedChange={() => toggleTool(tool.name)}
                                />
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    ) : null}
                  </section>
                );
              })}
            </div>
          )}
        </>
      ) : null}
    </div>
  );
}
