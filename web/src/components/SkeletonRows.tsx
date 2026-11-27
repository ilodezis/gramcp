export function SkeletonRows({ rows = 5 }: { rows?: number }) {
  const widths = ["w-2/5", "w-3/5", "w-1/3", "w-1/2", "w-2/3"];
  return (
    <div className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
      {Array.from({ length: rows }).map((_, idx) => (
        <div key={idx} className="flex items-center justify-between gap-4 px-4 py-3.5">
          <div className={`skeleton-bar h-3.5 rounded ${widths[idx % widths.length]}`} />
          <div className="skeleton-bar h-5 w-16 rounded-full" />
        </div>
      ))}
    </div>
  );
}
