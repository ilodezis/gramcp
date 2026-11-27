export function BrandMark({ className = "h-5 w-5" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 64 64" fill="currentColor" aria-hidden="true">
      <path d="M4 8h16v8h-8v32h8v8H4zM60 8H44v8h8v32h-8v8h16z" />
      <path d="M22 20h20a6 6 0 0 1 6 6v8a6 6 0 0 1-6 6H24l-8 6V26a6 6 0 0 1 6-6z" fill="var(--accent)" />
    </svg>
  );
}
