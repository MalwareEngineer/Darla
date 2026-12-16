import { Loader2 } from "lucide-react";

/**
 * Suspense fallback shown in the Shell's content area while a lazily
 * loaded route chunk downloads.  The sidebar and header stay mounted,
 * so only the page body swaps to this spinner.
 */
export function RouteFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex h-full min-h-48 items-center justify-center"
    >
      <Loader2 className="size-5 animate-spin text-muted-foreground" aria-hidden />
      <span className="sr-only">Loading page…</span>
    </div>
  );
}
