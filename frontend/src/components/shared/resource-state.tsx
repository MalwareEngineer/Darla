import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, SearchX } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ApiError, isNotFound } from "@/lib/api";

/**
 * Full-page message for a page whose record isn't there: a 404 from
 * the API, a route that matches nothing, or a request that failed.
 * Without it a detail page would sit on its loading skeleton forever.
 */
export function PageMessage({
  tone = "neutral",
  title,
  children,
  actions,
}: {
  tone?: "neutral" | "error";
  title: string;
  children?: ReactNode;
  actions?: ReactNode;
}) {
  const Icon = tone === "error" ? AlertTriangle : SearchX;
  return (
    <div className="flex min-h-[50vh] items-center justify-center">
      <div role={tone === "error" ? "alert" : "status"} className="max-w-md text-center">
        <Icon
          aria-hidden
          className={
            tone === "error"
              ? "mx-auto size-10 text-destructive"
              : "mx-auto size-10 text-muted-foreground"
          }
        />
        <h1 className="mt-4 text-lg font-semibold">{title}</h1>
        {children && <div className="mt-2 text-sm text-muted-foreground">{children}</div>}
        {actions && <div className="mt-5 flex justify-center gap-2">{actions}</div>}
      </div>
    </div>
  );
}

/**
 * What a detail page shows when its record didn't load: "not found"
 * for a 404, a malformed id or no id; otherwise the error with a retry.
 */
export function ResourceUnavailable({
  entity,
  error,
  backTo,
  backLabel,
  onRetry,
}: {
  /** Lower-case noun, e.g. "kit" or "campaign". */
  entity: string;
  error: unknown;
  backTo: string;
  backLabel: string;
  onRetry?: () => void;
}) {
  const back = (
    <Button variant="outline" size="sm" render={<Link to={backTo} />} nativeButton={false}>
      {backLabel}
    </Button>
  );
  const Entity = entity.charAt(0).toUpperCase() + entity.slice(1);

  // A 422 on a detail fetch means the id in the URL isn't even
  // well-formed: to the user that's the same as "not found".
  const missing =
    !error || isNotFound(error) || (error instanceof ApiError && error.status === 422);
  if (missing) {
    return (
      <PageMessage title={`${Entity} not found`} actions={back}>
        This {entity} doesn't exist. It may have been deleted, or the link may be wrong.
      </PageMessage>
    );
  }
  return (
    <PageMessage
      tone="error"
      title={`Couldn't load this ${entity}`}
      actions={
        <>
          {back}
          {onRetry && (
            <Button size="sm" onClick={onRetry}>
              Try again
            </Button>
          )}
        </>
      }
    >
      {error instanceof Error ? error.message : String(error)}
    </PageMessage>
  );
}
