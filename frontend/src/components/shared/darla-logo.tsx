import { useId } from "react";
import { cn } from "@/lib/utils";

/**
 * The Darla mark: a circle hook bent into a "D" (eye at the top left,
 * the barbed point forming the stem), white on the brand-orange tile.
 *
 * Drawn as inline SVG so it stays sharp at every size and needs no
 * asset request.  ``public/darla-mark.svg`` is the same drawing for the
 * favicon; keep the two in step.
 */
export function DarlaMark({ className }: { className?: string }) {
  // Each instance needs its own gradient id: two marks on one page
  // (sidebar + a dialog, say) would otherwise share and clash.
  const gradientId = `darla-mark-${useId().replace(/:/g, "")}`;
  return (
    <svg
      viewBox="0 0 32 32"
      aria-hidden="true"
      focusable="false"
      className={cn("shrink-0", className)}
    >
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#FB8A3C" />
          <stop offset="1" stopColor="#E4510F" />
        </linearGradient>
      </defs>
      <rect width="32" height="32" rx="8" fill={`url(#${gradientId})`} />
      <g
        transform="translate(0.2 0.75)"
        fill="none"
        stroke="#fff"
        strokeWidth="2.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <circle cx="10.5" cy="8.5" r="2.1" />
        <path d="M12.6 8.5H15.5a7.75 7.75 0 0 1 0 15.5H13.5a3 3 0 0 1-3-3V14.5" />
        <path d="M10.5 14.5l2.6 2.9" />
      </g>
    </svg>
  );
}

/**
 * Darla brand lockup.  ``variant="full"`` is the mark plus the
 * "Darla" wordmark (sidebar expanded); ``variant="mark"`` is the mark
 * alone (collapsed sidebar, tight spots).  The wordmark is live text in
 * the app's own typeface, so it follows the theme's foreground colour.
 */
export function DarlaLogo({
  variant = "full",
  className,
}: {
  variant?: "full" | "mark";
  className?: string;
}) {
  return (
    <span
      role="img"
      aria-label="Darla"
      className={cn("inline-flex select-none items-center gap-2.5", className)}
    >
      <DarlaMark className="size-7" />
      {variant === "full" && (
        <span
          aria-hidden="true"
          className="text-lg font-semibold leading-none tracking-[-0.025em] text-sidebar-foreground"
        >
          Darla
        </span>
      )}
    </span>
  );
}
