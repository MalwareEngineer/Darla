import { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";
import { toast } from "sonner";
import { cn } from "@/lib/utils";

function copyWithSelection(text: string): void {
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  try {
    if (!document.execCommand("copy")) throw new Error("The browser blocked copying to the clipboard");
  } finally {
    document.body.removeChild(area);
  }
}

async function copyText(text: string): Promise<void> {
  // The async Clipboard API needs a secure context (https or localhost)
  // and can still be refused by browser policy; a team deployment on
  // plain http, or a refusal, falls back to the older selection copy.
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // fall through
    }
  }
  copyWithSelection(text);
}

/** Small icon button that copies ``value`` and briefly shows a tick. */
export function CopyButton({
  value,
  label = "Copy",
  className,
}: {
  value: string;
  /** Accessible name and tooltip, e.g. "Copy SHA256". */
  label?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(false), 1500);
    return () => window.clearTimeout(t);
  }, [copied]);

  return (
    <button
      type="button"
      aria-label={label}
      title={copied ? "Copied" : label}
      onClick={(e) => {
        // Rows and cards around a copy button are often clickable.
        e.stopPropagation();
        copyText(value).then(
          () => setCopied(true),
          (err: unknown) =>
            toast.error(err instanceof Error ? err.message : "Couldn't copy to the clipboard"),
        );
      }}
      className={cn(
        "inline-flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground outline-none transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50",
        className,
      )}
    >
      {copied ? <Check className="size-3.5 text-emerald-500" /> : <Copy className="size-3.5" />}
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </button>
  );
}
