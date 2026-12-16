import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Package, Search, Crosshair } from "lucide-react";
import { cn } from "@/lib/utils";

interface Destination {
  key: "kits" | "indicators";
  label: string;
  hint: string;
  to: string;
  icon: typeof Package;
}

/** What the query looks like, which decides where Enter goes first. */
function classify(q: string): { kind: string; kitsFirst: boolean; kitsOnly: boolean } {
  const lower = q.toLowerCase();
  if (lower.startsWith("yara:")) return { kind: "YARA rule", kitsFirst: true, kitsOnly: true };
  if (lower.startsWith("tlsh:")) return { kind: "TLSH", kitsFirst: true, kitsOnly: true };
  if (/^[0-9a-f]{64}$/i.test(q)) return { kind: "SHA256", kitsFirst: true, kitsOnly: false };
  if (/^[0-9a-f]{40}$/i.test(q)) return { kind: "SHA1", kitsFirst: true, kitsOnly: false };
  if (/^[0-9a-f]{32}$/i.test(q)) return { kind: "MD5", kitsFirst: true, kitsOnly: false };
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(q)) return { kind: "URL", kitsFirst: true, kitsOnly: false };
  if (/^[^\s@]+@[^\s@]+$/.test(q)) return { kind: "Email", kitsFirst: false, kitsOnly: false };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) return { kind: "IP address", kitsFirst: false, kitsOnly: false };
  return { kind: "", kitsFirst: false, kitsOnly: false };
}

function isTypingTarget(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  return (
    el.isContentEditable ||
    el.tagName === "INPUT" ||
    el.tagName === "TEXTAREA" ||
    el.tagName === "SELECT" ||
    !!el.closest(".cm-editor")
  );
}

/**
 * Header search: paste a hash, URL, email, IP or ``yara:`` / ``tlsh:``
 * query and jump to the matching kits or indicators.  Press "/" from
 * anywhere to focus it.
 */
export function GlobalSearch() {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const listId = useId();
  const [value, setValue] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);

  const q = value.trim();
  const { kind, destinations } = useMemo(() => {
    if (!q) return { kind: "", destinations: [] as Destination[] };
    const c = classify(q);
    const enc = encodeURIComponent(q);
    const kits: Destination = {
      key: "kits",
      label: "Kits",
      hint: "URL, filename, hash, yara:, tlsh:",
      to: `/kits?search=${enc}`,
      icon: Package,
    };
    const iocs: Destination = {
      key: "indicators",
      label: "Indicators",
      hint: "emails, domains, IPs, wallets, Telegram",
      to: `/indicators?search=${enc}`,
      icon: Crosshair,
    };
    const list = c.kitsOnly ? [kits] : c.kitsFirst ? [kits, iocs] : [iocs, kits];
    return { kind: c.kind, destinations: list };
  }, [q]);

  // "/" focuses the box, unless the user is already typing somewhere.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      if (isTypingTarget(e.target)) return;
      e.preventDefault();
      inputRef.current?.focus();
      inputRef.current?.select();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const go = (dest: Destination | undefined) => {
    if (!dest) return;
    navigate(dest.to);
    setValue("");
    setOpen(false);
    inputRef.current?.blur();
  };

  const showList = open && destinations.length > 0;
  const activeIndex = Math.min(active, Math.max(destinations.length - 1, 0));

  return (
    <div className="relative w-full max-w-md">
      <Search
        aria-hidden
        className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
      />
      <input
        ref={inputRef}
        type="search"
        role="combobox"
        aria-label="Search Darla"
        aria-expanded={showList}
        aria-controls={listId}
        aria-autocomplete="list"
        aria-activedescendant={showList ? `${listId}-${activeIndex}` : undefined}
        placeholder="Search hashes, URLs, indicators…"
        autoComplete="off"
        spellCheck={false}
        value={value}
        onChange={(e) => {
          setValue(e.target.value);
          setActive(0);
          setOpen(true);
        }}
        onFocus={() => setOpen(true)}
        // Delay so a click on an option lands before the list closes.
        onBlur={() => window.setTimeout(() => setOpen(false), 120)}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") {
            e.preventDefault();
            setOpen(true);
            setActive((i) => (i + 1) % Math.max(destinations.length, 1));
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            setActive((i) => (i - 1 + destinations.length) % Math.max(destinations.length, 1));
          } else if (e.key === "Enter") {
            e.preventDefault();
            go(destinations[activeIndex]);
          } else if (e.key === "Escape") {
            if (value) setValue("");
            else inputRef.current?.blur();
            setOpen(false);
          }
        }}
        className="h-8 w-full rounded-lg border border-input bg-transparent pl-8 pr-8 text-sm outline-none transition-colors placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30 [&::-webkit-search-cancel-button]:hidden"
      />
      {!value && (
        <kbd
          aria-hidden
          className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 rounded border border-border px-1.5 font-mono text-[10px] text-muted-foreground"
        >
          /
        </kbd>
      )}

      {showList && (
        <ul
          id={listId}
          role="listbox"
          aria-label="Search in"
          className="absolute left-0 right-0 top-full z-50 mt-1 overflow-hidden rounded-lg border border-border bg-popover p-1 text-popover-foreground shadow-lg"
        >
          {kind && (
            <li role="presentation" className="px-2 pb-1 pt-0.5 text-[11px] text-muted-foreground">
              Looks like {kind === "Email" || kind === "IP address" ? "an" : "a"} {kind}
            </li>
          )}
          {destinations.map((d, i) => {
            const Icon = d.icon;
            return (
              <li
                key={d.key}
                id={`${listId}-${i}`}
                role="option"
                aria-selected={i === activeIndex}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => go(d)}
                onMouseEnter={() => setActive(i)}
                className={cn(
                  "flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm",
                  i === activeIndex && "bg-muted",
                )}
              >
                <Icon aria-hidden className="size-4 shrink-0 text-muted-foreground" />
                <span className="shrink-0">Search {d.label.toLowerCase()} for</span>
                <span className="min-w-0 truncate font-mono text-xs">{q}</span>
                <span className="ml-auto hidden shrink-0 text-[11px] text-muted-foreground sm:inline">
                  {i === activeIndex ? "Enter" : d.hint}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
