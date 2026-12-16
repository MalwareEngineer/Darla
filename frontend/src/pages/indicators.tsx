import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Loader2 } from "lucide-react";
import { useDebouncedValue } from "@/hooks/use-debounced-value";
import { cn } from "@/lib/utils";
import { useIndicators, useIndicatorSearch, useIndicatorStats } from "@/hooks/use-indicators";
import { IocTypeBadge } from "@/components/shared/ioc-type-badge";
import { Pagination } from "@/components/shared/pagination";
import { TableEmptyRow } from "@/components/shared/table-empty-row";
import { CopyButton } from "@/components/shared/copy-button";
import { TableLoading } from "@/components/shared/loading";
import { Card, CardContent } from "@/components/ui/card";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import type { IndicatorType } from "@/types/api";

const IOC_TYPES: (IndicatorType | "all")[] = [
  "all", "email", "c2_url", "domain", "ip_address", "telegram_bot_token",
  "telegram_chat_id", "telegram_handle", "smtp_credential", "cryptocurrency_wallet",
  "phone_number", "base64_block", "source_url",
];
// ``items`` on the Select root lets <SelectValue> show the label rather
// than the raw value ("telegram_chat_id").
const IOC_TYPE_ITEMS = IOC_TYPES.map((t) => ({
  value: t,
  label: t === "all" ? "All types" : t.replace(/_/g, " "),
}));

const PAGE_SIZE = 50;

export function IndicatorsPage() {
  // Search, type and page live in the URL (?search=, ?type=, ?page=):
  // the header search box links here, and back from a kit returns to
  // the same view.
  const [searchParams, setSearchParams] = useSearchParams();
  const search = searchParams.get("search") ?? "";
  const typeParam = searchParams.get("type");
  const typeFilter =
    typeParam && IOC_TYPES.includes(typeParam as IndicatorType) ? typeParam : "all";
  const page = Math.max(1, Math.floor(Number(searchParams.get("page"))) || 1);
  const offset = (page - 1) * PAGE_SIZE;

  const updateParams = useCallback(
    (changes: Record<string, string | null>) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [key, value] of Object.entries(changes)) {
            if (value === null || value === "") next.delete(key);
            else next.set(key, value);
          }
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );
  const setOffset = (nextOffset: number) => {
    const nextPage = Math.floor(nextOffset / PAGE_SIZE) + 1;
    updateParams({ page: nextPage > 1 ? String(nextPage) : null });
  };

  // The box updates as you type; the search runs once typing pauses.
  // Re-seed the box when the URL search changes under us (header
  // search, back/forward).  Adjust-during-render, not an effect.
  const [searchInput, setSearchInput] = useState(search);
  const [prevSearch, setPrevSearch] = useState(search);
  if (search !== prevSearch) {
    setPrevSearch(search);
    setSearchInput(search);
  }
  // Push the typed text to the URL once typing settles.  Only a change
  // in what was *typed* does this, never a URL change from elsewhere.
  const debouncedInput = useDebouncedValue(searchInput.trim(), 300);
  const lastDebounced = useRef(debouncedInput);
  useEffect(() => {
    if (debouncedInput === lastDebounced.current) return;
    lastDebounced.current = debouncedInput;
    if (debouncedInput !== search) updateParams({ search: debouncedInput || null, page: null });
  }, [debouncedInput, search, updateParams]);

  const filterParams = {
    offset,
    limit: PAGE_SIZE,
    type_filter: typeFilter === "all" ? undefined : typeFilter as IndicatorType,
  };

  const listQuery = useIndicators(filterParams, !search);
  const searchQuery = useIndicatorSearch(search, filterParams);
  const { data: stats } = useIndicatorStats();

  const active = search ? searchQuery : listQuery;
  const { data, isLoading } = active;
  // Rows from the previous search/page stay up while the next loads.
  const refreshing = active.isFetching && active.isPlaceholderData;
  const filtered = !!search || typeFilter !== "all";

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold tracking-tight">Indicators</h1>

      <div className="flex items-center gap-3">
        <div className="relative w-full max-w-sm">
          <Input
            placeholder="Search indicators…"
            aria-label="Search indicators"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") setSearchInput("");
            }}
            className="pr-8"
          />
          {refreshing && (
            <Loader2
              aria-label="Loading"
              className="absolute right-2.5 top-2 size-4 animate-spin text-muted-foreground"
            />
          )}
        </div>
        <Select
          items={IOC_TYPE_ITEMS}
          value={typeFilter}
          onValueChange={(v) => {
            if (v) updateParams({ type: v === "all" ? null : v, page: null });
          }}
        >
          <SelectTrigger className="w-48">
            <SelectValue placeholder="Filter type" />
          </SelectTrigger>
          <SelectContent>
            {IOC_TYPE_ITEMS.map((t) => (
              <SelectItem key={t.value} value={t.value}>
                {t.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {/* Stats row */}
      {stats && stats.length > 0 && (
        <div className="flex flex-wrap gap-3">
          {stats.map((s) => {
            const selected = typeFilter === s.type;
            return (
              <button
                key={s.type}
                type="button"
                aria-pressed={selected}
                title={selected ? "Show all types" : `Show only ${s.type.replace(/_/g, " ")}`}
                onClick={() => updateParams({ type: selected ? null : s.type, page: null })}
                className={cn(
                  "flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm transition-colors hover:bg-muted",
                  selected && "border-primary/60 bg-muted",
                )}
              >
                <span className="text-muted-foreground">{s.type.replace(/_/g, " ")}</span>
                <span className="font-semibold">{s.count.toLocaleString()}</span>
              </button>
            );
          })}
        </div>
      )}

      <Card>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="p-4"><TableLoading /></div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Type</TableHead>
                  <TableHead className="w-full">Value</TableHead>
                  <TableHead>Conf.</TableHead>
                  <TableHead>Kit</TableHead>
                  <TableHead>Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(data?.items ?? []).map((ioc) => (
                  <TableRow key={ioc.id}>
                    <TableCell className="whitespace-nowrap"><IocTypeBadge type={ioc.type} /></TableCell>
                    <TableCell className="font-mono text-xs" style={{ maxWidth: 0 }}>
                      <div className="flex items-center gap-1">
                        <div className="truncate" title={ioc.value}>{ioc.value}</div>
                        <CopyButton value={ioc.value} label="Copy indicator" />
                      </div>
                      {ioc.context && ioc.context !== "kit_source" && (
                        <div className="text-[10px] text-muted-foreground mt-0.5 truncate">{ioc.context}</div>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-right">{ioc.confidence}%</TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Link to={`/kits/${ioc.kit_id}`} className="text-xs font-mono hover:underline">
                        {ioc.kit_id.slice(0, 8)}
                      </Link>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                      {new Date(ioc.created_at).toLocaleDateString()}
                    </TableCell>
                  </TableRow>
                ))}
                {data?.items.length === 0 &&
                  (filtered ? (
                    <TableEmptyRow
                      colSpan={5}
                      title={search ? "No indicators match this search." : "No indicators of this type."}
                      hint={search ? "Press Esc to clear it." : "Choose All types to see every indicator."}
                    />
                  ) : (
                    <TableEmptyRow
                      colSpan={5}
                      title="No indicators yet."
                      hint="They're extracted automatically as kits are analyzed."
                    />
                  ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {data && <Pagination offset={offset} limit={PAGE_SIZE} total={data.total} onOffsetChange={setOffset} />}
    </div>
  );
}
